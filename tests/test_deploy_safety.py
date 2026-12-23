"""Failure paths of omni-deploy and omni-update: full disk, unwritable journal, site-owned files."""
from __future__ import annotations

import errno
import importlib.util
from pathlib import Path
import re
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import omni_deploy.engine as engine  # noqa: E402
from omni_deploy.engine import SITE_OWNED, Deployer, DeployError, parse_manifest  # noqa: E402

SPEC = importlib.util.spec_from_file_location("omni_update_safety", ROOT / "tools/omni-update.py")
updater = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updater)


class Runner:
    """Records the commands; fails once on the requested one and calls a hook at that moment."""

    def __init__(self, fail=None, on_fail=None):
        self.calls, self.fail, self.on_fail = [], fail, on_fail

    def __call__(self, argv, timeout=900):
        self.calls.append(list(argv))
        if self.fail and tuple(argv[:len(self.fail)]) == self.fail:
            self.fail = None
            if self.on_fail:
                self.on_fail()
            return 1, "simulated failure"
        return 0, "active" if argv[:2] == ["systemctl", "is-active"] else ""


def write(path: Path, text: str, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


@pytest.fixture
def source(tmp_path):
    repo = tmp_path / "repo"
    write(repo / "deploye/sbin/omni-demo", "#!/bin/sh\necho new\n", 0o755)
    write(repo / "deploye/nginx/omni-sec-headers.conf", "add_header X-Test 1;\n")
    write(repo / "deploye/nginx/omni-ratelimit.conf", "limit_req_zone $binary_remote_addr zone=omni_api:10m rate=5r/s;\n")
    write(repo / "deploye/etc/oms-snap-siem.conf", "GARDER=7\n")
    write(repo / "manifeste-deploye.txt",
          "/usr/local/sbin/omni-demo\tdeploye/sbin/omni-demo\n"
          "/etc/nginx/snippets/omni-sec-headers.conf\tdeploye/nginx/omni-sec-headers.conf\n"
          "/etc/nginx/conf.d/omni-ratelimit.conf\tdeploye/nginx/omni-ratelimit.conf\n"
          "/etc/oms-snap-siem.conf\tdeploye/etc/oms-snap-siem.conf\n")
    return repo


def full_disk(monkeypatch, module):
    """Every temporary file created through ``module.tempfile`` fails on write, like a full volume."""
    real = module.tempfile.NamedTemporaryFile

    def factory(*args, **kwargs):
        handle = real(*args, **kwargs)

        def refuse(_data):
            raise OSError(errno.ENOSPC, "No space left on device")
        handle.write = refuse
        return handle
    monkeypatch.setattr(module.tempfile, "NamedTemporaryFile", factory)


@pytest.mark.parametrize("name", ["deploy", "update"])
def test_failed_atomic_write_leaves_no_temporary_file(tmp_path, monkeypatch, name):
    target = write(tmp_path / "dir/file", "previous\n")
    module = engine if name == "deploy" else updater
    full_disk(monkeypatch, module)
    with pytest.raises(OSError):
        if name == "deploy":
            engine.write_atomic(target, b"next\n", 0o644)
        else:
            updater.atomic(target, b"next\n", 0o644)
    assert [p.name for p in target.parent.iterdir()] == ["file"], "no partial file left next to the target"
    assert target.read_text() == "previous\n"


def test_unwritable_journal_does_not_prevent_the_automatic_rollback(source, tmp_path, monkeypatch):
    root = tmp_path / "root"
    robot = write(root / "usr/local/sbin/omni-demo", "#!/bin/sh\necho old\n", 0o755)
    snippet = write(root / "etc/nginx/snippets/omni-sec-headers.conf", "add_header X-Old 1;\n")
    state = {"full": False}
    real = engine.write_atomic

    def write_atomic(path, data, mode, owner=None):
        if state["full"] and path.name == "journal.json":
            raise OSError(errno.ENOSPC, "No space left on device")
        return real(path, data, mode, owner)
    monkeypatch.setattr(engine, "write_atomic", write_atomic)
    # nginx -t fails after both files were replaced, and from then on the state volume is full.
    runner = Runner(fail=("nginx", "-t"), on_fail=lambda: state.update(full=True))
    deployer = Deployer(source, home=source, root=root, runner=runner)
    with pytest.raises(DeployError, match="état antérieur restauré.*journal de la transaction non mis à jour"):
        deployer.apply(["robots", "nginx"])
    assert robot.read_text() == "#!/bin/sh\necho old\n"
    assert snippet.read_text() == "add_header X-Old 1;\n"
    assert not (deployer.state / "deploy.lock").exists()


def test_site_owned_file_is_created_when_absent_and_never_replaced(source, tmp_path):
    root = tmp_path / "root"
    deployer = Deployer(source, home=source, root=root, runner=Runner())
    deployer.apply(["etc", "nginx"])
    assert (root / "etc/oms-snap-siem.conf").read_text() == "GARDER=7\n", "fresh host: the default is installed"
    tuned = write(root / "etc/oms-snap-siem.conf", "GARDER=3\nDEPOT=site_repository\n", 0o600)
    zones = write(root / "etc/nginx/conf.d/omni-ratelimit.conf", "limit_req_zone $binary_remote_addr zone=omni_api:10m rate=20r/s;\n")
    plan = deployer.plan(["etc", "nginx"])
    states = {item["target"]: item["state"] for item in plan["files"]}
    assert states["/etc/oms-snap-siem.conf"] == "site" and states["/etc/nginx/conf.d/omni-ratelimit.conf"] == "site"
    assert any("/etc/oms-snap-siem.conf" in warning for warning in plan["warnings"])
    assert not plan["blockers"] and not plan["actions"]
    report = deployer.apply(["etc", "nginx"])
    assert report["transaction"] is None
    assert tuned.read_text() == "GARDER=3\nDEPOT=site_repository\n" and tuned.stat().st_mode & 0o777 == 0o600
    assert "rate=20r/s" in zones.read_text()


def test_site_owned_targets_are_real_manifest_entries():
    entries, errors = parse_manifest((ROOT / "manifeste-deploye.txt").read_text(encoding="utf-8"))
    assert not errors
    assert set(SITE_OWNED) <= {target for target, _ in entries}


REPO_ZONES = ("limit_req_zone $binary_remote_addr zone=omni_auth:10m rate=30r/m;\n"
              "limit_req_zone $binary_remote_addr zone=omni_api:10m  rate=5r/s;\n")


def test_plan_names_the_nginx_zone_a_kept_site_file_does_not_declare(source, tmp_path):
    root = tmp_path / "root"
    write(source / "deploye/nginx/omni-ratelimit.conf", REPO_ZONES)
    site = ("# site values\nlimit_req_zone $binary_remote_addr zone=omni_api:10m rate=20r/s;\n"
            "#limit_req_zone $binary_remote_addr zone=omni_auth:10m rate=30r/m;\n")
    kept = write(root / "etc/nginx/conf.d/omni-ratelimit.conf", site)
    deployer = Deployer(source, home=source, root=root, runner=Runner())
    plan = deployer.plan(["nginx"])
    missing = [w for w in plan["warnings"] if "ne déclare pas" in w]
    assert len(missing) == 1, plan["warnings"]
    assert "/etc/nginx/conf.d/omni-ratelimit.conf" in missing[0] and "« omni_auth »" in missing[0]
    assert "limit_req_zone $binary_remote_addr zone=omni_auth:10m rate=30r/m;" in missing[0], "the line to add by hand"
    assert "omni_api" not in missing[0], "a zone the site declares with another rate is not reported"
    deployer.apply(["nginx"])
    assert kept.read_text() == site, "never overwritten, even when incomplete"


def test_plan_is_silent_when_the_kept_site_file_declares_every_zone(source, tmp_path):
    root = tmp_path / "root"
    write(source / "deploye/nginx/omni-ratelimit.conf", REPO_ZONES)
    write(root / "etc/nginx/conf.d/omni-ratelimit.conf",
          "limit_req_zone $binary_remote_addr zone=omni_api:20m rate=20r/s;\n"
          "limit_req_zone $binary_remote_addr zone=omni_auth:20m rate=60r/m;\nlimit_req_zone $server_name zone=site_extra:1m rate=1r/s;\n")
    plan = Deployer(source, home=source, root=root, runner=Runner()).plan(["nginx"])
    assert not [w for w in plan["warnings"] if "ne déclare pas" in w]


def test_every_nginx_zone_used_by_the_repository_is_declared_by_its_rate_limit_file():
    """The plan compares a kept site file with the zones the repository file declares: that only protects a
    site if nothing in the repository uses a zone declared nowhere."""
    declared = set(engine.NGINX_ZONE.findall((ROOT / "deploye/nginx/omni-ratelimit.conf").read_text(encoding="utf-8")))
    assert {"omni_api", "omni_auth"} <= declared
    files = [*ROOT.glob("*.sh"), *(p for d in ("tools", "deploye") for p in (ROOT / d).rglob("*") if p.is_file())]
    used = {}
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for zone in re.findall(r"limit_req\s+zone=([A-Za-z0-9_]+)", text):
            used.setdefault(zone, path.relative_to(ROOT).as_posix())
    assert used, "the search still finds the known users"
    assert not {zone: where for zone, where in used.items() if zone not in declared}


def test_snapshot_settings_file_has_no_key_without_a_default_in_the_robot():
    """/etc/oms-snap-siem.conf is kept as the site wrote it: a key added to the repository file must have a
    default in the robot, otherwise an older site file would leave it unset."""
    robot = (ROOT / "deploye/sbin/oms-snap-siem").read_text(encoding="utf-8")
    before_conf = robot.split('. "$CONF"', 1)
    assert len(before_conf) == 2, "the robot still sources its settings file"
    defaults = set(re.findall(r"(?m)^([A-Z][A-Z0-9_]*)=", before_conf[0]))
    keys = set(re.findall(r"(?m)^([A-Z][A-Z0-9_]*)=", (ROOT / "deploye/etc/oms-snap-siem.conf").read_text(encoding="utf-8")))
    assert keys and keys <= defaults, sorted(keys - defaults)


def test_status_and_coherence_tools_know_the_same_site_owned_files():
    from omni_update import status
    spec = importlib.util.spec_from_file_location("omni_coherence_check_site", ROOT / "tools/omni-coherence-check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["omni_coherence_check_site"] = module
    spec.loader.exec_module(module)
    assert tuple(status.SITE_OWNED) == tuple(SITE_OWNED) == tuple(module.FICHIERS_DE_SITE)
