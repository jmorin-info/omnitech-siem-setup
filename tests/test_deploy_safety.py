"""Failure paths of omni-deploy and omni-update: full disk, unwritable journal, site-owned files."""
from __future__ import annotations

import errno
import importlib.util
from pathlib import Path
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
