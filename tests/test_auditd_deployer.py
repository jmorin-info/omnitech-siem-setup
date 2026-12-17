"""Deployer-auditd-omni-dlp.sh: simulation, filtering and failure handling, with fake auditctl / augenrules."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AUDITD = ROOT / "tools" / "omni-v5-collecte" / "auditd"
pytestmark = pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="needs bash")


@pytest.fixture()
def host(tmp_path):
    """A fake host: private copy of the script, a rules file, fake audit tools, redirected targets."""
    work = tmp_path / "work"
    bindir = tmp_path / "bin"
    work.mkdir(); bindir.mkdir()
    shutil.copy(AUDITD / "Deployer-auditd-omni-dlp.sh", work)
    real = tmp_path / "usr-bin"
    real.mkdir()
    (real / "tar").write_text("#!/bin/sh\n"); (real / "tar").chmod(0o755)
    (tmp_path / "link-bin").symlink_to(real)          # second path to the same binaries (merged /usr)
    existing = tmp_path / "exists.conf"; existing.write_text("x")
    (work / "91-omni-dlp.rules.example").write_text("\n".join([
        f"-a always,exit -F arch=b64 -S execve -F exe={real}/tar -F auid>=1000 -k omni_dlp_archive",
        f"-a always,exit -F arch=b64 -S execve -F exe={tmp_path}/link-bin/tar -F auid>=1000 -k omni_dlp_archive",
        f"-a always,exit -F arch=b64 -S execve -F exe={tmp_path}/nowhere/ghost -F auid>=1000 -k omni_dlp_archive",
        f"-w {existing} -p wa -k omni_dlp_udev",
        f"-w {tmp_path}/missing/dir/ -p wa -k omni_dlp_udev",
        "# -w /dev/sdb -p rw -k omni_dlp_blockdev", ""]))
    for name, body in {
        "auditctl": '#!/bin/bash\n[ "$1" = -l ] && cat "$FAKE_LOADED" 2>/dev/null\nexit 0\n',
        "augenrules": '#!/bin/bash\nexit "${FAKE_AUGEN_RC:-0}"\n',
    }.items():
        (bindir / name).write_text(body); (bindir / name).chmod(0o755)
    (tmp_path / "audit" / "rules.d").mkdir(parents=True)
    loaded = tmp_path / "loaded"; loaded.write_text("-a always,exit -k omni_dlp_archive\n")
    env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", FAKE_LOADED=str(loaded),
               OMNI_DLP_RULES_DST=str(tmp_path / "audit" / "rules.d" / "91-omni-dlp.rules"),
               OMNI_DLP_AUDIT_DIR=str(tmp_path / "audit"), OMNI_DLP_BACKUP_ROOT=str(tmp_path / "backups"))

    def run(mode, **extra):
        done = subprocess.run(["bash", str(work / "Deployer-auditd-omni-dlp.sh"), mode],
                              capture_output=True, text=True, timeout=60, env={**env, **extra})
        return done.returncode, done.stdout + done.stderr
    run.tmp = tmp_path; run.loaded = loaded
    return run


def test_script_syntax_and_rules_file_cover_both_binary_locations():
    assert subprocess.run(["bash", "-n", str(AUDITD / "Deployer-auditd-omni-dlp.sh")]).returncode == 0
    rules = (AUDITD / "91-omni-dlp.rules.example").read_text(encoding="utf-8")
    for tool in ("tar", "gzip", "bzip2"):
        assert f"exe=/usr/bin/{tool} " in rules and f"exe=/bin/{tool} " in rules, tool


def test_simulation_drops_absent_duplicate_and_missing_path_rules(host):
    code, out = host("--simuler")
    assert code == 0
    assert "dropped (not installed)" in out and "ghost" in out
    assert "dropped (same binary as an earlier rule)" in out
    assert "dropped (path absent)" in out and "missing/dir" in out
    assert "no archive rule for ghost" in out and "no archive rule for tar" not in out
    assert not (host.tmp / "audit" / "rules.d" / "91-omni-dlp.rules").exists()


def test_apply_installs_filtered_rules_and_reports_applied(host):
    code, out = host("--appliquer")
    assert code == 0 and "APPLIED" in out
    text = (host.tmp / "audit" / "rules.d" / "91-omni-dlp.rules").read_text()
    installed = "\n".join(l for l in text.splitlines() if not l.startswith("#"))  # the "## dropped" notes stay
    assert "ghost" not in installed and "missing/dir" not in installed and "exists.conf" in installed


def test_apply_stops_when_the_rules_file_cannot_be_installed(host):
    code, out = host("--appliquer", OMNI_DLP_RULES_DST=str(host.tmp / "no-such-dir" / "91.rules"))
    assert code == 3 and "APPLIED" not in out and "install" in out


def test_apply_reports_a_failed_rollback_reload(host):
    code, out = host("--appliquer", FAKE_AUGEN_RC="1")
    assert code == 4 and "APPLIED" not in out
    assert "rollback reload exit code: 1" in out and "WARNING" in out
    assert not (host.tmp / "audit" / "rules.d" / "91-omni-dlp.rules").exists()


def test_apply_is_not_reported_when_no_dlp_rule_is_loaded(host):
    host.loaded.write_text("")
    code, out = host("--appliquer")
    assert code == 5 and "NOT APPLIED" in out and "APPLIED. Rollback" not in out

