"""Entry points of the update tooling must be safe by default.

A stray ``--help`` once started a real weekly update, so the two shell robots that act on
the host (``oms-maj-siem`` and ``oms-snap-siem``) now validate their arguments before any
side effect, and ``oms-maj-siem`` checks memory and disk space before it stops anything.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import pytest
ROOT = Path(__file__).resolve().parents[1]
MAJ = ROOT / "deploye/sbin/oms-maj-siem"
SNAP = ROOT / "deploye/sbin/oms-snap-siem"
needs_tools = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("awk") and shutil.which("df")),
                                 reason="bash, awk and df are required")
def fake_bin(tmp_path, log):
    """Stub commands that record every call and never touch the host."""
    directory = tmp_path / "bin"
    directory.mkdir()
    stubs = {
        "apt-mark": 'echo "apt-mark $*" >> "$STUB_LOG"',
        "apt-get": 'echo "apt-get $*" >> "$STUB_LOG"; case "$*" in *dist-upgrade*) '
                   'echo "Inst graylog-server [7.2.2-1] (7.2.3-1 repo [amd64])";; esac; exit 0',
        "systemctl": 'echo "systemctl $*" >> "$STUB_LOG"; exit 0',
        "mongodump": 'echo "mongodump $*" >> "$STUB_LOG"; exit 0',
        "findmnt": "exit 0",
        "logger": "exit 0",
        "curl": 'case "$*" in *_cluster/health*) echo \'{"status":"green"}\';; *lbstatus*) printf 200;; esac; exit 0',
    }
    for name, body in stubs.items():
        path = directory / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
    return directory
def run_maj(tmp_path, *args, memory_kb=8 * 1024 * 1024, extra_env=None):
    log = tmp_path / "stub.log"
    log.write_text("")
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal:       {memory_kb * 2} kB\nMemAvailable:   {memory_kb} kB\n")
    site = tmp_path / "00-vars.env"
    site.write_text(f'DATA_MOUNT="{tmp_path / "data"}"\n')
    path = os.pathsep.join([str(fake_bin(tmp_path, log)), "/usr/bin", "/bin"])
    env = {"PATH": path, "STUB_LOG": str(log), "OMS_MAJ_ETAT": str(tmp_path / "etat"),
           "OMS_MAJ_JOURNAL": str(tmp_path / "journal.log"), "OMS_MAJ_LOCK": str(tmp_path / "lock"),
           "OMS_MAJ_MEMINFO": str(meminfo), "OMNI_SITE_VARS": str(site),
           "OMS_MAJ_SAUV_MIN_MO": "1", "OMS_MAJ_VAR_MIN_MO": "1", "OMS_MAJ_DISQUE_MAX_PCT": "100", **(extra_env or {})}
    result = subprocess.run(["bash", str(MAJ), *args], env=env, capture_output=True, text=True, timeout=120)
    return result, [line for line in log.read_text().splitlines() if line]
@needs_tools
@pytest.mark.parametrize("argument", ["--help-me", "-x", "normal", "--apply", "--simulate"])
def test_maj_refuses_unknown_arguments_before_any_side_effect(tmp_path, argument):
    result, calls = run_maj(tmp_path, argument)
    assert result.returncode == 2
    assert "rien n'a ete execute" in result.stderr
    assert calls == []
    assert not (tmp_path / "etat").exists() and not (tmp_path / "journal.log").exists()
@needs_tools
@pytest.mark.parametrize("argument", ["--help", "-h", "--aide"])
def test_maj_help_prints_usage_and_does_nothing(tmp_path, argument):
    result, calls = run_maj(tmp_path, argument)
    assert result.returncode == 0 and "Usage: oms-maj-siem" in result.stdout
    assert calls == [] and not (tmp_path / "etat").exists()
@needs_tools
def test_maj_accepts_only_one_argument(tmp_path):
    result, calls = run_maj(tmp_path, "--simuler", "--force")
    assert result.returncode == 2 and calls == []
@needs_tools
@pytest.mark.parametrize("argument", ["--simuler", "--plan"])
def test_maj_plan_lists_checks_and_restores_the_holds(tmp_path, argument):
    result, calls = run_maj(tmp_path, argument)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "[ok] memoire disponible" in result.stdout and "Simulation : rien n'est modifie" in result.stdout
    assert "oms-maj-siem --simuler" in (tmp_path / "journal.log").read_text()
    assert not any(c.startswith(("mongodump", "systemctl")) for c in calls)
    assert not any("dist-upgrade" in c and "-s" not in c.split() for c in calls)
    unhold = [i for i, c in enumerate(calls) if c.startswith("apt-mark unhold")]
    hold = [i for i, c in enumerate(calls) if c.startswith("apt-mark hold")]
    assert unhold and hold and max(hold) > max(unhold), "the pinned stack packages must be held again"
@needs_tools
def test_maj_cancels_before_stopping_anything_when_memory_is_short(tmp_path):
    result, calls = run_maj(tmp_path, "--simuler", memory_kb=256 * 1024)
    assert result.returncode == 1
    journal = (tmp_path / "journal.log").read_text()
    assert "[KO] memoire disponible 256 Mo < 1024 Mo" in journal
    assert "RESULTAT : ANNULE (prealables)" in journal
    assert not any(c.startswith(("apt-mark unhold", "mongodump", "systemctl")) for c in calls)
@needs_tools
def test_maj_cancels_when_the_backup_volume_is_too_small(tmp_path):
    result, calls = run_maj(tmp_path, "--simuler", extra_env={"OMS_MAJ_SAUV_MIN_MO": "999999999"})
    assert result.returncode == 1
    journal = (tmp_path / "journal.log").read_text()
    assert "[KO] sauvegarde" in journal and "RESULTAT : ANNULE (prealables)" in journal
    assert not any(c.startswith(("apt-mark unhold", "mongodump", "systemctl")) for c in calls)
@needs_tools
def test_maj_cancels_when_the_backup_would_fill_the_volume(tmp_path):
    result, _ = run_maj(tmp_path, "--simuler", extra_env={"OMS_MAJ_DISQUE_MAX_PCT": "0"})
    assert result.returncode == 1 and "apres sauvegarde (maximum 0 %)" in (tmp_path / "journal.log").read_text()
def test_maj_unhold_is_always_paired_with_a_trap():
    text = MAJ.read_text(encoding="utf-8")
    assert "trap 'regeler' EXIT" in text and "trap 'exit 130' INT TERM HUP" in text
    assert text.index("trap 'regeler' EXIT") < text.index("apt-mark unhold $PILE_HOLD")
def test_maj_does_not_autoremove_after_a_failed_upgrade():
    text = MAJ.read_text(encoding="utf-8")
    assert re.search(r'APT_OK=0.*?\n.*?if \[ "\$APT_OK" = 1 \]; then apt-get -y -q autoremove', text, re.S)
def run_snap(tmp_path, *args):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in {"curl": "exit 0", "logger": "exit 0"}.items():
        (bin_dir / name).write_text("#!/bin/sh\n" + body + "\n")
        (bin_dir / name).chmod(0o755)
    env = {"PATH": os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"]), "OMS_SNAP_ETAT": str(tmp_path / "etat"),
           "OMS_SNAP_JOURNAL": str(tmp_path / "journal.log"), "OMS_SNAP_CONF": str(tmp_path / "absent.conf"),
           "OMNI_SITE_VARS": str(tmp_path / "absent.env")}
    return subprocess.run(["bash", str(SNAP), *args], env=env, capture_output=True, text=True, timeout=60)
@needs_tools
@pytest.mark.parametrize("args", [["--help-me"], ["-x"], ["normal"], ["--test-restauration", "--bogus"], ["--etat", "--simuler"]])
def test_snap_refuses_unknown_arguments_before_any_side_effect(tmp_path, args):
    result = run_snap(tmp_path, *args)
    assert result.returncode == 2 and "rien n'a ete execute" in result.stderr
    assert not (tmp_path / "etat").exists() and not (tmp_path / "journal.log").exists()
@needs_tools
@pytest.mark.parametrize("argument", ["--help", "--aide", "-h"])
def test_snap_help_prints_usage_and_does_nothing(tmp_path, argument):
    result = run_snap(tmp_path, argument)
    assert result.returncode == 0 and "Usage: oms-snap-siem" in result.stdout
    assert not (tmp_path / "etat").exists()
@needs_tools
@pytest.mark.skipif(shutil.which("jq") is None, reason="jq is required")
@pytest.mark.parametrize("argument", ["--plan", "--simuler"])
def test_snap_plan_is_accepted_and_read_only(tmp_path, argument):
    result = run_snap(tmp_path, argument)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "index retenus" in result.stdout
