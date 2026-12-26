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
        # The script reads dbPath with sed: answer with a directory of the test, never the MongoDB of the host.
        "sed": 'case "$*" in */etc/mongod.conf*) echo "$STUB_DBPATH";; *) exec /usr/bin/sed "$@";; esac',
        "logger": "exit 0",
        "curl": 'case "$*" in *_cluster/health*) echo \'{"status":"green"}\';; *lbstatus*) printf 200;; esac; exit 0',
    }
    for name, body in stubs.items():
        path = directory / name
        path.write_text("#!/bin/sh\n" + body + "\n")
        path.chmod(0o755)
    return directory
def run_maj(tmp_path, *args, memory_kb=8 * 1024 * 1024, extra_env=None, stubs=None, site_extra=""):
    log = tmp_path / "stub.log"
    log.write_text("")
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(f"MemTotal:       {memory_kb * 2} kB\nMemAvailable:   {memory_kb} kB\n")
    site = tmp_path / "00-vars.env"
    site.write_text(f'DATA_MOUNT="{tmp_path / "data"}"\n' + site_extra)
    bin_dir = fake_bin(tmp_path, log)
    for name, body in (stubs or {}).items():  # per-test replacements of the command stubs
        (bin_dir / name).write_text("#!/bin/sh\n" + body + "\n")
        (bin_dir / name).chmod(0o755)
    path = os.pathsep.join([str(bin_dir), "/usr/bin", "/bin"])
    env = {"PATH": path, "STUB_LOG": str(log), "OMS_MAJ_ETAT": str(tmp_path / "etat"),
           "OMS_MAJ_JOURNAL": str(tmp_path / "journal.log"), "OMS_MAJ_LOCK": str(tmp_path / "lock"),
           "OMS_MAJ_MEMINFO": str(meminfo), "OMNI_SITE_VARS": str(site), "STUB_DBPATH": str(tmp_path / "mongodb"),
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
    assert "trap 'a_la_sortie' EXIT" in text and "trap 'exit 130' INT TERM HUP" in text
    assert text.index("trap 'a_la_sortie' EXIT") < text.index("apt-mark unhold $PILE_HOLD")
def test_maj_does_not_autoremove_after_a_failed_upgrade():
    text = MAJ.read_text(encoding="utf-8")
    assert re.search(r'APT_OK=0.*?\n.*?if \[ "\$APT_OK" = 1 \]; then apt-get -y -q autoremove', text, re.S)
# --- exit trap: services stopped by the run must come back when the run is cut short -------------------------
SITE_MAIL = 'SMTP_RELAY="localhost"\nSMTP_FROM="siem@example.test"\nOMS_MAJ_MAIL_TO="it@example.test"\n'
PILE_STUBS = {
    # units that exist and units that are active come from the environment; "kill" hooks fire a SIGTERM at the script
    "systemctl": 'echo "systemctl $*" >> "$STUB_LOG"\n'
                 'case "$1" in\n'
                 '  list-unit-files) u="${2%.service}"; case " $STUB_UNITS " in *" $u "*) echo "$2 enabled";; esac;;\n'
                 '  is-active) case " $STUB_ACTIVE " in *" $2 "*) echo active;; *) echo inactive; exit 3;; esac;;\n'
                 '  stop) [ "${STUB_KILL_ON:-}" = stop ] && kill -TERM $PPID;;\n'
                 'esac\nexit 0',
    "apt-get": 'echo "apt-get $*" >> "$STUB_LOG"\n'
               'case " $*" in *" -s "*) echo "Inst graylog-server [7.2.2-1] (7.2.3-1 repo [amd64])"; exit 0;; esac\n'
               'case "$*" in *dist-upgrade*) [ "${STUB_KILL_ON:-}" = apt ] && kill -TERM $PPID; exit "${STUB_APT_RC:-0}";; esac\nexit 0',
    "curl": 'case "$*" in *_cluster/health*) echo \'{"status":"green"}\'; exit 0;; *lbstatus*) printf 200; exit 0;; esac\n'
            'while [ $# -gt 0 ]; do [ "$1" = --upload-file ] && cp "$2" "$STUB_MAIL"; shift; done\nexit 0',
    "tar": "exit 0",
    "dpkg": "exit 0",
}
def run_interrupted(tmp_path, kill_on, units, active, mongodump_ok=True, apt_rc=0):
    stubs = dict(PILE_STUBS)
    if not mongodump_ok:
        stubs["mongodump"] = 'echo "mongodump $*" >> "$STUB_LOG"; exit 1'
    env = {"STUB_UNITS": units, "STUB_ACTIVE": active, "STUB_KILL_ON": kill_on, "STUB_APT_RC": str(apt_rc),
           "STUB_MAIL": str(tmp_path / "mail.txt")}
    result, calls = run_maj(tmp_path, extra_env=env, stubs=stubs, site_extra=SITE_MAIL)
    return result, calls, (tmp_path / "journal.log").read_text()
def pile_starts(calls):
    return [c.split()[-1] for c in calls if c.startswith("systemctl start ") and "omni-backup-config" not in c]
@needs_tools
def test_maj_relaunches_the_stopped_services_when_killed_during_apt(tmp_path):
    # logstash is not installed here and opensearch was not running: only the others come back, in stack order
    result, calls, journal = run_interrupted(tmp_path, "apt", "mongod opensearch graylog-server", "mongod graylog-server")
    assert result.returncode == 130, result.stdout + result.stderr
    assert "systemctl stop graylog-server logstash" in calls
    assert pile_starts(calls) == ["mongod", "graylog-server"]
    assert calls.index("systemctl stop graylog-server logstash") < calls.index("systemctl start mongod")
    unhold = [i for i, c in enumerate(calls) if c.startswith("apt-mark unhold")]
    hold = [i for i, c in enumerate(calls) if c.startswith("apt-mark hold")]
    assert unhold and hold and max(hold) > max(unhold), "the packages must be held again as well"
    assert "sortie anormale (code 130)" in journal and "mongod relance" in journal and "graylog-server relance" in journal
    mail = (tmp_path / "mail.txt").read_text()
    assert "Subject: [SIEM] Mise a jour hebdomadaire A VERIFIER" in mail and "sortie anormale" in mail
@needs_tools
def test_maj_relaunches_in_stack_order_when_killed_while_stopping(tmp_path):
    result, calls, journal = run_interrupted(tmp_path, "stop", "mongod opensearch graylog-server logstash",
                                             "logstash graylog-server opensearch mongod")
    assert result.returncode == 130
    assert pile_starts(calls) == ["mongod", "opensearch", "graylog-server", "logstash"]
    assert not any("dist-upgrade" in c and not c.startswith("apt-get -s ") for c in calls), "killed before the upgrade itself"
    assert (tmp_path / "mail.txt").exists()
@needs_tools
def test_maj_reports_a_service_that_does_not_come_back(tmp_path):
    stubs = dict(PILE_STUBS)
    stubs["systemctl"] = PILE_STUBS["systemctl"].replace("esac\nexit 0", 'esac\n[ "$1 $2" = "start logstash" ] && exit 1\nexit 0')
    env = {"STUB_UNITS": "logstash graylog-server", "STUB_ACTIVE": "logstash graylog-server", "STUB_KILL_ON": "apt",
           "STUB_APT_RC": "0", "STUB_MAIL": str(tmp_path / "mail.txt")}
    result, calls = run_maj(tmp_path, extra_env=env, stubs=stubs, site_extra=SITE_MAIL)
    journal = (tmp_path / "journal.log").read_text()
    assert result.returncode == 130 and "ECHEC de la relance de logstash" in journal and "graylog-server relance" in journal
    assert "relance en echec : logstash" in journal
@needs_tools
def test_maj_does_not_relaunch_anything_when_it_stopped_nothing(tmp_path):
    result, calls, journal = run_interrupted(tmp_path, "", "mongod opensearch graylog-server logstash",
                                             "mongod opensearch graylog-server logstash", mongodump_ok=False)
    assert result.returncode == 1 and "ECHEC mongodump" in journal
    assert not any(c.startswith("systemctl stop") for c in calls) and pile_starts(calls) == []
    assert "sortie anormale" not in journal
@needs_tools
@pytest.mark.parametrize("args", [("--simuler",), ("--plan",), ("--apres-boot",)])
def test_maj_modes_that_stop_nothing_never_relaunch(tmp_path, args):
    stubs = dict(PILE_STUBS)
    env = {"STUB_UNITS": "mongod graylog-server", "STUB_ACTIVE": "mongod graylog-server", "STUB_MAIL": str(tmp_path / "mail.txt")}
    result, calls = run_maj(tmp_path, *args, extra_env=env, stubs=stubs, site_extra=SITE_MAIL)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not any(c.startswith(("systemctl stop", "systemctl start")) for c in calls)
    assert not (tmp_path / "mail.txt").exists()
def test_maj_normal_course_clears_the_flag_before_the_final_check_and_the_planned_reboot():
    text = MAJ.read_text(encoding="utf-8")
    start = text.index("systemctl start $SERVICES_PILE")
    assert text.index('ARRETES=""', start) < text.index("if controle_final", start)
    reboot = text.index("cp \"$RAPPORT\" \"$ETAT/reboot-en-attente\"")
    assert text.index('ARRETES=""', reboot) < text.index("systemd-run --on-active=60", reboot)
    assert text.index("ARRETES=", text.index("trap 'a_la_sortie' EXIT")) > text.index("trap 'a_la_sortie' EXIT"), "flag only set after the trap"
    assert text.index('ARRETES="$ARRETES $u"') < text.index("systemctl stop graylog-server logstash"), "flag is raised before the stop"
def run_snap(tmp_path, *args):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    # flock: the plan must neither need write access to /run nor take the lock of the real snapshots on a SIEM host.
    for name, body in {"curl": "exit 0", "logger": "exit 0", "flock": "exit 0"}.items():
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


# --- review M2 (23/12/2026): backup estimate coherent with the uncompressed mongodump, factor from the site ---
DU_STUB = 'case "$1" in -sm) printf "%s\\t%s\\n" "$STUB_DU_MO" "$2";; *) exit 1;; esac'
@needs_tools
@pytest.mark.parametrize("factor,expected", [(None, 200001024), ("3", 300001024), ("0", 200001024), ("abc", 200001024)])
def test_maj_backup_estimate_uses_the_mongodump_factor(tmp_path, factor, expected):
    (tmp_path / "mongodb").mkdir()
    env = {"STUB_DU_MO": "100000000", "OMS_MAJ_SAUV_MIN_MO": "1"}
    if factor is not None:
        env["OMS_MAJ_MONGODUMP_FACTOR"] = factor
    result, _ = run_maj(tmp_path, "--simuler", extra_env=env, stubs={"du": DU_STUB})
    journal = (tmp_path / "journal.log").read_text()
    assert result.returncode == 1 and f"< {expected} Mo necessaires" in journal, journal
@needs_tools
def test_maj_backup_estimate_factor_can_come_from_the_site_file(tmp_path):
    (tmp_path / "mongodb").mkdir()
    result, _ = run_maj(tmp_path, "--simuler", extra_env={"STUB_DU_MO": "100000000", "OMS_MAJ_SAUV_MIN_MO": "1"},
                        stubs={"du": DU_STUB}, site_extra="OMS_MAJ_MONGODUMP_FACTOR=4\n")
    assert "< 400001024 Mo necessaires" in (tmp_path / "journal.log").read_text()
@needs_tools
def test_maj_small_mongodb_is_still_governed_by_the_floor(tmp_path):
    (tmp_path / "mongodb").mkdir()
    result, _ = run_maj(tmp_path, "--simuler", extra_env={"STUB_DU_MO": "678", "OMS_MAJ_SAUV_MIN_MO": "999999999"}, stubs={"du": DU_STUB})
    assert "< 999999999 Mo necessaires" in (tmp_path / "journal.log").read_text()


@needs_tools
def test_maj_second_launch_does_not_truncate_the_report_of_the_running_one(tmp_path):
    import fcntl
    report = tmp_path / "etat" / "rapport-en-cours.txt"
    report.parent.mkdir()
    report.write_text("2026-01-01 04:30:00 === running update ===\n")
    with open(tmp_path / "lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)  # the weekly run holds the lock
        result, calls = run_maj(tmp_path, "--simuler")
    assert result.returncode == 0 and "deja en cours" in result.stdout
    assert calls == []
    assert report.read_text() == "2026-01-01 04:30:00 === running update ===\n"
