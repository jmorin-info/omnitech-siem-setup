"""Host profile, preflight and runbook: the same tool must tell a dedicated physical server from a small shared VM."""
import json
import os
from pathlib import Path
import sys
import importlib.util
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
from omni_update import hostplan  # noqa: E402
from update_fakes import FakeSystem  # noqa: E402
SPEC = importlib.util.spec_from_file_location("omni_platform_update_tool", ROOT / "tools/omni-platform-update.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)
GiB = 1024 ** 3
SOURCE = Path("/opt/omni-siem/repository")
class Host(FakeSystem):
    def __init__(self):
        super().__init__()
        self.devices = {}
    def device(self, path):
        return self.devices.get(path)
def git(host, *args, out="", rc=0):
    host.on(["git", "-c", "core.fsmonitor=false", "-C", str(SOURCE), *args], out, rc)
def disk(host, path, total_gib, used_pct, device):
    host.disks[path] = {"total": int(total_gib * GiB), "free": int(total_gib * GiB * (100 - used_pct) / 100)}
    host.devices[path] = device
def build(kind):
    """kind: 'physical' (dedicated data volume, clean main) or 'vm' (one filesystem, other applications, overlay checkout)."""
    host = Host()
    physical = kind == "physical"
    host.put("/proc/meminfo", "MemTotal: %d kB\nMemAvailable: %d kB\nSwapTotal: 4194300 kB\n"
             % ((32 if physical else 16) * 1024 * 1024, (24 if physical else 7) * 1024 * 1024))
    host.put("/proc/cpuinfo", "".join(f"processor\t: {i}\n" for i in range(8 if physical else 2)))
    host.on(["systemd-detect-virt"], "none\n" if physical else "kvm\n", 1 if physical else 0)
    host.put(str(SOURCE / "00-vars.env"), 'DATA_MOUNT="/data"\nBACKUP_DIR="/backup"\nOS_HEAP="%s"\nGL_HEAP="%s"\nMONGO_CACHE_GB="1"\n'
             % (("12g", "4g") if physical else ("4g", "2g")))
    host.put("/etc/fstab", "/dev/sdb1 /data ext4 defaults 0 2\n" if physical else "/dev/sda2 / ext4 defaults 0 1\n")
    host.put("/etc/mongod.conf", "storage:\n  dbPath: /var/lib/mongodb\n")
    host.on(["du", "-sm", "/var/lib/mongodb"], "2048\t/var/lib/mongodb\n")
    units = "graylog-server.service enabled\nnginx.service enabled\n" + ("" if physical else "mysql.service enabled\nphp8.3-fpm.service enabled\n")
    host.on(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"], units)
    host.put("/etc/nginx/sites-enabled/graylog", "x")
    if not physical:
        host.put("/etc/nginx/sites-enabled/other-app.conf", "x")
    host.put("/etc/omni-siem/integrations.json", json.dumps({"site": {"modules": ["watchguard"] if not physical else ["fortigate", "m365"]}}))
    host.on(["apt-mark", "showhold"], "graylog-server\nopensearch\n")
    host.on(["dpkg-query", "-W", "-f=${Version}", "graylog-server"], "7.2.2-1")
    if physical:
        disk(host, "/", 100, 30, 1)
        disk(host, "/var", 100, 30, 1)
        disk(host, "/data", 7400, 35, 2)
        disk(host, "/data/backups", 7400, 35, 2)
        disk(host, "/backup", 760, 20, 3)
        git(host, "rev-parse", "HEAD", out="a" * 40 + "\n")
        git(host, "symbolic-ref", "--short", "-q", "HEAD", out="main\n")
        git(host, "status", "--porcelain", "--untracked-files=no", out="")
    else:
        disk(host, "/", 244, 89, 7)  # every path below falls back to this filesystem
        git(host, "rev-parse", "HEAD", out="b" * 40 + "\n")
        git(host, "symbolic-ref", "--short", "-q", "HEAD", out="main\n")
        git(host, "status", "--porcelain", "--untracked-files=no", out="".join(f" M file{i}\n" for i in range(68)))
        host.put("/var/lib/omni-siem-updater/current.json", json.dumps({"code_revision": "c" * 40, "source_head": "b" * 40}))
    if physical:  # a verified configuration backup and a recent snapshot: the shared health layer is then clean
        host.put("/var/backups/siem/omni-siem-config_20261222.tar.gz.enc", "", mtime=host.clock - 3600)
        host.on(["systemctl", "show", "omni-backup-config.service", "-p", "Result", "--value"], "success\n")
        host.http["http://127.0.0.1:9200/_cat/snapshots/graylog_fs?format=json"] = (
            200, json.dumps([{"id": "s", "status": "SUCCESS", "end_epoch": str(int(host.clock - 3600))}]))
    host.http["http://127.0.0.1:9200/_cluster/health"] = (200, '{"status":"green"}')
    host.http["http://127.0.0.1:9000/api/system/lbstatus"] = (200, "ALIVE")
    return host
def plan(host, layers=hostplan.LAYERS, tmp_path=None):
    state = tmp_path or Path("/nonexistent-state")
    return hostplan.plan(host, SOURCE, layers, updater_state=state / "u" if tmp_path else "/var/lib/omni-siem-updater",
                         deploy_state=state / "d" if tmp_path else "/var/lib/omni-siem-deploy", repository=SOURCE)
def names(report, layer, state):
    return {c["name"] for c in report["preflight"][layer] if c["status"] == state}
def test_dedicated_physical_server_is_ready_and_uses_fast_forward():
    report = plan(build("physical"))
    host = report["host"]
    assert host["platform"]["physical"] and host["platform"]["cpus"] == 8
    assert host["checkout"]["method"] == "fast-forward" and host["checkout"]["console_updater_possible"]
    assert host["site"]["data_mount_declared"] and host["coexisting_services"] == []
    assert all(report["ready"].values())
    assert not names(report, "os", "attention") - {"ingestion pause"}
    commands = [s["command"] for s in report["runbook"]]
    assert any("merge --ff-only" in c for c in commands) and not any("apply-code" in c for c in commands)
def test_small_shared_vm_gets_the_warnings_a_dedicated_server_does_not():
    report = plan(build("vm"))
    host = report["host"]
    assert not host["platform"]["physical"] and host["platform"]["virtualization"] == "kvm" and host["platform"]["cpus"] == 2
    assert host["coexisting_services"] == ["mysql.service", "php8.3-fpm.service"]
    assert host["site"]["data_mount_declared"] is False
    assert host["checkout"]["method"] == "overlay" and host["checkout"]["hybrid"] and host["checkout"]["dirty_tracked_files"] == 68
    attention = names(report, "os", "attention")
    assert {"shared filesystem", "data mount", "other applications on this host", "web server shared", "ingestion pause"} <= attention
    assert "root filesystem" in attention, "89 % used must at least be flagged"
    assert report["ready"]["os"], "26 GiB free is enough for the backup: attention, not blocking"
    assert "checkout" in names(report, "code", "attention")
    commands = [s["command"] for s in report["runbook"]]
    assert any("apply-code" in c for c in commands) and not any("merge --ff-only" in c for c in commands)
    assert any("deploye/" in (s["note"] or "") for s in report["runbook"])
def test_low_memory_blocks_the_os_and_stack_layers_but_not_the_code_layer():
    host = build("vm")
    host.put("/proc/meminfo", "MemTotal: 16777216 kB\nMemAvailable: 614400 kB\n")
    report = plan(host)
    assert "memory" in names(report, "os", "blocking") and "memory" in names(report, "stack", "blocking")
    assert "memory" not in names(report, "code", "blocking") and not report["ready"]["os"]
def test_nearly_full_disk_blocks_every_layer():
    host = build("vm")
    disk(host, "/", 244, 96, 7)
    report = plan(host)
    assert all("root filesystem" in names(report, layer, "blocking") for layer in hostplan.LAYERS)
def test_backup_that_does_not_fit_blocks_the_os_layer():
    host = build("vm")
    disk(host, "/", 244, 50, 7)
    host.on(["du", "-sm", "/var/lib/mongodb"], "130000\t/var/lib/mongodb\n")  # 127 GiB of MongoDB data, 122 GiB free
    report = plan(host, ["os"])
    detail = next(c["detail"] for c in report["preflight"]["os"] if c["name"] == "backup space")
    assert "backup space" in names(report, "os", "blocking") and "130000" in detail
def test_backup_that_would_fill_the_volume_blocks_the_os_layer():
    host = build("vm")
    disk(host, "/", 244, 94, 7)  # 14.6 GiB free, a 3 GiB backup would leave the volume at 95 %: fine
    assert "backup space" not in names(plan(host, ["os"]), "os", "blocking")
    disk(host, "/", 100, 95.5, 7)  # 4.5 GiB free, enough for 3 GiB, but 98.5 % afterwards
    assert "backup space" in names(plan(host, ["os"]), "os", "blocking")
def test_live_and_orphan_locks_block(tmp_path):
    host = build("physical")
    (tmp_path / "d").mkdir()
    (tmp_path / "u").mkdir()
    (tmp_path / "d" / "deploy.lock").write_text(str(os.getpid()))
    report = plan(host, tmp_path=tmp_path)
    assert "deploy lock" in names(report, "deploy", "blocking") and not report["ready"]["deploy"] and report["ready"]["code"]
    import subprocess
    done = subprocess.Popen([sys.executable, "-c", "pass"])
    done.wait()
    (tmp_path / "u" / "update.lock").write_text(str(done.pid))
    report = plan(host, tmp_path=tmp_path)
    assert "update lock" in names(report, "code", "blocking")
    assert "unlock" in next(c["detail"] for c in report["preflight"]["code"] if c["name"] == "update lock")
def test_dirty_checkout_without_an_update_in_progress_blocks_code_and_deploy():
    host = build("physical")
    git(host, "status", "--porcelain", "--untracked-files=no", out=" M a\n")
    report = plan(host)
    assert report["host"]["checkout"]["method"] == "diverged"
    assert "checkout" in names(report, "code", "blocking") and "checkout" in names(report, "deploy", "blocking")
def test_the_planner_never_runs_a_command_that_changes_the_host():
    host = build("vm")
    plan(host)
    forbidden = {"install", "upgrade", "dist-upgrade", "remove", "purge", "restart", "start", "stop", "enable", "disable", "fetch",
                 "merge", "reset", "checkout", "unhold", "hold", "write", "update"}
    for argv in host.calls:
        assert not forbidden & set(argv[1:]), argv
        assert argv[0] in {"git", "du", "systemctl", "apt-mark", "dpkg-query", "systemd-detect-virt", "apt", "apt-cache", "apt-config", "pip"}, argv
def test_text_and_json_outputs_and_exit_codes(capsys):
    assert tool.main(["--source", str(SOURCE), "--layer", "os"], system=build("vm")) == 1
    text = capsys.readouterr().out
    assert "Layer os: READY (attention)" in text and "Runbook" in text and "oms-maj-siem --simuler" in text
    assert tool.main(["--source", str(SOURCE), "--json", "--layer", "code", "preflight"], system=build("physical")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["read_only"] is True and data["ready"] == {"code": True} and "runbook" not in data
    low = build("vm")
    low.put("/proc/meminfo", "MemTotal: 16777216 kB\nMemAvailable: 100000 kB\n")
    assert tool.main(["--source", str(SOURCE), "--layer", "os", "preflight"], system=low) == 2
    capsys.readouterr()
    assert tool.main(["--source", str(SOURCE), "--json", "profile"], system=build("vm")) == 0
    profile = json.loads(capsys.readouterr().out)
    assert profile["host"]["checkout"]["method"] == "overlay" and "preflight" not in profile
def test_runbook_orders_the_layers_and_gives_a_rollback_for_each_change():
    steps = plan(build("physical"))["runbook"]
    layers = [s["layer"] for s in steps]
    assert layers[0] == "all" and layers[-1] == "all"
    order = [hostplan.ORDER[l] for l in layers if l != "all"]
    assert order == sorted(order)
    for step in steps:
        if step["layer"] in ("deploy", "stack") and "plan" not in step["title"].lower():
            assert step["rollback"], step["title"]
def test_real_system_reads_this_machine_without_failing(tmp_path):
    from omni_update.system import System
    report = hostplan.plan(System(), ROOT, ["code"], updater_state=tmp_path / "u", deploy_state=tmp_path / "d", repository=ROOT)
    assert report["read_only"] and "code" in report["preflight"] and report["host"]["volumes"]["root"]["known"]
def test_updater_state_of_another_checkout_is_ignored():
    host = build("vm")
    host.put("/var/lib/omni-siem-updater/current.json",
             json.dumps({"code_revision": "c" * 40, "source_head": "b" * 40, "source_root": "/somewhere/else"}))
    git(host, "status", "--porcelain", "--untracked-files=no", out="")
    checkout = plan(host)["host"]["checkout"]
    assert checkout["method"] == "fast-forward" and not checkout["hybrid"]


# --- review M2 (23/12/2026): the preflight reads the same OMS_MAJ_* thresholds as oms-maj-siem ---
def vars_env(host, extra):
    host.put(str(SOURCE / "00-vars.env"), host.read(str(SOURCE / "00-vars.env")) + extra)
def os_check(report, name):
    return next(c for c in report["preflight"]["os"] if c["name"] == name)
def test_thresholds_default_to_the_tool_values():
    assert hostplan.maj_thresholds({}) == {"mem_min_mib": 1024, "var_min_mib": 3072, "backup_min_mib": 3072,
                                           "disk_max_pct": 97, "dump_factor": 2}
@pytest.mark.parametrize("value", ["", "abc", "-5", "1.5", "99999999999"])
def test_unusable_threshold_values_fall_back_to_the_default(value):
    assert hostplan.maj_thresholds({"OMS_MAJ_MEM_MIN_MO": value, "OMS_MAJ_MONGODUMP_FACTOR": value})["mem_min_mib"] == 1024
    assert hostplan.maj_thresholds({"OMS_MAJ_MONGODUMP_FACTOR": "0"})["dump_factor"] == 2
def test_site_memory_threshold_is_applied_to_the_os_layer_only():
    host = build("vm")                      # 7 GiB available
    vars_env(host, 'OMS_MAJ_MEM_MIN_MO="9000"\n')
    report = plan(host)
    assert "memory" in names(report, "os", "blocking") and "9000" in os_check(report, "memory")["detail"]
    assert "memory" not in names(report, "code", "blocking")
def test_site_backup_floor_and_factor_change_the_estimate():
    host = build("vm")
    disk(host, "/", 244, 50, 7)
    host.on(["du", "-sm", "/var/lib/mongodb"], "2048\t/var/lib/mongodb\n")
    assert hostplan.profile(host, SOURCE)["site"]["maj"]["dump_factor"] == 2
    vars_env(host, 'OMS_MAJ_MONGODUMP_FACTOR="100"\n')              # 2048 x 100 + 1024 MiB: far more than the free space
    report = plan(host, ["os"])
    assert "backup space" in names(report, "os", "blocking") and "x 100" in os_check(report, "backup space")["detail"]
def test_site_disk_maximum_is_applied():
    host = build("vm")
    disk(host, "/", 244, 94, 7)
    vars_env(host, 'OMS_MAJ_DISQUE_MAX_PCT="90"\n')
    report = plan(host, ["os"])
    assert "backup space" in names(report, "os", "blocking") and "maximum 90 %" in os_check(report, "backup space")["detail"]
def test_var_space_threshold_blocks_like_the_tool():
    host = build("physical")
    disk(host, "/var", 1, 50, 1)           # about 512 MiB free
    assert "var space" in names(plan(host, ["os"]), "os", "blocking")
    vars_env(host, 'OMS_MAJ_VAR_MIN_MO="100"\n')
    assert "var space" not in names(plan(host, ["os"]), "os", "blocking")
