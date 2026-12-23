"""Host profile, per-layer preflight and ordered runbook for an update (read-only).

The update tools of an installation (omni-update, omni-deploy, oms-maj-siem, omni-stack-upgrade, the console
updater) each protect themselves, but none of them looks at the host as a whole: a physical server with a dedicated
data volume and a small virtual machine whose disk, backups and a second web application share one filesystem
need different margins, and the checkout may or may not be a clean fast-forward of the public branch.
This module reads the host (never writes, never fetches, never installs), describes it, checks the margins each
layer needs and prints the exact commands to run, in order, with their rollback.
"""
from __future__ import annotations
import json
import os
from pathlib import Path, PurePosixPath
import re
from . import status
from .stack import GRAYLOG_API, OPENSEARCH
from .system import json_or_none, read_simple_env
MiB = 1024 ** 2
LAYERS = ("code", "deploy", "os", "stack")
ORDER = {"code": 1, "deploy": 2, "os": 3, "stack": 4}
VARIABLES = {"DATA_MOUNT", "BACKUP_DIR", "OS_HEAP", "GL_HEAP", "MONGO_CACHE_GB",
             "OMS_MAJ_MEM_MIN_MO", "OMS_MAJ_VAR_MIN_MO", "OMS_MAJ_SAUV_MIN_MO", "OMS_MAJ_DISQUE_MAX_PCT", "OMS_MAJ_MONGODUMP_FACTOR"}
COEXISTING = re.compile(r"^(mysql|mariadb|postgresql|docker|containerd|apache2|php[0-9.]*-fpm|passbolt|redis-server|memcached)"
                        r"[@\w.-]*\.service$")
# Margins in MiB, equal to the ones the tools enforce themselves (oms-maj-siem, omni-stack-upgrade, console updater)
# so that the preflight never promises more than the tool will accept.
MEMORY_AVAILABLE = {"code": 512, "deploy": 512, "os": 1024, "stack": 2048}
BACKUP_MIN_MIB = {"os": 3072, "stack": 5120}
DISK_ATTENTION_PCT = 85
DISK_BLOCKING_PCT = 95
PROJECTED_MAX_PCT = 97
# Site thresholds of oms-maj-siem (00-vars.env), read here with the same names and defaults so that the preflight
# agrees with the tool: OMS_MAJ_MEM_MIN_MO, OMS_MAJ_VAR_MIN_MO, OMS_MAJ_SAUV_MIN_MO, OMS_MAJ_DISQUE_MAX_PCT and
# OMS_MAJ_MONGODUMP_FACTOR (mongodump writes uncompressed documents; the MongoDB directory is compressed).
MAJ_DEFAULTS = {"mem_min_mib": MEMORY_AVAILABLE["os"], "var_min_mib": 3072, "backup_min_mib": BACKUP_MIN_MIB["os"],
                "disk_max_pct": PROJECTED_MAX_PCT, "dump_factor": 2}
def maj_thresholds(variables):
    """Numbers of the OMS_MAJ_* variables; a missing or non-numeric value gives the tool's default."""
    def number(key, default, low=0, high=10 ** 9):
        value = (variables.get(key) or "").strip()
        return int(value) if re.fullmatch(r"[0-9]{1,9}", value) and low <= int(value) <= high else default
    return {"mem_min_mib": number("OMS_MAJ_MEM_MIN_MO", MAJ_DEFAULTS["mem_min_mib"]),
            "var_min_mib": number("OMS_MAJ_VAR_MIN_MO", MAJ_DEFAULTS["var_min_mib"]),
            "backup_min_mib": number("OMS_MAJ_SAUV_MIN_MO", MAJ_DEFAULTS["backup_min_mib"]),
            "disk_max_pct": number("OMS_MAJ_DISQUE_MAX_PCT", MAJ_DEFAULTS["disk_max_pct"]),
            "dump_factor": number("OMS_MAJ_MONGODUMP_FACTOR", MAJ_DEFAULTS["dump_factor"], 1, 999)}
# Items of the shared health layer (status.collect_health) that stop each layer when they are not ok.
HEALTH_BLOCKS = {"code": ("",), "deploy": (), "os": ("disque /var", "disque /", "cluster OpenSearch", "API Graylog"),
                 "stack": ("",)}
def read_meminfo(system):
    values = {}
    for line in (system.read("/proc/meminfo") or "").splitlines():
        match = re.match(r"(\w+):\s+(\d+)\s+kB", line)
        if match:
            values[match[1]] = int(match[2]) // 1024
    return values
def parse_heap(value):
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([gGmM])", value or "")
    if not match:
        return None
    return float(match[1]) * (1024 if match[2].lower() == "g" else 1)
def volume(system, path):
    """Usage of the filesystem that holds ``path`` (nearest existing ancestor)."""
    probe, usage = PurePosixPath(path), None
    while True:
        usage = system.disk_free(str(probe))
        if usage or str(probe) in ("/", "."):
            break
        probe = probe.parent
    if not usage or not usage.get("total"):
        return {"path": str(path), "known": False}
    device = getattr(system, "device", lambda _path: None)(str(probe))
    return {"path": str(path), "probe": str(probe), "known": True, "device": device,
            "free_mib": usage["free"] // MiB, "total_mib": usage["total"] // MiB,
            "used_pct": round(100 * (usage["total"] - usage["free"]) / usage["total"], 1)}
def same_filesystem(volume_a, volume_b):
    """True when both paths live on one filesystem (device id when known, else identical size)."""
    if not (volume_a["known"] and volume_b["known"]):
        return False
    if volume_a["device"] is not None and volume_b["device"] is not None:
        return volume_a["device"] == volume_b["device"]
    return volume_a["total_mib"] == volume_b["total_mib"]
def _git(system, source, *args):
    return status._git(system, source, *args)
def checkout_profile(system, source, updater_state):
    head = _git(system, source, "rev-parse", "HEAD")
    branch = _git(system, source, "symbolic-ref", "--short", "-q", "HEAD")
    porcelain = _git(system, source, "status", "--porcelain", "--untracked-files=no")
    dirty = len([line for line in (porcelain or "").splitlines() if line.strip()])
    current = json_or_none(system.read(Path(updater_state) / "current.json") or "") or {}
    if current.get("source_root") not in (None, str(source)):
        current = {}  # the updater state belongs to another checkout: it says nothing about this one
    code_revision = current.get("code_revision")
    overlay_state = bool(current) and code_revision not in (None, head)
    if head is None:
        method, reason = "unknown", "not a Git checkout or Git unavailable"
    elif dirty == 0 and branch == "main" and not overlay_state:
        method, reason = "fast-forward", "clean checkout of main: Git fast-forward, as the console updater does"
    elif overlay_state or (current and dirty):
        method = "overlay"
        reason = ("omni-update replaced managed files without moving HEAD (code revision "
                  f"{(code_revision or '?')[:12]}, HEAD {head[:12]}); {dirty} tracked file(s) differ from HEAD")
    else:
        method = "diverged"
        reason = f"{dirty} modified tracked file(s) and/or branch {branch or 'detached'}: neither a clean fast-forward nor an overlay"
    return {"source": str(source), "head": head, "branch": branch, "dirty_tracked_files": dirty,
            "updater_code_revision": code_revision, "updater_source_head": current.get("source_head"),
            "method": method, "reason": reason,
            "hybrid": overlay_state, "console_updater_possible": method == "fast-forward"}
def lock_state(path):
    """('free'|'live'|'orphan'|'unreadable', pid) for an O_EXCL lock file; read-only."""
    path = Path(path)
    if not path.exists():
        return "free", None
    from omni_deploy.engine import lock_holder  # stdlib-only helper shared with omni-deploy
    pid, alive = lock_holder(path)
    return ("live" if alive else "orphan" if pid is not None else "unreadable"), pid
def profile(system, source, *, updater_state="/var/lib/omni-siem-updater", deploy_state="/var/lib/omni-siem-deploy",
            repository=None):
    source = Path(source)
    variables = {}
    for base in [p for p in (repository, source) if p]:
        variables = read_simple_env(system.read(Path(base) / "00-vars.env"), VARIABLES) or variables
    data_mount = variables.get("DATA_MOUNT", "/data")
    backup_dir = variables.get("BACKUP_DIR", "/home/siem-backup")
    meminfo = read_meminfo(system)
    cpuinfo = system.read("/proc/cpuinfo") or ""
    code, virt, _ = system.run(["systemd-detect-virt"], timeout=10)
    virt = virt.strip() if code in (0, 1) else ""
    virt = "" if virt in ("none", "") else virt
    mounts = system.read("/proc/mounts") or ""
    fstab = system.read("/etc/fstab") or ""
    declared = any(re.match(rf"\S+\s+{re.escape(data_mount)}\s", line) for line in (mounts + fstab).splitlines())
    mongod_conf = system.read("/etc/mongod.conf") or ""
    db_path = (re.search(r"(?m)^\s*dbPath:\s*(\S+)", mongod_conf) or [None, "/var/lib/mongodb"])[1].strip("\"'")
    code, du, _ = system.run(["du", "-sm", db_path], timeout=60)
    mongo_mib = int(du.split()[0]) if code == 0 and du.split() and du.split()[0].isdigit() else None
    code, units, _ = system.run(["systemctl", "list-unit-files", "--type=service", "--state=enabled", "--no-legend"], timeout=30)
    coexisting = sorted({line.split()[0] for line in units.splitlines() if line.split() and COEXISTING.match(line.split()[0])}) if code == 0 else []
    vhosts = sorted({Path(p).name for p in system.glob("/etc/nginx/sites-enabled/*")})
    site_doc = json_or_none(system.read("/etc/omni-siem/integrations.json") or "") or {}
    modules = (site_doc.get("site") or {}).get("modules")
    hold_code, hold, _ = system.run(["apt-mark", "showhold"], timeout=30)
    packages = {}
    for package in ("graylog-server", "opensearch", "mongodb-org-server", "logstash"):
        code, out, _ = system.run(["dpkg-query", "-W", "-f=${Version}", package], timeout=30)
        if code == 0 and out.strip():
            packages[package] = out.strip()
    volumes = {name: volume(system, path) for name, path in
               (("root", "/"), ("var", "/var"), ("data", data_mount), ("backup_dir", backup_dir),
                ("update_backup", str(PurePosixPath(data_mount) / "backups")))}
    heaps = [parse_heap(variables.get(k)) for k in ("OS_HEAP", "GL_HEAP")]
    cache = variables.get("MONGO_CACHE_GB")
    budget = None
    if all(heaps) and cache and re.fullmatch(r"[0-9.]+", cache):
        budget = int(sum(heaps) + float(cache) * 1024)
    return {"host": system.hostname(),
            "platform": {"virtualization": virt or "none", "physical": not virt, "cpus": len(re.findall(r"(?m)^processor\s*:", cpuinfo)) or None,
                         "memory_total_mib": meminfo.get("MemTotal"), "memory_available_mib": meminfo.get("MemAvailable"),
                         "swap_total_mib": meminfo.get("SwapTotal")},
            "site": {"data_mount": data_mount, "data_mount_declared": declared, "backup_dir": backup_dir,
                     "maj": maj_thresholds(variables),
                     "heap_budget_mib": budget, **{k.lower(): variables.get(k) for k in ("OS_HEAP", "GL_HEAP", "MONGO_CACHE_GB")}},
            "volumes": volumes, "mongo_data_mib": mongo_mib,
            "modules": modules, "legacy_modules": modules is None,
            "coexisting_services": coexisting, "web_vhosts": vhosts,
            "checkout": checkout_profile(system, source, updater_state),
            "stack_packages": packages, "held_packages": sorted(hold.split()) if hold_code == 0 else [],
            "reboot_required": system.exists("/var/run/reboot-required"),
            "locks": {"deploy": lock_state(Path(deploy_state) / "deploy.lock"), "update": lock_state(Path(updater_state) / "update.lock")}}
def check(name, state, detail):
    return {"name": name, "status": state, "detail": detail}
def health_checks(system, source, layer, repository=None):
    """The shared prerequisites of status.collect_health, graded per layer."""
    results = []
    for entry in status.collect_health(system, Path(source), repository)["items"]:
        if entry["status"] in ("ok", "info"):
            continue
        blocking = entry["status"] == "action" and any(entry["name"].startswith(p) for p in HEALTH_BLOCKS[layer])
        results.append(check(entry["name"], "blocking" if blocking else "attention", entry["detail"]))
    return results
def preflight(system, host, layer, *, source=None, repository=None):
    """Checks for one layer. Each is ok, attention (read it, go on) or blocking (do not start)."""
    checks, platform, volumes = [], host["platform"], host["volumes"]
    available = platform["memory_available_mib"]
    maj = {**MAJ_DEFAULTS, **(host["site"].get("maj") or {})}
    minimum = maj["mem_min_mib"] if layer == "os" else MEMORY_AVAILABLE[layer]
    if available is None:
        checks.append(check("memory", "attention", "available memory could not be read"))
    elif available < minimum:
        checks.append(check("memory", "blocking", f"{available} MiB available, {minimum} MiB needed for the {layer} layer"))
    else:
        checks.append(check("memory", "ok", f"{available} MiB available (minimum {minimum} MiB)"))
    budget, total = host["site"]["heap_budget_mib"], platform["memory_total_mib"]
    if layer in ("os", "stack") and budget and total and budget + 3072 > total:
        checks.append(check("memory budget", "attention",
                            f"configured heaps and MongoDB cache ({budget} MiB) leave less than 3 GiB of the {total} MiB for the system"))
    root = volumes["root"]
    if root["known"]:
        state = ("blocking" if root["used_pct"] >= DISK_BLOCKING_PCT else "attention" if root["used_pct"] >= DISK_ATTENTION_PCT else "ok")
        checks.append(check("root filesystem", state, f"{root['used_pct']} % used, {root['free_mib']} MiB free"))
    shared = [name for name in ("data", "update_backup", "backup_dir") if root["known"] and same_filesystem(volumes[name], root)]
    if layer in ("os", "stack") and shared:
        checks.append(check("shared filesystem", "attention",
                            "data/backup locations on the system filesystem (" + ", ".join(shared) + "): the pre-update backup uses the space "
                            f"ingestion needs ({root['used_pct']} % used)"))
    if layer == "os":
        target = volumes["update_backup"]
        mongo = host["mongo_data_mib"]
        need = max(maj["backup_min_mib"], (mongo or 0) * maj["dump_factor"] + 1024)
        var = volumes["var"]
        if var["known"] and var["free_mib"] < maj["var_min_mib"]:
            checks.append(check("var space", "blocking", f"{var['free_mib']} MiB free on /var, {maj['var_min_mib']} MiB needed by oms-maj-siem"))
        if not target["known"]:
            checks.append(check("backup space", "blocking", f"cannot read the volume of {target['path']}"))
        elif target["free_mib"] < need:
            checks.append(check("backup space", "blocking",
                                f"{target['free_mib']} MiB free where oms-maj-siem writes its backup, {need} MiB needed (MongoDB {mongo} MiB x {maj['dump_factor']} + margin)"))
        else:
            projected = round(100 * (target["total_mib"] - target["free_mib"] + need) / target["total_mib"], 1)
            state = "blocking" if projected >= maj["disk_max_pct"] else "ok"
            checks.append(check("backup space", state, f"{target['free_mib']} MiB free, volume at {projected} % after the backup (maximum {maj['disk_max_pct']} %)"))
        if not host["site"]["data_mount_declared"]:
            checks.append(check("data mount", "attention", f"{host['site']['data_mount']} is not a declared mount: the weekly "
                                "backup goes to a plain directory of the system filesystem"))
    if layer in ("os", "stack") and host["coexisting_services"]:
        checks.append(check("other applications on this host", "attention",
                            ", ".join(host["coexisting_services"]) + ": their packages are upgraded too and their data is NOT covered "
                            "by the update backup; back it up first"))
    if layer in ("os", "stack") and len(host["web_vhosts"]) > 1:
        checks.append(check("web server shared", "attention", f"{len(host['web_vhosts'])} nginx sites enabled: reloads and package updates affect all of them"))
    if layer in ("os", "stack") and host["reboot_required"]:
        checks.append(check("reboot pending", "attention", "/var/run/reboot-required exists before the update"))
    if layer in ("os", "stack"):
        checks.append(check("ingestion pause", "attention",
                            "Graylog is stopped during the package step; UDP syslog sent meanwhile is lost: choose a quiet window"
                            + (" (2 vCPU virtual machine: the restart takes longer)" if (platform["cpus"] or 99) <= 2 else "")))
    relevant = {"code": ("update",), "deploy": ("deploy",), "os": ("deploy", "update"), "stack": ("deploy", "update")}[layer]
    for name in relevant:
        state, pid = host["locks"][name]
        if state == "live":
            checks.append(check(f"{name} lock", "blocking", f"held by running process {pid}"))
        elif state in ("orphan", "unreadable"):
            checks.append(check(f"{name} lock", "blocking", f"orphan lock (process {pid} gone): examine, then run the tool's unlock command"))
    checkout = host["checkout"]
    if layer in ("code", "deploy"):
        if checkout["method"] == "diverged" or checkout["method"] == "unknown":
            checks.append(check("checkout", "blocking", checkout["reason"]))
        elif checkout["method"] == "overlay":
            checks.append(check("checkout", "attention", checkout["reason"] + ": deployable files (deploye/, manifest) may be older than the "
                                "managed code; realign the checkout before deploying"))
        else:
            checks.append(check("checkout", "ok", checkout["reason"]))
    if source is not None:
        checks.extend(health_checks(system, source, layer, repository))
    return checks
def runbook(host, layers):
    """Ordered commands, one per step, with the way back. Nothing here is executed."""
    checkout, steps = host["checkout"], []
    source = checkout["source"]
    tool = f"python3 {source}/tools/"
    def add(layer, title, command, rollback=None, note=None):
        steps.append({"layer": layer, "title": title, "command": command, "rollback": rollback, "note": note})
    add("all", "Read-only status of every layer", f"{tool}omni-update-status.py")
    add("all", "This preflight, again, right before the window", f"{tool}omni-platform-update.py preflight --layer " + " --layer ".join(layers))
    if "code" in layers:
        add("code", "Fetch the candidate (cache only, the checkout is untouched)", f"sudo {tool}omni-update.py fetch --ref main")
        add("code", "Plan", f"sudo {tool}omni-update.py plan --target <SHA>", note="stop on conflicts or migration_review_required")
        if checkout["method"] == "fast-forward":
            add("code", "Fast-forward the checkout (same operation as the console updater)",
                f"git -C {source} merge --ff-only <SHA>", f"git -C {source} reset --keep {checkout['head']}")
        elif checkout["method"] == "overlay":
            add("code", "Stage and apply the managed code (overlay: HEAD does not move)",
                f"sudo {tool}omni-update.py stage --target <SHA> && sudo {tool}omni-update.py apply-code --target <SHA>",
                f"sudo {tool}omni-update.py rollback --transaction <transaction>",
                "overlay hosts do not receive deploye/ nor the manifest: realign the checkout (clean fast-forward) before deploying robots")
        else:
            add("code", "Resolve the checkout first", f"git -C {source} status --short", note=checkout["reason"])
    if "deploy" in layers:
        add("deploy", "Plan the deployment of the changed components", f"sudo {tool}omni-deploy.py deploy robots systemd console",
            note="read the plan; apt, etc, opt, nginx and logstash are separate, explicit components")
        add("deploy", "Apply (transactional, automatic rollback on failure, health check afterwards)",
            f"sudo {tool}omni-deploy.py deploy robots systemd console --apply", f"sudo {tool}omni-deploy.py rollback <transaction> --apply")
    if "os" in layers:
        add("os", "Dry run of the OS update (lists packages, runs the resource checks, changes nothing)", "sudo oms-maj-siem --simuler")
        add("os", "Real run, in a quiet window (the weekly timer does exactly this)", "sudo systemctl start oms-maj-siem.service",
            f"backups under {host['site']['data_mount']}/backups/maj-<stamp>: mongodump, /etc archive, dpkg -l; reinstall the listed versions with apt-get install pkg=version",
            "stops Graylog during the package step; reboots one minute later when required")
    if "stack" in layers:
        add("stack", "Plan one component at a time", f"{tool}omni-stack-upgrade.py plan --component <graylog|opensearch|mongodb|logstash> --to <VERSION>")
        add("stack", "Execute inside tmux", f"sudo {tool}omni-stack-upgrade.py apply --component <name> --to <VERSION> --execute --confirm <name>=<VERSION>",
            f"sudo {tool}omni-stack-upgrade.py rollback --journal <journal> --execute --confirm rollback-<name>")
    add("all", "Verify", f"{tool}omni-deploy.py verify && {tool}omni-update-status.py --exit-code")
    return steps
def plan(system, source, layers=LAYERS, *, updater_state="/var/lib/omni-siem-updater", deploy_state="/var/lib/omni-siem-deploy",
         repository=None, with_runbook=True):
    host = profile(system, source, updater_state=updater_state, deploy_state=deploy_state, repository=repository)
    layers = [layer for layer in LAYERS if layer in layers]
    results = {layer: preflight(system, host, layer, source=source, repository=repository) for layer in layers}
    rank = {"ok": 0, "attention": 1, "blocking": 2}
    summary = {layer: max((c["status"] for c in checks), key=rank.get, default="ok") for layer, checks in results.items()}
    report = {"schema_version": 1, "read_only": True, "host": host, "preflight": results, "summary": summary,
              "ready": {layer: state != "blocking" for layer, state in summary.items()}}
    if with_runbook:
        report["runbook"] = runbook(host, layers)
    return report
def render_text(report):
    host, lines = report["host"], []
    platform, site, checkout = host["platform"], host["site"], host["checkout"]
    lines.append(f"Update plan for {host['host']} (read-only: nothing was changed)")
    lines.append(f"  platform   : {'physical' if platform['physical'] else 'virtual machine (' + platform['virtualization'] + ')'}, "
                 f"{platform['cpus']} CPU, {platform['memory_total_mib']} MiB RAM ({platform['memory_available_mib']} available)")
    for name in ("root", "data", "update_backup"):
        v = host["volumes"][name]
        if v["known"]:
            lines.append(f"  volume {name:<13}: {v['used_pct']} % used, {v['free_mib']} MiB free ({v['path']})")
    lines.append(f"  checkout   : {checkout['method']} - {checkout['reason']}")
    lines.append(f"  modules    : {', '.join(host['modules']) if host['modules'] else 'legacy site (no site.modules)'}")
    if host["coexisting_services"]:
        lines.append("  also here  : " + ", ".join(host["coexisting_services"]))
    marks = {"ok": "ok       ", "attention": "attention", "blocking": "BLOCKING "}
    for layer, checks in report["preflight"].items():
        lines.append(f"\nLayer {layer}: {'READY' if report['ready'][layer] else 'NOT READY'} ({report['summary'][layer]})")
        for entry in checks:
            lines.append(f"  [{marks[entry['status']]}] {entry['name']}: {entry['detail']}")
    if report.get("runbook"):
        lines.append("\nRunbook (nothing is executed by this tool):")
        for number, step in enumerate(report["runbook"], 1):
            lines.append(f"  {number}. [{step['layer']}] {step['title']}\n       {step['command']}")
            if step["rollback"]:
                lines.append(f"       rollback: {step['rollback']}")
            if step["note"]:
                lines.append(f"       note: {step['note']}")
    return "\n".join(lines)
def to_json(report):
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True)
