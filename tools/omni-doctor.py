#!/usr/bin/env python3
"""omni-doctor: read-only diagnosis of a site (compatibility and configuration).

Usage: python3 tools/omni-doctor.py [--json] [--offline] [--vars FILE] [--root DIR]

Checks the platform (OS, kernel, Python, systemd, Graylog/OpenSearch/MongoDB), the
site configuration (00-vars.env, Graylog API URL and TLS, modules, storage, memory
sizing, ports and co-hosted services, locale) and the deployed robots (identifiers
of another site, failed units, update prerequisites). Every finding that is not OK
comes with an actionable fix.
Read-only by design: files are only read, HTTP requests are GET on the local
listeners, no service is started or stopped. Secrets are never printed.
Exit code: 0 without failure, 1 if at least one check fails, 2 on usage error.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
for _lib in (ROOT / "deploye" / "lib" / "omni-siem", Path("/usr/local/lib/omni-siem")):
    if (_lib / "omni_site.py").is_file():
        sys.path.insert(0, str(_lib))
        break
import omni_site  # noqa: E402

# ----------------------------------------------------------------------------- support policy
# status: production (validated on a production site), tested (offline suites in CI),
# experimental (explicit opt-in), anything else is unsupported.
PLATFORMS = {
    "debian:13": ("production", "reference production site (Python 3.13, systemd 257)"),
    "ubuntu:24.04": ("production", "recommended for new sites (Python 3.12, systemd 255)"),
    "debian:12": ("tested", "offline suites only (Python 3.11, systemd 252)"),
    "ubuntu:22.04": ("tested", "offline suites only (Python 3.10, systemd 249); standard support ends 2027-04"),
    "ubuntu:26.04": ("experimental", "requires OMNI_EXPERIMENTAL_UBUNTU_2604=1 (lib-platform.sh)"),
}
MIN_PYTHON = (3, 10)
MIN_SYSTEMD = 247          # ProtectClock=, LoadCredential= (deploye/systemd hardening)
GRAYLOG_SERIES = {"7.2": ("production", ""), "7.1": ("legacy", "ran in production until 2026-11; not tested with the current code")}
OPENSEARCH_SERIES = {"2.19": ("production", "")}
OPENSEARCH_MAJOR_TESTED = {"2"}
MONGODB_SERIES = {"8.0": ("production", ""), "7.0": ("legacy", "not validated with Graylog 7.2 on a site")}
# Listening ports of an all-in-one site and the process expected behind them.
SIEM_PORTS = {80: "nginx", 443: "nginx", 9000: "java", 9200: "java", 9300: "java", 27017: "mongod",
              12201: "java", 5044: "java", 1514: "java", 8090: "python"}
SIEM_PROCESSES = re.compile(r"^(java|mongod|nginx|python[0-9.]*|sshd|systemd-.*|chronyd|ntpd|snmpd|rpcbind|"
                            r"cupsd|avahi-daemon|exim4|master|postfix|logstash|eraagent|efs.*|ninjarmm.*)$")
STATUS_ORDER = {"ok": 0, "info": 1, "warn": 2, "fail": 3}


@dataclass
class Finding:
    id: str
    status: str            # ok | info | warn | fail
    title: str
    detail: str = ""
    fix: str = ""


@dataclass
class Context:
    root: str = "/"
    repo: Path = ROOT
    vars_file: str | None = None
    offline: bool = False
    environ: dict = field(default_factory=lambda: dict(os.environ))

    def path(self, p: str) -> str:
        return p if self.root == "/" else os.path.join(self.root, p.lstrip("/"))

    def read(self, p: str) -> str:
        try:
            with open(self.path(p), encoding="utf-8", errors="replace") as handle:
                return handle.read()
        except OSError:
            return ""

    def run(self, argv: list[str]) -> tuple[int, str]:
        if self.root != "/":
            return 127, ""  # no command against a test root
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=30,
                                  env={**self.environ, "LC_ALL": "C", "LANG": "C"})
            return proc.returncode, proc.stdout
        except (OSError, subprocess.SubprocessError):
            return 127, ""

    def http_get(self, url: str, sslctx=None) -> tuple[int, str]:
        """GET only. Returns (status, body excerpt) or (0, error description)."""
        if self.offline:
            return -1, "offline"
        try:
            # lbstatus answers text/plain: a strict JSON Accept header gets 406
            request = urllib.request.Request(url, method="GET", headers={"Accept": "application/json, text/plain, */*"})
            with urllib.request.urlopen(request, timeout=8, context=sslctx) as response:
                return response.status, response.read(8192).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, ""
        except Exception as exc:  # noqa: BLE001 - every failure is a diagnosis
            reason = getattr(exc, "reason", exc)
            return 0, f"{type(reason).__name__}: {reason}"


# ----------------------------------------------------------------------------- helpers
def os_release(ctx: Context) -> dict:
    values = {}
    for line in ctx.read("/etc/os-release").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"')
    return values


def version_tuple(text: str) -> tuple[int, ...]:
    text = re.sub(r"^\d+:", "", text or "")  # Debian epoch
    return tuple(int(x) for x in re.findall(r"\d+", text.split("-")[0])[:3])


def series(text: str, parts: int = 2) -> str:
    return ".".join(str(x) for x in version_tuple(text)[:parts])


def mongodb_kernel_ok(release: str, kernel_version: str = "", signature: str = "") -> tuple[bool, str]:
    """Port of omni_mongodb_kernel_check (lib-platform.sh): MongoDB 8.0 is incompatible
    with kernels 6.19 through 7.0.13 (Ubuntu kernels are checked on their upstream level)."""
    effective = release
    if release.startswith("7.0.") and "Ubuntu" in kernel_version:
        match = re.match(r"^Ubuntu\s+(7\.0\.\d+\S*)\s+(7\.0\.\d+\S*)\s*$", signature or "")
        if match:
            build, effective = match.group(1), match.group(2)
            short = re.match(r"^(\d+\.\d+\.\d+-\d+)\.[^-]+(.*)$", build)
            if short:
                build = short.group(1) + short.group(2)
            if build != release:
                effective = release
    match = re.match(r"^(\d+)\.(\d+)(\.(\d+))?", effective)
    if match:
        major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(4) or 0)
        if (major == 6 and minor >= 19) or (major == 7 and minor == 0 and patch < 14) \
                or (major == 7 and minor == 0 and patch == 14 and "rc" in effective):
            return False, effective
    return True, effective


def jvm_heap(text: str) -> float | None:
    """Last -Xmx of a JVM option text, in GiB."""
    found = re.findall(r"-Xmx(\d+)([kKmMgG])", text)
    if not found:
        return None
    number, unit = found[-1]
    return int(number) / {"k": 1024 ** 2, "m": 1024, "g": 1}[unit.lower()]


def gib(value: str) -> float | None:
    match = re.match(r"^\s*(\d+(?:\.\d+)?)\s*([kKmMgG]?)", value or "")
    if not match:
        return None
    number, unit = float(match.group(1)), (match.group(2) or "g").lower()
    return number / {"k": 1024 ** 2, "m": 1024, "g": 1}[unit]


def listeners(ctx: Context) -> list[tuple[str, str, int, str]]:
    """(proto, address, port, process) from `ss -Hlntup`."""
    rc, out = ctx.run(["ss", "-Hlntup"])
    result = []
    for line in out.splitlines() if rc == 0 else []:
        cols = line.split()
        if len(cols) < 5:
            continue
        address, _, port = cols[4].rpartition(":")
        proc = re.search(r'users:\(\("([^"]+)"', line)
        if port.isdigit():
            result.append((cols[0], address, int(port), proc.group(1) if proc else "?"))
    return result


def is_loopback(address: str) -> bool:
    address = address.strip("[]").replace("::ffff:", "").split("%")[0]
    return address.startswith("127.") or address == "::1" or address == "localhost"


def load_audit_patterns(ctx: Context) -> dict:
    """Reference-site identifiers tracked by tools/audit-portability.py (single source)."""
    path = ctx.repo / "tools" / "audit-portability.py"
    try:
        spec = importlib.util.spec_from_file_location("omni_audit_portability", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return {k: v for k, v in module.PATTERNS.items() if k in ("site_network", "site_hostname")}
    except Exception:  # noqa: BLE001 - optional check
        return {}


# ----------------------------------------------------------------------------- checks: platform
def check_platform(ctx: Context, site: dict) -> list[Finding]:
    found = []
    rel = os_release(ctx)
    key = f"{rel.get('ID', '?')}:{rel.get('VERSION_ID', '?')}"
    status, note = PLATFORMS.get(key, ("unsupported", ""))
    level = {"production": "ok", "tested": "ok", "experimental": "warn"}.get(status, "fail")
    found.append(Finding("platform.os", level, f"Operating system {rel.get('PRETTY_NAME', key)}: {status}",
                         note, "" if level != "fail" else
                         "Use Ubuntu 24.04 LTS or Debian 13 for the SIEM server (see docs/compatibility.md)."))
    if ctx.root == "/":
        release, kver = platform.release(), platform.version()
        signature = ctx.read("/proc/version_signature").strip()
        ok, effective = mongodb_kernel_ok(release, kver, signature)
        found.append(Finding("platform.kernel", "ok" if ok else "fail", f"Kernel {release} for MongoDB 8.0",
                             f"upstream level checked: {effective}", "" if ok else
                             "Boot a kernel outside 6.19-7.0.13 (7.0.14+ or the distribution LTS kernel)."))
        rc, out = ctx.run(["/usr/bin/python3", "-c", "import sys;print('%d.%d.%d'%sys.version_info[:3])"])
        py = out.strip() if rc == 0 else "%d.%d.%d" % sys.version_info[:3]
        ok = version_tuple(py)[:2] >= MIN_PYTHON
        found.append(Finding("platform.python", "ok" if ok else "fail", f"Python {py} for the robots",
                             f"minimum {'.'.join(map(str, MIN_PYTHON))}", "" if ok else
                             "Install Python 3.10 or later as /usr/bin/python3 (distribution package)."))
        rc, out = ctx.run(["systemctl", "--version"])
        match = re.match(r"systemd (\d+)", out or "")
        if match:
            ok = int(match.group(1)) >= MIN_SYSTEMD
            found.append(Finding("platform.systemd", "ok" if ok else "fail", f"systemd {match.group(1)}",
                                 f"hardening drop-ins need {MIN_SYSTEMD}+", "" if ok else
                                 "Upgrade the distribution: older systemd ignores hardening directives."))
    return found


def check_stack(ctx: Context, site: dict) -> list[Finding]:
    found = []
    packages = {"graylog-server": None, "opensearch": None, "mongodb-org-server": None}
    rc, out = ctx.run(["dpkg-query", "-W", "-f=${Package} ${Version} ${db:Status-Abbrev}\\n", *packages])
    for line in out.splitlines() if rc in (0, 1) else []:
        cols = line.split()
        if len(cols) >= 3 and cols[2][1:2] == "i":  # installed, held (hi) or not
            packages[cols[0]] = cols[1]
    policy = [("graylog-server", GRAYLOG_SERIES, "Graylog"), ("opensearch", OPENSEARCH_SERIES, "OpenSearch"),
              ("mongodb-org-server", MONGODB_SERIES, "MongoDB")]
    for package, table, label in policy:
        version = packages.get(package)
        if not version:
            found.append(Finding(f"stack.{label.lower()}", "info" if ctx.root != "/" else "warn",
                                 f"{label} package not found", "dpkg-query found no installed package",
                                 "Install the stack with install.sh (installation guide)."))
            continue
        status, note = table.get(series(version), ("unsupported", ""))
        if status == "unsupported" and label == "OpenSearch" and str(version_tuple(version)[:1][0]) in OPENSEARCH_MAJOR_TESTED:
            status, note = "not validated", "same major version, older series"
        level = {"production": "ok", "legacy": "warn", "not validated": "warn"}.get(status, "fail")
        found.append(Finding(f"stack.{label.lower()}", level, f"{label} {version}: {status}", note,
                             "" if level == "ok" else "Update to a production series with omni-update (see docs/compatibility.md)."))
    combos = []
    try:
        combos = json.loads((ctx.repo / "omni_update" / "compat.json").read_text())["validated_combinations"]
    except (OSError, ValueError, KeyError):
        pass
    if all(packages.values()):
        exact = any(all(c.get(p) == v for p, v in packages.items()) for c in combos)
        found.append(Finding("stack.combination", "ok" if exact else "info",
                             "Version combination " + ("validated" if exact else "not listed")
                             + " in omni_update/compat.json",
                             ", ".join(f"{p} {v}" for p, v in packages.items()),
                             "" if exact else "Add it to validated_combinations once checked in production."))
    status, body = ctx.http_get("http://127.0.0.1:9200/_cluster/health")
    if status == 200:
        try:
            health = json.loads(body)
        except ValueError:
            health = {}
        colour = health.get("status", "?")
        found.append(Finding("stack.opensearch_health", {"green": "ok", "yellow": "warn"}.get(colour, "fail"),
                             f"OpenSearch cluster {colour}", "", "" if colour == "green" else
                             "GET /_cluster/health?level=indices on the server to find the unassigned shards."))
    return found


# ----------------------------------------------------------------------------- checks: configuration
def check_config(ctx: Context, site: dict, vars_path: str | None) -> list[Finding]:
    found = []
    if not vars_path or not site:
        found.append(Finding("config.vars", "fail", "Site configuration 00-vars.env not readable",
                             vars_path or "not found", "Run as root, or pass --vars /path/to/00-vars.env."))
        return found
    found.append(Finding("config.vars", "ok", f"Site configuration {vars_path}", f"{len(site)} keys"))
    for key in ("SIEM_FQDN", "GRAYLOG_ADMIN_PASS"):
        if not site.get(key):
            found.append(Finding(f"config.{key.lower()}", "fail", f"{key} is empty",
                                 "", f"Set {key} in 00-vars.env (site configuration reference)."))
    if site.get("SITE_NAME") is not None and not site.get("SITE_NAME"):
        found.append(Finding("config.site_name", "info", "SITE_NAME is empty",
                             "labels fall back to generic names", "Set SITE_NAME for the endpoint kit and reports."))
    return found


def check_graylog_api(ctx: Context, site: dict) -> list[Finding]:
    found = []
    conf = ctx.path(omni_site.GRAYLOG_SERVER_CONF)
    props = omni_site.read_properties(conf)
    api = omni_site.graylog_api(site, environ=ctx.environ, server_conf=conf)
    found.append(Finding("graylog.api_url", "ok", f"Graylog API {api.url}", f"source: {api.source}"))
    if props:
        host, port, tls = omni_site.graylog_listener(props)
        scheme = "https" if tls else "http"
        local_url = f"{scheme}://{host}:{port}/api"
        parts = urlsplit(api.url)
        if parts.scheme != scheme and api.source != "OMNI_GRAYLOG_URL":
            right = f"https://{site.get('SIEM_FQDN') or '<SIEM_FQDN>'}:{port}/api" if tls else local_url
            found.append(Finding("graylog.api_scheme", "fail",
                                 f"API URL uses {parts.scheme} but server.conf has http_enable_tls={str(tls).lower()}",
                                 "every request of the robots and tools fails", f'Set GRAYLOG_API_URL="{right}" in 00-vars.env.'))
        if parts.port not in (None, port):
            found.append(Finding("graylog.api_port", "warn", f"API URL port {parts.port} differs from http_bind_address port {port}",
                                 "", f"Use port {port} in GRAYLOG_API_URL."))
        if parts.hostname and not is_loopback(parts.hostname) and is_loopback(host) and ctx.root == "/":
            try:
                addresses = sorted({info[4][0] for info in socket.getaddrinfo(parts.hostname, port)})
            except OSError:
                addresses = []
            if not any(is_loopback(a) for a in addresses):
                found.append(Finding("graylog.api_resolution", "fail",
                                     f"{parts.hostname} resolves to {', '.join(addresses) or 'nothing'} but Graylog listens on {host} only",
                                     "", f"Add '127.0.0.1 {parts.hostname}' to /etc/hosts, or set GRAYLOG_API_URL to the loopback URL."))
    if api.url.startswith("http:") and not is_loopback(urlsplit(api.url).hostname or ""):
        found.append(Finding("graylog.api_cleartext", "warn", "API URL is plain HTTP to a non-loopback host",
                             "credentials travel in clear text", "Enable TLS on the listener or use the loopback URL."))
    if api.url.startswith("https:"):
        if not api.ca:
            found.append(Finding("graylog.api_ca", "info", "No CA bundle configured for the API",
                                 "the system trust store is used", "Set GRAYLOG_API_CA if the certificate is signed by an internal CA."))
        elif not os.path.isfile(ctx.path(api.ca)):
            found.append(Finding("graylog.api_ca", "fail", f"GRAYLOG_API_CA {api.ca} does not exist", "",
                                 "Point GRAYLOG_API_CA to the PEM file of the CA that signed the Graylog certificate."))
    if ctx.root == "/" and not ctx.offline:
        status, body = ctx.http_get(api.url + "/system/lbstatus", omni_site.ssl_context(api.url, api.ca))
        ok = status == 200
        fix = ""
        if "CERTIFICATE_VERIFY_FAILED" in body or "SSLCertVerification" in body:
            fix = "Set GRAYLOG_API_CA to the CA that signed the Graylog certificate."
        elif "WRONG_VERSION_NUMBER" in body or "record layer" in body:
            fix = "The listener speaks plain HTTP: use http:// in GRAYLOG_API_URL."
        elif status == 0:
            fix = "Check graylog-server (systemctl status graylog-server) and http_bind_address."
        elif status == 404:
            fix = "The URL misses the /api path."
        found.append(Finding("graylog.api_reachable", "ok" if ok else "fail",
                             f"GET {api.url}/system/lbstatus -> {status or 'error'}", "" if ok else body[:160], fix))
        local = omni_site.graylog_local_api(conf, site)
        if local.url != api.url:
            status, body = ctx.http_get(local.url + "/system/lbstatus", omni_site.ssl_context(local.url, verify=False))
            found.append(Finding("graylog.local_api", "ok" if status == 200 else "fail",
                                 f"Loopback API {local.url} -> {status or 'error'}", "" if status == 200 else body[:160],
                                 "" if status == 200 else "Robots probe the loopback listener: check http_bind_address."))
    return found


def check_console(ctx: Context, site: dict) -> list[Finding]:
    if ctx.root != "/":
        return []
    https = [(a, p) for proto, a, p, proc in listeners(ctx) if p == 443 and proto == "tcp"]
    if not https:
        return [Finding("console.listener", "info", "No HTTPS listener on port 443", "console not installed or on another port")]
    loop = any(is_loopback(a) or a in ("*", "0.0.0.0", "[::]") for a, _ in https)
    return [Finding("console.listener", "ok" if loop else "info",
                    "Console HTTPS listener on " + ", ".join(sorted({a for a, _ in https})),
                    "" if loop else "nginx does not listen on the loopback",
                    "" if loop else "Probes must target a listen address with the Host header "
                                    "(omni_deploy.health does); a 127.0.0.1 probe fails by design.")]


def check_modules(ctx: Context, site: dict) -> list[Finding]:
    text = ctx.read("/etc/omni-siem/integrations.json")
    if not text:
        return [Finding("modules.mode", "info", "No /etc/omni-siem/integrations.json",
                        "historical mode: every module whose files are installed is active")]
    try:
        config = json.loads(text)
    except ValueError as exc:
        return [Finding("modules.mode", "fail", "integrations.json is not valid JSON", str(exc),
                        "python3 -m json.tool /etc/omni-siem/integrations.json")]
    modules = (config.get("site") or {}).get("modules")
    markers_dir = ctx.path("/etc/omni-siem/modules.d")
    markers = sorted(p[:-len(".enabled")] for p in os.listdir(markers_dir) if p.endswith(".enabled")) \
        if os.path.isdir(markers_dir) else []
    if modules is None:
        return [Finding("modules.mode", "info", "Historical module mode (no site.modules)",
                        "every installed module is active; new modules stay opt-in",
                        "List the modules explicitly with omni-integrations modules plan/apply when the site evolves.")]
    found = [Finding("modules.mode", "ok", "Explicit modules: " + (", ".join(modules) or "none"))]
    if markers and sorted(modules) != markers:
        found.append(Finding("modules.markers", "warn", "modules.d markers differ from site.modules",
                             f"markers: {', '.join(markers)}", "Run: python3 tools/omni-integrations.py modules plan, then apply."))
    return found


def check_storage(ctx: Context, site: dict) -> list[Finding]:
    found = []
    volume = omni_site.data_volume(site, fstab=ctx.path("/etc/fstab"), root=ctx.root)
    level = {"mounted": "ok", "not-mounted": "fail", "directory": "info", "absent": "warn"}[volume.state]
    fix = {"not-mounted": f"Open and mount the data volume ({'cryptsetup open … ' + volume.mapper + '; ' if volume.mapper else ''}mount {volume.path}).",
           "absent": "Create DATA_MOUNT or correct it in 00-vars.env."}.get(volume.state, "")
    detail = {"directory": "no dedicated data volume: robots skip the mount checks",
              "mounted": f"encrypted ({volume.mapper})" if volume.mapper else "dedicated volume"}.get(volume.state, "")
    found.append(Finding("storage.data", level, f"Data path {volume.path}: {volume.state}", detail, fix))
    yml = ctx.read("/etc/opensearch/opensearch.yml")
    data = re.search(r"(?m)^path\.data:\s*(\S+)", yml)
    repo = re.search(r"(?m)^path\.repo:\s*(.+)$", yml)
    if data and ctx.root == "/":
        try:
            stat = os.statvfs(data.group(1))
            used = 100 - 100 * stat.f_bavail / max(stat.f_blocks, 1)
            level = "fail" if used >= 90 else "warn" if used >= 80 else "ok"
            found.append(Finding("storage.opensearch", level, f"OpenSearch data {data.group(1)} {used:.0f}% used", "",
                                 "" if level == "ok" else "Shorten retention or extend the volume (platform operations runbook)."))
        except OSError:
            pass
    backup = site.get("BACKUP_DIR", "")
    if not repo:
        found.append(Finding("storage.snapshots", "warn", "No OpenSearch snapshot repository (path.repo)",
                             "index snapshots are not possible", "Configure path.repo (backup and restore guide)."))
    if backup and not os.path.isdir(ctx.path(backup)):
        found.append(Finding("storage.backup_dir", "warn", f"BACKUP_DIR {backup} does not exist", "",
                             "Create it on a disk distinct from the data, or clear BACKUP_DIR."))
    return found


def check_sizing(ctx: Context, site: dict) -> list[Finding]:
    meminfo = re.search(r"MemTotal:\s+(\d+)", ctx.read("/proc/meminfo"))
    if not meminfo:
        return []
    ram = int(meminfo.group(1)) / 1024 ** 2
    options = [ctx.read("/etc/opensearch/jvm.options")]
    try:
        for extra in sorted(Path(ctx.path("/etc/opensearch/jvm.options.d")).glob("*.options")):
            options.append(extra.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        pass  # unreadable without the opensearch group: the heap stays unknown
    os_heap = jvm_heap("\n".join(options))
    gl_heap = jvm_heap(ctx.read("/etc/default/graylog-server"))
    cache = re.search(r"cacheSizeGB:\s*([0-9.]+)", ctx.read("/etc/mongod.conf"))
    mongo = float(cache.group(1)) if cache else max(0.5 * (ram - 1), 0.25)
    tier = "below minimum" if ram < 15 else "small" if ram < 30 else "medium" if ram < 62 else "large"
    level = "fail" if ram < 15 else "info" if ram < 30 else "ok"
    rec_os, rec_gl = min(max(int(ram // 3), 2), 31), min(max(int(ram // 8), 2), 8)
    found = [Finding("sizing.ram", level, f"Memory {ram:.1f} GiB: {tier} tier",
                     f"recommended heaps: OpenSearch {rec_os}g, Graylog {rec_gl}g",
                     "" if level != "fail" else "Give the server at least 16 GiB of RAM.")]
    if os_heap and gl_heap:
        total = os_heap + gl_heap + mongo
        level = "fail" if total > ram - 2 or os_heap > 31 else "warn" if total > 0.75 * ram or os_heap > ram / 2 else "ok"
        found.append(Finding("sizing.heaps", level,
                             f"Heaps OpenSearch {os_heap:g}g + Graylog {gl_heap:g}g + MongoDB cache {mongo:g}g = {total:.1f} of {ram:.1f} GiB",
                             "co-hosted services share the remainder",
                             "" if level == "ok" else f"Lower the heaps (OS_HEAP={rec_os}g, GL_HEAP={rec_gl}g) or add memory."))
        for key, applied in (("OS_HEAP", os_heap), ("GL_HEAP", gl_heap)):
            wanted = gib(site.get(key, ""))
            if wanted and abs(wanted - applied) > 0.01:
                found.append(Finding(f"sizing.{key.lower()}", "info", f"{key}={site.get(key)} differs from the applied heap {applied:g}g",
                                     "00-vars.env is only read at installation", "Align 00-vars.env with the JVM options."))
    return found


def check_ports(ctx: Context, site: dict) -> list[Finding]:
    if ctx.root != "/":
        return []
    found, others = [], set()
    entries = listeners(ctx)
    if not entries:
        return [Finding("ports.listeners", "info", "Listening sockets not readable", "ss is missing or not root")]
    for proto, address, port, proc in entries:
        expected = SIEM_PORTS.get(port)
        if expected and not proc.startswith(expected) and proc != "?":
            found.append(Finding(f"ports.{port}", "fail", f"Port {port}/{proto} is held by {proc}, expected {expected}",
                                 f"address {address}", f"Move the co-hosted service off port {port} or change the SIEM listener."))
        elif not expected and not SIEM_PROCESSES.match(proc):
            others.add(f"{proc} {address}:{port}")
    if others:
        found.append(Finding("ports.cohosted", "info", "Co-hosted services: " + ", ".join(sorted(others)),
                             "they share CPU, memory and nginx with the SIEM", "Keep them off the SIEM ports listed in docs/compatibility.md."))
    sites = sorted(os.listdir(ctx.path("/etc/nginx/sites-enabled"))) if os.path.isdir(ctx.path("/etc/nginx/sites-enabled")) else []
    foreign = [s for s in sites if not re.search(r"graylog|siem|omni|default", s)]
    if foreign:
        found.append(Finding("ports.nginx_vhosts", "info", "Other nginx sites: " + ", ".join(foreign),
                             "", "Check that their listen/server_name do not overlap the console virtual host."))
    return found or [Finding("ports.conflicts", "ok", "No port conflict on the SIEM ports")]


def check_locale(ctx: Context, site: dict) -> list[Finding]:
    lang = re.search(r'(?m)^LANG="?([^"\s]+)', ctx.read("/etc/default/locale"))
    value = lang.group(1) if lang else "unset"
    rc, out = ctx.run(["locale", "-a"])
    has_c = rc != 0 or bool(re.search(r"(?mi)^c\.utf-?8$", out))
    found = [Finding("locale.system", "ok" if value.lower().endswith(("utf-8", "utf8")) or value == "unset" else "warn",
                     f"System locale {value}", "French and English locales are supported; parsers force C/C.UTF-8")]
    if not has_c:
        found.append(Finding("locale.c_utf8", "fail", "Locale C.UTF-8 missing", "robots run with LANG=C.UTF-8",
                             "Install the locales package and generate C.UTF-8."))
    return found


def check_robots(ctx: Context, site: dict) -> list[Finding]:
    if ctx.root != "/":
        return []
    found = []
    own = " ".join(filter(None, (site.get("SIEM_FQDN"), site.get("SIEM_DOMAIN"))))
    rc, out = ctx.run(["hostname", "-I"])
    addresses = out.split() if rc == 0 else []
    patterns = {k: v for k, v in load_audit_patterns(ctx).items()
                if not v.search(own) and not any(v.search(a) for a in addresses)}
    hits: dict = {}
    files = sorted(Path(ctx.path("/usr/local/sbin")).glob("omni-*")) + sorted(Path(ctx.path("/usr/local/sbin")).glob("oms-*")) \
        + sorted(Path(ctx.path("/usr/local/lib/omni-siem")).glob("*.py"))
    for path in files if patterns else []:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        code = [line for line in lines if not line.lstrip().startswith(("#", "//"))]
        count = sum(1 for line in code if any(rx.search(line) for rx in patterns.values()))
        if count:
            hits[path.name] = count
    if patterns:
        found.append(Finding("robots.foreign_identifiers", "warn" if hits else "ok",
                             f"Deployed robots with identifiers of another site: {len(hits)}",
                             ", ".join(f"{k} ({v})" for k, v in sorted(hits.items())[:12]) + (" ..." if len(hits) > 12 else ""),
                             "" if not hits else "Redeploy the robots from the current repository (omni-deploy deploy robots); "
                                                 "python3 tools/audit-portability.py lists the cases left in the repository."))
    rc, out = ctx.run(["systemctl", "list-units", "--failed", "--no-legend", "--plain", "omni-*", "oms-*"])
    failed = [line.split()[0] for line in out.splitlines() if line.strip()] if rc == 0 else []
    found.append(Finding("robots.failed_units", "warn" if failed else "ok", f"Failed omni/oms units: {len(failed)}",
                         ", ".join(failed), "" if not failed else "journalctl -u <unit> -n 50 --no-pager, then fix the cause."))
    rc, out = ctx.run(["systemctl", "is-enabled", "oms-maj-siem.timer"])
    if out.strip() == "enabled" and not os.path.isfile(ctx.path("/etc/apt/preferences.d/oms-siem-series")):
        found.append(Finding("robots.update_pinning", "fail", "oms-maj-siem.timer is enabled without series pinning",
                             "unattended upgrades could cross a Graylog/OpenSearch/MongoDB series",
                             "Install deploye/apt/oms-siem-series as /etc/apt/preferences.d/oms-siem-series, or disable the timer."))
    return found


CHECKS = (("Platform", check_platform), ("Stack", check_stack), ("Graylog API", check_graylog_api),
          ("Console", check_console), ("Modules", check_modules), ("Storage", check_storage),
          ("Sizing", check_sizing), ("Ports and co-hosted services", check_ports), ("Locale", check_locale),
          ("Robots", check_robots))


def diagnose(ctx: Context) -> dict:
    vars_path = ctx.vars_file or omni_site.site_vars_path(ctx.environ)
    if vars_path and ctx.root != "/" and not ctx.vars_file:
        vars_path = ctx.path(vars_path)
    site = omni_site.load_site(vars_path, ctx.environ) if vars_path else {}
    sections = [("Configuration", check_config(ctx, site, vars_path))]
    for title, check in CHECKS:
        try:
            sections.append((title, check(ctx, site)))
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
            sections.append((title, [Finding(f"{title.lower()}.error", "warn", f"Check failed: {type(exc).__name__}", str(exc)[:200])]))
    findings = [f for _, items in sections for f in items]
    worst = max((STATUS_ORDER[f.status] for f in findings), default=0)
    return {"host": socket.gethostname() if ctx.root == "/" else "test", "sections": [
        {"title": t, "findings": [asdict(f) for f in items]} for t, items in sections],
        "summary": {s: sum(f.status == s for f in findings) for s in STATUS_ORDER},
        "result": [k for k, v in STATUS_ORDER.items() if v == worst][0]}


def render(report: dict) -> str:
    lines = [f"omni-doctor on {report['host']}"]
    for section in report["sections"]:
        if not section["findings"]:
            continue
        lines.append(f"\n== {section['title']}")
        for f in section["findings"]:
            lines.append(f"  [{f['status'].upper():4}] {f['title']}" + (f" ({f['detail']})" if f["detail"] else ""))
            if f["fix"] and f["status"] != "ok":
                lines.append(f"         fix: {f['fix']}")
    s = report["summary"]
    lines.append(f"\nResult: {report['result'].upper()} - {s['ok']} ok, {s['info']} info, {s['warn']} warn, {s['fail']} fail")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Read-only site diagnosis (compatibility and configuration).")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--offline", action="store_true", help="no HTTP probe")
    parser.add_argument("--vars", help="00-vars.env to read (default: OMNI_SITE_VARS, OMNI_SIEM_HOME, /opt/omni-siem/repository)")
    parser.add_argument("--root", default="/", help=argparse.SUPPRESS)  # test fixtures only
    args = parser.parse_args(argv)
    ctx = Context(root=args.root, vars_file=args.vars, offline=args.offline)
    report = diagnose(ctx)
    print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else render(report))
    return 1 if report["result"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
