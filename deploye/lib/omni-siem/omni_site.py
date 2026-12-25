"""Site settings shared by the omni-siem robots, tools and diagnostics.

Standard library only, Python 3.10+, no side effect at import, never writes.
Every value is resolved in the same order:
  1. explicit environment override (OMNI_GRAYLOG_URL, OMNI_SITE_VARS...);
  2. site configuration (00-vars.env, read without executing it);
  3. value derived from the local installation (server.conf, /etc/fstab...);
  4. safe default that names no particular site.
Robots import it from /usr/local/lib/omni-siem (deployed next to /usr/local/sbin),
repository tools from deploye/lib/omni-siem.
"""
from __future__ import annotations

import os
import re
import socket
import ssl
from typing import NamedTuple
from urllib.parse import urlsplit

DEFAULT_HOME = "/opt/omni-siem/repository"
GRAYLOG_SERVER_CONF = "/etc/graylog/server/server.conf"
# Installer default (05-nginx-tls.sh, lib-platform.sh): used only when the file exists.
LEGACY_API_CA = "/etc/graylog/certs/omnitech-rootca.crt"
DEFAULT_GRAYLOG_PORT = 9000
DEFAULT_DATA_MOUNT = "/data"

_NAME = r"[A-Za-z_][A-Za-z0-9_]*"
_ASSIGN = re.compile(r"^\s*(?:export\s+)?(" + _NAME + r")=(.*)$")
_VAR = re.compile(r"\$\{(" + _NAME + r")(?:(:?-)([^}]*))?\}|\$(" + _NAME + r")")


# ----------------------------------------------------------------------------- 00-vars.env
def _expand(text: str, lookup) -> str:
    """${VAR}, ${VAR:-default}, ${VAR-default} and $VAR, like bash; $(...) stays literal."""
    def repl(match):
        if match.group(4):
            return lookup(match.group(4)) or ""
        name, op, default = match.group(1), match.group(2), match.group(3) or ""
        value = lookup(name)
        if (op == ":-" and not value) or (op == "-" and value is None):
            return _expand(default, lookup)
        return value or ""
    return _VAR.sub(repl, text)


def _parse_value(raw: str, lookup) -> str:
    """Value of KEY=<raw> as bash assigns it: quotes, escapes, expansion, trailing comment."""
    out, i, n = [], 0, len(raw)
    while i < n:
        ch = raw[i]
        if ch == "'":
            end = raw.find("'", i + 1)
            end = n if end < 0 else end
            out.append(raw[i + 1:end])
            i = end + 1
        elif ch == '"':
            i, buf = i + 1, []
            while i < n and raw[i] != '"':
                if raw[i] == "\\" and i + 1 < n and raw[i + 1] in '"\\$`':
                    out.append(_expand("".join(buf), lookup))  # escaped character: never expanded
                    out.append(raw[i + 1])
                    buf = []
                    i += 2
                    continue
                buf.append(raw[i])
                i += 1
            out.append(_expand("".join(buf), lookup))
            i += 1
        elif ch.isspace():
            break  # end of the assigned word: what follows is a comment
        elif ch == "\\" and i + 1 < n:
            out.append(raw[i + 1])
            i += 2
        else:
            j = i
            while j < n and not raw[j].isspace() and raw[j] not in "'\"\\":
                j += 1
            out.append(_expand(raw[i:j], lookup))
            i = j
    return "".join(out)


def parse_env(text: str, environ=None) -> dict:
    """Parse a KEY=value shell file without executing it (same values as `source` for
    the syntax used by 00-vars.env: quotes, ${VAR} composition, inline comments)."""
    env = os.environ if environ is None else environ
    values: dict = {}

    def lookup(name):
        return values[name] if name in values else env.get(name)

    for line in text.splitlines():
        match = _ASSIGN.match(line)
        if match:
            values[match.group(1)] = _parse_value(match.group(2), lookup)
    return values


def site_vars_path(environ=None) -> str | None:
    """Same search order as omni_smtp and oms-maj-siem."""
    env = os.environ if environ is None else environ
    if env.get("OMNI_SITE_VARS"):
        return env["OMNI_SITE_VARS"]
    for home in (env.get("OMNI_SIEM_HOME"), DEFAULT_HOME):
        if home and os.path.isfile(os.path.join(home, "00-vars.env")):
            return os.path.join(home, "00-vars.env")
    return None


def load_site(path: str | None = None, environ=None) -> dict:
    """Site configuration; {} when the file is missing or unreadable (never raises)."""
    path = path or site_vars_path(environ)
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return parse_env(handle.read(), environ)
    except OSError:
        return {}


# ----------------------------------------------------------------------------- plain KEY=value files
_QUOTED_THEN_COMMENT = re.compile(r"""^(['"])(.*?)\1\s+#.*$""")


def plain_value(raw: str) -> str:
    """Value of a KEY=<raw> line as the robots read their settings files: nothing is expanded,
    the surrounding quotes are removed and a trailing comment is dropped (KEY='0'   # note
    gives 0, it used to give 0'   # note). A # inside the quotes, or glued to an unquoted
    value, belongs to the value. Without a trailing comment the result is the historical one."""
    raw = raw.strip()
    match = _QUOTED_THEN_COMMENT.match(raw)
    if match:
        return match.group(2)
    if raw[:1] not in ("'", '"'):
        raw = re.split(r"\s+#", raw, maxsplit=1)[0]
    return raw.strip().strip("'").strip('"')


def read_plain_env(path: str, key: str = "[A-Z_]+", into: dict | None = None) -> dict:
    """KEY=value lines of a settings file (00-vars.env, soar.env, a robot's own file), read
    through plain_value. `key` is the pattern of the names a robot has always accepted (a robot
    that never saw names with digits keeps not seeing them). A missing or unreadable file gives
    what was read so far, never an exception. `into` receives the values (later files win)."""
    values = {} if into is None else into
    pattern = re.compile(r"\s*(" + key + r")=(.*)")
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = pattern.match(line)
                if match:
                    values[match.group(1)] = plain_value(match.group(2))
    except OSError:
        pass
    return values


# ----------------------------------------------------------------------------- server.conf
def read_properties(path: str = GRAYLOG_SERVER_CONF) -> dict:
    """Java properties subset used by Graylog's server.conf (last value wins)."""
    props: dict = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return props
    for line in lines:
        line = line.strip()
        if not line or line[0] in "#!":
            continue
        match = re.match(r"^([^=:\s]+)\s*[=:]\s*(.*)$", line)
        if match:
            props[match.group(1)] = match.group(2).strip()
    return props


def _host_port(address: str, default_port: int = DEFAULT_GRAYLOG_PORT) -> tuple[str, int]:
    address = (address or "").strip()
    match = re.match(r"^\[([^\]]*)\](?::(\d+))?$", address) or re.match(r"^([^:]*)(?::(\d+))?$", address)
    if not match:  # bare IPv6 address without port
        return address, default_port
    return match.group(1), int(match.group(2) or default_port)


def graylog_listener(props: dict) -> tuple[str, int, bool]:
    """(host to connect to, port, TLS) of the local Graylog HTTP listener."""
    host, port = _host_port(props.get("http_bind_address", ""))
    if host in ("", "0.0.0.0", "::", "*"):
        host = "127.0.0.1"
    tls = props.get("http_enable_tls", "false").strip().lower() == "true"
    return host, port, tls


# ----------------------------------------------------------------------------- Graylog API
class GraylogApi(NamedTuple):
    url: str          # base URL of the REST API, always ending with /api
    ca: str | None    # CA bundle for HTTPS (None: system trust store or plain HTTP)
    source: str       # OMNI_GRAYLOG_URL | GRAYLOG_API_URL | server.conf | default


def normalize_api_url(url: str) -> str:
    """Graylog serves its REST API under /api: add the suffix when it is missing."""
    url = (url or "").strip().rstrip("/")
    if url and not urlsplit(url).path.endswith("/api"):
        url += "/api"
    return url


def graylog_ca(site: dict | None = None) -> str | None:
    site = load_site() if site is None else site
    configured = (site.get("GRAYLOG_API_CA") or "").strip()
    if configured:
        return configured
    return LEGACY_API_CA if os.path.isfile(LEGACY_API_CA) else None


def graylog_api(site: dict | None = None, environ=None, server_conf: str = GRAYLOG_SERVER_CONF) -> GraylogApi:
    """URL of the Graylog API used by tools and robots, in this order: OMNI_GRAYLOG_URL,
    GRAYLOG_API_URL (00-vars.env), the local listener of server.conf (HTTPS through the
    certificate name SIEM_FQDN, plain HTTP through the loopback), http://127.0.0.1:9000/api."""
    env = os.environ if environ is None else environ
    site = load_site(environ=env) if site is None else site
    for source, raw in (("OMNI_GRAYLOG_URL", env.get("OMNI_GRAYLOG_URL")),
                        ("GRAYLOG_API_URL", site.get("GRAYLOG_API_URL"))):
        url = normalize_api_url(raw or "")
        if url:
            return GraylogApi(url, graylog_ca(site) if url.startswith("https:") else None, source)
    props = read_properties(server_conf)
    if props:
        host, port, tls = graylog_listener(props)
        if tls:
            name = site.get("SIEM_FQDN") or urlsplit(props.get("http_publish_uri", "")).hostname or socket.getfqdn()
            return GraylogApi(f"https://{name}:{port}/api", graylog_ca(site), "server.conf")
        return GraylogApi(f"http://{_url_host(host)}:{port}/api", None, "server.conf")
    return GraylogApi(f"http://127.0.0.1:{DEFAULT_GRAYLOG_PORT}/api", None, "default")


def graylog_local_api(server_conf: str = GRAYLOG_SERVER_CONF, site: dict | None = None) -> GraylogApi:
    """Loopback URL of the local listener with the scheme of server.conf, for robots that
    must not depend on DNS. HTTPS certificates name the FQDN, not 127.0.0.1: callers that
    keep the historical loopback probe disable the host name check (see ssl_context)."""
    props = read_properties(server_conf)
    host, port, tls = graylog_listener(props)
    if tls:
        return GraylogApi(f"https://{_url_host(host)}:{port}/api", graylog_ca(site), "server.conf")
    return GraylogApi(f"http://{_url_host(host)}:{port}/api", None, "server.conf" if props else "default")


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def ssl_context(url: str, ca: str | None = None, verify: bool = True):
    """None for plain HTTP; verified context (CA bundle or system store) or, when verify is
    False, the unverified context the historical loopback probes used."""
    if not url.startswith("https:"):
        return None
    if not verify:
        return ssl._create_unverified_context()  # loopback probe only (historical behaviour)
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


# ----------------------------------------------------------------------------- identity
def siem_fqdn(site: dict | None = None) -> str:
    site = load_site() if site is None else site
    return site.get("SIEM_FQDN") or socket.getfqdn()


def siem_hostname(site: dict | None = None) -> str:
    """Short host name used in the GELF `host` field of the robots."""
    site = load_site() if site is None else site
    return site.get("SIEM_HOSTNAME") or socket.gethostname().split(".")[0]


def site_label(site: dict | None = None) -> str:
    """Site name shown in mails and reports: SITE_LABEL, else SITE_NAME, else empty."""
    site = load_site() if site is None else site
    return (site.get("SITE_LABEL") or site.get("SITE_NAME") or "").strip()


def siem_title(site: dict | None = None) -> str:
    """« SIEM <label> », or « SIEM » when the site has no label."""
    return ("SIEM " + site_label(site)).strip()


# ----------------------------------------------------------------------------- storage
class DataVolume(NamedTuple):
    path: str            # DATA_MOUNT (default /data)
    state: str           # mounted | not-mounted | directory | absent
    expected: bool       # declared in /etc/fstab: a dedicated volume must be mounted
    mapper: str | None   # dm-crypt mapping name when the fstab source is /dev/mapper/<name>


def fstab_entries(path: str = "/etc/fstab") -> dict:
    """{mount point: source} of the non-comment lines of fstab."""
    entries: dict = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return entries
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and not fields[0].startswith("#"):
            entries[fields[1].rstrip("/") or "/"] = fields[0]
    return entries


def data_mount(site: dict | None = None) -> str:
    site = load_site() if site is None else site
    return (site.get("DATA_MOUNT") or DEFAULT_DATA_MOUNT).rstrip("/") or "/"


def data_volume(site: dict | None = None, fstab: str = "/etc/fstab", root: str = "/") -> DataVolume:
    """State of the data volume. A site without a dedicated volume (DATA_MOUNT is a plain
    directory, not declared in fstab) is valid: robots must not report it as unmounted.
    root: prefix of the file system to inspect (test fixtures only)."""
    path = data_mount(site)
    source = fstab_entries(fstab).get(path)
    expected = source is not None
    mapper = source[len("/dev/mapper/"):] if source and source.startswith("/dev/mapper/") else None
    real = path if root == "/" else os.path.join(root, path.lstrip("/"))
    if os.path.ismount(real):
        state = "mounted"
    elif expected:
        state = "not-mounted"
    elif os.path.isdir(real):
        state = "directory"
    else:
        state = "absent"
    return DataVolume(path, state, expected, mapper)
