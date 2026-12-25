"""Sandbox for the numbered installers: a closed PATH, a fake curl backed by a small stateful fake Graylog.

The installer under test is a COPY placed in a temporary directory. Its PATH holds only links to harmless tools and
fakes for everything that changes a system (curl, install, chown, chmod, systemctl, sleep, mongosh): the real commands
cannot be reached. Absolute system paths written by the installers are rewritten to the sandbox in the copy, so that
even a mistake in a test cannot touch the host.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REAL_TOOLS = ("bash", "jq", "cat", "grep", "sed", "head", "tail", "base64", "mktemp", "rm", "mv", "cmp", "diff", "dirname",
              "basename", "tr", "awk", "stat", "wc", "seq", "sort", "date", "python3")
FAKE_TOOLS = ("install", "chown", "chmod", "systemctl", "sleep", "mongosh")
LIBRARIES = ("lib-graylog.sh", "lib-platform.sh", "lib-modules.sh", "lib-plan.sh")
SYSTEM_PATHS = ("/etc/graylog/lookup", "/usr/local/sbin", "/etc/graylog/server/server.conf")

FAKE_CURL = r'''#!@PYTHON@
import json, os, re, sys
args, method, data, fmt, url, fail, out = sys.argv[1:], None, None, "", "", False, None
i = 0
while i < len(args):
    a = args[i]
    if a in ("-X", "--request"): method = args[i + 1]; i += 2; continue
    if a in ("-d", "--data"): data = args[i + 1]; i += 2; continue
    if a in ("-w", "--write-out"): fmt = args[i + 1]; i += 2; continue
    if a == "-o": out = args[i + 1]; i += 2; continue
    if a in ("-u", "-H", "--connect-timeout", "--max-time", "--cacert", "-m"): i += 2; continue
    if a == "--fail": fail = True
    elif a.startswith("http") or re.match(r"^127\.0\.0\.1:\d+", a): url = a
    i += 1
if data == "@-":
    data = sys.stdin.read()
method = method or ("POST" if data is not None else "GET")
path = re.sub(r"^(https?://)?[^/]+(/api)?", "", url, count=1)
with open(os.environ["FAKE_LOG"], "a", encoding="utf-8") as log:
    log.write(method + " " + path + "\n")
state_file = os.environ["FAKE_STATE"]
with open(state_file, encoding="utf-8") as handle:
    state = json.load(handle)
forced = state.get("force", {}).get(method + " " + path.split("?")[0])
body = json.loads(data) if data and data.lstrip().startswith(("{", "[")) else None
if isinstance(body, dict) and "entity" in body and set(body) <= {"entity", "share_request"}:
    body = body["entity"]
route, code, reply = path.split("?")[0], 200, {}

def new_id(kind):
    state["seq"] += 1
    return "%s-%d" % (kind, state["seq"])

def by_id(collection, ident):
    return next((item for item in state[collection] if item["id"] == ident), None)

LISTS = {"/system/inputs": ("inputs", "inputs"), "/system/indices/index_sets": ("index_sets", "index_sets"),
         "/streams": ("streams", "streams"), "/system/lookup/adapters": ("adapters", "data_adapters"),
         "/system/lookup/caches": ("caches", "caches"), "/system/lookup/tables": ("tables", "lookup_tables")}
BARE = {"/system/pipelines/rule": "rules", "/system/pipelines/pipeline": "pipelines"}
if forced is not None:
    code, reply = forced, {"message": "forced by the test"}
elif method == "GET":
    match_rules = re.fullmatch(r"/streams/([^/]+)/rules", route)
    match_stream = re.fullmatch(r"/streams/([^/]+)", route)
    match_conn = re.fullmatch(r"/system/pipelines/connections/([^/]+)", route)
    if route == "/system":
        reply = {"version": "7.0.0"}
    elif route in ("/", "/system/lbstatus"):
        reply = {}
    elif route in LISTS:
        reply = {LISTS[route][1]: state[LISTS[route][0]]}
    elif route in BARE:
        reply = state[BARE[route]]
    elif match_rules:
        reply = {"stream_rules": state["stream_rules"].get(match_rules[1], [])}
    elif match_stream:
        reply = by_id("streams", match_stream[1])
        code = 200 if reply else 404
    elif match_conn:
        code = 200 if match_conn[1] in state["connections"] else 404
        reply = {"pipeline_ids": state["connections"].get(match_conn[1], [])}
    elif route == "/events/notifications":
        reply = {"notifications": [{"id": "notif-mail", "title": "OMNI - Mail equipe IT"}]}
    elif route == "/events/definitions":
        page = int((re.search(r"[?&]page=(\d+)", path) or [0, "1"])[1])
        reply = {"event_definitions": state["event_definitions"][(page - 1) * 100:page * 100],
                 "total": len(state["event_definitions"])}
    elif route == "/views":
        page = int((re.search(r"[?&]page=(\d+)", path) or [0, "1"])[1])
        size = int((re.search(r"[?&]per_page=(\d+)", path) or [0, "50"])[1])
        reply = {"views": state["views"][(page - 1) * size:page * size], "total": len(state["views"])}
    elif re.fullmatch(r"/views/([^/]+)", route):
        reply = by_id("views", route.rsplit("/", 1)[1])
        code = 200 if reply else 404
    else:
        code = 404
else:
    state["writes"] = state.get("writes", 0) + 1
    match_rule = re.fullmatch(r"/system/pipelines/(rule|pipeline)/([^/]+)", route)
    match_stream = re.fullmatch(r"/streams/([^/]+)", route)
    match_rules = re.fullmatch(r"/streams/([^/]+)/rules", route)
    creation = method == "POST" and (route in LISTS or route in BARE or route == "/events/definitions")
    if creation and not isinstance(body, dict):
        code, reply = 400, {"message": "entity cannot be empty"}
    elif method == "POST" and route in LISTS and route != "/streams":
        item = dict(body or {}, id=new_id(LISTS[route][0]))
        state[LISTS[route][0]].append(item)
        reply = {"id": item["id"]}
    elif method == "POST" and route == "/streams":
        item = dict(body or {}, id=new_id("streams"))
        state["streams"].append(item)
        reply = {"stream_id": item["id"]}
    elif method == "POST" and route in BARE:
        item = {"id": new_id(BARE[route]), "title": body["title"], "source": body["source"]}
        state[BARE[route]].append(item)
        reply = {"id": item["id"]}
    elif method == "PUT" and match_rule:
        by_id("rules" if match_rule[1] == "rule" else "pipelines", match_rule[2])["source"] = body["source"]
    elif method == "PUT" and match_stream:
        by_id("streams", match_stream[1]).update(body or {})
    elif method == "POST" and match_rules:
        state["stream_rules"].setdefault(match_rules[1], []).append(body)
    elif method == "POST" and route == "/system/pipelines/connections/to_stream":
        state["connections"][body["stream_id"]] = body["pipeline_ids"]
    elif method == "POST" and route == "/events/definitions":
        item = {"id": new_id("event"), "title": body["title"]}
        state["event_definitions"].append(item)
        reply = {"id": item["id"]}
    elif method == "POST" and route == "/views/search":
        reply = {"id": new_id("search")}
    elif method == "POST" and route == "/views":
        item = {"id": new_id("view"), "title": body["title"], "type": body["type"], "search_id": body["search_id"],
                "tabs": len(body["state"]), "favorite": False}
        state["views"].append(item)
        reply = {"id": item["id"]}
    elif method == "PUT" and re.fullmatch(r"/views/([^/]+)", route):
        view = by_id("views", route.rsplit("/", 1)[1])
        if view is None or body.get("id") != view["id"] or "favorite" in body:
            code = 400 if view else 404
        else:
            view.update(body)
            reply = view
    elif method == "DELETE" and re.fullmatch(r"/views/([^/]+)", route):
        state["views"] = [view for view in state["views"] if view["id"] != route.rsplit("/", 1)[1]]
    with open(state_file, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
failed = fail and code >= 400
if not failed and out != "/dev/null":
    sys.stdout.write(json.dumps(reply))
if fmt:
    sys.stdout.write(fmt.replace("\\n", "\n").replace("%{http_code}", str(code)))
sys.exit(22 if failed else 0)
'''


# Python embedded in an installer talks to Graylog with urllib: it is routed to the same fake curl, so that the shell
# part and the Python part of one installer see one fake Graylog and one log of calls.
SITECUSTOMIZE = r'''import io, ssl, subprocess, urllib.error, urllib.request

class _Reply:
    def __init__(self, body): self._body = body
    def read(self): return self._body
    def __enter__(self): return self
    def __exit__(self, *exc): return False

def _urlopen(request, *args, **kwargs):
    command = ["@CURL@", "-X", request.get_method(), "-w", "\\n%{http_code}", request.full_url]
    if request.data is not None:
        command += ["-d", "@-"]
    done = subprocess.run(command, input=request.data or b"", capture_output=True)
    body, _, code = done.stdout.rpartition(b"\n")
    if int(code) >= 400:
        raise urllib.error.HTTPError(request.full_url, int(code), "fake Graylog", None, io.BytesIO(body))
    return _Reply(body)

urllib.request.urlopen = _urlopen
ssl.create_default_context = lambda *args, **kwargs: None
'''


def fresh_state(**extra):
    state = {"seq": 0, "writes": 0, "inputs": [], "stream_rules": {}, "rules": [], "pipelines": [], "connections": {},
             "adapters": [], "caches": [], "tables": [], "event_definitions": [], "views": [],
             "index_sets": [{"id": "ix-default", "index_prefix": "graylog", "title": "Default", "default": True,
                             "retention_strategy": {"max_number_of_indices": 20}},
                            {"id": "ix-fortigate", "index_prefix": "omni-fortigate", "title": "OMNI - FortiGate",
                             "default": False, "retention_strategy": {"max_number_of_indices": 90}}],
             "streams": [{"id": "st-winsec", "title": "OMNI - Windows Security", "index_set_id": "ix-default"},
                         {"id": "st-winother", "title": "OMNI - Windows autres", "index_set_id": "ix-default"}]}
    state.update(extra)
    return state


class Sandbox:
    """One installer copied next to its libraries, with a closed PATH and a fake Graylog."""

    def __init__(self, tmp_path: Path, script: str, state=None, extra_files=()):
        self.dir, self.bin = tmp_path / "work", tmp_path / "bin"
        self.dir.mkdir(parents=True)
        self.bin.mkdir()
        self.script = script
        self.log, self.commands, self.state_file = tmp_path / "curl.log", tmp_path / "commands.log", tmp_path / "graylog.json"
        self.system = {path: str(self.dir / "system" / path.strip("/").replace("/", "_")) for path in SYSTEM_PATHS}
        for name in (script, *LIBRARIES, *extra_files):
            if name in LIBRARIES and not (ROOT / name).is_file():
                continue
            text = (ROOT / name).read_text(encoding="utf-8")
            for real, fake in self.system.items():
                text = text.replace(real, fake)
            (self.dir / name).write_text(text, encoding="utf-8")
        (self.dir / "system").mkdir()
        self.lookup = Path(self.system["/etc/graylog/lookup"])
        self.sbin = Path(self.system["/usr/local/sbin"])
        self.lookup.mkdir()
        self.sbin.mkdir()
        (self.dir / "lookups").mkdir()
        (self.dir / "lookups/mitre-attack.csv").write_text("alert_tag,technique,name,tactic,severity,score\n"
                                                           "demo_tag,T0000,Demo,Demo,moyen,5\n", encoding="utf-8")
        (self.dir / "lookups/eset-severity.csv").write_text("severity,score\nwarning,5\n", encoding="utf-8")
        (self.dir / "00-vars.env").write_text(
            "GRAYLOG_ADMIN_PASS=dummy-test-only-password\nSIEM_FQDN=siem.example.com\n"
            "GRAYLOG_API_URL=http://127.0.0.1:9000/api\nESET_PORT=1515\nIP_NPS=192.0.2.47\n"
            'LINUX_BEATS_HOSTS="web01-host db01-host"\n'
            f"LOOKUP_DIR={self.lookup}\nOMNI_MODULES_DIR={self.dir}/no-modules-directory\n", encoding="utf-8")
        for tool in REAL_TOOLS:
            real = shutil.which(tool)
            if real:
                (self.bin / tool).symlink_to(real)
        bash = shutil.which("bash")
        for tool in FAKE_TOOLS:
            fake = self.bin / tool
            fake.write_text(f'#!{bash}\necho "{tool} $*" >> "$FAKE_COMMANDS"\nexit "${{FAKE_RC_{tool}:-0}}"\n', encoding="utf-8")
            fake.chmod(0o755)
        curl = self.bin / "curl"
        curl.write_text(FAKE_CURL.replace("@PYTHON@", sys.executable), encoding="utf-8")
        curl.chmod(0o755)
        self.pylib = tmp_path / "pylib"
        self.pylib.mkdir()
        (self.pylib / "sitecustomize.py").write_text(SITECUSTOMIZE.replace("@CURL@", str(curl)), encoding="utf-8")
        self.state_file.write_text(json.dumps(state if state is not None else fresh_state()), encoding="utf-8")

    def run(self, *args, env=None, timeout=120):
        environment = {"PATH": str(self.bin), "HOME": str(self.dir), "LANG": "C.UTF-8", "FAKE_LOG": str(self.log),
                       "FAKE_COMMANDS": str(self.commands), "FAKE_STATE": str(self.state_file), "OMNI_TEST_MODE": "1",
                       "OMNI_PLAN_SBIN": str(self.sbin), "PYTHONPATH": str(self.pylib),
                       "OMNI_SITE_CONFIG": str(self.dir / "no-site-configuration.json"), **(env or {})}
        return subprocess.run([shutil.which("bash"), str(self.dir / self.script), *args], cwd=str(self.dir), env=environment,
                              capture_output=True, text=True, timeout=timeout)

    def calls(self):
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def writes(self):
        return [line for line in self.calls() if not line.startswith("GET ")]

    def commands_run(self):
        return self.commands.read_text(encoding="utf-8").splitlines() if self.commands.exists() else []

    def forget_calls(self):
        for path in (self.log, self.commands):
            path.unlink(missing_ok=True)

    def state(self):
        return json.loads(self.state_file.read_text(encoding="utf-8"))

    def files(self):
        """Content hash of every file of the sandbox working directory."""
        return {str(path.relative_to(self.dir)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(self.dir.rglob("*")) if path.is_file()}


def usable():
    return os.name != "nt" and all(shutil.which(tool) for tool in ("bash", "jq", "awk", "diff", "cmp"))
