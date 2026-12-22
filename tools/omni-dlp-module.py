#!/usr/bin/env python3
"""Graylog objects of the `dlp` module: validate, plan, apply, verify, rollback, uninstall.

The module contract (integrations/dlp/manifest.json, markers, timers) is handled by `tools/omni-integrations.py modules`.
This tool owns what that engine deliberately leaves to the component: the Graylog objects, created and removed by
recorded identifier. Same shape as `omni-bitdefender install`.

Objects, one of each per identifier:
  * a GELF HTTP input bound to 127.0.0.1, dedicated port, bulk receiving DISABLED (a reused connection toward an input
    that receives in bulk lost every message while answering 202, on 17/12/2026);
  * the index set with prefix `dlp` and the retention of the site file;
  * the stream "OMNI integration - DLP": rule event_source == dlp AND this input, removed from the default stream;
  * one event definition per evaluated rule, titled "DLP - ...", in burn-in: alert=false, no notification.

`plan`, `verify` and `validate` only read. `apply`, `rollback` and `uninstall` are simulations unless `--apply` is
given. Standard library only. Nothing here is ever run by the engine, a timer or a test against a real Graylog.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "deploye" / "lib" / "omni-siem"))

MODULE = "dlp"
STREAM_TITLE = "OMNI integration - DLP"
INDEX_PREFIX = "dlp"
INDEX_TITLE = "OMNI - DLP"
DEFAULT_STREAM = "000000000000000000000001"
EVENTS_STREAM = "000000000000000000000002"          # Graylog "All events"
INPUT_TYPE = "org.graylog2.inputs.gelf.http.GELFHttpInput"
STATE_FILE = Path(os.environ.get("OMNI_DLP_STATE_DIR", "/var/lib/omni-dlp")) / "installation.json"
# The only Graylog endpoints this tool may touch (tests pin this list).
ALLOWED_PATHS = ("/system/indices/index_sets", "/system/inputs", "/streams", "/events/definitions")
WRITE_METHODS = ("POST", "PUT", "DELETE")


def load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def catalogue_titles():
    """(rule id, title) of the rules the engine evaluates, from the catalogue and the engine table."""
    from omni_dlp.correlate import EVALUATED
    rules = {r["id"]: r for r in load(ROOT / "docs/dlp/rules-catalogue.json").get("rules", [])}
    return [(rid, rules[rid]["title"], int(rules[rid].get("severity", {}).get("default") == "ELEVE") + 1)
            for rid in sorted(EVALUATED) if rid in rules]


def parameters(site_dir):
    """Effective parameters: manifest defaults, then the retention of dlp.json."""
    manifest = load(ROOT / "integrations/dlp/manifest.json")
    params = {k: v.get("default") for k, v in manifest.get("site_config", {}).get("schema", {}).items()}
    cfg = load(Path(site_dir) / "dlp.json")
    days = (cfg.get("retention") or {}).get("derived_events_days")
    raw = (cfg.get("retention") or {}).get("raw_events_days")
    if days or raw:
        params["index_retention_days"] = max(int(days or 0), int(raw or 0))
    return params


# ------------------------------------------------------------------------------------------------ Graylog client
class Client:
    def __init__(self):
        env = {}
        for candidate in (os.environ.get("OMNI_VARS"), "/opt/omni-siem/repository/00-vars.env"):
            if candidate and Path(candidate).is_file():
                for line in Path(candidate).read_text(encoding="utf-8", errors="replace").splitlines():
                    match = re.match(r"^([A-Z_0-9]+)=(.*)$", line.strip())
                    if match:
                        env[match.group(1)] = match.group(2).strip().strip("'\"")
                break
        self.base = (os.environ.get("OMNI_GRAYLOG_URL") or env.get("GRAYLOG_API_URL") or "http://127.0.0.1:9000/api").rstrip("/")
        if not self.base.endswith("/api"):
            self.base += "/api"
        host = (urllib.parse.urlsplit(self.base).hostname or "")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit("the Graylog API must be local")
        self.auth = base64.b64encode(f"{env.get('GRAYLOG_ADMIN_USER') or 'admin'}:{env.get('GRAYLOG_ADMIN_PASS', '')}".encode()).decode()
        self.ctx = ssl._create_unverified_context()      # local API, site certificate

    def api(self, method, path, body=None):
        request = urllib.request.Request(self.base + path, method=method,
                                         data=json.dumps(body).encode() if body is not None else None,
                                         headers={"Authorization": "Basic " + self.auth, "Accept": "application/json",
                                                  "Content-Type": "application/json", "X-Requested-By": "omni-dlp-module"})
        with urllib.request.urlopen(request, context=self.ctx, timeout=60) as response:
            text = response.read()
            return json.loads(text) if text else {}


def call(client, method, path, body=None):
    """Single choke point: refuses any endpoint outside ALLOWED_PATHS and any verb outside the contract."""
    if method not in ("GET",) + WRITE_METHODS or not path.startswith(ALLOWED_PATHS):
        raise ValueError(f"refused: {method} {path}")
    return client.api(method, path, body)


# ------------------------------------------------------------------------------------------------ bodies
def index_set_body(params):
    return {"title": INDEX_TITLE, "description": "Module dlp: isolated DLP events (observation only)",
            "index_prefix": INDEX_PREFIX, "shards": 1, "replicas": 0,
            "rotation_strategy_class": "org.graylog2.indexer.rotation.strategies.TimeBasedRotationStrategy",
            "rotation_strategy": {"type": "org.graylog2.indexer.rotation.strategies.TimeBasedRotationStrategyConfig",
                                  "rotation_period": "P1D", "rotate_empty_index_set": False},
            "retention_strategy_class": "org.graylog2.indexer.retention.strategies.DeletionRetentionStrategy",
            "retention_strategy": {"type": "org.graylog2.indexer.retention.strategies.DeletionRetentionStrategyConfig",
                                   "max_number_of_indices": int(params["index_retention_days"])},
            "index_analyzer": "standard", "index_optimization_max_num_segments": 1, "index_optimization_disabled": False,
            "field_type_refresh_interval": 5000, "writable": True,
            "creation_date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")}


def input_body(params):
    port = int(params["gelf_port"])
    return {"title": f"OMNI integration - DLP (GELF local {port})", "type": INPUT_TYPE, "global": True,
            "configuration": {"bind_address": "127.0.0.1", "port": port, "recv_buffer_size": 1048576,
                              "enable_bulk_receiving": False, "enable_cors": False, "max_chunk_size": 65536,
                              "idle_writer_timeout": 60, "override_source": None, "decompress_size_limit": 8388608}}


def stream_body(index_set_id, input_id):
    return {"entity": {"title": STREAM_TITLE, "description": "Module dlp: DLP events only (observation only)",
                       "index_set_id": index_set_id, "matching_type": "AND", "remove_matches_from_default_stream": True,
                       "rules": [{"field": "event_source", "type": 1, "value": "dlp", "inverted": False,
                                  "description": "DLP events"},
                                 {"field": "gl2_source_input", "type": 1, "value": input_id, "inverted": False,
                                  "description": "dedicated DLP input"}]}}


def definition_body(rule_id, title, priority, stream_id):
    """Burn-in definition: alert=false, no notification, no backlog. It lists events, it triggers nothing."""
    return {"title": title,
            "description": f"{rule_id} - burn-in: provisioned by omni-dlp-module, no alert and no notification",
            "priority": int(priority), "alert": False,
            "config": {"type": "aggregation-v1", "query": f"event_source:dlp AND dlp_rule_id:{rule_id}", "query_parameters": [],
                       "streams": [stream_id], "group_by": [], "series": [], "conditions": {"expression": None},
                       "search_within_ms": 600000, "execute_every_ms": 300000, "use_cron_scheduling": False,
                       "event_limit": 100},
            "field_spec": {}, "key_spec": [], "notification_settings": {"grace_period_ms": 0, "backlog_size": 0},
            "notifications": [], "storage": [{"type": "persist-to-streams-v1", "streams": [EVENTS_STREAM]}]}


def post_entity(client, path, body):
    """Graylog 7 may want the body inside an `entity` envelope: try plain first, then the envelope."""
    try:
        return call(client, "POST", path, body)
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 415, 422) or "entity" in body:
            raise
        return call(client, "POST", path, {"entity": body})


# ------------------------------------------------------------------------------------------------ inspection (GET only)
def inspect(client, params):
    sets = call(client, "GET", "/system/indices/index_sets?skip=0&limit=0").get("index_sets", [])
    inputs = call(client, "GET", "/system/inputs").get("inputs", [])
    streams = call(client, "GET", "/streams").get("streams", [])
    defs = call(client, "GET", "/events/definitions?per_page=500").get("event_definitions", [])
    port = int(params["gelf_port"])
    gelf = next((i for i in inputs if str(i.get("type", "")).endswith("GELFHttpInput")
                 and int((i.get("attributes") or {}).get("port", 0)) == port), None)
    return {"index": next((i for i in sets if i.get("index_prefix") == INDEX_PREFIX), None), "input": gelf,
            "stream": next((s for s in streams if s.get("title") == STREAM_TITLE), None),
            "streams": streams, "defs": {d.get("title"): d for d in defs}, "port_conflict": bool(gelf and not str(gelf.get("title", "")).startswith("OMNI integration - DLP"))}


# Fields a DLP message can carry besides the contract fields of event.schema.json: GELF envelope and Graylog metadata.
# A stream rule on any other field cannot match a DLP message (the field is absent).
ENVELOPE_FIELDS = {"message", "full_message", "source", "timestamp", "level", "event_source", "gl2_source_input",
                   "gl2_remote_ip", "gl2_source_node", "gl2_receive_timestamp", "gl2_message_id",
                   "gl2_accounted_message_size", "streams"}
KNOWN_VALUES = {"event_source": "dlp", "gl2_remote_ip": "127.0.0.1"}
CORE_FIELDS = {"user", "host_name", "src_ip", "file_path", "file_name", "file_hash", "process_name", "url_domain"}


def _message_fields():
    fields = set(ENVELOPE_FIELDS) | CORE_FIELDS
    schema = Path(__file__).resolve().parent.parent / "docs" / "dlp" / "schema" / "event.schema.json"
    try:
        fields |= set(json.loads(schema.read_text(encoding="utf-8")).get("properties", {}))
    except (OSError, ValueError):
        pass
    return fields


def _compare(kind, actual, value):
    """Graylog stream rule types: 1 exact, 2 regex, 3 greater, 4 smaller, 5 presence, 6 contains."""
    if kind == 1:
        return actual == value
    if kind == 2:
        try:
            return re.search(value, actual) is not None
        except re.error:
            return None
    if kind in (3, 4):
        try:
            return float(actual) > float(value) if kind == 3 else float(actual) < float(value)
        except ValueError:
            return False
    if kind == 5:
        return True
    if kind == 6:
        return value in actual
    return None


def rule_outcome(rule, input_id, fields):
    """True, False, or None (cannot tell: treated as a possible match) for one rule against a DLP message."""
    field, kind, value = rule.get("field") or "", int(rule.get("type", 0)), str(rule.get("value", ""))
    if kind == 7:                                   # always match
        result = True
    elif kind == 8:                                 # match input
        result = bool(input_id) and value == input_id
    elif field == "gl2_source_input":
        if input_id:
            result = _compare(kind, input_id, value)
        else:                                       # input not created yet: its new id equals no existing value
            result = False if kind in (1, 6) else (True if kind == 5 else None)
    elif field in KNOWN_VALUES:
        result = _compare(kind, KNOWN_VALUES[field], value)
    elif field in fields or field.startswith("dlp_"):
        result = True if kind == 5 else None        # value unknown in advance
    else:
        result = False                              # the field never exists on a DLP message
    if rule.get("inverted") and result is not None:
        result = not result
    return result


def capturing_streams(streams, input_id):
    """Other enabled streams that could take a DLP message. Each stream is evaluated as a whole, with its matching
    type (AND by default, OR), against a DLP message (event_source=dlp, arriving on the module input). A rule whose
    outcome cannot be told counts as a match, so the check errs on the side of blocking (17/12/2026: the per-rule
    check flagged AND streams bound to another input)."""
    fields, found = _message_fields(), []
    for stream in streams:
        if stream.get("title") == STREAM_TITLE or stream.get("disabled") or stream.get("is_default"):
            continue
        rules = stream.get("rules") or []
        if not rules:                               # Graylog routes nothing to a stream without rules
            continue
        outcomes = [rule_outcome(rule, input_id, fields) is not False for rule in rules]
        hit = any(outcomes) if str(stream.get("matching_type", "AND")).upper() == "OR" else all(outcomes)
        if hit:
            found.append(stream.get("title", "?"))
    return found


# ------------------------------------------------------------------------------------------------ commands
def validate():
    """Offline: manifest contract, catalogue titles, unit conditions. Returns the list of problems."""
    from omni_integrations import modules as mod
    result = mod.validate_all()
    problems = [p for p in result["problems"] if p.startswith("dlp ")]
    titles = catalogue_titles()
    if not titles:
        problems.append("dlp : no evaluated rule found in the catalogue")
    for rid, title, _ in titles:
        if not title.startswith("DLP - ") or title.startswith("DLP - OMNI"):
            problems.append(f"{rid}: title must start with 'DLP - ' and never with the platform prefix")
    return problems


def plan(client, params):
    state = inspect(client, params)
    steps = [("index_set", "exists" if state["index"] else f"create (prefix {INDEX_PREFIX}, {params['index_retention_days']} daily indices)"),
             ("input", "exists" if state["input"] else f"create (GELF HTTP 127.0.0.1:{params['gelf_port']}, bulk receiving disabled)"),
             ("stream", "exists" if state["stream"] else "create (event_source == dlp AND dlp input, removed from the default stream)")]
    for rid, title, _ in catalogue_titles():
        steps.append((f"definition {rid}", "exists" if title in state["defs"] else "create (burn-in, alert=false, no notification)"))
    blockers = []
    if state["port_conflict"]:
        blockers.append("another input already listens on the DLP port")
    other = capturing_streams(state["streams"], (state["input"] or {}).get("id"))
    if other:
        blockers.append(f"{len(other)} other stream(s) would capture DLP messages")
    return {"steps": steps, "blockers": blockers, "other_streams_capturing": len(other)}, state


def apply(client, params, *, apply_changes=False, state_file=STATE_FILE, out=print):
    """Create what is missing, record each identifier immediately. Simulation unless apply_changes."""
    report, state = plan(client, params)
    if report["blockers"]:
        out(json.dumps({"applied": False, "blockers": report["blockers"]}, indent=1))
        return 2
    recorded = load(state_file) if apply_changes else {}
    tx = {"date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "created": {}}

    def save():
        if apply_changes:
            if tx not in recorded.setdefault("transactions", []):
                recorded["transactions"].append(tx)
            Path(state_file).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(recorded, handle, indent=1)

    if apply_changes:
        index = state["index"] or post_entity(client, "/system/indices/index_sets", index_set_body(params))
        if not state["index"]:
            tx["created"]["index_set"] = index["id"]
            save()
        gelf = state["input"] or post_entity(client, "/system/inputs", input_body(params))
        if not state["input"]:
            tx["created"]["input"] = gelf["id"]
            save()
        stream = state["stream"]
        if not stream:
            made = post_entity(client, "/streams", stream_body(index["id"], gelf["id"]))
            stream = {"id": made.get("stream_id") or made.get("id")}
            tx["created"]["stream"] = stream["id"]
            save()
            call(client, "POST", f"/streams/{stream['id']}/resume")
        for rid, title, priority in catalogue_titles():
            if title in state["defs"]:
                continue
            made = post_entity(client, "/events/definitions?schedule=true", definition_body(rid, title, priority, stream["id"]))
            tx["created"].setdefault("definitions", []).append(made.get("id"))
            save()
    out(json.dumps({"plan": report["steps"], "simulation": not apply_changes, "created": tx["created"]}, indent=1))
    return 0


def verify(client, params, out=print):
    state = inspect(client, params)
    checks = {"input": bool(state["input"]) and (state["input"].get("attributes") or {}).get("enable_bulk_receiving") in (False, None),
              "index_set": bool(state["index"]) and (state["index"].get("retention_strategy") or {}).get("max_number_of_indices") == int(params["index_retention_days"]),
              "stream": bool(state["stream"]) and bool(state["stream"].get("remove_matches_from_default_stream")),
              "stream_rules": bool(state["stream"]) and {r.get("field") for r in state["stream"].get("rules", [])} >= {"event_source", "gl2_source_input"},
              "no_other_stream_captures": not capturing_streams(state["streams"], (state["input"] or {}).get("id"))}
    for rid, title, _ in catalogue_titles():
        d = state["defs"].get(title)
        checks[f"definition {rid} burn-in"] = bool(d) and d.get("alert") is False and not d.get("notifications")
    failed = sorted(k for k, v in checks.items() if not v)
    out(json.dumps({"checks": checks, "failed": failed}, indent=1))
    return 1 if failed else 0


def remove(client, recorded, which, *, apply_changes, out=print):
    """Delete, by recorded identifier only, the objects of the given transactions. Indices are always kept."""
    steps = []
    for tx in which:
        created = tx.get("created", {})
        for ident in created.get("definitions", []) or []:
            steps.append(("DELETE", f"/events/definitions/{ident}"))
        if created.get("stream"):
            steps.append(("DELETE", f"/streams/{created['stream']}"))
        if created.get("input"):
            steps.append(("DELETE", f"/system/inputs/{created['input']}"))
        if created.get("index_set"):
            steps.append(("DELETE", f"/system/indices/index_sets/{created['index_set']}?delete_indices=false"))
    if apply_changes:
        for method, path in steps:
            call(client, method, path)
    out(json.dumps({"steps": [f"{m} {p.split('?')[0]}" for m, p in steps], "simulation": not apply_changes,
                    "indices_kept": True}, indent=1))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="omni-dlp-module", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["validate", "plan", "apply", "verify", "rollback", "uninstall"])
    parser.add_argument("--apply", action="store_true", help="write (apply, rollback, uninstall); simulation otherwise")
    parser.add_argument("--site-dir", default=os.environ.get("OMNI_DLP_SITE_DIR", "/etc/omni-siem/dlp"))
    args = parser.parse_args(argv)
    if args.command == "validate":
        problems = validate()
        print(json.dumps({"problems": problems}, indent=1))
        return 1 if problems else 0
    params = parameters(args.site_dir)
    client = Client()
    if args.command == "plan":
        report, _ = plan(client, params)
        print(json.dumps(report, indent=1))
        return 2 if report["blockers"] else 0
    if args.command == "apply":
        return apply(client, params, apply_changes=args.apply)
    if args.command == "verify":
        return verify(client, params)
    recorded = load(STATE_FILE)
    transactions = recorded.get("transactions", [])
    which = transactions[-1:] if args.command == "rollback" else transactions
    return remove(client, recorded, which, apply_changes=args.apply)


if __name__ == "__main__":
    sys.exit(main())
