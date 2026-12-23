"""Critical incidents of the correlation engine reach a mail again.

Covers the simulator (tools/alertes-v2/simuler-incidents-xdr.py), the versioned definition
(objets-graylog/definitions/xdr-incident-critique.json) and the script that switches off the definition that
could no longer fire (87-retire-dead-incident-alert.sh), the latter against a faked Graylog API (no network)."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DEFINITION = ROOT / "objets-graylog/definitions/xdr-incident-critique.json"
RETIRE = ROOT / "87-retire-dead-incident-alert.sh"
OLD_TITLE = "OMNI - Incident critique (kill-chain corrélée)"
NEW_TITLE = "OMNI - Incident critique XDR (kill-chain corrélée)"


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SIM = load("simuler_incidents_xdr", "tools/alertes-v2/simuler-incidents-xdr.py")
VALID = load("omni_detection_validate_xdr", "tools/omni-detection-validate.py")


def incident(when, rule="CR_EXAMPLE", entity="host-a.example.test", severity="critical"):
    return {"timestamp": when, "rule_id": rule, "entities": entity, "severity": severity}


# ----------------------------------------------------------------------------------------- simulator
def test_timestamps_are_read_as_utc():
    assert SIM.parse_time("2026-12-01 00:00:00.000") == SIM.parse_time("2026-12-01T00:00:00Z")
    assert SIM.parse_time("2026-12-01 01:00:00") - SIM.parse_time("2026-12-01 00:00:00") == 3600
    with pytest.raises(ValueError):
        SIM.parse_time("yesterday")


def test_normalise_sorts_and_skips_unreadable_documents():
    docs = [{"_source": incident("2026-12-02 00:00:00.000")}, {"_source": {"rule_id": "x"}},
            {"_source": incident("2026-12-01 00:00:00.000", rule="CR_B")}]
    out = SIM.normalise(docs)
    assert [i["rule"] for i in out] == ["CR_B", "CR_EXAMPLE"]


def test_select_keeps_one_severity_and_drops_named_pairs():
    docs = SIM.normalise([incident("2026-12-01 10:00:00"), incident("2026-12-01 11:00:00", severity="high"),
                          incident("2026-12-01 12:00:00", rule="CR_SPRAY_THEN_SUCCESS", entity="127.0.0.1"),
                          incident("2026-12-01 13:00:00", rule="CR_SPRAY_THEN_SUCCESS", entity="192.0.2.1")])
    kept = SIM.select(docs, "critical", ["CR_SPRAY_THEN_SUCCESS=127.0.0.1"])
    assert [i["entity"] for i in kept] == ["host-a.example.test", "192.0.2.1"]
    assert len(SIM.select(docs, "critical", ["*=127.0.0.1"])) == 2
    assert len(SIM.select(docs, "high")) == 1


def burst(count, step_s=60, rule="CR_EXAMPLE", entity="host-a.example.test"):
    base = SIM.parse_time("2026-12-01 08:00:00")
    return [{"t": base + n * step_s, "rule": rule, "entity": entity, "severity": "critical"} for n in range(count)]


def test_a_burst_of_one_key_makes_one_mail_when_grouped():
    mails = SIM.simulate(burst(40), 15, 15, ("rule", "entity"), grace_min=0)
    # 40 incidents over 40 minutes touch 4 runs (08:00, 08:15, 08:30, 08:45): one event per run for the key
    assert len(mails) == 4
    quiet = SIM.simulate(burst(40), 15, 15, ("rule", "entity"), grace_min=360)
    assert len(quiet) == 1 and quiet[0]["incidents"] >= 1


def test_grace_period_is_kept_per_key():
    two = burst(1, entity="host-a.example.test") + burst(1, entity="host-b.example.test")
    two.sort(key=lambda i: i["t"])
    assert len(SIM.simulate(two, 15, 15, ("rule", "entity"), grace_min=360)) == 2
    assert len(SIM.simulate(two, 15, 15, ("rule",), grace_min=360)) == 1          # same rule, one key
    assert len(SIM.simulate(two, 15, 15, (), grace_min=360)) == 1                  # whole definition, one key


def test_a_key_notifies_again_after_its_grace_period():
    day = 24 * 3600
    spread = burst(1) + [{**burst(1)[0], "t": burst(1)[0]["t"] + day}]
    assert len(SIM.simulate(spread, 15, 15, ("rule", "entity"), grace_min=360)) == 2
    assert len(SIM.simulate(spread, 15, 15, ("rule", "entity"), grace_min=2880)) == 1


def test_overlapping_windows_do_not_double_the_mail():
    once = burst(1)
    assert len(SIM.simulate(once, 30, 15, ("rule", "entity"), grace_min=360)) == 1


def test_triage_deduplication_applies_after_grace():
    base = SIM.parse_time("2026-12-01 08:00:00")
    two = [{"t": base, "rule": "R", "entity": "e", "severity": "critical"},
           {"t": base + 1800, "rule": "R", "entity": "e", "severity": "critical"}]
    assert len(SIM.simulate(two, 15, 15, ("rule", "entity"), grace_min=0, triage_dedup_min=0)) == 2
    assert len(SIM.simulate(two, 15, 15, ("rule", "entity"), grace_min=0, triage_dedup_min=60)) == 1


def test_empty_input_and_summary():
    assert SIM.simulate([], 15, 15) == []
    s = SIM.summarise(SIM.simulate(burst(1), 15, 15), 30)
    assert s["mails"] == 1 and s["worst_day"] == 1 and s["per_rule"] == {"CR_EXAMPLE": 1}


def test_command_line_reads_a_saved_answer_without_network(tmp_path, capsys):
    saved = tmp_path / "answer.json"
    saved.write_text(json.dumps({"hits": {"hits": [{"_source": incident("2026-12-01 08:00:00.000")},
                                                    {"_source": incident("2026-12-01 09:00:00.000", severity="high")}]}}))
    assert SIM.main(["--input", str(saved), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["incidents"] == 1
    assert {r["group_by"] for r in out["scenarios"]} == {"none", "entity", "rule", "rule+entity"}
    assert SIM.main(["--input", str(tmp_path / "missing.json")]) == 3


# ---------------------------------------------------------------------------------------- definition
def test_definition_follows_the_versioned_object_conventions():
    d = json.loads(DEFINITION.read_text(encoding="utf-8"))
    assert d["title"] == NEW_TITLE and d["priority"] == 3 and d["alert"] is True
    assert d["config"]["streams"] == [] and d["flux_par_titre"] == ["OMNI - Interne SIEM"]
    assert d["notifications_par_titre"] == ["OMNI - Teams SOC", "OMNI - Triage (mail critique)"]
    assert "id" not in d and "notifications" not in d and not any(k.startswith("_") for k in d)
    cfg = d["config"]
    assert cfg["group_by"] == ["rule_id", "entities"] == d["key_spec"] == list(d["field_spec"])
    assert cfg["execute_every_ms"] >= cfg["search_within_ms"], "no overlapping windows"
    assert d["notification_settings"]["grace_period_ms"] >= 3600000


def test_title_is_classified_critical_by_the_mail_triage():
    """The triage mails a CRITICAL title at once; a title it did not recognise would be a 'grey zone' digest."""
    source = (ROOT / "triage/omni-alert-triage").read_text(encoding="utf-8")
    start = source.index("CRITICAL_DEFAULT = [")
    patterns = source[start:source.index("]", start)]
    assert 'r"kill-chain|incident critique"' in patterns
    assert "incident critique" in NEW_TITLE.lower() and "kill-chain" in NEW_TITLE.lower()


def test_query_is_valid_and_selects_the_engine_field():
    q = json.loads(DEFINITION.read_text(encoding="utf-8"))["config"]["query"]
    tree = VALID.analyser(q)
    fields = VALID.champs_requete(tree)
    assert {"event_source", "severity", "rule_id", "entities"} <= set(fields)
    assert "incident_severity" not in q and "event_source:incident " not in q + " "


def test_definition_evaluation_groups_by_rule_and_entity():
    d = json.loads(DEFINITION.read_text(encoding="utf-8"))
    defn = {"query": d["config"]["query"], "streams": ["OMNI - Interne SIEM"], "group_by": d["config"]["group_by"],
            "series": d["config"]["series"], "conditions": d["config"]["conditions"],
            "search_within_ms": d["config"]["search_within_ms"]}
    now = 1_800_000_000.0

    def doc(**kw):
        base = {"event_source": "xdr_incident", "severity": "critical", "rule_id": "CR_EXAMPLE",
                "entities": "host-a.example.test", "_flux": "OMNI - Interne SIEM", "_ts": now - 60, "_now": now}
        base.update(kw)
        return base

    result = VALID.evaluer_definition(defn, [doc(), doc(_ts=now - 120), doc(entities="host-b.example.test")], now)
    assert sorted(e["cle"] for e in result["evenements"]) == [["CR_EXAMPLE", "host-a.example.test"],
                                                               ["CR_EXAMPLE", "host-b.example.test"]]
    loop = doc(rule_id="CR_SPRAY_THEN_SUCCESS", entities="127.0.0.1")
    assert VALID.evaluer_definition(defn, [loop], now)["evenements"] == []
    assert VALID.evaluer_definition(defn, [doc(severity="high")], now)["evenements"] == []


# ------------------------------------------------------------------------------- 87 against a fake API
needs_tools = pytest.mark.skipif(os.name == "nt" or not (shutil.which("bash") and shutil.which("jq")),
                                 reason="bash and jq required")
FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys, urllib.parse
state_file = os.environ["FAKE_GRAYLOG_STATE"]
state = json.load(open(state_file, encoding="utf-8"))
args = sys.argv[1:]
method, body, url, fail = "GET", None, None, "--fail" in args
i = 0
while i < len(args):
    a = args[i]
    if a == "-X": method = args[i + 1]; i += 1
    elif a == "-d": body = sys.stdin.read() if args[i + 1] == "@-" else args[i + 1]; i += 1
    elif a in ("-u", "-H", "--cacert", "--connect-timeout", "--max-time", "--write-out"): i += 1
    elif a.startswith("http"): url = a
    i += 1
if body is not None and method == "GET": method = "POST"
u = urllib.parse.urlsplit(url); path = u.path.removeprefix("/api"); query = dict(urllib.parse.parse_qsl(u.query))
state.setdefault("calls", []).append([method, path])
code, answer = 200, None
defs = state["definitions"]
if method == "GET" and path == "/system":
    answer = {"version": "7.2.2"}
elif method == "GET" and path == "/events/definitions":
    per, page = int(query.get("per_page", 50)), int(query.get("page", 1))
    answer = {"event_definitions": defs[(page - 1) * per: page * per], "total": len(defs)}
elif path.startswith("/events/definitions/"):
    ident, _, action = path.removeprefix("/events/definitions/").partition("/")
    found = next((d for d in defs if d["id"] == ident), None)
    if method == "GET" and not action and found:
        answer = found
    elif method == "PUT" and action in ("schedule", "unschedule") and found:
        if state.get("refuse"):
            code, answer = 500, {"message": "refused"}
        else:
            found["state"] = "ENABLED" if action == "schedule" else "DISABLED"
            answer = {}
    else:
        code, answer = 404, {"message": "unknown"}
else:
    code, answer = 404, {"message": "unknown"}
json.dump(state, open(state_file, "w", encoding="utf-8"), ensure_ascii=False)
if code >= 400 and fail:
    sys.exit(22)
sys.stdout.write(json.dumps(answer))
'''


@pytest.fixture
def api(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL, encoding="utf-8")
    (bin_dir / "curl").chmod(0o755)
    vars_file = tmp_path / "vars.env"
    vars_file.write_text("GRAYLOG_API_URL=http://127.0.0.1:9000/api\nGRAYLOG_ADMIN_PASS=dummy-test-only\n", encoding="utf-8")
    state_file = tmp_path / "state.json"
    backups = tmp_path / "backups"

    class Api:
        def load(self, definitions, **extra):
            filler = [{"id": "f%023d" % n, "title": f"OMNI - filler {n}", "state": "ENABLED"} for n in range(120)]
            state_file.write_text(json.dumps({"definitions": filler + definitions, **extra}), encoding="utf-8")

        @property
        def state(self):
            return json.loads(state_file.read_text(encoding="utf-8"))

        def writes(self):
            return [c for c in self.state.get("calls", []) if c[0] != "GET"]

        def run(self, *opts):
            env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                   "FAKE_GRAYLOG_STATE": str(state_file), "OMNI_BACKUP_DIR": str(backups)}
            return subprocess.run(["bash", str(RETIRE), "--vars", str(vars_file), *opts], env=env,
                                  capture_output=True, text=True, timeout=120)

        backups_dir = backups

    return Api()


OLD = {"id": "a" * 24, "title": OLD_TITLE, "state": "ENABLED", "priority": 3}
NEW = {"id": "b" * 24, "title": NEW_TITLE, "state": "ENABLED", "priority": 3}


@needs_tools
def test_retire_script_syntax_and_help_changes_nothing(api):
    subprocess.run(["bash", "-n", str(RETIRE)], check=True)
    out = subprocess.run(["bash", str(RETIRE), "--help"], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0 and "WHY IT WAS STILL ENABLED" in out.stdout
    bad = subprocess.run(["bash", str(RETIRE), "--bogus"], capture_output=True, text=True, timeout=30)
    assert bad.returncode == 2


@needs_tools
def test_plan_is_read_only(api):
    api.load([dict(OLD), dict(NEW)])
    r = api.run()
    assert r.returncode == 0, r.stdout + r.stderr
    assert "would save the old definition" in r.stdout
    assert api.writes() == []
    assert not api.backups_dir.exists()
    assert "dummy-test-only" not in r.stdout + r.stderr


@needs_tools
def test_apply_saves_a_copy_then_disables_the_old_definition_only(api):
    api.load([dict(OLD), dict(NEW)])
    r = api.run("--apply")
    assert r.returncode == 0, r.stdout + r.stderr
    assert api.writes() == [["PUT", f"/events/definitions/{OLD['id']}/unschedule"]]
    states = {d["title"]: d["state"] for d in api.state["definitions"] if d["title"].startswith("OMNI - Incident")}
    assert states == {OLD_TITLE: "DISABLED", NEW_TITLE: "ENABLED"}
    copies = list(api.backups_dir.glob("*/" + OLD["id"] + ".json"))
    assert len(copies) == 1 and json.loads(copies[0].read_text())["title"] == OLD_TITLE
    assert oct(copies[0].parent.stat().st_mode & 0o777) == "0o700"
    assert f"/events/definitions/{OLD['id']}/schedule" in r.stdout, "rollback command is printed"


@needs_tools
def test_apply_twice_is_idempotent(api):
    api.load([dict(OLD), dict(NEW)])
    assert api.run("--apply").returncode == 0
    before = api.writes()
    again = api.run("--apply")
    assert again.returncode == 0 and "already DISABLED" in again.stdout
    assert api.writes() == before


@needs_tools
@pytest.mark.parametrize("replacement", [None, {**NEW, "state": "DISABLED"}])
def test_old_definition_is_kept_while_the_replacement_is_not_running(api, replacement):
    api.load([dict(OLD)] + ([replacement] if replacement else []))
    r = api.run("--apply")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "the old definition is kept" in r.stdout
    assert api.writes() == []


@needs_tools
def test_absent_old_definition_is_not_an_error(api):
    api.load([dict(NEW)])
    r = api.run("--apply")
    assert r.returncode == 0 and "nothing to do" in r.stdout
    assert api.writes() == []


@needs_tools
def test_a_refused_unschedule_is_reported(api):
    api.load([dict(OLD), dict(NEW)], refuse=True)
    r = api.run("--apply")
    assert r.returncode == 1 and "REFUSED" in r.stdout
    assert {d["title"]: d["state"] for d in api.state["definitions"]}[OLD_TITLE] == "ENABLED"


def test_installer_registry_and_orphan_check_know_the_replacement():
    assert "xdr-incident-critique.json" in (ROOT / "26-graylog-objets-manuels.sh").read_text(encoding="utf-8")
    drift = (ROOT / "tools/omni-drift-events").read_text(encoding="utf-8")
    assert "DISABLED" in drift, "a disabled orphan is the expected end state, not a warning"

