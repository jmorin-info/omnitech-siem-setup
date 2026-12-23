"""ensure_rule and ensure_pipeline (lib-graylog.sh) against a simulated Graylog API.

Every numbered installer creates its pipeline rules through these two helpers. The tests state what a re-run
does: an existing rule or pipeline whose source changed is replaced in place (same id), an unchanged one is
left alone, and a failed read or a refused update is reported as a failure instead of a success. A list read
that fails (Graylog restarting) is tried again a bounded number of times before giving up.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]

FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys, urllib.parse
state_file = os.environ["FAKE_GRAYLOG_STATE"]
state = json.load(open(state_file, encoding="utf-8"))
args = sys.argv[1:]
method, body, fail, url = "GET", None, "--fail" in args, None
i = 0
while i < len(args):
    a = args[i]
    if a == "-X": method = args[i + 1]; i += 1
    elif a == "-d": body = sys.stdin.read() if args[i + 1] == "@-" else args[i + 1]; i += 1
    elif a in ("-u", "-H", "--cacert", "--connect-timeout", "--max-time", "--write-out"): i += 1
    elif a.startswith("http"): url = a
    i += 1
path = urllib.parse.urlsplit(url).path.removeprefix("/api")
kind = next((k for k in ("rule", "pipeline") if path.startswith("/system/pipelines/" + k)), None)
state.setdefault("calls", []).append([method, path])
code, reply = 200, None
injected = state.get("fail", {}).get("%s %s" % (method, kind))
times = state.get("fail_times", {})
if times.get("%s %s" % (method, kind), 0) > 0:
    times["%s %s" % (method, kind)] -= 1
    injected = 503
if kind is None:
    code, reply = 404, {"message": "unknown"}
elif injected:
    code, reply = injected, {"message": "injected failure"}
elif method == "GET":
    reply = state[kind + "s"]
elif method == "POST":
    item = json.loads(body)
    if any(x["title"] == item["title"] for x in state[kind + "s"]):
        code, reply = 400, {"message": "title already exists"}
    else:
        item["id"] = "%024x" % (0xabc000 + len(state[kind + "s"]) + 1)
        state[kind + "s"].append(item); reply = item
elif method == "PUT":
    item = json.loads(body)
    found = [x for x in state[kind + "s"] if x["id"] == path.rsplit("/", 1)[1]]
    if found and item.get("id") == found[0]["id"]:
        found[0]["source"] = item["source"]; reply = found[0]
    else:
        code, reply = 404, {"message": "not found"}
if method != "GET" and code < 400:
    state.setdefault("writes", []).append([method, path])
json.dump(state, open(state_file, "w", encoding="utf-8"))
if code >= 400 and fail:
    sys.stderr.write("curl: (22) The requested URL returned error: %d\n" % code)
    sys.exit(22)
sys.stdout.write(json.dumps(reply))
'''

OLD = 'rule "demo"\nwhen true\nthen\n  set_field("v", 1);\nend'
NEW = 'rule "demo"\nwhen true\nthen\n  set_field("v", 2);\nend'
PIPE_OLD = 'pipeline "P"\nstage 0 match either\nrule "demo"\nend'
PIPE_NEW = 'pipeline "P"\nstage 0 match either\nrule "demo"\nrule "other"\nend'


@pytest.fixture
def graylog(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL, encoding="utf-8")
    (bin_dir / "curl").chmod(0o755)
    vars_file = tmp_path / "vars.env"
    vars_file.write_text("GRAYLOG_API_URL=http://127.0.0.1:9000/api\nGRAYLOG_ADMIN_PASS=dummy-test-only\n", encoding="utf-8")
    state_file = tmp_path / "state.json"

    def run(state, function, title, source, strict=False, repeat=1, extra_env=None):
        state_file.write_text(json.dumps({"rules": [], "pipelines": [], **state}), encoding="utf-8")
        # No pause between two attempts of a list read: the tests count the attempts, they do not wait.
        env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_GRAYLOG_STATE": str(state_file),
               "OMNI_API_LIST_WAIT": "0", **(extra_env or {})}
        # Installers run either with "set -uo pipefail" (most of them) or with "set -euo pipefail".
        script = ('set -%suo pipefail; source "$1"; source "$2"; OUT="$(%s "$3" <<<"$4")"; RC=$?; '
                  'echo "id=${OUT}"; echo "rc=${RC}"; echo "after"') % ("e" if strict else "", function)
        if function == "ensure_rule":
            script = script.replace('OUT="$(ensure_rule "$3" <<<"$4")"; RC=$?',
                                    'OUT=; ' + "; ".join(['ensure_rule "$3" <<<"$4"; RC=$?'] * repeat))
        result = subprocess.run(["bash", "-c", script, "_", str(vars_file), str(ROOT / "lib-graylog.sh"), title, source],
                                capture_output=True, text=True, timeout=60, env=env)
        assert "dummy-test-only" not in result.stdout + result.stderr
        return result, json.loads(state_file.read_text(encoding="utf-8"))
    return run


def rule(source, ident="r1"):
    return {"id": ident, "title": "demo", "description": "x", "source": source}


def pipeline(source, ident="p1"):
    return {"id": ident, "title": "P", "description": "x", "source": source}


def test_absent_rule_is_created(graylog):
    result, state = graylog({}, "ensure_rule", "demo", NEW)
    assert "rc=0" in result.stdout and "[+] regle 'demo'" in result.stdout
    assert state["writes"] == [["POST", "/system/pipelines/rule"]]
    assert state["rules"][0]["source"] == NEW


def test_existing_rule_with_another_source_is_replaced_in_place(graylog):
    result, state = graylog({"rules": [rule(OLD), {**rule(OLD, "r2"), "title": "other"}]}, "ensure_rule", "demo", NEW)
    assert "rc=0" in result.stdout and "regle 'demo' mise a jour" in result.stdout
    assert state["writes"] == [["PUT", "/system/pipelines/rule/r1"]]
    assert [(r["id"], r["source"]) for r in state["rules"]] == [("r1", NEW), ("r2", OLD)], "same id, neighbour untouched"


def test_second_run_writes_nothing(graylog):
    _, state = graylog({"rules": [rule(OLD)]}, "ensure_rule", "demo", NEW)
    result, again = graylog({"rules": state["rules"]}, "ensure_rule", "demo", NEW)
    assert "regle 'demo' inchangee" in result.stdout and "writes" not in again


def test_refused_rule_update_is_reported_and_keeps_the_old_source(graylog):
    result, state = graylog({"rules": [rule(OLD)], "fail": {"PUT rule": 400}}, "ensure_rule", "demo", NEW)
    assert "rc=1" in result.stdout, result.stdout + result.stderr
    assert "mise a jour REFUSEE" in result.stdout and "[+]" not in result.stdout
    assert state["rules"][0]["source"] == OLD and "writes" not in state


def test_unreadable_rule_list_is_not_taken_for_an_absent_rule(graylog):
    result, state = graylog({"rules": [rule(OLD)], "fail": {"GET rule": 500}}, "ensure_rule", "demo", NEW)
    assert "rc=1" in result.stdout, result.stdout + result.stderr
    assert "liste des regles illisible" in result.stdout
    assert {c[0] for c in state["calls"]} == {"GET"}, "no blind POST after a failed read"


def test_strict_installer_stops_on_a_refused_rule_update(graylog):
    result, _ = graylog({"rules": [rule(OLD)], "fail": {"PUT rule": 400}}, "ensure_rule", "demo", NEW, strict=True)
    assert result.returncode != 0 and "after" not in result.stdout
    assert "mise a jour REFUSEE" in result.stdout


def test_pipeline_is_created_then_replaced_in_place_then_left_alone(graylog):
    result, state = graylog({}, "ensure_pipeline", "P", PIPE_OLD)
    created = state["pipelines"][0]["id"]
    assert f"id={created}" in result.stdout and "rc=0" in result.stdout
    result, state = graylog({"pipelines": state["pipelines"]}, "ensure_pipeline", "P", PIPE_NEW)
    assert f"id={created}" in result.stdout and "pipeline 'P' mis a jour" in result.stderr
    assert state["writes"] == [["PUT", "/system/pipelines/pipeline/" + created]]
    assert state["pipelines"][0]["source"] == PIPE_NEW
    result, state = graylog({"pipelines": state["pipelines"]}, "ensure_pipeline", "P", PIPE_NEW)
    assert "pipeline 'P' inchange" in result.stderr and "writes" not in state


def test_refused_pipeline_update_is_reported_and_still_returns_the_id(graylog):
    result, state = graylog({"pipelines": [pipeline(PIPE_OLD)], "fail": {"PUT pipeline": 400}}, "ensure_pipeline", "P", PIPE_NEW)
    assert "rc=1" in result.stdout and "id=p1" in result.stdout, result.stdout + result.stderr
    assert "mise a jour REFUSEE" in result.stderr and "mis a jour" not in result.stderr
    assert state["pipelines"][0]["source"] == PIPE_OLD


def test_unreadable_pipeline_list_writes_nothing_and_returns_no_id(graylog):
    result, state = graylog({"pipelines": [pipeline(PIPE_OLD)], "fail": {"GET pipeline": 500}}, "ensure_pipeline", "P", PIPE_NEW)
    assert "rc=1" in result.stdout and "id=\n" in result.stdout, result.stdout + result.stderr
    assert {c[0] for c in state["calls"]} == {"GET"}


def gets(state):
    return [c for c in state["calls"] if c[0] == "GET"]


def test_rule_list_read_is_tried_again_while_graylog_restarts(graylog):
    result, state = graylog({"rules": [rule(OLD)], "fail_times": {"GET rule": 2}}, "ensure_rule", "demo", NEW)
    assert "rc=0" in result.stdout and "regle 'demo' mise a jour" in result.stdout, result.stdout + result.stderr
    assert len(gets(state)) == 3 and state["rules"][0]["source"] == NEW
    assert "tentative 1/5" in result.stderr and "tentative 2/5" in result.stderr


def test_list_read_attempts_are_bounded_and_the_message_says_a_second_run_converges(graylog):
    result, state = graylog({"rules": [rule(OLD)], "fail": {"GET rule": 503}}, "ensure_rule", "demo", NEW,
                            extra_env={"OMNI_API_LIST_TRIES": "3"})
    assert "rc=1" in result.stdout and len(gets(state)) == 3 and "writes" not in state
    assert "un second passage converge" in result.stdout


def test_once_the_api_is_known_down_the_next_rules_read_once(graylog):
    result, state = graylog({"rules": [rule(OLD)], "fail": {"GET rule": 503}}, "ensure_rule", "demo", NEW,
                            repeat=3, extra_env={"OMNI_API_LIST_TRIES": "4"})
    assert "rc=1" in result.stdout and len(gets(state)) == 4 + 1 + 1, state["calls"]


def test_strict_installer_stops_on_an_unreadable_list_with_the_convergence_message(graylog):
    result, state = graylog({"rules": [rule(OLD)], "fail": {"GET rule": 503}}, "ensure_rule", "demo", NEW, strict=True)
    assert result.returncode != 0 and "after" not in result.stdout
    assert "un second passage converge" in result.stdout and len(gets(state)) == 5


def test_pipeline_list_read_is_tried_again(graylog):
    result, state = graylog({"pipelines": [pipeline(PIPE_OLD)], "fail_times": {"GET pipeline": 1}}, "ensure_pipeline", "P", PIPE_NEW)
    assert "rc=0" in result.stdout and "id=p1" in result.stdout, result.stdout + result.stderr
    assert len(gets(state)) == 2 and state["pipelines"][0]["source"] == PIPE_NEW


def test_refused_rule_creation_is_reported_as_a_failure(graylog):
    result, state = graylog({"fail": {"POST rule": 400}}, "ensure_rule", "demo", NEW)
    assert "rc=1" in result.stdout, result.stdout + result.stderr
    assert "regle 'demo' REFUSEE" in result.stdout and "[+]" not in result.stdout
    assert state["rules"] == [] and "writes" not in state


def test_strict_installer_stops_on_a_refused_rule_creation_and_says_which_rule(graylog):
    result, _ = graylog({"fail": {"POST rule": 400}}, "ensure_rule", "demo", NEW, strict=True)
    assert result.returncode != 0 and "after" not in result.stdout
    assert "regle 'demo' REFUSEE" in result.stdout, "the stop names the refused rule"


def test_refused_pipeline_creation_is_reported_and_returns_no_id(graylog):
    result, state = graylog({"fail": {"POST pipeline": 400}}, "ensure_pipeline", "P", PIPE_NEW)
    assert "rc=1" in result.stdout and "id=\n" in result.stdout, result.stdout + result.stderr
    assert "pipeline 'P' REFUSE" in result.stderr and state["pipelines"] == []
