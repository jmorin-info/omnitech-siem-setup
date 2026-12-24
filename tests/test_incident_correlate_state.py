"""omni-incident-correlate (quality pass, 24 December 2026), offline.
- an incident whose GELF message could not be sent is not marked as emitted: it leaves at the next pass
- the dedup state is written atomically and a state file of the wrong shape does not stop the robot
- a dry run (UEBA_DRY) does not write the state
"""
from __future__ import annotations
import io
import json
import runpy
import urllib.error
import urllib.request
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
ROBOT = ROOT / "deploye" / "sbin" / "omni-incident-correlate"
class Response(io.BytesIO):
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
def _stage(key, when, sev):
    return {"key": key, "sev": {"value": sev}, "first": {"value_as_string": when},
            "tech": {"buckets": [{"key": "T1000"}]}, "tag": {"buckets": []}}
HOST_ANSWER = {"aggregations": {"e": {"buckets": [{"key": "host-a", "tac": {"buckets": [
    _stage("Credential Access", "2026-12-24T01:00:00Z", 60), _stage("Lateral Movement", "2026-12-24T02:00:00Z", 70)]}}]}}}
EMPTY_ANSWER = {"aggregations": {"e": {"buckets": []}}}
def _run(tmp_path, monkeypatch, gelf_ok=True, state=None, dry=False):
    state_file = tmp_path / "state" / "incident-seen.json"
    if state is not None:
        state_file.parent.mkdir(); state_file.write_text(state, encoding="utf-8")
    text = ROBOT.read_text(encoding="utf-8").replace("/var/lib/omni-siem/incident-seen.json", str(state_file)) \
        .replace("/opt/omni-siem/repository/00-vars.env", str(tmp_path / "none.env"))
    script = tmp_path / "x-omni-incident-correlate"
    script.write_text(text, encoding="utf-8")
    sent = []
    def urlopen(request, timeout=0):
        if request.full_url.endswith("/_search"):
            body = json.loads(request.data)
            answer = HOST_ANSWER if body["aggs"]["e"]["terms"]["field"] == "host" else EMPTY_ANSWER
            return Response(json.dumps(answer).encode())
        if not gelf_ok:
            raise urllib.error.URLError("gelf input down")
        sent.append(json.loads(request.data))
        return Response(b"")
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    if dry:
        monkeypatch.setenv("UEBA_DRY", "1")
    else:
        monkeypatch.delenv("UEBA_DRY", raising=False)
    ns = runpy.run_path(str(script), run_name="omni_incident_quality")
    return ns, sent, state_file
def test_incident_that_could_not_be_sent_is_sent_again_at_the_next_pass(tmp_path, monkeypatch, capsys):
    ns, sent, state_file = _run(tmp_path, monkeypatch, gelf_ok=False)
    assert ns["main"]() == 1
    assert sent == []
    assert json.loads(state_file.read_text(encoding="utf-8")) == {}, "not marked as emitted"
    assert "non_envoyes=1" in capsys.readouterr().out
    ns, sent, state_file = _run(tmp_path, monkeypatch, gelf_ok=True)     # the input is back
    assert ns["main"]() == 0
    assert [m["_incident_entity"] for m in sent] == ["host-a"]
    assert "host:host-a" in json.loads(state_file.read_text(encoding="utf-8"))
def test_incident_already_emitted_is_not_repeated(tmp_path, monkeypatch):
    ns, sent, _ = _run(tmp_path, monkeypatch)
    assert ns["main"]() == 0 and len(sent) == 1
    ns, sent, _ = _run(tmp_path, monkeypatch)
    assert ns["main"]() == 0 and sent == []
@pytest.mark.parametrize("state", ["[]", "7", "not json", '{"host:host-a": 5, "host:b": {"ts": 1, "sig": "x"}}', ""])
def test_state_of_the_wrong_shape_does_not_stop_the_robot(tmp_path, monkeypatch, state):
    ns, sent, state_file = _run(tmp_path, monkeypatch, state=state)
    assert ns["main"]() == 0
    assert len(sent) == 1
    assert isinstance(json.loads(state_file.read_text(encoding="utf-8")), dict)
    assert not state_file.with_name(state_file.name + ".tmp").exists()
def test_dry_run_writes_no_state(tmp_path, monkeypatch):
    ns, sent, state_file = _run(tmp_path, monkeypatch, dry=True)
    assert ns["main"]() == 0
    assert sent == [] and not state_file.exists()
def test_dry_run_keeps_its_own_state_started_from_the_real_one(tmp_path, monkeypatch, capsys):
    """Review 24/12/2026: production runs this robot in dry mode. Without any state, once the re-emission delay had passed,
    every pass would list every incident again. The dry run now keeps a separate state, copied once from the real one."""
    real = json.dumps({"other": {"sig": "x", "ts": 4102444800, "score": 50}})
    ns, sent, state_file = _run(tmp_path, monkeypatch, state=real, dry=True)
    assert ns["main"]() == 0 and sent == []
    dry_file = state_file.with_name("incident-seen.dry.json")
    assert state_file.read_text(encoding="utf-8") == real                 # the real state is never touched by a dry run
    dry = json.loads(dry_file.read_text(encoding="utf-8"))
    assert "other" in dry and len(dry) == 2                              # copied from the real state, plus the incident seen now
    capsys.readouterr()
    ns, sent, _ = _run(tmp_path, monkeypatch, dry=True)
    ns["main"]()
    assert "emis=0" in capsys.readouterr().out                           # the second dry pass deduplicates
