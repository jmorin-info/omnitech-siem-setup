"""Collection robots (quality pass, 24 December 2026), offline.
- omni-m365-fetch: the cursor of a finished family survives a failure in a later family; a damaged state file only
  resets what is damaged; a Graph throttling answer that never stops ends the run.
- omni-source-watchdog: a partial search is not read as "source missing".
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
SBIN = ROOT / "deploye" / "sbin"
class Response(io.BytesIO):
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
# ------------------------------------------------------------------ omni-m365-fetch
def _m365(tmp_path, monkeypatch, graph, state=None):
    """Run the collector against a fake Graph and a fake GELF input; returns (module namespace, sent, state dir)."""
    env = tmp_path / "omni-m365"
    env.write_text("M365_CLIENT_ID=c\nM365_CLIENT_SECRET=s\nM365_TENANT_ID=t\nGELF_URL=http://gelf.invalid/gelf\nBACKFILL_HOURS=24\n", encoding="utf-8")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    if state is not None:
        (state_dir / "state.json").write_text(state, encoding="utf-8")
    text = (SBIN / "omni-m365-fetch").read_text(encoding="utf-8")
    text = text.replace("/etc/default/omni-m365", str(env)).replace("/var/lib/omni-m365", str(state_dir))
    script = tmp_path / "x-omni-m365-fetch"
    script.write_text(text, encoding="utf-8")
    sent = []
    calls = []
    def urlopen(request, timeout=0):
        url = request.full_url
        if "oauth2" in url:
            return Response(json.dumps({"access_token": "x"}).encode())
        if url.startswith("http://gelf.invalid"):
            body = json.loads(request.data)
            if "BOOM" in body.get("short_message", ""):
                raise urllib.error.HTTPError(url, 400, "bad", {}, None)
            sent.append(body)
            return Response(b"")
        calls.append(url)
        answer = graph(url, len(calls))
        if isinstance(answer, BaseException):
            raise answer
        return Response(json.dumps(answer).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    return runpy.run_path(str(script), run_name="omni_m365_quality"), sent, state_dir, calls
def _signin(n, when):
    return {"id": f"s{n}", "createdDateTime": when, "userPrincipalName": f"user{n}@example.test", "status": {"errorCode": 0}}
def test_cursor_of_a_finished_family_survives_a_failure_in_the_next_one(tmp_path, monkeypatch):
    def graph(url, n):
        if "signIns" in url:
            return {"value": [_signin(1, "2026-12-01T10:00:00Z"), _signin(2, "2026-12-01T10:05:00Z")]}
        return urllib.error.HTTPError(url, 400, "bad request", {}, None)
    ns, sent, state_dir, _ = _m365(tmp_path, monkeypatch, graph, state=json.dumps(
        {"signins": "2026-12-01T09:00:00Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z"}))
    with pytest.raises(urllib.error.HTTPError):
        ns["main"]()
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert len(sent) == 2
    assert saved["signins"] == "2026-12-01T10:05:00Z"            # not sent again at the next pass
    assert saved["audits"] == "2026-12-01T09:00:00Z" and saved["risks"] == "2026-12-01T09:00:00Z"
def test_cursor_stops_at_the_last_message_really_sent(tmp_path, monkeypatch):
    def graph(url, n):
        if "signIns" in url:
            bad = _signin(2, "2026-12-01T10:05:00Z"); bad["userPrincipalName"] = "BOOM@example.test"
            return {"value": [_signin(1, "2026-12-01T10:00:00Z"), bad, _signin(3, "2026-12-01T10:10:00Z")]}
        return {"value": []}
    ns, sent, state_dir, _ = _m365(tmp_path, monkeypatch, graph, state=json.dumps(
        {"signins": "2026-12-01T09:00:00Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z"}))
    with pytest.raises(urllib.error.HTTPError):
        ns["main"]()
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert [m["_upn"] for m in sent] == ["user1@example.test"]
    assert saved["signins"] == "2026-12-01T10:00:00Z"            # the failed message is sent again, not skipped
def test_full_run_keeps_the_three_cursors_and_the_message_format(tmp_path, monkeypatch):
    def graph(url, n):
        if "signIns" in url:
            return {"value": [_signin(1, "2026-12-01T10:00:00Z")]}
        if "directoryAudits" in url:
            return {"value": [{"id": "a1", "activityDateTime": "2026-12-01T11:00:00Z", "activityDisplayName": "Add member",
                               "initiatedBy": {"user": {"userPrincipalName": "Admin@example.test"}}, "targetResources": [{"displayName": "grp"}]}]}
        return {"value": [{"id": "r1", "detectedDateTime": "2026-12-01T12:00:00Z", "riskEventType": "leakedCredentials",
                           "userPrincipalName": "user1@example.test", "ipAddress": "192.0.2.7:443"}]}
    ns, sent, state_dir, calls = _m365(tmp_path, monkeypatch, graph, state=json.dumps(
        {"signins": "2026-12-01T09:00:00Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z"}))
    ns["main"]()
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert {k: saved[k] for k in ("signins", "audits", "risks")} == {
        "signins": "2026-12-01T10:00:00Z", "audits": "2026-12-01T11:00:00Z", "risks": "2026-12-01T12:00:00Z"}
    assert saved["signins_ids"] == ["s1"] and saved["audits_ids"] == ["a1"] and saved["risks_ids"] == ["r1"]
    assert [m["_m365_type"] for m in sent] == ["signin", "audit", "risk"]
    assert sent[1]["_user"] == "admin" and sent[1]["_target"] == "grp"
    assert sent[2]["_src_ip"] == "192.0.2.7"
    assert "createdDateTime%20ge%202026-12-01T09:00:00Z" in calls[0]
def test_burst_of_the_same_second_cut_by_an_error_is_neither_lost_nor_sent_twice(tmp_path, monkeypatch):
    # five failed sign-ins in the same second (password spraying); the GELF input refuses the third one.
    # With a `gt` cursor the last three were lost for good; now the next pass sends exactly those three.
    burst = [_signin(n, "2026-12-01T10:00:07Z") for n in range(1, 6)]
    for item in burst:
        item["status"] = {"errorCode": 50126}
    burst[2]["userPrincipalName"] = "BOOM@example.test"
    def graph(url, n):
        assert " ge " in url.replace("%20", " ")
        return {"value": [dict(i) for i in burst]} if "signIns" in url else {"value": []}
    first = {"signins": "2026-12-01T09:00:00Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z"}
    ns, sent1, state_dir, _ = _m365(tmp_path, monkeypatch, graph, state=json.dumps(first))
    with pytest.raises(urllib.error.HTTPError):
        ns["main"]()
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert [m["_m365_id"] for m in sent1] == ["s1", "s2"]
    assert saved["signins"] == "2026-12-01T10:00:07Z" and saved["signins_ids"] == ["s1", "s2"]
    burst[2]["userPrincipalName"] = "user3@example.test"           # the input accepts it at the next pass
    second = tmp_path / "second"; second.mkdir()
    ns, sent2, state_dir, _ = _m365(second, monkeypatch, graph, state=json.dumps(saved))
    ns["main"]()
    assert [m["_m365_id"] for m in sent2] == ["s3", "s4", "s5"]
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["signins_ids"] == ["s1", "s2", "s3", "s4", "s5"]
    third = tmp_path / "third"; third.mkdir()
    ns, sent3, _, _ = _m365(third, monkeypatch, graph, state=json.dumps(saved))
    ns["main"]()
    assert sent3 == []                                              # nothing is sent a third time
def test_cursor_moving_forward_forgets_the_ids_of_the_previous_second(tmp_path, monkeypatch):
    def graph(url, n):
        return {"value": [_signin(1, "2026-12-01T10:00:00Z"), _signin(2, "2026-12-01T10:00:01Z")]} if "signIns" in url else {"value": []}
    ns, sent, state_dir, _ = _m365(tmp_path, monkeypatch, graph, state=json.dumps(
        {"signins": "2026-12-01T09:00:00Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z", "signins_ids": ["old", 7]}))
    ns["main"]()
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert len(sent) == 2 and saved["signins"] == "2026-12-01T10:00:01Z" and saved["signins_ids"] == ["s2"]
@pytest.mark.parametrize("state", ["not json", "[]", "7", '{"signins": 5, "audits": "2026-12-01T09:00:00Z"}', ""])
def test_damaged_state_resets_only_what_is_damaged(tmp_path, monkeypatch, state):
    ns, _, _, _ = _m365(tmp_path, monkeypatch, lambda url, n: {"value": []}, state=state)
    st = ns["load_state"]()
    assert set(st) >= {"signins", "audits", "risks"} and all(isinstance(v, str) and v for v in st.values())
    if "2026-12-01" in state:
        assert st["audits"] == "2026-12-01T09:00:00Z"            # the readable cursor is kept
        assert st["signins"] != 5
    ns["main"]()                                                   # and the run goes through
def test_throttling_that_never_stops_ends_the_run(tmp_path, monkeypatch):
    def graph(url, n):
        return urllib.error.HTTPError(url, 429, "slow down", {"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"}, None)
    ns, sent, _, calls = _m365(tmp_path, monkeypatch, graph)
    with pytest.raises(urllib.error.HTTPError):
        ns["main"]()
    assert len(calls) == 6                                         # first try + 5 waits, then the error is reported
    assert not sent
def test_retry_after_is_capped_and_never_crashes(tmp_path, monkeypatch):
    ns, _, _, _ = _m365(tmp_path, monkeypatch, lambda url, n: {"value": []})
    wait = ns["attente_429"]
    class E:
        def __init__(self, value): self.headers = {"Retry-After": value} if value is not None else {}
    assert wait(E("3")) == 3 and wait(E("100000")) == 120 and wait(E("0")) == 1
    assert wait(E("Wed, 21 Oct 2026 07:28:00 GMT")) == 10 and wait(E(None)) == 10
# ------------------------------------------------------------------ omni-source-watchdog
def _watchdog(tmp_path, monkeypatch, search, gelf_fails=False):
    env = tmp_path / "omni-watchdog"
    env.write_text("WATCHDOG_SOURCES=alpha:60,beta:60\nGELF_URL=http://gelf.invalid/gelf\nOPENSEARCH=http://os.invalid\n", encoding="utf-8")
    text = (SBIN / "omni-source-watchdog").read_text(encoding="utf-8").replace("/etc/default/omni-watchdog", str(env))
    script = tmp_path / "x-omni-source-watchdog"
    script.write_text(text, encoding="utf-8")
    alerts = []
    def urlopen(request, timeout=0):
        if request.full_url.startswith("http://gelf.invalid"):
            if gelf_fails and not alerts:
                alerts.append("failed")
                raise urllib.error.URLError("gelf down")
            alerts.append(json.loads(request.data))
            return Response(b"")
        return Response(json.dumps(search(request)).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    return runpy.run_path(str(script), run_name="omni_watchdog_quality"), alerts
def _hits(now_ms, **extra):
    buckets = [{"key": "alpha", "last": {"value": now_ms}}, {"key": "beta", "last": {"value": now_ms}}]
    return dict({"timed_out": False, "_shards": {"total": 5, "failed": 0}, "aggregations": {"src": {"buckets": buckets}}}, **extra)
def test_partial_search_is_not_read_as_a_silent_source(tmp_path, monkeypatch, capsys):
    # one shard failed and the answer lacks "beta": before, this raised a false "silent source" alert
    def search(request):
        answer = _hits(0)
        answer["_shards"] = {"total": 5, "failed": 1}
        answer["aggregations"]["src"]["buckets"] = [{"key": "alpha", "last": {"value": 10**15}}]
        return answer
    ns, alerts = _watchdog(tmp_path, monkeypatch, search)
    assert ns["main"]() == 1
    assert alerts == []
    assert "fragment(s)" in capsys.readouterr().err
def test_timed_out_search_is_not_read_as_a_silent_source(tmp_path, monkeypatch):
    ns, alerts = _watchdog(tmp_path, monkeypatch, lambda request: dict(_hits(0), timed_out=True))
    assert ns["main"]() == 1 and alerts == []
def test_second_try_after_a_partial_answer_can_succeed(tmp_path, monkeypatch):
    import time
    answers = iter([dict(_hits(0), timed_out=True), _hits(time.time() * 1000)])
    ns, alerts = _watchdog(tmp_path, monkeypatch, lambda request: next(answers))
    assert ns["main"]() == 0 and alerts == []
def test_missing_source_is_still_reported(tmp_path, monkeypatch, capsys):
    import time
    def search(request):
        answer = _hits(time.time() * 1000)
        answer["aggregations"]["src"]["buckets"] = answer["aggregations"]["src"]["buckets"][:1]
        return answer
    ns, alerts = _watchdog(tmp_path, monkeypatch, search)
    assert ns["main"]() == 0
    assert [a["_silent_source"] for a in alerts] == ["beta"]
    assert "2 source(s) surveillee(s), 1 silencieuse(s)" in capsys.readouterr().out
def test_one_unsent_alert_does_not_hide_the_next_ones(tmp_path, monkeypatch, capsys):
    ns, alerts = _watchdog(tmp_path, monkeypatch, lambda request: {"_shards": {"total": 1, "failed": 0}, "aggregations": {"src": {"buckets": []}}}, gelf_fails=True)
    assert ns["main"]() == 1
    assert [a["_silent_source"] for a in alerts if isinstance(a, dict)] == ["beta"]
    assert "alerte non envoyee pour alpha" in capsys.readouterr().err
def test_watchdog_request_carries_a_search_timeout(tmp_path, monkeypatch):
    # without "timeout" in the body OpenSearch never answers timed_out=true, so the partial-search check could not fire
    import time
    bodies = []
    def search(request):
        bodies.append(json.loads(request.data))
        return _hits(time.time() * 1000)
    ns, _ = _watchdog(tmp_path, monkeypatch, search)
    assert ns["main"]() == 0
    assert bodies and all(b.get("timeout") == "90s" for b in bodies)
def _self_health(monkeypatch, watchdog_state):
    """Run omni-self-health main() with a fake systemd: every robot is healthy except the source watchdog."""
    import types
    ns = runpy.run_path(str(SBIN / "omni-self-health"), run_name="omni_self_health_quality")
    healthy = {"LoadState": "loaded", "Result": "success", "ActiveState": "inactive",
               "ExecMainExitTimestampMonotonic": str(int((10**6 - 10) * 1e6)), "InactiveEnterTimestampMonotonic": "0"}
    asked = []
    def show(unit):
        asked.append(unit)
        return dict(healthy, **watchdog_state) if unit == "omni-source-watchdog" else dict(healthy)
    events = []
    ns = ns["main"].__globals__                    # the live module globals (run_path returns a copy)
    ns["show"] = show
    ns["uptime"] = lambda: 10**6
    ns["gelf"] = events.append
    ns["omni_site"] = types.SimpleNamespace(data_volume=lambda: types.SimpleNamespace(expected=False, mapper=None, state="mounted", path="/data"))
    monkeypatch.setattr("subprocess.run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError()))
    ns["main"]()
    return [e for e in events if e.get("health_type") == "job_fail"], asked
def test_a_failing_source_watchdog_is_reported_by_self_health(monkeypatch):
    # the watchdog now exits 1 on a partial search, silently: self-health is the only thing that can say so
    failed, asked = _self_health(monkeypatch, {"Result": "exit-code"})
    assert "omni-source-watchdog" in asked
    assert [e["health_job"] for e in failed] == ["omni-source-watchdog"]
    assert "exit-code" in failed[0]["health_reason"]
def test_self_health_ignores_a_watchdog_that_is_not_installed(monkeypatch):
    # the watchdog is an extension: an absent unit must not become a permanent false failure
    failed, _ = _self_health(monkeypatch, {"LoadState": "not-found"})
    assert failed == []
# ------------------------------------------------------------------ omni-m365-activity
class Listing(io.BytesIO):
    headers = {}
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False
def test_activity_cursor_does_not_advance_when_the_blob_list_could_not_be_read(tmp_path, monkeypatch):
    env = tmp_path / "omni-m365"
    env.write_text("M365_TENANT_ID=t\nM365_CLIENT_ID=c\nM365_CLIENT_SECRET=s\nM365_INTERNAL_DOMAINS=example.test\n", encoding="utf-8")
    monkeypatch.setenv("OMNI_M365_ENV", str(env))
    monkeypatch.setenv("OMNI_M365_STATE", str(tmp_path / "state"))
    def urlopen(request, timeout=0):
        url = request.full_url
        if "oauth2" in url:
            return Listing(json.dumps({"access_token": "x"}).encode())
        if "subscriptions/list" in url:
            return Listing(json.dumps([{"contentType": c, "status": "enabled"} for c in ("Audit.Exchange", "Audit.SharePoint", "Audit.General")]).encode())
        if "contentType=Audit.Exchange" in url:
            raise urllib.error.HTTPError(url, 500, "server error", {}, None)
        return Listing(b"[]")
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    ns = runpy.run_path(str(SBIN / "omni-m365-activity"), run_name="omni_activity_quality")
    ns["main"]()
    state = json.loads((tmp_path / "state" / "activity-state.json").read_text(encoding="utf-8"))
    assert "Audit.Exchange" not in state, "the window of a family whose list failed is read again at the next pass"
    assert "Audit.SharePoint" in state and "Audit.General" in state
def test_state_written_by_the_previous_version_sends_nothing_twice(tmp_path, monkeypatch):
    """Review 24/12/2026: a state without "<key>_ids" (previous version, filter `gt`) means the events AT the cursor were
    already sent; with `ge` they came back once at the first pass after the update."""
    def graph(url, n):
        return {"value": [_signin(1, "2026-12-01T10:00:07Z"), _signin(2, "2026-12-01T10:00:09Z")]} if "signIns" in url else {"value": []}
    ns, sent, state_dir, _ = _m365(tmp_path, monkeypatch, graph, state=json.dumps(
        {"signins": "2026-12-01T10:00:07Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z"}))
    ns["main"]()
    assert [m["_m365_id"] for m in sent] == ["s2"]
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["signins"] == "2026-12-01T10:00:09Z" and saved["signins_ids"] == ["s2"]
