"""Incident queue, entity search and session handling of the SOC console backend."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import json
import threading
import urllib.error
import urllib.request

import pytest


@contextmanager
def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _incident(i, rule="CR_CRED_ABUSE", entities="alice", sev="high", ts=None):
    return {"_id": f"inc-{i}", "_source": {"timestamp": ts or f"2026-12-0{1 + i % 5} 10:00:{i:02d}.000",
            "short_message": None, "severity": sev, "rule_id": rule, "entities": entities,
            "mitre": "T1110", "full_message": "Attaque probable : test", "remediation": "Réinitialiser"}}


def _fake_incidents(hits):
    def search(index, body):
        assert body["query"]["bool"]["must"] == [{"term": {"event_source": "xdr_incident"}}]
        return {"hits": {"total": {"value": len(hits)}, "hits": hits[:body["size"]]}}
    return search


@pytest.mark.parametrize("query,expected", [
    ("192.0.2.10", "192.0.2.10"), ("10.33", "10.33.0.0/16"), ("10.33.", "10.33.0.0/16"),
    ("198.51.100", "198.51.100.0/24"), ("10", "10.0.0.0/8"), ("2001:db8::1", "2001:db8::1"),
    ("adm", None), ("ws-fin-042", None), ("300.1", None), ("1.2.3.4.5", None), ("", None)])
def test_ip_search_term_only_builds_values_valid_on_ip_fields(api, query, expected):
    assert api.ip_search_term(query) == expected


def test_entity_search_never_uses_a_wildcard_on_ip_fields(api, monkeypatch):
    calls = []

    def search(index, body):
        calls.append(body)
        return {"hits": {"total": {"value": 0}, "hits": []},
                "aggregations": {k: {"doc_count": 0, "t": {"buckets": []}} for k in body["aggs"]}}
    monkeypatch.setattr(api, "os_search", search)
    api._CACHE.clear()
    api.get_entity_search("adm")
    api.get_entity_search("10.33")
    text = json.dumps(calls)
    assert '"wildcard": {"src_ip"' not in text
    assert "i" not in calls[0]["aggs"] and calls[1]["aggs"]["i"]["filter"] == {"term": {"src_ip": "10.33.0.0/16"}}


def test_case_groups_merge_duplicates_and_report_the_whole_window(api, monkeypatch):
    hits = [_incident(i) for i in range(30)]                       # 30 occurrences, même règle + entité
    hits += [_incident(40, rule="CR_ZEROLOGON", entities="dc01", sev="critical")]
    hits += [_incident(41, rule="CR_PRIV_ESCALATION", entities="None,svc-backup", sev="medium")]
    monkeypatch.setattr(api, "os_search", _fake_incidents(hits))
    api._CACHE.clear()
    api.update_case({"ids": ["inc-40"], "action": "disposition", "value": "false_positive"}, "alice")
    result = api.get_case_groups(14)
    assert result["incidents"] == 32 and len(result["groups"]) == 3 and result["truncated"] is False
    first, second, closed = result["groups"]
    assert first["rule"] == "CR_CRED_ABUSE" and first["count"] == 30 and first["open"] == 30
    assert first["status"] == "new" and len(first["open_ids"]) == 30
    assert len(second["entities"]) == 1                             # entité « None » ignorée (avant pseudonymisation)
    assert closed["rule"] == "CR_ZEROLOGON" and closed["open"] == 0 and closed["disposition"] == "false_positive"
    assert result["open_groups"] == 2 and result["hot_groups"] == 1 and result["open_incidents"] == 31


def test_bulk_update_closes_every_member_with_history_and_note(api):
    r = api.update_case({"ids": ["a1", "a2", "a2", "bad id!"], "action": "disposition",
                         "value": "false_positive", "note": "scanner autorisé"}, "alice")
    assert r["ok"] and r["updated"] == 2
    cases = api.load_cases()
    assert set(cases) == {"a1", "a2"}
    for c in cases.values():
        assert c["status"] == "closed" and c["disposition"] == "false_positive" and c["closed_ts"]
        assert c["notes"][0]["text"] == "scanner autorisé" and c["history"][-1]["action"] == "disposition"
    assert not api.update_case({"ids": [], "action": "status", "value": "closed"}, "alice")["ok"]
    assert not api.update_case({"ids": ["x"] * 501, "action": "status", "value": "closed"}, "alice")["ok"]
    assert not api.update_case({"id": "a1", "action": "delete"}, "alice")["ok"]


def test_take_assigns_the_analyst_and_starts_work_without_reopening(api):
    api.update_case({"id": "t1", "action": "take"}, "alice")
    c = api.load_cases()["t1"]
    assert c["assignée"] == "alice" and c["status"] == "in_progress"
    assert [h["action"] for h in c["history"]] == ["assign", "status"]
    api.update_case({"id": "t1", "action": "disposition", "value": "true_positive"}, "alice")
    api.update_case({"id": "t1", "action": "take"}, "bob")
    c = api.load_cases()["t1"]
    assert c["assignée"] == "bob" and c["status"] == "closed"


def test_case_groups_route_requires_a_session_and_is_never_cached(api, monkeypatch):
    monkeypatch.setattr(api, "os_search", _fake_incidents([_incident(1)]))
    with serve(api.H) as base:
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(base + "/m/api/case-groups")
        assert error.value.code == 401
        request = urllib.request.Request(base + "/m/api/case-groups?days=3",
                                         headers={"Cookie": "oms_session=" + api.sign_session("alice")})
        with urllib.request.urlopen(request) as response:
            body = json.load(response)
            assert response.headers["Cache-Control"] == "no-store"
            assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert body["window_days"] == 3 and body["groups"][0]["count"] == 1


def test_logout_revokes_the_session_token(api):
    session = api.sign_session("alice")
    with serve(api.H) as base:
        cookie = {"Cookie": "oms_session=" + session}
        with urllib.request.urlopen(urllib.request.Request(base + "/m/api/me", headers=cookie)) as response:
            assert json.load(response)["user"] == "alice"
        logout = urllib.request.Request(base + "/m/api/logout", data=b"{}", method="POST",
                                        headers={**cookie, "Content-Type": "application/json"})
        with urllib.request.urlopen(logout) as response:
            assert "Max-Age=0" in response.headers["Set-Cookie"]
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(urllib.request.Request(base + "/m/api/me", headers=cookie))
        assert error.value.code == 401
    assert api.verify_session(api.sign_session("bob")) == "bob"     # les autres sessions restent valides
    assert not api.revoke_session("forged-token")


def test_analyst_writes_require_a_same_origin_header(api):
    assert api.origin_ok({}) and not api.origin_ok({}, strict=True)
    assert api.origin_ok({"Origin": "http://127.0.0.1"}, strict=True)
    assert api.origin_ok({"Referer": "http://127.0.0.1/soc/"}, strict=True)
    assert not api.origin_ok({"Origin": "null"}, strict=True)
    assert not api.origin_ok({"Origin": "https://attacker.example"}, strict=True)
    cookie = "oms_session=" + api.sign_session("alice")
    body = json.dumps({"id": "inc-1", "action": "note", "value": "", "note": "x"}).encode()
    with serve(api.H) as base:
        bare = urllib.request.Request(base + "/m/api/case", data=body, method="POST",
                                      headers={"Cookie": cookie, "Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(bare)
        assert error.value.code == 403
        same = urllib.request.Request(base + "/m/api/case", data=body, method="POST",
                                      headers={"Cookie": cookie, "Content-Type": "application/json",
                                               "Origin": "http://127.0.0.1"})
        with urllib.request.urlopen(same) as response:
            assert response.status == 200     # 403 « origine refusée » lèverait HTTPError


def test_stopped_graylog_inputs_are_reported_as_stopped_not_silent(api, monkeypatch):
    def graylog(method, path, timeout=15):
        if path == "/system/inputs":
            return {"inputs": [{"id": "a1", "title": "Syslog UDP"}, {"id": "b2", "title": "Syslog UDP (duplicate)"}]}
        return {"states": [{"id": "a1", "state": "RUNNING", "message_input": {"id": "a1"}}]}
    monkeypatch.setattr(api, "_graylog", graylog)
    states = api._graylog_input_states()
    assert states["a1"] == {"title": "Syslog UDP", "state": "running"}
    assert states["b2"]["state"] == "stopped"

    def boom(*_args, **_kwargs):
        raise RuntimeError("no token")
    monkeypatch.setattr(api, "_graylog", boom)
    assert api._graylog_input_states() == {}


def test_failed_periodic_unit_is_a_warning_not_critical(api, monkeypatch):
    def run(cmd, *args, **kwargs):
        if cmd[:2] == ["systemctl", "--failed"]:
            return "omni-m365-fetch.service loaded failed failed M365 fetch\n"
        if cmd[:2] == ["systemctl", "show"]:
            return "omni-m365-fetch.timer\n"
        return ""
    monkeypatch.setattr(api, "_run", run)
    item = next(i for i in api.get_siem_ops.__wrapped__()["items"] if i["k"] == "failed")
    assert item["status"] == "warn" and "(périodique)" in item["detail"]