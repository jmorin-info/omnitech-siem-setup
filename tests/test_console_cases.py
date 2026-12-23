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
# --- refonte de la console (21/12/2026) : signaux des incidents et détail d'un groupe -----------------------
def _incident_signals(i, signals, tactic, **kw):
    hit = _incident(i, **kw)
    hit["_source"].update({"signals": signals, "tactic": tactic, "level": 3})
    return hit
def test_incidents_and_groups_carry_signals_and_tactics(api, monkeypatch):
    hits = [_incident_signals(0, "S_A,S_B", "Persistence,Execution"), _incident_signals(1, "S_B,S_C", "Persistence")]
    monkeypatch.setattr(api, "os_search", _fake_incidents(hits))
    api._CACHE.clear()
    assert api.get_incidents(10, 7)[0]["signals"] == ["S_A", "S_B"]
    group = api.get_case_groups(14)["groups"][0]
    assert group["count"] == 2 and group["signals"] == ["S_A", "S_B", "S_C"] and group["tactics"] == ["Persistence", "Execution"]
    assert api._split_list("None, ,x;y,x") == ["x", "y"]
def test_report_incident_titles_come_from_the_indexed_message(api, monkeypatch):
    """Graylog indexes the GELF short message as "message": the report table must not show an empty "Titre" column."""
    hit = _incident(0)
    hit["_source"].update({"short_message": None, "message": "[CRITICAL] Domain controller impersonation suspected"})
    plain = _incident(1)
    plain["_source"].update({"short_message": None, "message": "None"})
    monkeypatch.setattr(api, "os_search", _fake_incidents([hit, plain]))
    api._CACHE.clear()
    rows = api.get_incidents(10, 7)
    assert rows[0]["headline"] == "Domain controller impersonation suspected" and rows[0]["title"] is None
    assert rows[1]["headline"] == ""
    monkeypatch.setattr(api, "get_attack_matrix", lambda: [])
    for name in ("get_health", "get_network", "get_fortiems", "get_kpis", "_top_ml", "_top_ueba"):
        monkeypatch.setattr(api, name, lambda *a, **k: {})
    monkeypatch.setattr(api, "get_terms", lambda *a, **k: [])
    report = api.get_report()
    assert [i["title"] for i in report["incidents"]] == ["Domain controller impersonation suspected", ""]
def _detail_search(incidents, events, seen):
    def search(index, body):
        if body["query"]["bool"]["must"] == [{"term": {"event_source": "xdr_incident"}}]:
            return {"hits": {"total": {"value": len(incidents)}, "hits": incidents[:body["size"]]}}
        seen.append(body)
        return {"hits": {"total": {"value": 57}, "hits": events}}
    return search
def test_case_detail_returns_bounded_raw_events_and_the_decision_history(api, monkeypatch):
    hits = [_incident(i, entities="ACME\\bob,pc-01,192.0.2.7") for i in range(3)]
    newer = {"_id": "e2", "_source": {"timestamp": "2026-12-03 09:59:00.000", "alert_tag": "tag_b", "user": "ACME\\bob",
                                      "message": "x" * 900, "command_line": "c" * 500}}
    older = {"_id": "e1", "_source": {"timestamp": "2026-12-01 10:01:00.000", "alert_tag": "tag_a", "host": "pc-01"}}
    seen = []
    monkeypatch.setattr(api, "os_search", _detail_search(hits, [newer, older], seen))
    api._CACHE.clear()
    api.update_case({"ids": ["inc-0", "inc-1"], "action": "take"}, "alice")
    detail = api.get_case_detail("inc-1")
    assert detail["found"] and detail["incidents"] == 3
    assert detail["window"] == {"from": "2026-12-01T09:45:00.000Z", "to": "2026-12-03T10:15:02.000Z", "pad_s": 900, "clamped": False}
    assert [e["tag"] for e in detail["events"]] == ["tag_a", "tag_b"]        # chronologie : du plus ancien au plus récent
    assert detail["events_total"] == 57 and detail["events_max"] == 40
    assert len(detail["events"][1]["msg"]) == 600 and len(detail["events"][1]["command"]) == 400
    assert [h["action"] for h in detail["history"]] == ["assign", "status"] and detail["history"][0]["n"] == 2   # deux incidents, une décision
    body = seen[0]
    assert body["size"] == 40 and body["query"]["bool"]["must"][0] == {"exists": {"field": "alert_tag"}}
    rng = body["query"]["bool"]["filter"][0]["range"]["timestamp"]
    assert rng["gte"] == "2026-12-01 09:45:00.000" and rng["format"] == "yyyy-MM-dd HH:mm:ss.SSS"
    should = body["query"]["bool"]["must"][1]["bool"]["should"]
    users = next(c["terms"]["user"] for c in should if "terms" in c and "user" in c["terms"])
    assert "bob" in users and "ACME\\bob" in users and "pc-01" in users
    assert {"terms": {"src_ip": ["192.0.2.7"]}} in should                  # une adresse n'est jamais cherchée comme un nom
    assert not api.get_case_detail("unknown")["found"] and not api.get_case_detail("bad id!")["found"]
def test_case_detail_window_is_clamped_to_seven_days_and_entityless_groups_skip_the_query(api, monkeypatch):
    hits = [_incident(1, entities="alice", ts="2026-12-01 10:00:00.000"), _incident(2, entities="alice", ts="2026-12-20 10:00:00.000")]
    seen = []
    monkeypatch.setattr(api, "os_search", _detail_search(hits, [], seen))
    api._CACHE.clear()
    detail = api.get_case_detail("inc-1")
    assert detail["window"]["clamped"] is True and detail["window"]["to"] == "2026-12-20T10:15:00.000Z"
    assert detail["window"]["from"] == "2026-12-13T10:15:00.000Z"
    quiet = [_incident(9, entities="None")]
    seen.clear()
    monkeypatch.setattr(api, "os_search", _detail_search(quiet, [], seen))
    api._CACHE.clear()
    assert api.get_case_detail("inc-9")["events"] == [] and seen == []
def test_case_detail_route_requires_a_session_and_is_never_cached(api, monkeypatch):
    monkeypatch.setattr(api, "os_search", _detail_search([_incident(1)], [], []))
    api._CACHE.clear()
    with serve(api.H) as base:
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(base + "/m/api/case-detail?id=inc-1")
        assert error.value.code == 401
        request = urllib.request.Request(base + "/m/api/case-detail?id=inc-1&days=3",
                                         headers={"Cookie": "oms_session=" + api.sign_session("alice")})
        with urllib.request.urlopen(request) as response:
            body = json.load(response)
            assert response.headers["Cache-Control"] == "no-store"
        assert body["found"] is True and body["incidents"] == 1

# --- refonte de la console (21/12/2026) : contrats du front des incidents (analyse statique, sans navigateur) ------
import re
from pathlib import Path
_SOC = Path(__file__).resolve().parent.parent / "mobile" / "soc"
def _body(js, name):
    start = js.index("function " + name + "(")
    nxt = js.find("\nfunction ", start + 1)
    return js[start:nxt if nxt > 0 else len(js)]
def test_every_drawer_button_has_a_handler_branch():
    js = (_SOC / "app-cases.js").read_text(encoding="utf-8")
    acts = set(re.findall(r'data-cs-act="([a-z-]+)"', js))
    assert {"close", "back", "step", "entity", "open-group", "copy-link", "copy-ent", "copy-ev", "refresh-detail",
            "retry-detail", "take", "fp", "tp", "note", "assign", "reopen"} <= acts
    handled = set(re.findall(r'\b(?:a|what) === "([a-z-]+)"', js))
    assert acts <= handled, acts - handled
def test_drawer_is_refreshed_in_place_and_built_once_per_open():
    js = (_SOC / "app-cases.js").read_text(encoding="utf-8")
    assert js.count("emc.innerHTML = caseShell(g)") == 1 and "caseShell(" in _body(js, "buildCase")
    for name in ("refreshOpen", "refreshCase"):
        assert "buildCase(" not in _body(js, name) and "caseShell(" not in _body(js, name)
    renderer = js[js.index("window.renderCases = function"):js.index("function byKey(")]
    assert "refreshOpen()" in renderer and "showCase(" not in renderer and "buildCase(" not in renderer
    assert "DRAFTS[" in js and "saveDraft()" in _body(js, "goBack")       # une saisie survit au changement de couche
def test_incidents_module_uses_the_common_confirmation_and_never_the_native_one():
    js = (_SOC / "app-cases.js").read_text(encoding="utf-8")
    assert not re.search(r"(?<![A-Za-z.])confirm\(", js) and "window.confirm" not in js
    assert js.count("confirmDialog(") >= 2 and "data-armed" not in js
    for name in ("socCaseQuick", "socCaseBulk"):
        assert "closeAsk(" in js[js.index("window." + name + " = function"):js.index("/* ---------- tiroir commun")]
def test_escape_closes_one_layer_at_a_time():
    js = (_SOC / "app-cases.js").read_text(encoding="utf-8")
    handler = js[js.index('if (e.key !== "Escape") return;'):js.index("document.addEventListener(\"keydown\", function (e) {\n  if (e.defaultPrevented")]
    order = [handler.index(x) for x in ("if (CONF)", "#pal.on", "#help.on", "#emodal.on", "goBack()")]
    assert order == sorted(order) and "stopPropagation()" in handler
    assert '}, true);' in handler                                   # écouteur en phase de capture : passe avant celui de l'application
def test_only_the_case_action_writes_and_detail_is_a_plain_read():
    js = (_SOC / "app-cases.js").read_text(encoding="utf-8")
    assert js.count('method: "POST"') == 1 and '"/case"' in js and 'j("/case-detail?id="' in js
def test_incidents_stylesheet_uses_design_tokens_only_and_is_loaded():
    css = (_SOC / "app-cases.css").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b", css) and "rgb(" not in css and "rgba(" not in css
    assert "infinite" not in css
    assert "app-cases.css" in (_SOC / "app-cases.js").read_text(encoding="utf-8")   # repli si la page ne la déclare pas
