"""DLP page of the SOC console: read-only routes, roles, mandatory reason, consultation journal, empty states, passivity."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import pytest
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile" / "soc"
MOTIF = "Case 123 review of a reported transfer"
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
def call(api, base, path, user="alice", headers=None, method="GET", data=None):
    hdr = dict(headers or {})
    if user:
        hdr["Cookie"] = "oms_session=" + api.sign_session(user)
    request = urllib.request.Request(base + path, headers=hdr, method=method, data=data)
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.load(response), response.headers
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.load(error), error.headers
        except ValueError:
            return error.code, {}, error.headers
def consult(subject="alice@example.test", motif=MOTIF):
    return {"X-DLP-Subject": urllib.parse.quote(subject), "X-DLP-Motif": urllib.parse.quote(motif)}
def _result(total, hits=(), aggs=None, shards=1):
    out = {"hits": {"total": {"value": total, "relation": "eq"}, "hits": [{"_source": h} for h in hits]},
           "_shards": {"total": shards, "successful": shards, "failed": 0}}
    if aggs is not None:
        out["aggregations"] = aggs
    return out
def _buckets(*pairs):
    return {"buckets": [{"key": k, "doc_count": n} for k, n in pairs]}
class FakeOpenSearch:
    """Answers the shapes of search the DLP page issues; records every request."""
    def __init__(self, state="ready", rows=(), old=()):
        self.state, self.rows, self.old, self.calls = state, list(rows), list(old), []
        self.signals, self.members, self.people, self.files = [], [], [], []
    def __call__(self, index, body):
        self.calls.append((index, body))
        aggs = body.get("aggs") or {}
        if index == "omni-*":
            return _result(0, aggs={"s": {"buckets": [{"key": "sysmon", "doc_count": 5, "last": {"value": 1.0}}]}})
        if self.state == "absent":
            return _result(0, shards=0)
        if self.state == "empty":
            return _result(0)
        text = json.dumps(body.get("query") or {})
        if "act" in aggs and "people" in aggs:
            return _result(18, aggs={"act": {"doc_count": 11}, "sessions": {"value": 34}, "people": {"doc_count": 12, "n": {"value": 4}},
                                     "addr": {"doc_count": 6, "n": {"value": 2}}})
        if "who" in aggs:
            return _result(sum(b["doc_count"] for b in self.people), aggs={"n": {"value": len(self.people)}, "who": {"buckets": self.people}})
        if "files" in aggs:
            return _result(sum(b["doc_count"] for b in self.files), aggs={"n": {"value": len(self.files)}, "files": {"buckets": self.files}})
        if not aggs and body.get("_source") and body.get("size", 0) >= 1000 and "dlp_rule_id" in text:
            return _result(len(self.signals), self.signals)
        if not aggs and body.get("_source") and '"terms": {"dlp_event_id"' in text and "must_not" not in text:
            return _result(len(self.members), self.members)
        if not aggs and body.get("_source") and '"term": {"dlp_event_id"' in text:
            wanted = [s for s in self.signals if s.get("dlp_event_id") in text]
            return _result(len(wanted), wanted)
        if not aggs and body.get("_source") and "dlp_identity_key" in text and "must_not" in text:
            return _result(len(self.members), self.members)
        if not aggs:
            return _result(10)
        if "s" in aggs and "dlp_supersedes" in json.dumps(aggs):
            return _result(0, aggs={"s": _buckets(*[(i, 1) for i in self.old])})
        if "s" in aggs and "dlp_source_type" in json.dumps(aggs):
            return _result(5, aggs={"s": {"buckets": [{"key": "file_server", "doc_count": 5, "last": {"value": 1.0}}]}})
        if "day" in aggs and "rule" in aggs:
            return _result(7, aggs={"day": {"buckets": [{"key": 1, "key_as_string": "2026-12-01", "doc_count": 7,
                                                         "sev": _buckets(("INFO", 5), ("ELEVE", 2))}]},
                                    "rule": _buckets(("DLP-001", 4), ("DLP-002", 3), ("", 2)), "ev": _buckets(("n1_connection", 7)),
                                    "obs": _buckets(("observed", 7)), "sev": _buckets(("INFO", 5), ("ELEVE", 2)), "chains": {"value": 3}})
        if "svc" in aggs:
            return _result(4, aggs={"svc": {"buckets": [{"key": "ai-provider-a", "doc_count": 4, "accounts": {"doc_count": 3, "n": {"value": 2}}, "addresses": {"doc_count": 1, "n": {"value": 1}}, "sessions": {"value": 34},
                                                          "status": _buckets(("unknown", 4)), "sent": {"doc_count": 0, "bytes": {"value": 0}}}]},
                                    "status": _buckets(("unknown", 4)), "channel": _buckets(("api", 3), ("web_ui", 1)),
                                    "unknown": {"doc_count": 4, "dest": _buckets(("ai.example", 4))},
                                    "chain": {"doc_count": 1, "rule": {"buckets": [{"key": "DLP-009", "doc_count": 1, "chains": {"value": 1}, "ev": _buckets(("n1_connection", 1))}]}}})
        if "plat" in aggs:
            return _result(9, aggs={"plat": {"buckets": [{"key": "file_server", "doc_count": 9, "recent": {"doc_count": 7}, "before": {"doc_count": 42}, "last": {"value": 1.0}}]},
                                    "day": {"doc_count": 0, "h": {"buckets": []}}, "external": {"doc_count": 2, "day": {"buckets": []}}, "org_link": {"doc_count": 1},
                                    "groups": {"doc_count": 0, "day": {"buckets": []}}})
        if "tabs" in aggs:
            return _result(len(self.rows), self.rows, {"tabs": {"buckets": {"read": {"doc_count": 1}, "deleted": {"doc_count": 0}}}})
        return _result(len(self.rows), self.rows, {"n": {"value": len(self.rows)}})
@pytest.fixture
def dlp(api, monkeypatch, tmp_path):
    site = tmp_path / "dlp-site"
    site.mkdir()
    monkeypatch.setattr(api, "DLP_SITE_DIR", str(site))
    monkeypatch.setattr(api, "DLP_CATALOGUE", str(ROOT / "docs" / "dlp" / "rules-catalogue.json"))
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    monkeypatch.setattr(api, "SOC_ADMINS", {"admin1"})
    monkeypatch.setattr(api, "DLP_ANALYSTS", {"alice", "bob"})
    monkeypatch.setattr(api, "REDACT", False)
    api._CACHE.clear()
    fake = FakeOpenSearch()
    monkeypatch.setattr(api, "os_search", fake)
    api.fake, api.site = fake, site
    return api
ROWS = [{"timestamp": "2026-12-01T10:00:00.000Z", "user": "alice", "dlp_rule_id": "DLP-001", "dlp_category": "download", "dlp_correlation_id": "c1",
         "dlp_event_id": "e2", "dlp_supersedes": "e1", "dlp_confidence": 40, "dlp_score_breakdown": json.dumps([{"points": 10, "reason": "file read"}]),
         "message": "must never be returned", "secret_field": "x"},
        {"timestamp": "2026-12-01T09:00:00.000Z", "user": "alice", "dlp_rule_id": "DLP-001", "dlp_event_id": "e1", "dlp_correlation_id": "c1"}]
# ---------------------------------------------------------------------------------------------- access
def test_every_dlp_route_needs_a_session_and_is_never_cached(dlp):
    with serve(dlp.H) as base:
        for path in ("status", "overview", "ai", "storage", "admin", "consultations", "investigate"):
            assert call(dlp, base, "/m/api/dlp/" + path, user=None)[0] == 401
        code, body, headers = call(dlp, base, "/m/api/dlp/status")
        assert code == 200 and headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff"
        assert call(dlp, base, "/m/api/dlp/unknown")[0] == 404
def test_dlp_is_get_only_and_has_no_post_route(dlp):
    with serve(dlp.H) as base:
        for path in ("status", "investigate", "consult"):
            code, _, _ = call(dlp, base, "/m/api/dlp/" + path, method="POST", data=b"{}", headers={"Content-Type": "application/json"})
            assert code != 200
        assert call(dlp, base, "/m/api/dlp/status", method="PUT", data=b"{}")[0] != 200
        assert call(dlp, base, "/m/api/dlp/status", method="DELETE")[0] != 200
    src = (ROOT / "mobile" / "omni-mobile-api.py").read_text(encoding="utf-8")
    post = src[src.index("    def do_POST"):]
    post = post[:post.index("\n    def ", 10)]
    assert "dlp" not in post.lower()
# ---------------------------------------------------------------------------------------------- empty and failure states
def test_absent_index_gives_a_human_empty_state_not_an_error(dlp):
    dlp.fake.state = "absent"
    with serve(dlp.H) as base:
        for path in ("overview", "ai", "storage"):
            code, body, _ = call(dlp, base, "/m/api/dlp/" + path)
            assert code == 200 and body["state"] == "absent" and "pas encore activée" in body["message"], path
        code, body, _ = call(dlp, base, "/m/api/dlp/status")
        assert code == 200 and body["state"] == "absent" and body["rules_total"] == 38 and body["rules_active"] == 0
        assert {s["status"] for s in body["sources"]} == {"not_ready"}
        code, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())
        assert code == 200 and body["state"] == "absent"
    assert not [c for c in dlp.fake.calls if c[0] == dlp.DLP_INDEX and c[1].get("aggs")]
def test_empty_index_is_not_reported_as_zero_events(dlp):
    dlp.fake.state = "empty"
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/overview")
        assert code == 200 and body["state"] == "empty" and "total" not in body
def test_search_failure_is_unavailable_never_zero_and_not_cached(dlp, monkeypatch):
    def broken(index, body):
        raise dlp.SearchBackendError(503)
    monkeypatch.setattr(dlp, "os_search", broken)
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/overview")
        assert code == 503 and body["available"] is False and body["error"] == "search_unavailable"
        monkeypatch.setattr(dlp, "os_search", dlp.fake)
        assert call(dlp, base, "/m/api/dlp/overview")[1]["total"] == 7
def test_the_dlp_index_is_isolated_from_the_general_log_scope(dlp):
    assert dlp.DLP_INDEX.startswith("dlp_") and "dlp" not in dlp.LOG_INDICES
    for bad in ("omni-*", "*", "dlp_*,omni-*", "dlp_ x"):
        assert not re.fullmatch(r"dlp_[a-z0-9_-]{0,60}\*?", bad)
# ---------------------------------------------------------------------------------------------- aggregated views
def test_overview_counts_titles_and_excludes_superseded_versions(dlp):
    dlp.fake.old = ["e1"]
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/overview?days=999")
    assert code == 200 and body["days"] == 90 and body["chains"] == 3
    assert body["by_rule"][0]["id"] == "DLP-001" and body["by_rule"][0]["title"] and not body["by_rule"][0]["title"].startswith("DLP -")
    assert body["per_day"] == [{"day": "2026-12-01", "info": 5, "high": 2}]
    main = [c for c in dlp.fake.calls if c[1].get("aggs") and "rule" in c[1]["aggs"]][0]
    assert main[0] == dlp.DLP_INDEX
    assert main[1]["query"]["bool"]["must_not"] == [{"terms": {"dlp_event_id": ["e1"]}}]
    assert main[1]["size"] == 0
def test_ai_and_storage_views_expose_aggregates_without_account_names(dlp):
    with serve(dlp.H) as base:
        _, ai, _ = call(dlp, base, "/m/api/dlp/ai")
        _, storage, _ = call(dlp, base, "/m/api/dlp/storage")
    assert ai["services"][0]["accounts"] == 2 and ai["services"][0]["addresses"] == 1 and ai["services"][0]["sessions"] == 34
    assert ai["services"][0]["measured"] is False and ai["unknown"][0]["k"] == "ai.example"
    assert ai["chains"][0]["id"] == "DLP-009"
    assert storage["platforms"][0]["daily_normal"] == 2.0 and storage["platforms"][0]["daily_recent"] == 1.0 and storage["external_total"] == 2
    for body in (ai, storage):
        assert "rows" not in body and "user" not in json.dumps(body)
def test_status_lists_sources_files_and_rules_without_collection(dlp):
    (dlp.site / "dlp.json").write_text(json.dumps({"sources": {"endpoint": {"enabled": True}}}), encoding="utf-8")
    dlp.fake.state = "empty"
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/status")
    states = {s["type"]: s["status"] for s in body["sources"]}
    assert states["endpoint"] == "preparing" and states["nextcloud"] == "not_ready"
    assert body["rules_in_burn_in"] == 38 and body["feeds"]["sysmon"] >= 0
    assert [f for f in body["site_files"] if f["name"] == "dlp.json"][0]["present"] is True
# ---------------------------------------------------------------------------------------------- nominative view
def test_investigation_requires_a_reason_a_subject_and_an_analyst_role(dlp):
    dlp.fake.rows = ROWS
    with serve(dlp.H) as base:
        path = "/m/api/dlp/investigate?kind=account"
        assert call(dlp, base, path)[0] == 400                                            # no subject
        assert call(dlp, base, path, headers={"X-DLP-Subject": "alice"})[0] == 400         # no reason
        assert call(dlp, base, path, headers=consult(motif="short"))[0] == 400             # reason too short
        assert call(dlp, base, path, headers=consult(subject="a;b|c"))[0] == 400           # invalid subject
        assert call(dlp, base, "/m/api/dlp/investigate?kind=other", headers=consult())[0] == 400
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account&tab=zzz", headers=consult())[0] == 400
    entries = [json.loads(line) for line in Path(dlp.DLP_CONSULT_FILE).read_text(encoding="utf-8").splitlines()]
    assert entries and all(e["action"].startswith("dlp_denied_") for e in entries)          # refusals are traced, no consultation recorded
    assert not [c for c in dlp.fake.calls if c[1].get("_source")]
def test_reader_role_and_non_listed_accounts_cannot_open_nominative_views(dlp, monkeypatch):
    monkeypatch.setattr(dlp, "SOC_DEFAULT_ROLE", "lecteur")
    with serve(dlp.H) as base:
        assert call(dlp, base, "/m/api/dlp/status")[1]["can_investigate"] is False
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())[0] == 403
        assert call(dlp, base, "/m/api/dlp/admin")[0] == 403
        monkeypatch.setattr(dlp, "SOC_DEFAULT_ROLE", "analyste")
        monkeypatch.setattr(dlp, "DLP_ANALYSTS", {"carol"})
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())[0] == 403
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", user="carol", headers=consult())[0] == 200
        assert call(dlp, base, "/m/api/dlp/overview")[0] == 200                            # aggregates stay open
def test_consultation_is_journaled_in_a_chained_file_before_data_is_returned(dlp, monkeypatch):
    dlp.fake.rows = ROWS
    monkeypatch.setattr(dlp, "SOC_ADMIN_GELF_URL", "http://127.0.0.1:9/gelf")
    monkeypatch.setattr(dlp, "_audit_gelf", lambda entry: pytest.fail("the DLP journal must never be copied to the general index"))
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=account&tab=read", headers=consult("alice@example.test"))
        assert code == 200 and body["returned"] == 2 and body["tabs"]["read"] == 1
        call(dlp, base, "/m/api/dlp/investigate?kind=file", user="bob", headers=consult("share/folder/report.docx", "Second reason for the lookup"))
        code, journal, _ = call(dlp, base, "/m/api/dlp/consultations", user="admin1")
    assert code == 200 and journal["chain_ok"] is True and journal["total"] == 2
    first = journal["entries"][1]
    assert first["actor"] == "alice" and first["action"] == "dlp_consult_account" and first["target"] == "account:alice@example.test"
    assert first["motif"] == MOTIF and first["result"] == "2 lignes" and first["ts"]
    assert journal["entries"][0]["target"] == "file:share/folder/report.docx"
    assert not Path(dlp.ADMIN_AUDIT_FILE).exists()                                         # separate from the administration audit
def test_consultation_fails_closed_when_the_journal_cannot_be_written(dlp, monkeypatch, tmp_path):
    dlp.fake.rows = ROWS
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory")
    monkeypatch.setattr(dlp, "DLP_CONSULT_FILE", str(blocker / "dlp-consult.jsonl"))
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())
    assert code == 503 and body["error"] == "journal_unavailable" and "rows" not in body and "alice" not in json.dumps(body)
def test_returned_fields_come_from_a_closed_list_without_content(dlp):
    dlp.fake.rows = ROWS
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())
    request = [c for c in dlp.fake.calls if c[1].get("_source")][0][1]
    assert request["size"] <= dlp.DLP_MAX_ROWS and set(request["_source"]) == set(dlp.DLP_FIELDS)
    for row in body["rows"]:
        assert set(row) <= set(dlp.DLP_FIELDS) and "message" not in row and "secret_field" not in row
    schema = json.loads((ROOT / "docs" / "dlp" / "schema" / "event.schema.json").read_text(encoding="utf-8"))["properties"]
    assert set(dlp.DLP_FIELDS) <= set(schema) and "message" not in dlp.DLP_FIELDS
    assert not [f for f in dlp.DLP_FIELDS if re.search(r"prompt|content|keystroke|screenshot|body|url_full|query_string", f)]
def test_incident_view_keeps_replaced_versions_and_decodes_the_score(dlp):
    dlp.fake.rows = [dict(ROWS[0], dlp_event_id="e2"), dict(ROWS[1], dlp_event_id="e1")]
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=incident", headers=consult("c1"))
    by_id = {r["dlp_event_id"]: r for r in body["rows"]}
    assert by_id["e1"]["replaced"] is True and by_id["e2"]["replaced"] is False and body["score"] == 40
    assert by_id["e2"]["score_parts"] == [{"points": 10, "reason": "file read"}]
    query = [c for c in dlp.fake.calls if c[1].get("_source")][0][1]["query"]
    assert "must_not" not in query["bool"]
def test_investigation_rate_is_limited(dlp, monkeypatch):
    dlp.fake.rows = ROWS
    monkeypatch.setattr(dlp, "DLP_RATE_MAX", 2)
    dlp._DLP_RATE.clear()
    with serve(dlp.H) as base:
        codes = [call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())[0] for _ in range(3)]
    assert codes == [200, 200, 429]
def _bodies(api, key):
    return [c[1] for c in api.fake.calls if c[0] == api.DLP_INDEX and key in (c[1].get("aggs") or {})]
def test_named_views_are_closed_by_default_until_the_analyst_list_is_set(dlp, monkeypatch):
    """An empty DLP_ANALYSTS must not open the named views to every account that merely holds the default analyst role."""
    monkeypatch.setattr(dlp, "DLP_ANALYSTS", set())
    assert dlp.SOC_DEFAULT_ROLE == "analyste"
    with serve(dlp.H) as base:
        code, status, _ = call(dlp, base, "/m/api/dlp/status")
        assert code == 200 and status["can_investigate"] is False and status["analysts_unset"] is True
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult())[0] == 403
        assert call(dlp, base, "/m/api/dlp/admin")[0] == 403
        assert call(dlp, base, "/m/api/dlp/overview")[0] == 200                           # aggregates stay open
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", user="admin1", headers=consult())[0] == 200
        monkeypatch.setattr(dlp, "DLP_ANALYSTS", {"alice"})
        code, status, _ = call(dlp, base, "/m/api/dlp/status")
        assert status["can_investigate"] is True and status["analysts_unset"] is False
def test_refused_attempts_leave_a_trace_without_returning_anything_more(dlp, monkeypatch):
    dlp.fake.rows = ROWS
    monkeypatch.setattr(dlp, "DLP_ANALYSTS", {"carol"})
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=account", headers=consult("victim@example.test", "Probing without a right"))
        assert code == 403 and set(body) == {"error", "available", "message"}
        assert call(dlp, base, "/m/api/dlp/admin")[0] == 403
        assert call(dlp, base, "/m/api/dlp/consultations")[0] == 403
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", user="carol", headers=consult("a|b"))[0] == 400
        assert call(dlp, base, "/m/api/dlp/investigate?kind=account", user="carol", headers=consult(motif="short"))[0] == 400
        _, journal, _ = call(dlp, base, "/m/api/dlp/consultations", user="admin1")
    assert journal["chain_ok"] is True
    by_action = [(e["actor"], e["action"], e["extra"]["code"]) for e in reversed(journal["entries"])]
    assert by_action == [("alice", "dlp_denied_account", "role"), ("alice", "dlp_denied_admin", "role"), ("alice", "dlp_denied_journal", "role"),
                         ("carol", "dlp_denied_account", "bad_subject"), ("carol", "dlp_denied_account", "motif_required")]
    assert journal["entries"][-1]["target"] == "account:victim@example.test" and journal["entries"][-1]["motif"] == "Probing without a right"
    assert not [c for c in dlp.fake.calls if c[1].get("_source")]                           # nothing was read for a refused attempt
def test_denied_trace_is_capped_so_probing_cannot_fill_the_journal(dlp, monkeypatch):
    monkeypatch.setattr(dlp, "DLP_ANALYSTS", {"carol"})
    monkeypatch.setattr(dlp, "DLP_RATE_MAX", 3)
    dlp._DLP_RATE.clear()
    with serve(dlp.H) as base:
        for _ in range(10):
            assert call(dlp, base, "/m/api/dlp/admin")[0] == 403
        _, journal, _ = call(dlp, base, "/m/api/dlp/consultations", user="admin1")
    assert journal["total"] == 3
def test_account_tabs_filter_after_the_counters_so_every_tab_count_is_right(dlp):
    dlp.fake.rows = ROWS
    with serve(dlp.H) as base:
        call(dlp, base, "/m/api/dlp/investigate?kind=account&tab=read", headers=consult())
        call(dlp, base, "/m/api/dlp/investigate?kind=account&tab=all", headers=consult())
        call(dlp, base, "/m/api/dlp/investigate?kind=account&tab=deleted", headers=dict(consult(), **{"X-DLP-Reuse": "1"}))
        _, journal, _ = call(dlp, base, "/m/api/dlp/consultations", user="admin1")
    read, everything, deleted = _bodies(dlp, "tabs")
    assert "file_access" not in json.dumps(read["query"]) and read["post_filter"]["bool"]["filter"][1]["terms"]["dlp_category"] == ["file_access", "download"]
    assert set(read["aggs"]["tabs"]["filters"]["filters"]) == {"read", "deleted", "shared", "links", "rights", "received"}
    assert "post_filter" not in everything and deleted["post_filter"]["bool"]["filter"][1]["terms"]["dlp_category"] == ["delete"]
    assert read["query"] == everything["query"] == deleted["query"]
    reuse = {e["target"] + e["extra"]["tab"]: e["extra"].get("motif_reuse") for e in journal["entries"]}
    assert reuse == {"account:alice@example.testread": None, "account:alice@example.testall": None, "account:alice@example.testdeleted": None}  # a reuse claimed by the client is ignored
def test_storage_figures_are_all_bounded_to_the_chosen_period(dlp):
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/storage?days=7")
    assert code == 200 and body["days"] == 7
    request = _bodies(dlp, "plat")[0]
    text = json.dumps(request["query"])
    assert '"now-28d"' in text                                                              # base window keeps the 21-day normal
    for name in ("day", "external", "org_link", "groups"):
        assert {"range": {"timestamp": {"gte": "now-7d"}}} in (request["aggs"][name]["filter"].get("bool", {}).get("filter") or [request["aggs"][name]["filter"]]), name
def test_overview_ignores_raw_events_that_carry_no_rule(dlp):
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/overview")
    main = _bodies(dlp, "rule")[0]
    rule_filter = [f for f in main["query"]["bool"]["filter"] if "bool" in f][0]["bool"]
    assert rule_filter["filter"] == [{"exists": {"field": "dlp_rule_id"}}] and rule_filter["must_not"] == [{"term": {"dlp_rule_id": ""}}]
    assert [r["id"] for r in body["by_rule"]] == ["DLP-001", "DLP-002"]
def test_file_lookup_accepts_french_names_and_ignores_case(dlp):
    dlp.fake.rows = ROWS
    path = "\\\\srv\\Direction\\Bilan prévisionnel 2026 (v2).xlsx"
    with serve(dlp.H) as base:
        for subject in (path, "Dossier d'étude – n°1 & suite [v2].docx", "report.docx", "a" * 40):
            assert call(dlp, base, "/m/api/dlp/investigate?kind=file", headers=consult(subject))[0] == 200, subject
        code, body, _ = call(dlp, base, "/m/api/dlp/investigate?kind=file", headers=consult("bad|name;x"))
        assert code == 400 and body["error"] == "bad_subject" and "|" in body["message"] and "retirez" in body["message"]
        assert call(dlp, base, "/m/api/dlp/investigate?kind=file", headers=consult("x"))[1]["message"].startswith("Sujet recherché absent")
    queries = [json.dumps(c[1]["query"]) for c in dlp.fake.calls if c[1].get("_source")]
    assert '"file_path": {"value": "\\\\\\\\srv' in queries[0] and '"case_insensitive": true' in queries[0]
    assert '"file_name"' in queries[1] and '"file_name": {"value": "report.docx", "case_insensitive": true}' in queries[2]
    assert '"file_hash": "' + "a" * 40 in queries[3]
def test_status_and_settings_report_the_same_effective_rule_states(dlp):
    (dlp.site / "dlp.json").write_text(json.dumps({"rules": {"DLP-001": {"state": "active"}, "DLP-002": {"state": "disabled"}, "DLP-003": "oops"}}), encoding="utf-8")
    with serve(dlp.H) as base:
        _, status, _ = call(dlp, base, "/m/api/dlp/status")
        _, admin, _ = call(dlp, base, "/m/api/dlp/admin")
    states = [r["state"] for r in admin["rules"]]
    assert (status["rules_in_burn_in"], status["rules_active"], status["rules_disabled"]) == (36, 1, 1)
    assert (states.count("burn_in"), states.count("active"), states.count("disabled")) == (36, 1, 1)
    assert status["rules_total"] == len(states) == 38
def test_enumerations_of_the_page_match_the_event_contract(dlp):
    schema = json.loads((ROOT / "docs" / "dlp" / "schema" / "event.schema.json").read_text(encoding="utf-8"))["properties"]
    assert set(dlp.DLP_SOURCE_TYPES) == set(schema["dlp_source_type"]["enum"]) and len(dlp.DLP_SOURCE_TYPES) == len(set(dlp.DLP_SOURCE_TYPES))
    assert {c for cats in dlp.DLP_TABS.values() for c in (cats or [])} <= set(schema["dlp_category"]["enum"])
    assert set(dlp.DLP_STORAGE_TYPES) <= set(schema["dlp_source_type"]["enum"])
    js = (SOC / "app-dlp.js").read_text(encoding="utf-8")
    def keys(var):
        block = re.search(r"var " + var + r" = \{(.*?)\};", js, re.S).group(1)
        return set(re.findall(r'(?:^|,)\s*"?([a-z0-9_-]+)"?:\s*\[', block))
    assert keys("CAT") == set(schema["dlp_category"]["enum"])
    assert keys("EVIDENCE") == set(schema["dlp_evidence_level"]["enum"])
    assert keys("OBS") == set(schema["dlp_observation"]["enum"])
    assert keys("STATUS") == set(schema["dlp_ai_status"]["enum"])
    assert keys("TARGET") == set(schema["dlp_target_type"]["enum"])
    assert keys("CHANNEL") == set(schema["dlp_destination_channel"]["enum"])
    assert keys("SRC") | {"m365_co" + "pilot"} == set(schema["dlp_source_type"]["enum"]) and 'SRC["m365_co" + "pilot"]' in js
def test_the_assistant_source_is_listed_in_the_readiness_table(dlp):
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/status")
    assert "m365_co" + "pilot" in [s["type"] for s in body["sources"]]
def test_index_state_and_superseded_list_are_not_asked_again_on_every_view(dlp):
    with serve(dlp.H) as base:
        for path in ("overview", "overview", "ai", "storage"):
            assert call(dlp, base, "/m/api/dlp/" + path)[0] == 200
    probes = [c for c in dlp.fake.calls if c[0] == dlp.DLP_INDEX and c[1].get("size") == 0 and not c[1].get("aggs")]
    assert len(probes) == 1
    assert len([c for c in dlp.fake.calls if "dlp_supersedes" in json.dumps(c[1].get("aggs") or {})]) == 1
# ---------------------------------------------------------------------------------------------- administration (read only)
def test_admin_view_reads_site_files_and_flags_problems(dlp):
    (dlp.site / "dlp.json").write_text("{not json", encoding="utf-8")
    (dlp.site / "exceptions.json").write_text(json.dumps({"exceptions": [{"expires": "2020-01-01", "reason": "old", "owner": "team", "scope": "hidden"}]}), encoding="utf-8")
    (dlp.site / "destinations.json").write_text(json.dumps({"services": [{"id": "svc-a", "type": "ai", "status": "unknown"}, {"id": "svc-b", "type": "ai", "status": "authorized"}]}), encoding="utf-8")
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/admin")
    assert code == 200 and len(body["rules"]) == 38 and {r["state"] for r in body["rules"]} == {"burn_in"}
    codes = {c["code"] for c in body["checks"]}
    assert {"site_file_invalid", "exception_expired"} <= codes
    assert body["destinations"]["unknown"] == [{"id": "svc-a", "type": "ai"}] and "scope" not in json.dumps(body["exceptions"])
    assert body["journal"]["chain_ok"] is True
def test_consultation_journal_is_admin_only(dlp):
    with serve(dlp.H) as base:
        assert call(dlp, base, "/m/api/dlp/consultations", user="alice")[0] == 403
        assert call(dlp, base, "/m/api/dlp/consultations", user="admin1")[0] == 200
# ---------------------------------------------------------------------------------------------- front and passivity
def test_dlp_assets_are_published_cached_and_never_stored_offline():
    html = (SOC / "index.html").read_text(encoding="utf-8")
    sw = (SOC / "sw.js").read_text(encoding="utf-8")
    scripts = re.findall(r'<script src="(/soc/[^"]+)"', html)
    dlp_js = [s for s in scripts if "app-dlp.js" in s]
    assert len(dlp_js) == 1 and scripts.index(dlp_js[0]) > scripts.index([s for s in scripts if "app-csp.js" in s][0])
    css = re.findall(r'href="(/soc/app-dlp\.css\?v=\d+)"', html)
    assert len(css) == 1
    for asset in dlp_js + css:
        assert f'"{asset}"' in sw
    data_ok = re.search(r"DATA_OK = new Set\(\[(.*?)\]\)", sw, re.S).group(1)
    assert "dlp" not in data_ok.lower()
    assert "<script>" not in html
    # The shell version must be at least the release that introduced the DLP assets; later console releases bump it again.
    version = re.search(r'const VERSION = "([^"]+)"', sw).group(1)
    stamp = re.search(r"-(\d{10})$", version)
    assert stamp and int(stamp.group(1)) >= 2026121701
def test_dlp_front_is_csp_compatible_passive_and_free_of_emoji():
    js = (SOC / "app-dlp.js").read_text(encoding="utf-8")
    css = (SOC / "app-dlp.css").read_text(encoding="utf-8")
    assert not re.search(r"\son(click|input|change|keydown|submit)\s*=", js)
    assert "eval(" not in js and "new Function" not in js and js.count("innerHTML") == 1
    assert not re.search(r"https?://", js + css)
    # observation only: no write verb, no response or triage path, no block or isolate wording
    assert not re.search(r"method\s*:|\"(POST|PUT|DELETE|PATCH)\"", js)
    assert not re.search(r"/soar|/quick|triage|soar_block|unblock|/block\b|isolate\b", js, re.I)
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b|rgb\(", css)                                # theme variables only
    emoji = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F]")
    assert not emoji.search(js) and not emoji.search(css)
    for text in re.findall(r'"((?:Chargement|Loading)[^"]*)"', js):
        assert re.match(r"^(Chargement|Calcul|Loading|Computing)\b[\s\S]{0,140}(…|\.\.\.)$", text), text
def test_front_does_not_keep_or_prefill_reasons_and_ignores_stale_answers():
    js = (SOC / "app-dlp.js").read_text(encoding="utf-8")
    assert "S.inv.motif" not in js and "motif.value = S." not in js                      # the reason is typed for every lookup
    assert "X-DLP-Reuse" not in js and "INV_TTL_MS" in js and "clearInv()" in js            # no reuse, result expiry, clean on leaving
    assert "askMotif(" in js and "last.motif" not in js and "motif: r.motif" not in js        # a reason is asked for every page, filter, tab and sheet
    assert js.count("seq !== S.seq") >= 3 and "rs !== S.inv.seq" in js                    # request sequence tokens
    assert "Plus de 90" not in js and "Over 90" not in js and "Trois plateformes" not in js and "Burn-in" not in js
    assert re.search(r"function statusOnce", js) and "STATUS_TTL_MS" in js
    prof = (SOC / "app-professional.js").read_text(encoding="utf-8")
    assert "/dlp/status" not in prof
def test_dlp_backend_code_has_no_action_path_and_no_write_verb():
    src = (ROOT / "mobile" / "omni-mobile-api.py").read_text(encoding="utf-8")
    block = src[src.index("# ------------------------------------------------------------------ OMNI-DLP"):src.index("class H(BaseHTTPRequestHandler):")]
    handler = src[src.index("    def _dlp(self, p):"):src.index("    def _sse(self):")]
    action = re.compile(r"omni-soar|/block\b|omni-ad-disable|omni-v5-reponse|soar_block|triage_fp_add|_x_exec|_systemctl|_triage_token|SOC_SOAR_URL|SOC_TRIAGE_URL|"
                        r"\.(put|delete|patch)\(|method\s*=\s*['\"](PUT|DELETE|PATCH|POST)['\"]|\.post\(|-X\s+(PUT|DELETE|PATCH|POST)\b|_graylog\(", re.I)
    for name, text in (("block", block), ("handler", handler)):
        for number, line in enumerate(text.splitlines(), 1):
            assert not action.search(line), f"{name}:{number}: {line.strip()}"
    assert "dlp" not in (ROOT / "mobile" / "soc" / "sw.js").read_text(encoding="utf-8").split("DATA_OK")[1].split("]);")[0].lower()

# ---------------------------------------------------------------------------------------------- signals, sheet, people, files (21/12/2026)
E1, E2, E3 = ("11111111-1111-4111-8111-11111111111%d" % i for i in (1, 2, 3))
M1, M2, M3 = ("22222222-2222-4222-8222-22222222222%d" % i for i in (1, 2, 3))
def _signal(event_id, rule, user, minute, **extra):
    row = {"timestamp": "2026-12-01T10:%02d:09.100Z" % minute, "user": user, "dlp_identity_key": user, "dlp_event_id": event_id, "dlp_rule_id": rule,
           "dlp_category": "ai_transfer", "dlp_severity": "INFO", "dlp_confidence": 19, "dlp_evidence_level": "n2_transfer",
           "dlp_observation": "observed", "dlp_attribution": "deterministic", "dlp_correlation_id": "c-" + event_id,
           "dlp_member_event_ids": ",".join([M1, M2]), "dlp_window_start": "2026-12-01T10:%02d:00.000Z" % max(0, minute - 5),
           "dlp_score_breakdown": json.dumps({"attribution": 4, "ceiling": 40, "destination_contact": 8, "sensitive_access": 10})}
    row.update(extra)
    return row
SIGNALS = [_signal(E1, "DLP-003", "carol.test", 5, dlp_ai_status="unauthorized", dlp_destination_type="personal_cloud",
                   dlp_file_classification="CONFIDENTIEL", dlp_classification_basis="path", dlp_file_count=200, dlp_bytes_transferred=3 * 1048576),
           _signal(E2, "DLP-028", "dave.test", 30, dlp_file_classification="INTERNE", dlp_classification_basis="default", dlp_session_count=40),
           _signal(E3, "DLP-017", "ip:192.0.2.7", 50, dlp_attribution="unknown", dlp_target_type="anyone_link", dlp_file_classification="CONFIDENTIEL",
                   dlp_classification_basis="path")]
MEMBERS = [{"timestamp": "2026-12-01T10:00:01.000Z", "dlp_event_id": M1, "user": "carol.test", "file_name": "plan-a.xlsx", "file_path": "Docs/Team/plan-a.xlsx",
            "host_name": "ws-test-01", "dlp_file_classification": "CONFIDENTIEL", "dlp_classification_basis": "path", "dlp_source_type": "onedrive",
            "dlp_signal": "file_sync"},
           {"timestamp": "2026-12-01T10:01:01.000Z", "dlp_event_id": M2, "user": "carol.test", "file_name": "notes.txt", "dlp_file_classification": "INTERNE",
            "dlp_source_type": "onedrive", "dlp_signal": "file_sync"}]
def named(path, user="alice", motif=MOTIF, reuse=False):
    headers = {"X-DLP-Motif": urllib.parse.quote(motif)}
    if reuse:
        headers["X-DLP-Reuse"] = "1"
    return headers
def test_priority_is_computed_from_the_rule_event_and_attribution_caps_it(dlp):
    high = dict(SIGNALS[0])
    assert dlp.dlp_priority(high)[0] == "a_regarder" and "destination_unauthorized" in dlp.dlp_priority(high)[2]
    assert dlp.dlp_priority(SIGNALS[1])[0] == "information"                               # an INTERNE default is not a judgement
    prio, points, why = dlp.dlp_priority(SIGNALS[2])
    assert prio == "normale" and points >= 4 and "attribution_unknown" in why             # unknown attribution never goes above normal
    assert dlp.dlp_priority({"dlp_severity": "ELEVE", "dlp_attribution": "deterministic"})[0] == "a_regarder"
    assert [dlp.dlp_confidence_band(v) for v in (10, 40, 70, None)] == ["low", "medium", "high", ""]
def test_signals_are_listed_by_priority_with_the_file_found_in_their_member_events(dlp):
    dlp.fake.signals, dlp.fake.members = list(SIGNALS), list(MEMBERS)
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/signals?days=7", headers=named("signals"))
        assert code == 200 and [r["dlp_event_id"] for r in body["rows"]] == [E1, E3, E2]
        assert body["counts"] == {"a_regarder": 1, "normale": 1, "information": 1} and body["total"] == 3 and body["capped"] is False
        first = body["rows"][0]
        assert first["priority"] == "a_regarder" and first["members"] == 2 and "member_ids" not in first and "dlp_member_event_ids" not in first
        assert first["file"] == {"name": "plan-a.xlsx", "path": "Docs/Team/plan-a.xlsx", "classification": "CONFIDENTIEL", "basis": "path", "more": 1}
        assert first["host"] == "ws-test-01" and first["confidence_band"] == "low"
        code, only, _ = call(dlp, base, "/m/api/dlp/signals?priority=a_regarder&min_class=CONFIDENTIEL", headers=named("signals"))
        assert [r["dlp_event_id"] for r in only["rows"]] == [E1] and only["counts"]["information"] == 0
        assert call(dlp, base, "/m/api/dlp/signals?attributed=known", headers=named("signals"))[1]["total"] == 2
        assert call(dlp, base, "/m/api/dlp/signals?rule=DLP-028", headers=named("signals"))[1]["total"] == 1
        page = call(dlp, base, "/m/api/dlp/signals?size=5&page=9", headers=named("signals"))[1]
        assert page["page"] == 1 and page["pages"] == 1
    scan = [c[1] for c in dlp.fake.calls if c[1].get("size") == dlp.DLP_SIGNAL_SCAN][0]
    assert set(scan["_source"]) == set(dlp.DLP_FIELDS) and scan["sort"] == [{"timestamp": "desc"}]
def test_named_views_use_the_same_guard_reason_and_journal_as_the_investigation(dlp, monkeypatch):
    dlp.fake.signals, dlp.fake.members = list(SIGNALS), list(MEMBERS)
    dlp.fake.people = [{"key": "carol.test", "doc_count": 5}]
    with serve(dlp.H) as base:
        for name in ("signals", "signal", "people", "files"):
            suffix = "?id=" + E1 if name == "signal" else ""
            path = "/m/api/dlp/" + name + suffix
            assert call(dlp, base, path, user=None)[0] == 401
            assert call(dlp, base, path)[0] == 400                                            # no reason
            assert call(dlp, base, path, headers=named(name, motif="short"))[0] == 400
            assert call(dlp, base, path, user="carol", headers=named(name))[0] == 403         # not in DLP_ANALYSTS
            assert call(dlp, base, path, headers=named(name))[0] == 200
        assert call(dlp, base, "/m/api/dlp/signals?priority=zzz", headers=named("signals"))[0] == 400
        assert call(dlp, base, "/m/api/dlp/signals?min_class=zzz", headers=named("signals"))[0] == 400
        assert call(dlp, base, "/m/api/dlp/signal?id=not-a-uuid", headers=named("signal"))[0] == 400
        assert call(dlp, base, "/m/api/dlp/people?sort=zzz", headers=named("people"))[0] == 400
        call(dlp, base, "/m/api/dlp/signals", headers=named("signals", reuse=True))
        _, journal, _ = call(dlp, base, "/m/api/dlp/consultations", user="admin1")
    assert journal["chain_ok"] is True
    consulted = [e for e in journal["entries"] if e["action"].startswith("dlp_consult_")]
    assert {e["action"] for e in consulted} == {"dlp_consult_signals", "dlp_consult_signal", "dlp_consult_people", "dlp_consult_files"}
    assert all(e["motif"] == MOTIF and e["result"].endswith("lignes") for e in consulted)
    assert all(e["extra"].get("motif_reuse") is None for e in consulted)                         # the server never records a reuse
    denied = {(e["actor"], e["action"], e["extra"]["code"]) for e in journal["entries"] if e["action"].startswith("dlp_denied_")}
    assert ("carol", "dlp_denied_signals", "role") in denied and ("alice", "dlp_denied_people", "bad_request") in denied
    monkeypatch.setattr(dlp, "DLP_CONSULT_FILE", "/nonexistent-dir/x/dlp-consult.jsonl")
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/signals", headers=named("signals"))
    assert code == 503 and body["error"] == "journal_unavailable" and "rows" not in body
def test_signal_sheet_returns_the_rule_explained_the_score_and_the_member_events(dlp):
    dlp.fake.signals, dlp.fake.members = [SIGNALS[0]], list(MEMBERS)
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/signal?id=" + E1, headers=named("signal"))
    assert code == 200
    sig, rule = body["signal"], body["rule"]
    assert sig["dlp_event_id"] == E1 and sig["priority"] == "a_regarder" and sig["dlp_window_start"] and sig["file"]["more"] == 1
    assert rule["id"] == "DLP-003" and rule["window_minutes"] == 15 and rule["description"]
    by_name = {t["name"]: t for t in rule["thresholds"]}
    assert by_name["sent_mib"]["unit"] == "MiB" and by_name["sent_mib"]["observed"] == 3.0 and by_name["sent_mib"]["default"] == 50
    assert body["score_ceiling"] == 40 and {"key": "attribution", "points": 4} in body["score_parts"] and all(p["key"] != "ceiling" for p in body["score_parts"])
    assert body["members"]["how"] == "engine" and body["members"]["returned"] == 2 and body["members"]["events"][0]["file_name"] == "plan-a.xlsx"
    assert body["context"]["same_person_signals_7d"] >= 0
    member_query = [c[1] for c in dlp.fake.calls if c[1].get("_source") and '"terms": {"dlp_event_id"' in json.dumps(c[1].get("query"))][0]
    assert member_query["sort"] == [{"timestamp": "asc"}] and set(member_query["_source"]) <= set(dlp.DLP_MEMBER_FIELDS)
def test_signal_without_a_member_list_is_matched_by_identity_and_window(dlp):
    old = {k: v for k, v in SIGNALS[0].items() if k not in ("dlp_member_event_ids", "dlp_window_start")}
    dlp.fake.signals, dlp.fake.members = [old], list(MEMBERS)
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/signal?id=" + E1, headers=named("signal"))
    assert body["members"]["how"] == "reconstructed" and body["members"]["returned"] == 2
    query = [c[1] for c in dlp.fake.calls if c[1].get("_source") and "must_not" in json.dumps(c[1].get("query")) and "dlp_identity_key" in json.dumps(c[1].get("query"))][0]
    assert {"term": {"dlp_identity_key": "carol.test"}} in query["query"]["bool"]["filter"]
def test_member_window_is_sent_in_the_index_time_format(dlp):
    # the index maps `timestamp` as "yyyy-MM-dd HH:mm:ss.SSS": any other form makes OpenSearch refuse the whole search (5xx sheet)
    stamp = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}")
    assert dlp._dlp_index_time("2026-12-01T10:05:00.000Z") == "2026-12-01 10:05:00.000"
    assert dlp._dlp_index_time("2026-12-01 10:20:09.100", 15) == "2026-12-01 10:05:09.100"
    assert dlp._dlp_index_time("not a date") is None and dlp._dlp_index_time(None) is None
    for window_start in (None, "2026-12-01T10:00:00.000Z"):
        old = {k: v for k, v in SIGNALS[0].items() if k != "dlp_member_event_ids"}
        old["timestamp"] = "2026-12-01 10:05:09.100"
        old["dlp_window_start"] = window_start
        dlp.fake.signals, dlp.fake.members = [old], list(MEMBERS)
        dlp.fake.calls.clear()
        with serve(dlp.H) as base:
            code, body, _ = call(dlp, base, "/m/api/dlp/signal?id=" + E1, headers=named("signal"))
        assert code == 200 and body["members"]["how"] == "reconstructed"
        query = [c[1] for c in dlp.fake.calls if "must_not" in json.dumps(c[1].get("query")) and "dlp_identity_key" in json.dumps(c[1].get("query"))][0]
        bounds = [f["range"]["timestamp"] for f in query["query"]["bool"]["filter"] if "range" in f][0]
        assert stamp.fullmatch(bounds["gte"]) and stamp.fullmatch(bounds["lte"])
def test_unknown_signal_is_a_clear_404(dlp):
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/signal?id=" + E2, headers=named("signal"))
    assert code == 404 and body["error"] == "not_found" and body["available"] is False
def test_people_are_ranked_and_addresses_are_kept_apart(dlp):
    def bucket(key, docs, signals=0, conf=0, ai=0):
        return {"key": key, "doc_count": docs, "signals": {"doc_count": signals}, "conf": {"doc_count": conf}, "strict": {"doc_count": 0},
                "ai": {"doc_count": ai, "s": {"value": ai}}, "cloud": {"doc_count": 0}, "ext": {"doc_count": 0}, "bytes": {"value": 2048},
                "files": {"value": 3}, "unk": {"doc_count": docs if key.startswith("ip:") else 0}, "last": {"value": 1.0, "value_as_string": "2026-12-01T10:00:00Z"},
                "disp": {"hits": {"hits": [{"_source": {"user": key + "-display"}}]}}}
    dlp.fake.people = [bucket("dave.test", 50), bucket("carol.test", 5, signals=2, conf=2, ai=9), bucket("ip:192.0.2.9", 80), bucket("app", 9)]
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/people?days=7", headers=named("people"))
        _, by_volume, _ = call(dlp, base, "/m/api/dlp/people?sort=events", headers=named("people"))
    assert [r["identity_key"] for r in body["rows"]] == ["carol.test", "dave.test"] and body["rows"][0]["priority"] == "a_regarder"
    assert body["rows"][0]["max_classification"] == "CONFIDENTIEL" and body["rows"][0]["ai_sessions"] == 9 and body["rows"][0]["user"] == "carol.test-display"
    assert [r["identity_key"] for r in body["unattributed"]] == ["ip:192.0.2.9", "app"] and body["unattributed_total"] == 2
    assert [r["identity_key"] for r in by_volume["rows"]] == ["dave.test", "carol.test"]
def test_files_are_ranked_by_sensitivity_and_interface_files_are_left_out(dlp):
    def bucket(name, docs, conf=0, ext=0):
        return {"key": name, "doc_count": docs, "where": {"hits": {"hits": [{"_source": {"file_path": "Docs/" + name, "dlp_source_type": "sharepoint",
                "dlp_file_classification": "INTERNE", "dlp_classification_basis": "default"}}]}}, "users": {"value": 2}, "who": _buckets(("carol.test", 2)),
                "cat": _buckets(("share", docs)), "to": _buckets(("guest@example.test", ext)), "conf": {"doc_count": conf}, "strict": {"doc_count": 0},
                "ext": {"doc_count": ext}, "last": {"value": 1.0, "value_as_string": "2026-12-01T10:00:00Z"}}
    dlp.fake.files = [bucket("many-reads.xlsx", 90), bucket("plan.xlsx", 4, conf=4, ext=1)]
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/files?min_class=CONFIDENTIEL", headers=named("files"))
        call(dlp, base, "/m/api/dlp/files?noise=1", headers=named("files"))
    assert [r["file_name"] for r in body["rows"]] == ["plan.xlsx", "many-reads.xlsx"]
    assert body["rows"][0]["classification"] == "CONFIDENTIEL" and body["rows"][0]["file_path"] == "Docs/plan.xlsx" and body["noise_hidden"] is True
    queries = [c[1]["query"] for c in dlp.fake.calls if "files" in (c[1].get("aggs") or {})]
    assert {"terms": {"file_name": dlp.DLP_NOISE_NAMES}} in queries[0]["bool"]["must_not"] and not any(
        {"terms": {"file_name": dlp.DLP_NOISE_NAMES}} in q["bool"].get("must_not", []) for q in queries[1:])
    assert {"terms": {"dlp_file_classification": ["CONFIDENTIEL", "STRICTEMENT_CONFIDENTIEL"]}} in queries[0]["bool"]["filter"]
def test_overview_counters_are_separate_objects_and_the_priority_is_counted(dlp):
    dlp.fake.signals = list(SIGNALS)
    with serve(dlp.H) as base:
        _, body, _ = call(dlp, base, "/m/api/dlp/overview?days=7")
    assert body["total"] == 7 and body["activities"] == 11 and body["sessions"] == 34
    assert body["people_identified"] == 4 and body["addresses_unattributed"] == 2 and body["by_priority"] == {"a_regarder": 1, "normale": 1, "information": 1}
    assert "user" not in json.dumps(body)
def test_rule_book_explains_every_rule_without_a_name(dlp):
    with serve(dlp.H) as base:
        code, body, _ = call(dlp, base, "/m/api/dlp/rules")
    assert code == 200 and len(body["rules"]) == 38
    rule = [r for r in body["rules"] if r["id"] == "DLP-013"][0]
    assert rule["window_minutes"] == 10 and rule["description"] and rule["thresholds"][0]["unit"] == "files" and rule["state"] == "burn_in"
def test_signal_recipient_list_is_returned_by_the_dlp_views(dlp):
    # 23/12/2026 (review): rule events carry their recipients in dlp_target_list, never in dlp_target_account (aggregated)
    assert "dlp_target_list" in dlp.DLP_FIELDS and "dlp_target_account" in dlp.DLP_FIELDS
def test_ai_view_counts_dlp_038_among_the_chain_rules(dlp):
    dlp.get_dlp_ai(30)
    body = next(b for _i, b in dlp.fake.calls if "svc" in (b.get("aggs") or {}))
    chain = body["aggs"]["chain"]["filter"]["terms"]["dlp_rule_id"]
    assert "DLP-038" in chain and "DLP-034" not in chain       # DLP-034 is a deletion chain: never in the AI view's scope
