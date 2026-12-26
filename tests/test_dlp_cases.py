"""Qualification of DLP signals by the analyst: store, route, journal, reopening, statistics, and the mute-button guard."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import re
import stat
import threading
import urllib.error
import urllib.parse
import urllib.request
import pytest
ROOT = Path(__file__).resolve().parents[1]
MOTIF = "Reviewed with the owner, normal weekly export"
E1, E2 = ("11111111-1111-4111-8111-11111111111%d" % i for i in (1, 2))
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
def call(api, base, path, user="alice", method="GET", body=None, headers=None, origin=True):
    hdr = dict(headers or {})
    if user:
        hdr["Cookie"] = "oms_session=" + api.sign_session(user)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdr["Content-Type"] = "application/json"
        if origin:
            hdr["Origin"] = "http://127.0.0.1"
    request = urllib.request.Request(base + path, headers=hdr, method=method, data=data)
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.load(error)
        except ValueError:
            return error.code, {}
def case(api, base, action, ids, motif=MOTIF, value="", user="alice", **kw):
    return call(api, base, "/m/api/dlp/case", user=user, method="POST", body=dict({"action": action, "ids": ids, "motif": motif, "value": value}), **kw)
def signals(api, base, query="", motif=MOTIF):
    headers = {"X-DLP-Motif": urllib.parse.quote(motif)}
    return call(api, base, "/m/api/dlp/signals?days=7" + query, headers=headers)
def state_of(api, base, cid):
    return [r for r in signals(api, base)[1]["rows"] if r["dlp_correlation_id"] == cid][0]["case_status"]
def _signal(event_id, cid, rule="DLP-009", confidence=19, minute=5, **extra):
    row = {"timestamp": "2026-12-01T10:%02d:09.100Z" % minute, "user": "carol.test", "dlp_identity_key": "carol.test", "dlp_event_id": event_id,
           "dlp_rule_id": rule, "dlp_category": "ai_transfer", "dlp_severity": "INFO", "dlp_confidence": confidence,
           "dlp_evidence_level": "n2_transfer", "dlp_observation": "observed", "dlp_attribution": "deterministic", "dlp_correlation_id": cid}
    row.update(extra)
    return row
class FakeSearch:
    """Answers the searches of the signal list, the signal sheet and the case lookup; every request is recorded."""
    def __init__(self):
        self.signals = [_signal(E1, "chain-1"), _signal(E2, "chain-2", rule="DLP-017", minute=20)]
        self.calls = []
    def __call__(self, index, body):
        self.calls.append((index, body))
        text = json.dumps(body.get("query") or {})
        aggs = body.get("aggs") or {}
        def result(rows, total=None):
            return {"hits": {"total": {"value": len(rows) if total is None else total, "relation": "eq"}, "hits": [{"_source": r} for r in rows]},
                    "_shards": {"total": 1, "successful": 1, "failed": 0}}
        if aggs:
            return dict(result([]), aggregations={k: {"buckets": [], "value": 0} for k in aggs})
        if '"terms": {"dlp_correlation_id"' in text:
            wanted = next(iter(body["query"]["bool"]["filter"][-1]["terms"]["dlp_correlation_id"]), None)
            ids = body["query"]["bool"]["filter"][-1]["terms"]["dlp_correlation_id"]
            return result([s for s in self.signals if s["dlp_correlation_id"] in ids])
        if '"term": {"dlp_event_id"' in text:
            return result([s for s in self.signals if s["dlp_event_id"] in text])
        if body.get("size", 0) >= 1000 and "dlp_rule_id" in text:
            return result(self.signals)
        return result([{}] * 3, 3)
@pytest.fixture
def dlp(api, monkeypatch, tmp_path):
    monkeypatch.setattr(api, "DLP_SITE_DIR", str(tmp_path / "dlp-site"))
    monkeypatch.setattr(api, "DLP_CATALOGUE", str(ROOT / "docs" / "dlp" / "rules-catalogue.json"))      # never the production checkout
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    monkeypatch.setattr(api, "SOC_ADMINS", {"admin1"})
    monkeypatch.setattr(api, "DLP_ANALYSTS", {"alice", "bob"})
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    monkeypatch.setattr(api, "REDACT", False)
    api._CACHE.clear()
    api.fake = FakeSearch()
    monkeypatch.setattr(api, "os_search", api.fake)
    return api
def journal(api):
    return api.audit_read(100, api.DLP_CONSULT_FILE)
def store(api):
    return json.loads(Path(api.DLP_CASES_FILE).read_text(encoding="utf-8"))
# ------------------------------------------------------------------------------------------------ inactive by default
def test_without_the_site_setting_there_is_no_route_no_field_and_no_file(api, monkeypatch):
    assert api.DLP_CASES_ENABLED is False
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    monkeypatch.setattr(api, "DLP_ANALYSTS", {"alice"})
    monkeypatch.setattr(api, "REDACT", False)
    monkeypatch.setattr(api, "os_search", FakeSearch())
    api._CACHE.clear()
    with serve(api.H) as base:
        code, body = case(api, base, "take", ["chain-1"])
        assert code == 404 and body["error"] == "feature_disabled"
        assert call(api, base, "/m/api/dlp/cases")[0] == 404
        code, body = signals(api, base)
        assert code == 200 and body["rows"] and not any(k.startswith("case_") for r in body["rows"] for k in r) and "case_counts" not in body
        assert "cases_enabled" not in call(api, base, "/m/api/dlp/status")[1]
        assert signals(api, base, "&case=todo")[0] == 200            # the filter is ignored, never an error
    assert not Path(api.DLP_CASES_FILE).exists()
def test_the_route_needs_a_session_and_a_same_origin_post(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "take", ["chain-1"], user=None)[0] == 401
        assert case(dlp, base, "take", ["chain-1"], origin=False)[0] == 403
        assert call(dlp, base, "/m/api/dlp/case")[0] == 404         # GET is not a route
    assert not Path(dlp.DLP_CASES_FILE).exists()
def test_only_listed_dlp_analysts_may_qualify_and_the_refusal_is_traced(dlp):
    with serve(dlp.H) as base:
        code, body = case(dlp, base, "take", ["chain-1"], user="mallory")
    assert code == 403 and body["error"] == "forbidden" and not Path(dlp.DLP_CASES_FILE).exists()
    last = journal(dlp)["entries"][0]
    assert last["action"] == "dlp_denied_case" and last["actor"] == "mallory" and last["extra"] == {"code": "role"}
# ------------------------------------------------------------------------------------------------ reason and journal
def test_a_reason_is_required_for_every_action_and_nothing_is_written_without_it(dlp):
    with serve(dlp.H) as base:
        for action, value in (("take", ""), ("status", "in_progress"), ("verdict", "legitimate"), ("close", "legitimate"), ("note", "")):
            for motif in ("", "too short", "x" * 301):
                code, body = case(dlp, base, action, ["chain-1"], motif=motif, value=value)
                assert code == 400 and body["error"] == "motif_required", (action, motif)
    assert not Path(dlp.DLP_CASES_FILE).exists()
def test_every_action_is_written_to_the_chained_journal_before_the_answer(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "take", ["chain-1"])[0] == 200
        assert case(dlp, base, "close", ["chain-1"], value="false_positive", motif="Backup tool, confirmed by the owner")[0] == 200
    j = journal(dlp)
    assert j["chain_ok"] and [e["action"] for e in j["entries"]] == ["dlp_case_close", "dlp_case_take"]
    newest = j["entries"][0]
    assert newest["actor"] == "alice" and newest["motif"] == "Backup tool, confirmed by the owner" and newest["target"] == "dlp_case:chain-1"
    assert newest["extra"] == {"value": "false_positive", "count": 1, "ids": ["chain-1"]}
def test_a_journal_failure_refuses_the_action_and_leaves_the_register_untouched(dlp, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError("disk")
    monkeypatch.setattr(dlp, "audit_append", broken)
    with serve(dlp.H) as base:
        code, body = case(dlp, base, "take", ["chain-1"])
    assert code == 503 and body["error"] == "journal_unavailable" and not Path(dlp.DLP_CASES_FILE).exists()
def test_the_register_is_private_to_the_service_account(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "take", ["chain-1"])[0] == 200
    assert stat.S_IMODE(Path(dlp.DLP_CASES_FILE).stat().st_mode) == 0o600
# ------------------------------------------------------------------------------------------------ states, verdicts, closing
def test_take_note_and_status_follow_the_case_and_keep_a_history(dlp):
    with serve(dlp.H) as base:
        code, body = case(dlp, base, "take", ["chain-1"], user="bob")
        assert code == 200 and body["case"]["status"] == "in_progress" and body["case"]["assignee"] == "bob"
        assert case(dlp, base, "note", ["chain-1"], motif="Asked the manager, waiting for an answer")[0] == 200
        assert case(dlp, base, "status", ["chain-1"], value="new", motif="Released, someone else will look")[0] == 200
    c = store(dlp)["chain-1"]
    assert c["status"] == "new" and c["rule"] == "DLP-009" and [h["action"] for h in c["history"]] == ["take", "note", "status"]
    assert c["history"][1]["motif"] == "Asked the manager, waiting for an answer" and c["history"][0]["by"] == "bob"
def test_closing_needs_a_firm_verdict(dlp):
    with serve(dlp.H) as base:
        code, body = case(dlp, base, "status", ["chain-1"], value="closed")
        assert code == 400 and body["error"] == "verdict_required"
        assert case(dlp, base, "close", ["chain-1"], value="undetermined")[1]["error"] == "verdict_required"
        assert case(dlp, base, "close", ["chain-1"], value="nonsense")[1]["error"] == "bad_request"
        assert case(dlp, base, "verdict", ["chain-1"], value="undetermined", motif="Needs the HR view first")[0] == 200
        assert case(dlp, base, "status", ["chain-1"], value="closed")[1]["error"] == "verdict_required"      # to follow is not a verdict
        assert case(dlp, base, "verdict", ["chain-1"], value="policy_breach", motif="Breach of the sharing rule, no leak")[0] == 200
        code, body = case(dlp, base, "status", ["chain-1"], value="closed", motif="Handled with the manager, closed")
        assert code == 200 and body["case"]["status"] == "closed" and body["case"]["verdict"] == "policy_breach" and body["case"]["closed_ts"]
def test_a_qualification_never_touches_the_person_or_the_system(dlp, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a qualification must not call another service")
    for name in ("triage_fp_add", "soar_block", "_graylog"):
        monkeypatch.setattr(dlp, name, forbidden, raising=False)
    with serve(dlp.H) as base:
        assert case(dlp, base, "close", ["chain-1"], value="false_positive")[0] == 200
    assert set(store(dlp)) == {"chain-1"}
# ------------------------------------------------------------------------------------------------ bulk, unknown signals
def test_a_bulk_qualification_is_all_or_nothing(dlp):
    with serve(dlp.H) as base:
        code, body = case(dlp, base, "close", ["chain-1", "chain-2", "chain-unknown"], value="false_positive")
        assert code == 404 and body["error"] == "unknown_signal" and "chain-unknown" in body["message"]
        assert not Path(dlp.DLP_CASES_FILE).exists()
        code, body = case(dlp, base, "close", ["chain-1", "chain-2"], value="false_positive")
        assert code == 200 and body["updated"] == 2 and set(body["cases"]) == {"chain-1", "chain-2"}
    entries = [e for e in journal(dlp)["entries"] if e["action"] == "dlp_case_close"]
    assert len(entries) == 1 and entries[0]["extra"]["count"] == 2 and entries[0]["target"] == "dlp_case:2 signaux"
def test_invalid_identifiers_and_oversized_lists_are_refused(dlp):
    with serve(dlp.H) as base:
        for ids in ([], ["bad id with spaces"], [None], "chain-1", ["x"] * 0, ["c%d" % i for i in range(501)], [{"a": 1}]):
            code, body = case(dlp, base, "take", ids)
            assert code == 400 and body["error"] == "bad_request", ids
        assert case(dlp, base, "explode", ["chain-1"])[1]["error"] == "bad_request"
def test_search_lookup_uses_the_current_version_of_each_chain_only(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "take", ["chain-1"])[0] == 200
    lookups = [c for c in dlp.fake.calls if '"terms": {"dlp_correlation_id"' in json.dumps(c[1].get("query"))]
    assert len(lookups) == 1 and lookups[0][0] == dlp.DLP_INDEX
    assert "dlp_event_id" in json.dumps(lookups[0][1]["query"]["bool"].get("must_not", [])) or "must_not" not in lookups[0][1]["query"]["bool"]
# ------------------------------------------------------------------------------------------------ reading
def test_the_signal_list_shows_the_state_and_filters_on_it(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "take", ["chain-1"], user="bob")[0] == 200
        assert case(dlp, base, "close", ["chain-2"], value="legitimate")[0] == 200
        code, body = signals(dlp, base)
        by_chain = {r["dlp_correlation_id"]: r for r in body["rows"]}
        assert by_chain["chain-1"]["case_status"] == "in_progress" and by_chain["chain-1"]["case_assignee"] == "bob"
        assert by_chain["chain-2"]["case_status"] == "closed" and by_chain["chain-2"]["case_verdict"] == "legitimate"
        assert body["case_counts"] == {"new": 0, "in_progress": 1, "reopened": 0, "closed": 1}
        assert [r["dlp_correlation_id"] for r in signals(dlp, base, "&case=todo")[1]["rows"]] == ["chain-1"]
        assert [r["dlp_correlation_id"] for r in signals(dlp, base, "&case=closed")[1]["rows"]] == ["chain-2"]
        assert len(signals(dlp, base, "&case=all")[1]["rows"]) == 2
        assert signals(dlp, base, "&case=bogus")[0] == 400
    assert any(e["target"].endswith("dossier=todo") for e in journal(dlp)["entries"])         # the filter used is part of the consultation trace
def test_a_closed_chain_is_reopened_when_a_stronger_version_arrives(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "close", ["chain-1"], value="legitimate")[0] == 200
        dlp.fake.signals[0] = _signal(E1, "chain-1", confidence=22)                                  # +3: same story
        assert state_of(dlp, base, "chain-1") == "closed"
        dlp.fake.signals[0] = _signal(E1, "chain-1", confidence=24)                                  # +5: reopened
        row = [r for r in signals(dlp, base, "&case=todo")[1]["rows"] if r["dlp_correlation_id"] == "chain-1"][0]
        assert row["case_status"] == "reopened" and row["case_verdict"] == "legitimate"
        dlp.fake.signals[0] = _signal(E1, "chain-1", confidence=19, dlp_file_classification="CONFIDENTIEL")   # a more sensitive file
        assert state_of(dlp, base, "chain-1") == "reopened"
        dlp.fake.signals[0] = _signal(E1, "chain-1", confidence=19, dlp_severity="ELEVE")
        assert state_of(dlp, base, "chain-1") == "reopened"
        assert case(dlp, base, "take", ["chain-1"], motif="Looking at the new version now")[1]["case"]["status"] == "in_progress"
    assert "closed_at" not in store(dlp)["chain-1"]
def test_the_signal_sheet_carries_the_case_and_its_history(dlp):
    dlp.fake.signals[0]["dlp_member_event_ids"] = ""
    with serve(dlp.H) as base:
        assert case(dlp, base, "note", ["chain-1"], motif="Owner confirms a scheduled export")[0] == 200
        code, body = call(dlp, base, "/m/api/dlp/signal?id=" + E1, headers={"X-DLP-Motif": urllib.parse.quote(MOTIF)})
    assert code == 200 and body["case"]["id"] == "chain-1" and body["case"]["enabled"] and "false_positive" in body["case"]["verdicts"]
    assert body["case"]["history"][-1]["motif"] == "Owner confirms a scheduled export"
def test_a_damaged_register_is_flagged_on_the_list_and_the_sheet_not_shown_as_untouched(dlp):
    dlp.fake.signals[0]["dlp_member_event_ids"] = ""
    with serve(dlp.H) as base:
        assert signals(dlp, base)[1]["case_register_reset"] is False               # healthy or missing register: no warning
        Path(dlp.DLP_CASES_FILE).parent.mkdir(parents=True, exist_ok=True)
        Path(dlp.DLP_CASES_FILE).write_text("{not json", encoding="utf-8")
        code, body = signals(dlp, base)
        sheet = call(dlp, base, "/m/api/dlp/signal?id=" + E1, headers={"X-DLP-Motif": urllib.parse.quote(MOTIF)})[1]
    assert code == 200 and body["case_counts"]["new"] == 2 and body["case_register_reset"] is True
    assert sheet["case"]["register_reset"] is True
    assert list(Path(dlp.DLP_CASES_FILE).parent.glob("dlp-cases.json.corrupt-*"))     # the damaged file is kept, never replaced silently
    assert "register_reset" in (ROOT / "mobile" / "soc" / "app-dlp-cases.js").read_text(encoding="utf-8")
# ------------------------------------------------------------------------------------------------ statistics and proposals
def test_statistics_per_rule_and_an_exception_is_only_ever_proposed(dlp):
    cases = {}
    for n in range(5):
        cases["fp-%d" % n] = {"status": "closed", "verdict": "false_positive", "rule": "DLP-009"}
    cases["ok-1"] = {"status": "closed", "verdict": "legitimate", "rule": "DLP-009"}
    for n in range(4):
        cases["few-%d" % n] = {"status": "closed", "verdict": "false_positive", "rule": "DLP-017"}
    cases["open-1"] = {"status": "new", "rule": "DLP-017"}
    Path(dlp.DLP_CASES_FILE).parent.mkdir(parents=True, exist_ok=True)
    Path(dlp.DLP_CASES_FILE).write_text(json.dumps(cases), encoding="utf-8")
    with serve(dlp.H) as base:
        code, body = call(dlp, base, "/m/api/dlp/cases")
        assert call(dlp, base, "/m/api/dlp/cases", user="mallory")[0] == 403
    assert code == 200 and body["total"] == 11 and body["by_status"] == {"new": 1, "in_progress": 0, "closed": 10}
    rules = {r["id"]: r for r in body["rules"]}
    assert rules["DLP-009"]["qualified"] == 6 and rules["DLP-009"]["false_positive_share"] == 0.83 and rules["DLP-009"]["title"]
    assert [p["rule"] for p in body["proposals"]] == ["DLP-009"]          # 4 false positives on DLP-017 stay under the minimum of 5
    assert "chain" not in json.dumps(body) and "fp-0" not in json.dumps(body)             # no identifier, no name, no path
    assert not Path(dlp.DLP_SITE_DIR, "exceptions.json").exists()

def test_the_case_route_is_the_only_dlp_write_route(dlp):
    src = (ROOT / "mobile" / "omni-mobile-api.py").read_text(encoding="utf-8")
    post = src[src.index("    def _post(self):"):]
    post = post[:post.index("\n    def ", 10)]
    assert re.findall(r'"/m/api/dlp/[a-z-]*"', post) == ['"/m/api/dlp/case"']
    with serve(dlp.H) as base:
        for path in ("status", "overview", "signals", "signal", "cases", "investigate", "admin", "consultations"):
            assert call(dlp, base, "/m/api/dlp/" + path, method="POST", body={"action": "take"})[0] == 404, path
    assert not Path(dlp.DLP_CASES_FILE).exists()

# ------------------------------------------------------------------------------------------------ CSV export of the register
def export(api, base, user="admin1", motif=MOTIF):
    headers = {"X-DLP-Motif": urllib.parse.quote(motif), "Cookie": "oms_session=" + api.sign_session(user)} if user else {}
    request = urllib.request.Request(base + "/m/api/dlp/cases/export", headers=headers)
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode("utf-8"), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8"), error.headers
def test_the_register_export_is_for_administrators_with_a_reason_and_is_journaled(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "take", ["chain-1"], user="bob")[0] == 200
        assert case(dlp, base, "close", ["chain-2"], value="false_positive", motif="=HYPERLINK(\"http://x.example\") weekly export", user="alice")[0] == 200
        assert export(dlp, base, user="alice")[0] == 403                          # an analyst is not an administrator
        assert export(dlp, base, user=None)[0] == 401
        assert export(dlp, base, motif="short")[0] == 400
        code, text, headers = export(dlp, base)
    assert code == 200 and headers["Content-Type"] == "text/csv; charset=utf-8" and headers["Content-Disposition"].startswith('attachment; filename="dlp-qualifications-')
    lines = text.lstrip("\ufeff").splitlines()
    assert lines[0].startswith("chain_id,rule,status,verdict,assignee,opened,updated,closed,actions,last_action,last_by,last_reason") and len(lines) == 3
    assert lines[1].startswith("chain-1,DLP-009,in_progress,,bob,") and lines[2].startswith("chain-2,DLP-017,closed,false_positive,,") and ",close,alice," in lines[2]
    assert "'=HYPERLINK" in lines[2] and ",=HYPERLINK" not in lines[2]            # spreadsheet formulas are neutralised
    entry = journal(dlp)["entries"][0]
    assert entry["action"] == "dlp_case_export" and entry["actor"] == "admin1" and entry["motif"] == MOTIF and entry["result"] == "2 lignes"
def test_the_register_export_does_not_exist_without_the_setting_and_needs_the_journal(dlp, monkeypatch):
    with serve(dlp.H) as base:
        def broken(*args, **kwargs):
            raise OSError("disk")
        monkeypatch.setattr(dlp, "dlp_consult_append", broken)
        code, text, _ = export(dlp, base)
        assert code == 503 and "chain" not in text
        monkeypatch.setattr(dlp, "DLP_CASES_ENABLED", False)
        assert export(dlp, base)[0] == 404
