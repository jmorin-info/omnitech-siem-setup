"""DLP qualification, degraded cases (24 December 2026): an unreachable register no longer takes the whole DLP page down,
"to follow" on a closed case reopens it, and the state filter only exists when the qualification is switched on.
Same offline fixtures as test_dlp_cases (fake search, state in tmp_path)."""
import json
import urllib.parse
from pathlib import Path
import pytest
from test_dlp_cases import E1, MOTIF, FakeSearch, call, case, dlp, journal, serve, signals, store  # noqa: F401 (dlp is a fixture)
def sheet(api, base):
    return call(api, base, "/m/api/dlp/signal?id=" + E1, headers={"X-DLP-Motif": urllib.parse.quote(MOTIF)})
@pytest.fixture()
def unreachable(dlp, monkeypatch):
    """The register exists but cannot be read (rights, disk): every read raises an input/output error."""
    def broken():
        raise PermissionError(13, "Permission denied", dlp.DLP_CASES_FILE)
    monkeypatch.setattr(dlp, "dlp_cases_read", broken)
    return dlp
# ----------------------------------------------------------------------------- unreachable register
def test_an_unreachable_register_leaves_the_signal_list_readable_with_an_error_flag(unreachable):
    with serve(unreachable.H) as base:
        code, body = signals(unreachable, base)
        assert code == 200 and len(body["rows"]) == 2 and body["case_register_error"] is True
        assert not any(k.startswith("case_") for r in body["rows"] for k in r) and "case_counts" not in body
        code, body = signals(unreachable, base, "&case=closed")           # the state filter cannot apply: nothing is hidden
        assert code == 200 and len(body["rows"]) == 2 and body["case_register_error"] is True
        assert signals(unreachable, base, "&case=bogus")[0] == 400        # the parameter is still validated while the feature is on
def test_an_unreachable_register_leaves_the_signal_sheet_readable_without_the_qualification_section(unreachable):
    unreachable.fake.signals[0]["dlp_member_event_ids"] = ""
    with serve(unreachable.H) as base:
        code, body = sheet(unreachable, base)
    assert code == 200 and body["signal"] and "case" not in body and body["case_register_error"] is True
def test_a_healthy_register_carries_no_error_flag(dlp):
    dlp.fake.signals[0]["dlp_member_event_ids"] = ""
    with serve(dlp.H) as base:
        code, body = signals(dlp, base)
        assert code == 200 and "case_register_error" not in body and body["case_counts"]["new"] == 2
        assert "case_register_error" not in sheet(dlp, base)[1]
def test_the_register_endpoints_still_refuse_when_the_register_is_unreachable(unreachable, monkeypatch):
    """Statistics and export are about the register itself: an honest refusal, not an empty answer."""
    with serve(unreachable.H) as base:
        code, body = call(unreachable, base, "/m/api/dlp/cases", headers={"X-DLP-Motif": urllib.parse.quote(MOTIF)})
    assert code == 503 and body["error"] == "cases_unavailable"
def test_the_degraded_list_is_still_written_to_the_consultation_journal(unreachable):
    with serve(unreachable.H) as base:
        assert signals(unreachable, base)[0] == 200
    assert journal(unreachable), "a nominative consultation must leave its line even when the register is unreachable"
# ----------------------------------------------------------------------------- "to follow" on a closed case
def test_to_follow_on_a_closed_case_puts_it_back_in_progress(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "close", ["chain-1"], value="legitimate", motif="Scheduled export confirmed by the owner")[1]["case"]["status"] == "closed"
        code, body = case(dlp, base, "verdict", ["chain-1"], value="undetermined", motif="New information, needs another look")
        assert code == 200 and body["case"]["status"] == "in_progress" and body["case"]["verdict"] == "undetermined"
        assert body["case"]["closed_ts"] is None
        assert [r["dlp_correlation_id"] for r in signals(dlp, base, "&case=closed")[1]["rows"]] == []
        assert "chain-1" in [r["dlp_correlation_id"] for r in signals(dlp, base, "&case=todo")[1]["rows"]]
    c = store(dlp)["chain-1"]
    assert c["status"] == "in_progress" and "closed_ts" not in c and "closed_at" not in c
    assert [(h["action"], h["value"]) for h in c["history"]] == [("close", "legitimate"), ("verdict", "undetermined")]
    assert c["history"][-1]["motif"] == "New information, needs another look"
def test_a_firm_verdict_on_a_closed_case_keeps_it_closed(dlp):
    with serve(dlp.H) as base:
        assert case(dlp, base, "close", ["chain-1"], value="legitimate", motif="Scheduled export confirmed by the owner")[0] == 200
        code, body = case(dlp, base, "verdict", ["chain-1"], value="false_positive", motif="Rule matched a test file only")
    assert code == 200 and body["case"]["status"] == "closed" and body["case"]["verdict"] == "false_positive"
    assert store(dlp)["chain-1"]["closed_ts"]
def test_no_closed_case_can_keep_the_verdict_to_follow(dlp):
    with serve(dlp.H) as base:
        for cid in ("chain-1", "chain-2"):
            assert case(dlp, base, "close", [cid], value="policy_breach", motif="Breach of the sharing rule, no leak")[0] == 200
        assert case(dlp, base, "verdict", ["chain-1", "chain-2"], value="undetermined", motif="Both need the HR view first")[0] == 200
    assert not [c for c in store(dlp).values() if c["status"] == "closed" and c["verdict"] == "undetermined"]
# ----------------------------------------------------------------------------- the state filter exists only with the feature
@pytest.mark.parametrize("value", ["bogus", "todo", "closed", "x" * 200, "%00"])
def test_without_the_setting_the_case_parameter_is_ignored_whatever_its_value(api, monkeypatch, value):
    assert api.DLP_CASES_ENABLED is False
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    monkeypatch.setattr(api, "DLP_ANALYSTS", {"alice"})
    monkeypatch.setattr(api, "REDACT", False)
    monkeypatch.setattr(api, "os_search", FakeSearch())
    api._CACHE.clear()
    with serve(api.H) as base:
        plain = signals(api, base)
        code, body = signals(api, base, "&case=" + value)
    assert code == 200 and body["rows"] == plain[1]["rows"] and not any(k.startswith("case") for k in body)
    assert "dossier=" not in json.dumps(api.audit_read(100, api.DLP_CONSULT_FILE), ensure_ascii=False)
    assert not Path(api.DLP_CASES_FILE).exists()
