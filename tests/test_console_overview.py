"""Overview and detections API: distinct objects, scopes, explicit windows, real totals (refonte lot 6)."""
import json

import pytest


def _fake_search(monkeypatch, api, responder, calls=None):
    def fake(index, body):
        if calls is not None:
            calls.append(body)
        return responder(body)
    monkeypatch.setattr(api, "os_search", fake)


def test_scope_clauses_separate_behaviour_from_threat_intelligence(api):
    ti = {"term": {"alert_tag": api.TI_TAG}}
    assert api._scope_clauses("behavior") == ([], [ti])
    assert api._scope_clauses("ti") == ([ti], [])
    assert api._scope_clauses("all") == ([], [])
    assert api._scope_clauses("anything else") == ([], [])


def test_overview_counts_report_distinct_entities_and_hosts(api, monkeypatch):
    def responder(body):
        text = json.dumps(body)
        if "ueba_score" in text:
            return {"hits": {"total": {"value": 2700}}, "aggregations": {"e": {"value": 63}}}
        if "vuln_kev" in text:
            return {"hits": {"total": {"value": 540}}, "aggregations": {"h": {"value": 57}}}
        return {"hits": {"total": {"value": 20000}}, "aggregations": {"ti": {"doc_count": 13000}}}
    _fake_search(monkeypatch, api, responder)
    counts = api._overview_counts("now-24h")
    assert counts["detections"] == 20000 and counts["ti"] == 13000 and counts["behavior"] == 7000
    assert counts["ueba_entities"] == 63 and counts["ueba_documents"] == 2700
    assert counts["kev_hosts"] == 57 and counts["kev_findings"] == 540


def test_critical_situations_count_one_situation_for_many_documents(api, monkeypatch):
    incidents = [
        {"id": "a1", "k": "one", "severity": "critical"},
        {"id": "a2", "k": "one", "severity": "critical"},
        {"id": "a3", "k": "one", "severity": "critical"},
        {"id": "b1", "k": "two", "severity": "critical"},
        {"id": "c1", "k": "three", "severity": "low"},
    ]
    monkeypatch.setattr(api, "_case_incidents", lambda limit, days: incidents)
    monkeypatch.setattr(api, "_case_key", lambda inc: inc["k"])
    monkeypatch.setattr(api, "load_cases", lambda: {"b1": {"status": "closed"}})
    result = api._critical_situations(7)
    assert result["critical"] == 2            # two situations, not four documents
    assert result["critical_open"] == 1       # the second one is closed
    assert result["documents"] == 4 and result["window_days"] == 7


def test_trend_from_an_empty_period_is_new_not_plus_one_hundred_percent(api):
    assert api._trend(5, 0, "24 h")["dir"] == "new"
    assert api._trend(0, 0, "24 h")["dir"] == "flat"
    assert api._trend(150, 100, "24 h")["pct"] == 50
    assert api._trend(5, 0, "24 h")["window"] == "24 h"


def test_timeseries_instants_are_iso_utc(api, monkeypatch):
    _fake_search(monkeypatch, api, lambda body: {"aggregations": {"h": {"buckets": [
        {"key": 1766318400000, "doc_count": 4}, {"key": 1766322000000, "doc_count": 6}]}}})
    series = api.get_timeseries("behavior")
    assert [row["n"] for row in series] == [4, 6]
    assert all(row["t"].endswith("Z") and "T" in row["t"] for row in series)


def test_detections_are_bounded_and_carry_the_real_total(api, monkeypatch):
    calls = []
    hit = {"_id": "abc123", "_index": "omni-2026.12.21", "_source": {
        "timestamp": "2026-12-21 08:00:01.000", "alert_tag": "some_rule", "mitre_technique": "T1059",
        "event_source": "linux", "user": "someone", "short_message": "x" * 3000, "host": "host-1"}}
    _fake_search(monkeypatch, api, lambda body: {"hits": {"total": {"value": 3456}, "hits": [hit]},
                                                 "aggregations": {"ti": {"doc_count": 12}}}, calls)
    out = api.get_detections(days=99, offset=-5, size=1000, kind="unknown", q="a" * 500)
    body = calls[0]
    assert body["from"] == 0 and body["size"] == api.DETECTION_PAGE_MAX
    assert body["track_total_hits"] is True
    assert body["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"] == "now-7d"
    assert out["total"] == 3456 and out["window_days"] == 7 and out["kind"] == "all"
    assert len(out["query"]) == 120
    item = out["items"][0]
    assert item["id"] == "abc123" and item["index"] == "omni-2026.12.21" and len(item["msg"]) == 2000
    assert item["fields"]["host"]


def test_detections_scope_excludes_threat_intelligence_by_default_kind(api, monkeypatch):
    calls = []
    _fake_search(monkeypatch, api, lambda body: {"hits": {"total": {"value": 0}, "hits": []}}, calls)
    api.get_detections(kind="behavior")
    assert {"term": {"alert_tag": api.TI_TAG}} in calls[0]["query"]["bool"]["must_not"]
    api.get_detections(kind="ti")
    assert {"term": {"alert_tag": api.TI_TAG}} in calls[1]["query"]["bool"]["must"]


def test_positional_signature_used_by_the_check_tool_is_kept(api, monkeypatch):
    _fake_search(monkeypatch, api, lambda body: {"hits": {"total": {"value": 0}, "hits": []}})
    assert api.get_detections("", "", "", "")["items"] == []


def test_top_detections_merge_both_tag_fields_and_report_the_total(api, monkeypatch):
    def terms(field, gte="now-7d", size=8, tagged=True, scope="all"):
        return {"alert_tag": [{"k": "a", "n": 5}, {"k": "b", "n": 1}], "v5_tag": [{"k": "a", "n": 2}, {"k": "c", "n": 9}]}[field]
    monkeypatch.setattr(api, "get_terms", terms)
    out = api.get_top_detections("behavior", top=2)
    assert [row["k"] for row in out["data"]] == ["c", "a"] and out["data"][1]["n"] == 7
    assert out["total"] == 3 and out["shown"] == 2 and out["window_days"] == 7
