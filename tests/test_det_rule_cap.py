"""Per-rule cap in the entity risk score (23/12/2026): one noisy rule must not weigh like several distinct rules."""
import pytest


def tags(**kw):
    return {t: dict(s) for t, s in kw.items()}


def test_cap_keeps_the_most_severe_documents_of_each_rule_first(api):
    out = api._cap_rule_counts({"r1": {"high": 50, "critical": 2, "low": 9}}, 3)
    assert out == {"critical": 2, "high": 1}


def test_cap_is_applied_to_each_rule_separately(api):
    out = api._cap_rule_counts({"r1": {"high": 40}, "r2": {"high": 40}, "r3": {"medium": 7}}, 3)
    assert out == {"high": 6, "medium": 3}


def test_cap_zero_or_missing_aggregate_gives_the_old_counting(api):
    plain = {"high": 40}
    assert api._sev_capped(plain, [], 3) is plain
    assert api._sev_capped(plain, None, 3) is plain
    assert api._sev_capped(plain, [{"key": "r1", "s": {"buckets": [{"key": "high", "doc_count": 40}]}}], 0) is plain
    assert api._cap_rule_counts({"r1": {"high": 40}}, 0) == {"high": 40}


def test_a_single_noisy_rule_no_longer_looks_like_a_burst_of_distinct_rules(api):
    noisy = api._cap_rule_counts({"r1": {"high": 500}}, 3)
    spread = api._cap_rule_counts({f"r{i}": {"high": 1} for i in range(10)}, 3)
    assert api._det_score({"high": 500}) == 66            # old counting: a burst
    assert api._det_score(noisy) == 52
    assert api._det_score(spread) == 66                   # ten distinct rules still make a burst


def test_critical_floor_stays_for_a_single_critical_and_grows_with_distinct_rules(api):
    one = api._cap_rule_counts({"r1": {"critical": 900}}, 3)
    four = api._cap_rule_counts({f"r{i}": {"critical": 900} for i in range(4)}, 3)
    assert api._det_score(one) == 89 and api._det_score(four) == 96
    assert api._det_score({"critical": 1}) == 87           # a single critical document keeps its floor


def test_entities_browse_uses_the_cap_and_falls_back_without_aggregate(api, monkeypatch):
    def make(with_tags):
        def fake(index, body):
            aggs = body.get("aggs", {}).get("e", {})
            if "s" in aggs.get("aggs", {}):
                return {"aggregations": {"e": {"buckets": []}}}
            b = {"key": "pc-1", "doc_count": 500, "sev": {"buckets": [{"key": "high", "doc_count": 500}]},
                 "sev_recent": {"s": {"buckets": [{"key": "high", "doc_count": 500}]}}}
            if with_tags:
                t = {"buckets": [{"key": "r1", "s": {"buckets": [{"key": "high", "doc_count": 500}]}}]}
                b["by_tag"] = t
                b["sev_recent"]["t"] = t
            return {"aggregations": {"e": {"buckets": [b]}}}
        return fake
    monkeypatch.setattr(api, "load_watch", lambda: {})
    monkeypatch.setattr(api, "os_search", make(True))
    capped = api.get_entities_browse(days=7)["machines"][0]
    monkeypatch.setattr(api, "os_search", make(False))
    old = api.get_entities_browse(days=8)["machines"][0]      # another key: the page is served from a cache
    assert capped["risk"]["score"] == 52 and old["risk"]["score"] == 66
    assert capped["n"] == old["n"] == 500, "document counts are not capped, only the score"


def test_every_scoring_query_asks_for_the_per_rule_breakdown(api):
    src = open(api.__file__, encoding="utf-8").read()
    assert src.count('"by_tag": DET_BY_TAG_AGG') == 3 and src.count('"t": DET_BY_TAG_AGG') == 3
    assert src.count("_sev_capped(") >= 7

