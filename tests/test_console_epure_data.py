"""Console épurée, lot D (22/12/2026) : regroupement des détections identiques, tendances, ancienneté du plus vieux
élément à traiter, valeur de « Services en échec » (jamais un nombre nu)."""
import datetime as dt
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]



def _fake_search(monkeypatch, api, responder, calls=None):
    def fake(index, body):
        if calls is not None:
            calls.append(body)
        return responder(body)
    monkeypatch.setattr(api, "os_search", fake)


def _bucket(tag, entity, host, count, first, last, last_ms, score, msgs):
    return {"key": {"alert_tag": tag, "v5_tag": None, "user": entity, "v5_entite": None, "host": host},
            "doc_count": count,
            "first": {"value_as_string": first}, "last": {"value": last_ms, "value_as_string": last},
            "score": {"value": score},
            "top": {"hits": {"hits": [
                {"_id": f"{tag}-{i}", "_index": "omni-test_1",
                 "_source": {"timestamp": last, "alert_tag": tag, "user": entity, "host": host, "event_source": "sysmon",
                             "mitre_technique": "T1059.001", "short_message": m, "risk_score": score}}
                for i, m in enumerate(msgs)]}}}


def _composite(buckets, total=100):
    return {"hits": {"total": {"value": total}, "hits": []},
            "aggregations": {"g": {"buckets": buckets}, "tac": {"buckets": [{"key": "Execution"}]},
                             "src": {"buckets": [{"key": "sysmon"}]}, "ti": {"doc_count": 3}}}


def test_identical_detections_come_back_as_one_group_with_count_first_last_and_samples(api, monkeypatch):
    calls = []
    big = _bucket("powershell_suspect", "DOM\\alice", "pc-1", 10831, "2026-12-17 09:14:10.741", "2026-12-22 14:04:07.779",
                  1766412247779, 5, ["Process Create: pid 101 cmd a", "Process Create: pid 102 cmd a",
                                     "Process Create: pid 103 cmd b", "Process Create: pid 104 cmd a"])
    _fake_search(monkeypatch, api, lambda body: _composite([big], total=10831), calls)
    out = api.get_detections("", "", "", "", days=7, group=True)
    assert out["grouped"] is True and out["total"] == 1 and out["total_events"] == 10831
    assert len(out["items"]) == 1                      # plus jamais 10 831 lignes identiques
    g = out["items"][0]
    assert g["count"] == 10831 and g["first_ts"] == "2026-12-17 09:14:10.741" and g["last_ts"] == "2026-12-22 14:04:07.779"
    assert g["ts"] == g["last_ts"] and g["tag"] == "powershell_suspect" and g["tech"] == "T1059.001" and g["score"] == 5
    assert len(g["group_key"]) == 12 and g["id"] == "powershell_suspect-0"
    # « pid 101/102/104 cmd a » ne font qu'un résumé normalisé ; « cmd b » en est un autre
    assert [s["msg"] for s in g["samples"]] == ["Process Create: pid 101 cmd a", "Process Create: pid 103 cmd b"]
    body = calls[0]
    assert body["size"] == 0 and "composite" in body["aggs"]["g"]
    fields = [list(src.values())[0]["terms"]["field"] for src in body["aggs"]["g"]["composite"]["sources"]]
    assert fields == list(api.DETECTION_GROUP_KEY_FIELDS)
    assert all(list(src.values())[0]["terms"]["missing_bucket"] for src in body["aggs"]["g"]["composite"]["sources"])
    assert out["tactics"] == ["Execution"] and out["sources"] == ["sysmon"] and out["threat_intel_total"] == 3


def test_flat_list_is_kept_when_grouping_is_off(api, monkeypatch):
    calls = []
    hit = {"_id": "a1", "_index": "omni-test_1", "_source": {"timestamp": "2026-12-22 08:00:00.000", "alert_tag": "r", "host": "h"}}
    _fake_search(monkeypatch, api, lambda body: {"hits": {"total": {"value": 50}, "hits": [hit]}}, calls)
    out = api.get_detections("", "", "", "", days=1)          # défaut de la fonction : à plat
    assert out["grouped"] is False and out["total"] == 50 and out["total_events"] == 50 and out["items"][0]["id"] == "a1"
    assert "composite" not in str(calls[0]) and "count" not in out["items"][0]
    api_src = (ROOT / "mobile/omni-mobile-api.py").read_text(encoding="utf-8")
    # la route regroupe par défaut ; group=0 / false / no / flat garde la liste à plat
    assert 'group=qs.get("group", ["1"])[0].lower() not in ("0", "false", "no", "flat")' in api_src


def test_groups_are_sorted_paginated_and_filters_are_kept(api, monkeypatch):
    calls = []
    bs = [_bucket("old_but_hot", "u1", "h1", 2, "2026-12-20 01:00:00.000", "2026-12-20 02:00:00.000", 1766196000000, 90, ["a"]),
          _bucket("recent_low", "u2", "h2", 9, "2026-12-22 01:00:00.000", "2026-12-22 13:00:00.000", 1766408400000, 5, ["b"]),
          _bucket("middle", "u3", "h3", 4, "2026-12-21 01:00:00.000", "2026-12-21 13:00:00.000", 1766322000000, 40, ["c"])]
    _fake_search(monkeypatch, api, lambda body: _composite(bs, total=15), calls)
    recent = api.get_detections("", "", "", "", days=7, group=True, size=2)
    assert [g["tag"] for g in recent["items"]] == ["recent_low", "middle"] and recent["total"] == 3 and recent["size"] == 2
    page2 = api.get_detections("", "", "", "", days=7, group=True, size=2, offset=2)
    assert [g["tag"] for g in page2["items"]] == ["old_but_hot"]
    hot = api.get_detections("", "", "", "", days=7, group=True, sort="score")
    assert [g["tag"] for g in hot["items"]] == ["old_but_hot", "middle", "recent_low"] and hot["sort"] == "score"
    api.get_detections("tactic-x", "sysmon", "some_tag", "T1059", days=3, group=True, q="abc", kind="behavior")
    query = calls[-1]["query"]["bool"]
    text = str(query)
    assert "mitre_tactic" in text and "event_source" in text and "some_tag" in text and "T1059" in text and "abc" in text
    assert {"term": {"alert_tag": api.TI_TAG}} in query["must_not"]
    assert query["filter"][0]["range"]["timestamp"]["gte"] == "now-3d"


def test_group_without_sample_degrades_to_a_minimal_row(api, monkeypatch):
    b = _bucket("lost", "u", "h", 3, "2026-12-22 01:00:00.000", "2026-12-22 02:00:00.000", 1766368800000, None, [])
    _fake_search(monkeypatch, api, lambda body: _composite([b], total=3))
    g = api.get_detections("", "", "", "", group=True)["items"][0]
    assert g["count"] == 3 and g["tag"] == "lost" and g["samples"] == [] and g["id"] is None


def test_normalised_summary_ignores_numbers_guids_and_case(api):
    n = api._normalize_summary
    assert n("Process 101 started  A") == n("process 202 STARTED a")
    assert n("id 0f8fad5b-d9cb-469f-a165-70867728950e x") == n("id 11111111-2222-3333-4444-555555555555 x")
    assert n("cmd a") != n("cmd b") and n(None) == ""


def test_kpi_trend_covers_situations_detections_and_silent_hosts(api, monkeypatch):
    zero = dict(detections=0, ti=0, behavior=0, ueba_entities=0, ueba_documents=0, kev_hosts=0, kev_findings=0)
    monkeypatch.setattr(api, "get_kpis", lambda: {"alertes_24h": 0, "incidents_critiques_7j": 0, "hotes_risque_ueba": 0, "kev_exposees": 0})
    monkeypatch.setattr(api, "_overview_counts", lambda gte="now-24h", lt=None: dict(zero, detections=300 if lt is None else 200))
    monkeypatch.setattr(api, "_count", lambda q: 0)
    monkeypatch.setattr(api, "_critical_situation_counts", lambda: (6, 3))
    monkeypatch.setattr(api, "_silent_hosts_counts", lambda: (30, 60))
    t = api.get_kpi_trend()
    assert t["situations"] == {"cur": 6, "prev": 3, "pct": 100, "dir": "up", "bad": True, "window": "7 j"}
    assert t["detections_24h"]["pct"] == 50 and t["detections_24h"]["dir"] == "up"
    assert t["hotes_silencieux"]["dir"] == "down" and t["hotes_silencieux"]["bad"] is False and t["hotes_silencieux"]["pct"] == 50


def test_a_failed_trend_read_only_removes_that_trend(api, monkeypatch):
    def boom():
        raise api.SearchBackendError(503)
    monkeypatch.setattr(api, "_critical_situation_counts", boom)
    monkeypatch.setattr(api, "_silent_hosts_counts", lambda: (1, 1))
    pairs = api._trend_pairs()
    assert "situations" not in pairs and pairs["hotes_silencieux"]["dir"] == "flat"


def test_critical_situations_are_split_between_this_week_and_the_one_before(api, monkeypatch):
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S.000")
    incs = [{"id": "1", "severity": "critical", "ts": fmt(now - dt.timedelta(days=1)), "rule": "R1", "entities": ["a"]},
            {"id": "2", "severity": "critical", "ts": fmt(now - dt.timedelta(days=2)), "rule": "R1", "entities": ["a"]},   # même situation
            {"id": "3", "severity": "critical", "ts": fmt(now - dt.timedelta(days=3)), "rule": "R2", "entities": ["b"]},
            {"id": "4", "severity": "critical", "ts": fmt(now - dt.timedelta(days=9)), "rule": "R3", "entities": ["c"]},
            {"id": "5", "severity": "low", "ts": fmt(now - dt.timedelta(days=9)), "rule": "R4", "entities": ["d"]}]
    monkeypatch.setattr(api, "_case_incidents", lambda limit, days: incs)
    assert api._critical_situation_counts() == (2, 1)


def test_oldest_todo_gives_since_and_age_for_incidents_and_silent_hosts(api, monkeypatch):
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    old = (now - dt.timedelta(hours=50)).strftime("%Y-%m-%d %H:%M:%S.000")
    new = (now - dt.timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S.000")
    groups = [{"open": 1, "status": "new", "severity": "high", "rule": "R1",
               "members": [{"ts": new, "status": "new"}]},
              {"open": 1, "status": "in_progress", "severity": "critical", "rule": "R2",
               "members": [{"ts": new, "status": "closed"}, {"ts": old, "status": "in_progress"}]},
              {"open": 0, "status": "closed", "severity": "low", "rule": "R3", "members": [{"ts": "2020-01-01 00:00:00.000", "status": "closed"}]}]
    monkeypatch.setattr(api, "get_case_groups", lambda days=None: {"groups": groups, "window_days": 14, "truncated": False})
    seen_ms = int(now.timestamp() * 1000)
    _fake_search(monkeypatch, api, lambda body: {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {
        "n": {"value": 4}, "top": {"buckets": [{"key": "pc-9", "hrs": {"value": 72.0}, "seen": {"value": seen_ms}}]}}})
    out = api._oldest_todo()
    inc = out["incidents"]
    assert inc["open_groups"] == 2 and inc["never_triaged"] == 1 and inc["rule"] == "R2" and inc["severity"] == "critical"
    assert 49.5 <= inc["age_hours"] <= 50.5 and inc["oldest_since"].endswith("Z") and inc["window_days"] == 14
    sil = out["silent_hosts"]
    assert sil["count"] == 4 and sil["age_hours"] == 72.0 and sil["host"] and sil["oldest_since"].endswith("Z")


def test_oldest_todo_is_empty_when_nothing_is_open_or_silent(api, monkeypatch):
    monkeypatch.setattr(api, "get_case_groups", lambda days=None: {"groups": [], "window_days": 14, "truncated": False})
    _fake_search(monkeypatch, api, lambda body: {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {"n": {"value": 0}, "top": {"buckets": []}}})
    assert api._oldest_todo() == {"incidents": None, "silent_hosts": None}


def _ops(api, monkeypatch, failed_units):
    def run(args, *a, **k):
        if args[:2] == ["systemctl", "--failed"]:
            return "".join(f"{u} loaded failed failed x\n" for u in failed_units)
        return ""
    api._CACHE.clear()   # get_siem_ops est mémorisé 60 s
    monkeypatch.setattr(api, "_run", run)
    monkeypatch.setattr(api, "_readf", lambda *a, **k: "")
    return {i["k"]: i for i in api.get_siem_ops()["items"]}


def test_failed_services_value_is_never_a_bare_number(api, monkeypatch):
    """Cause de « 01/02/2001 00:00:00 » : la valeur « 2 » passait par le lecteur de dates de la console, et le navigateur
    lit « 2 » comme le 1er février 2001. Un nombre nu (« 2 », « 0 ») est donc interdit ; le nombre exact est dans count."""
    for units in (["a.service", "b.service"], ["a.service"], []):
        item = _ops(api, monkeypatch, units)["failed"]
        assert not re.fullmatch(r"\d+", item["value"]), item["value"]
        assert item["count"] == len(units)
    assert _ops(api, monkeypatch, ["a.service", "b.service"])["failed"]["value"] == "2 unités"
    assert _ops(api, monkeypatch, ["a.service"])["failed"]["value"] == "1 unité"
    assert _ops(api, monkeypatch, [])["failed"]["value"] == "aucun"


def test_console_shows_the_group_count_and_exports_it():
    js = (ROOT / "mobile/soc/app.js").read_text(encoding="utf-8")
    assert "x.count>1" in js and "det-count" in js
    assert '"msg","count","first_ts"]' in js and "first_seen_utc" in js
    assert "unités?" in (ROOT / "mobile/soc/app-soar.js").read_text(encoding="utf-8")
