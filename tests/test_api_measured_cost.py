"""Measured optimisation of the console API (25 December 2026): cacheable window bound, feed freshness in two steps,
shared overview counts, warm-up kept awake by signed-in requests only, list of warmed pages."""
import json


# ---------------------------------------------------------------------------------------------- cacheable window bound
def test_hour_floor_is_the_instant_of_a_rounded_relative_bound(api):
    now = 1766650000.0                                   # any instant inside an hour
    bound = api._hour_floor_ms(7, now)
    assert bound % 3600000 == 0
    assert bound <= (now - 7 * 86400) * 1000 < bound + 3600000
    assert api._hour_floor_ms(7, bound / 1000 + 7 * 86400) == bound          # exactly on the hour: unchanged


def test_inputs_overview_request_is_identical_within_the_hour_and_changes_after(api, monkeypatch):
    bodies = []

    def search(index, body):
        bodies.append(json.dumps(body, sort_keys=True))
        return {"aggregations": {"inp": {"buckets": []}}}
    clock = {"t": 1766649600.0 + 60}                     # one minute after the top of an hour
    monkeypatch.setattr(api, "os_search", search)
    monkeypatch.setattr(api, "_graylog_input_states", lambda: {})
    monkeypatch.setattr(api, "site_profile", lambda: {"profile": None})
    monkeypatch.setattr(api.time, "time", lambda: clock["t"])
    api.get_inputs_collect()
    clock["t"] += 3000                                   # 50 minutes later, same hour
    api.get_inputs_collect()
    clock["t"] += 600                                    # next hour
    api.get_inputs_collect()
    heavy = [b for b in bodies if "_request_cache" in b]
    assert len(heavy) == 3 and heavy[0] == heavy[1] != heavy[2]
    assert all("now" not in b for b in heavy)


# ---------------------------------------------------------------------------------------------- DLP feed freshness
def _feed_search(now_ms, docs, calls):
    """Answers the freshness aggregation over `docs` = [(event_source, timestamp in ms)], honouring window and source filter."""
    def search(index, body):
        calls.append(body)
        window, names = None, None
        for clause in body["query"]["bool"]["filter"]:
            if "range" in clause:
                window = clause["range"]["timestamp"]["gte"]
            if "terms" in clause:
                names = set(clause["terms"]["event_source"])
        span = {"now-1h": 3600, "now-3d": 3 * 86400}[window] * 1000
        last = {}
        for source, stamp in docs:
            if stamp >= now_ms - span and (names is None or source in names):
                last[source] = max(last.get(source, 0), stamp)
        return {"aggregations": {"s": {"buckets": [{"key": k, "doc_count": 1, "last": {"value": float(v)}} for k, v in last.items()]}}}
    return search


def _reference_freshness(now_ms, docs):
    """The reading before 25 December 2026: last message over three days, the four sources only."""
    out = {}
    for source, stamp in docs:
        if stamp >= now_ms - 3 * 86400 * 1000 and source in ("windows_security", "sysmon", "fortigate", "m365"):
            out[source] = max(out.get(source, 0), stamp)
    return {k: int(max(0, (now_ms - v) / 60000)) for k, v in out.items()}


def test_feed_freshness_reads_one_hour_first_and_gives_the_same_answer(api, monkeypatch):
    now_ms = 1766650000000
    monkeypatch.setattr(api.time, "time", lambda: now_ms / 1000)
    minute = 60000
    cases = {
        "all fresh": [("sysmon", now_ms - 2 * minute), ("windows_security", now_ms - minute), ("fortigate", now_ms - 5 * minute),
                      ("m365", now_ms - 40 * minute), ("m365", now_ms - 300 * minute), ("linux", now_ms - minute)],
        "one silent for two hours": [("sysmon", now_ms - 2 * minute), ("windows_security", now_ms - minute),
                                     ("fortigate", now_ms - 5 * minute), ("m365", now_ms - 125 * minute)],
        "one silent for more than three days": [("sysmon", now_ms - 2 * minute), ("fortigate", now_ms - 4 * 86400 * 1000),
                                                ("windows_security", now_ms - 70 * minute)],
        "nothing at all": [],
    }
    for label, docs in cases.items():
        calls = []
        monkeypatch.setattr(api, "os_search", _feed_search(now_ms, docs, calls))
        assert api._dlp_feed_freshness() == _reference_freshness(now_ms, docs), label
        first = calls[0]["query"]["bool"]["filter"]
        assert first[0]["range"]["timestamp"]["gte"] == "now-1h" and set(first[1]["terms"]["event_source"]) == set(api.DLP_FEEDS)
        if label == "all fresh":
            assert len(calls) == 1
        if label == "one silent for two hours":
            assert len(calls) == 2 and calls[1]["query"]["bool"]["filter"][1]["terms"]["event_source"] == ["m365"]
        # counts only: no field that names a person or a machine is asked for
        assert all(set(json.dumps(body).split('"')) & {"user", "host", "source", "upn"} == set() for body in calls), label


def test_feed_freshness_is_unknown_when_a_search_fails(api, monkeypatch):
    seen = []

    def search(index, body):
        seen.append(body)
        if len(seen) == 2:
            raise api.SearchBackendError(503)
        return {"aggregations": {"s": {"buckets": [{"key": "sysmon", "doc_count": 1, "last": {"value": 1.0}}]}}}
    monkeypatch.setattr(api, "os_search", search)
    assert api._dlp_feed_freshness() is None             # never a partial answer that would read as "three sources silent"
