"""Measured optimisation of the console API (25 December 2026): cacheable window bound, feed freshness in two steps,
shared overview counts, warm-up kept awake by signed-in requests only, list of warmed pages."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import json
import threading
import urllib.error
import urllib.request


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


# ---------------------------------------------------------------------------------------------- warm-up and signed-in use
@contextmanager
def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _status(url, cookie=None, data=None):
    headers = {"Cookie": "oms_session=" + cookie} if cookie else {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers, data=data)) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def test_only_a_request_with_a_valid_session_keeps_the_warm_up_awake(api):
    long_ago = api.time.monotonic() - 10 * 86400
    api._LAST_ACTIVITY["t"] = long_ago
    forged = api.sign_session("alice")[:-6] + "AAAAAA"
    with _serve(api.H) as base:
        assert _status(base + "/m/api/me") == 401                              # tab whose session expired
        assert _status(base + "/m/api/stream") == 401
        assert _status(base + "/m/api/me", cookie=forged) == 401
        assert _status(base + "/m/api/case", data=b"{}") in (401, 403)         # a refused write is not use either
        assert api._LAST_ACTIVITY["t"] == long_ago and not api._warm_due()
        assert _status(base + "/m/api/me", cookie=api.sign_session("alice")) == 200
    assert api._LAST_ACTIVITY["t"] > long_ago and api._warm_due()


# ---------------------------------------------------------------------------------------------- list of warmed pages
def test_without_the_setting_the_four_pages_are_warmed_in_the_historic_order(api, monkeypatch):
    assert api.WARM_PAGES == ["get_deploy", "get_report", "get_siem_ops", "get_health"] == api.warm_pages(None)
    called = []
    for name in api.WARM_PAGES:
        monkeypatch.setattr(api, name, lambda name=name: called.append(name))
    api._warm_once()
    assert called == ["get_deploy", "get_report", "get_siem_ops", "get_health"]


def test_warmed_pages_follow_the_site_setting(api, monkeypatch, capsys):
    assert api.warm_pages("health, siem-ops") == ["get_health", "get_siem_ops"]
    assert api.warm_pages(" Health ,health") == ["get_health"]
    assert api.warm_pages("") == [] and api.warm_pages(" , ") == []
    assert api.warm_pages("health,get_kpis,../x") == ["get_health"]          # only the four known pages, never another function
    assert "MOBILE_WARM_PAGES" in capsys.readouterr().err
    called = []
    for name in ("get_deploy", "get_report", "get_siem_ops", "get_health"):
        monkeypatch.setattr(api, name, lambda name=name: called.append(name))
    monkeypatch.setattr(api, "WARM_PAGES", api.warm_pages("health"))
    api._warm_once()
    assert called == ["get_health"]


def test_a_page_that_fails_does_not_stop_the_warm_up(api, monkeypatch):
    called = []

    def broken():
        raise api.SearchBackendError(503)
    monkeypatch.setattr(api, "get_deploy", broken)
    for name in ("get_report", "get_siem_ops", "get_health"):
        monkeypatch.setattr(api, name, lambda name=name: called.append(name))
    api._warm_once()
    assert called == ["get_report", "get_siem_ops", "get_health"]


# ---------------------------------------------------------------------------------------------- shared overview counts
def _overview_bodies(calls, previous=False):
    out = []
    for body in calls:
        clause = json.dumps(body.get("query", {}))
        if (set(body.get("aggs") or {}) <= {"ti", "e", "h"} and body.get("aggs") and body.get("track_total_hits")
                and ("now-24h" in clause or "now-48h" in clause)):
            if ('"lt"' in clause) == previous:
                out.append(json.dumps(body, sort_keys=True))
    return out


def _counting_search(calls, total=7):
    def search(index, body):
        calls.append(body)
        return {"hits": {"total": {"value": total}, "hits": []}, "aggregations": {}}
    return search


def test_tiles_and_trends_share_one_reading_of_the_overview_counts(api, monkeypatch):
    calls = []
    monkeypatch.setattr(api, "os_search", _counting_search(calls))
    stats = api.get_overview_stats()
    trend = api.get_kpi_trend()
    current = _overview_bodies(calls)
    assert len(current) == 3 == len(set(current))                 # read once, not once per route
    assert len(_overview_bodies(calls, previous=True)) == 3       # the previous window is another reading, never mixed up
    assert stats["detections"]["total"] == 7 and "detections_24h" in trend


def test_kept_overview_counts_are_numbers_only_and_short_lived(api, monkeypatch):
    calls = []
    monkeypatch.setattr(api, "os_search", _counting_search(calls))
    clock = {"t": 5000.0}
    monkeypatch.setattr(api.time, "monotonic", lambda: clock["t"])
    first = api._overview_counts("now-24h")
    assert api._overview_counts("now-24h") is first and len(calls) == 3
    kept = [value for key, value in api._CACHE.items() if "_overview_counts" in key]
    assert len(kept) == 1 and set(kept[0][1]) == {"detections", "ti", "behavior", "ueba_entities", "ueba_documents", "kev_hosts",
                                                  "kev_findings"}
    assert all(type(v) is int for v in kept[0][1].values())       # no account, host or address can sit in the kept value
    assert 0 < api.OVERVIEW_COUNTS_TTL <= 10
    clock["t"] += api.OVERVIEW_COUNTS_TTL + 0.1
    api._overview_counts("now-24h")
    assert len(calls) == 6                                         # expired: read again


def test_a_failed_overview_reading_is_never_kept(api, monkeypatch):
    def down(index, body):
        raise api.SearchBackendError(503)
    monkeypatch.setattr(api, "os_search", down)
    try:
        api._overview_counts("now-24h")
        raise AssertionError("the failure must reach the caller")
    except api.SearchBackendError:
        pass
    calls = []
    monkeypatch.setattr(api, "os_search", _counting_search(calls, total=2))
    assert api._overview_counts("now-24h")["detections"] == 2 and len(calls) == 3


def test_the_shared_counts_serve_only_routes_open_to_every_role(api, monkeypatch):
    """The kept value is not keyed by user: it must therefore feed only answers that every signed-in role may read."""
    calls = []
    monkeypatch.setattr(api, "os_search", _counting_search(calls))
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "lecteur")
    monkeypatch.setattr(api, "SOC_ADMINS", {"alice"})
    assert api.role_of("reader") == "lecteur" and api.role_of("alice") == "administrateur"
    answers = {}
    with _serve(api.H) as base:
        for user in ("reader", "alice"):
            for route in ("/m/api/overview-stats", "/m/api/kpi-trend"):
                request = urllib.request.Request(base + route, headers={"Cookie": "oms_session=" + api.sign_session(user)})
                with urllib.request.urlopen(request) as response:
                    assert response.status == 200
                    body = json.load(response)
                    body.pop("age_s", None)
                    answers[(user, route)] = body
        assert _status(base + "/m/api/overview-stats") == 401     # and nobody without a session
    for route in ("/m/api/overview-stats", "/m/api/kpi-trend"):
        assert answers[("reader", route)] == answers[("alice", route)]
    source = (api.__file__ and open(api.__file__, encoding="utf-8").read())
    users = [line for line in source.splitlines() if "_overview_counts(" in line and not line.lstrip().startswith(("def ", "#"))]
    assert len(users) == 3 and all("now-" in line for line in users)      # tiles, trends (two windows): no other caller
