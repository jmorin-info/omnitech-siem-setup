"""Backend performance and robustness: single-flight cache, bounded memory, POST hardening, stream cap."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import http.client
import json
import threading
import time

import pytest


@contextmanager
def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, json.loads(response.read() or b"{}")
    finally:
        conn.close()


def test_concurrent_cold_requests_trigger_a_single_computation(api):
    calls = []

    def slow():
        calls.append(1)
        time.sleep(0.4)
        return {"n": len(calls)}

    reading = api.cached(30)(slow)
    results = []
    threads = [threading.Thread(target=lambda: results.append(reading())) for _ in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(calls) == 1 and results == [{"n": 1}] * 10
    assert not api._INFLIGHT


def test_cold_swr_reading_is_computed_once_for_a_burst(api):
    calls = []

    def slow():
        calls.append(1)
        time.sleep(0.4)
        return len(calls)

    reading = api.cached_swr(30, 60)(slow)
    results = []
    threads = [threading.Thread(target=lambda: results.append(reading())) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(calls) == 1 and results == [1] * 8 and not api._INFLIGHT


def test_failed_computation_releases_waiters_and_is_not_cached(api):
    state = {"n": 0}

    def flaky():
        state["n"] += 1
        if state["n"] == 1:
            raise RuntimeError("boom")
        return "ok"

    reading = api.cached(30)(flaky)
    with pytest.raises(RuntimeError):
        reading()
    assert not api._INFLIGHT and reading() == "ok"


def test_cache_drops_expired_entries_and_stays_bounded(api, monkeypatch):
    api._CACHE.clear()
    monkeypatch.setattr(api, "CACHE_MAX", 20)
    monkeypatch.setattr(api, "_CACHE_PRUNE", {"at": 0.0})
    short = api.cached(0.01)(lambda x: x)
    for i in range(10):
        short(i)
    time.sleep(0.05)
    long = api.cached(300)(lambda x: x)
    for i in range(60):
        long(i)
    assert len(api._CACHE) <= 20
    assert all(v[0] > time.monotonic() for v in api._CACHE.values())   # aucune entrée échue conservée
    assert long(59) == 59


def test_swr_entries_are_kept_inside_the_stale_window_and_purged_after(api, monkeypatch):
    api._CACHE.clear()
    monkeypatch.setattr(api, "_CACHE_PRUNE", {"at": 0.0})
    now = time.monotonic()
    api._CACHE["young"] = (now - 5, "v", 60)
    api._CACHE["old"] = (now - 100, "v", 60)
    api._cache_prune_locked(now + 120)
    assert "old" not in api._CACHE and "young" not in api._CACHE      # 125 s > 60 s : les deux sont échues
    api._CACHE["young"] = (now - 5, "v", 60)
    monkeypatch.setattr(api, "_CACHE_PRUNE", {"at": 0.0})
    api._cache_prune_locked(now + 20)
    assert "young" in api._CACHE


def test_dashboard_readings_are_cached_longer_than_the_refresh_cadence(api, monkeypatch):
    calls = []

    def search(index, body):
        calls.append(1)
        return {"hits": {"total": {"value": 3}, "hits": []}}

    monkeypatch.setattr(api, "os_search", search)
    api._CACHE.clear()
    first = api.get_kpis()
    n = len(calls)
    assert n >= 5 and api.get_kpis() == first and len(calls) == n


def test_kpi_counts_keep_their_order_and_propagate_errors(api, monkeypatch):
    seen = []

    def count(query):
        seen.append(query)
        n = len(seen)
        time.sleep(0.05)
        return n

    monkeypatch.setattr(api, "_count", count)
    started = time.time()
    out = api._kpis_raw()
    assert list(out) == ["alertes_24h", "correspondances_ti_24h", "incidents_critiques_7j",
                         "hotes_risque_ueba", "kev_exposees"]
    assert sorted(out.values()) == [1, 2, 3, 4, 5] and time.time() - started < 0.2   # en parallèle, pas 5 x 0,05 s

    def failing(query):
        raise api.SearchBackendError(503)

    monkeypatch.setattr(api, "_count", failing)
    with pytest.raises(api.SearchBackendError):
        api._kpis_raw()


def test_case_queue_reads_the_shared_incident_cache_without_leaking_annotations(api, monkeypatch):
    calls = []

    def incidents(limit, days=7):
        calls.append((limit, days))
        return [{"id": "inc-1", "title": "t"}]

    monkeypatch.setattr(api, "get_incidents", incidents)
    api._CACHE.clear()
    first = api.get_cases()
    first[0]["status"] = "tampered"
    second = api.get_cases()
    assert calls == [(50, 7)] and second[0]["status"] == "new"


def test_watchlist_keeps_its_order_when_entities_are_read_in_parallel(api, monkeypatch):
    watch = {f"user:{n}": {"entity": f"user:{n}", "by": "alice", "ts": f"2026-12-0{n}T10:00:00", "note": ""}
             for n in range(1, 6)}
    monkeypatch.setattr(api, "load_watch", lambda: watch)
    monkeypatch.setattr(api, "get_entity", lambda ent: (time.sleep(0.1), {"risk": {"score": int(ent[-1]), "label": "x"}})[1])
    started = time.time()
    out = api.get_watchlist()
    assert [r["risk"]["score"] for r in out] == [5, 4, 3, 2, 1] and time.time() - started < 0.4


def test_errors_gain_a_french_message_and_keep_their_code(api):
    out = api._with_message({"error": "not found"})
    assert out == {"error": "not found", "message": "Ressource introuvable."}
    assert api._with_message({"error": "x"}) == {"error": "x"}
    keep = {"error": "kpi_unavailable", "message": "précis"}
    assert api._with_message(keep)["message"] == "précis"
    original = {"error": "auth"}
    api._with_message(original)
    assert original == {"error": "auth"}                     # pas de mutation de l'objet d'origine


def test_http_errors_carry_status_error_and_message(api):
    with serve(api.H) as port:
        status, body = _request(port, "GET", "/m/api/kpis")
        assert status == 401 and body["error"] == "auth" and "reconnectez" in body["message"]


def test_post_body_is_bounded_and_invalid_length_is_refused(api):
    with serve(api.H) as port:
        status, body = _request(port, "POST", "/m/api/login", b"", {"Content-Length": "-1"})
        assert status == 413 and body["error"] and body["message"]
        status, body = _request(port, "POST", "/m/api/login", b"", {"Content-Length": str(10 ** 9)})
        assert status == 413
        status, body = _request(port, "POST", "/m/api/login", b"", {"Content-Length": "abc"})
        assert status == 400 and body["error"] == "requete invalide"


def test_unexpected_post_exception_returns_json_500(api, monkeypatch):
    def boom(user, password):
        raise KeyError("x")

    monkeypatch.setattr(api, "graylog_login", boom)
    with serve(api.H) as port:
        payload = json.dumps({"username": "alice", "password": "dummy"}).encode()
        status, body = _request(port, "POST", "/m/api/login", payload, {"Content-Type": "application/json"})
    assert status == 500 and body["error"] == "internal" and "Erreur interne" in body["message"]


def test_handler_has_a_socket_timeout(api):
    assert 0 < api.H.timeout <= 60


def test_live_stream_slots_are_capped_and_released(api, monkeypatch):
    monkeypatch.setattr(api, "SSE_MAX", 2)
    assert api._sse_acquire() and api._sse_acquire() and not api._sse_acquire()
    api._sse_release()
    assert api._sse_acquire()
    api._sse_release(); api._sse_release()
    assert api._SSE_ACTIVE[0] == 0
    api._sse_release()
    assert api._SSE_ACTIVE[0] == 0                            # jamais négatif


def test_stream_over_the_cap_is_refused_with_503(api, monkeypatch):
    monkeypatch.setattr(api, "SSE_MAX", 1)
    api._SSE_ACTIVE[0] = 1
    try:
        cookie = "oms_session=" + api.sign_session("alice")
        with serve(api.H) as port:
            status, body = _request(port, "GET", "/m/api/stream", headers={"Cookie": cookie})
    finally:
        api._SSE_ACTIVE[0] = 0
    assert status == 503 and body["error"] == "too_many_streams" and body["message"]


def test_stream_polling_slows_down_when_quiet_and_resets(api):
    assert [api._sse_pause(i) for i in (0, 1, 2, 3, 9)] == [4, 6, 8, 10, 10]
def test_default_stream_cap_is_not_tiny(api):
    assert api.SSE_MAX >= 100
def test_stream_wait_returns_when_the_client_is_gone_and_otherwise_waits(api):
    import socket
    a, b = socket.socketpair()
    try:
        t0 = time.monotonic()
        api._sse_wait(a, 0.3)                       # client encore là : attente complète
        assert time.monotonic() - t0 >= 0.25
        b.close()
        t0 = time.monotonic()
        with pytest.raises(ConnectionResetError):
            api._sse_wait(a, 5)                     # client parti : sortie immédiate, créneau libéré
        assert time.monotonic() - t0 < 2
    finally:
        a.close()
def test_swr_reports_the_age_of_the_served_value(api):
    box = {"v": 0}
    def reading():
        box["v"] += 1
        return box["v"]
    wrapped = api.cached_swr(0.05, 60)(reading)
    assert wrapped() == 1 and api._data_age("reading") == 0
    time.sleep(0.2)
    assert wrapped() == 1                            # périmée mais servie : l'âge doit se voir
    assert api._data_age("reading") >= 0
    assert api._with_age({"a": 1}, "reading")["age_s"] >= 0
    assert api._with_age([1], "reading") == [1]
def test_front_restarts_a_closed_live_stream_and_shows_data_age():
    from pathlib import Path
    src = (Path(__file__).resolve().parent.parent / "mobile" / "soc" / "app.js").read_text(encoding="utf-8")
    assert "liveES.onerror" in src and "EventSource.CLOSED" in src and "LIVE_DELAYS=[5000,15000,30000]" in src
    assert "live_retry" in src and "DATA_AGE" in src and "age_s" in src