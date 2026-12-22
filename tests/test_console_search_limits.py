"""Recherche libre /m/api/search : plafond de jours, delai OpenSearch, pas de joker en tete, debit limite."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


def recording_backend():
    class Handler(BaseHTTPRequestHandler):
        bodies = []

        def do_POST(self):
            type(self).bodies.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0)))))
            body = json.dumps({"hits": {"total": {"value": 0}, "hits": []}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass
    Handler.bodies = []
    return Handler


@pytest.mark.parametrize("days,expected", [(2, 2), (0, 1), (-5, 1), (90, 90), (91, 90), (100000, 90)])
def test_days_are_bounded(api, days, expected):
    handler = recording_backend()
    with serve(handler) as base:
        api.OS_URL = base
        api.get_search("fixture", days=days)
    flt = handler.bodies[-1]["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"]
    assert flt == f"now-{expected}d"


def test_search_has_timeout_and_no_leading_wildcard(api):
    handler = recording_backend()
    with serve(handler) as base:
        api.OS_URL = base
        api.get_search("fixture")
    body = handler.bodies[-1]
    assert body["timeout"] == "10s"
    assert body["query"]["bool"]["must"][0]["query_string"]["allow_leading_wildcard"] is False


@pytest.mark.parametrize("q", ["*admin", "?dmin", "user:*admin", "a AND (*b)"])
def test_leading_wildcard_is_refused_without_backend_call(api, q):
    handler = recording_backend()
    with serve(handler) as base:
        api.OS_URL = base
        out = api.get_search(q)
    assert out["results"] == [] and out["error"] == "requete invalide"
    assert handler.bodies == []


@pytest.mark.parametrize("q", ['"a *b"', "adm*", "user:adm*", "a*b"])
def test_trailing_and_quoted_wildcards_still_accepted(api, q):
    handler = recording_backend()
    with serve(handler) as base:
        api.OS_URL = base
        out = api.get_search(q)
    assert "error" not in out and len(handler.bodies) == 1


def test_route_rate_limit_returns_429_per_user(api, monkeypatch):
    handler = recording_backend()
    monkeypatch.setattr(api, "SEARCH_RATE_MAX", 3)
    with serve(handler) as backend, serve(api.H) as base:
        api.OS_URL = backend
        def call(user):
            request = urllib.request.Request(base + "/m/api/search?q=fixture&days=999999",
                headers={"Cookie": "oms_session=" + api.sign_session(user)})
            try:
                return urllib.request.urlopen(request).status
            except urllib.error.HTTPError as exc:
                return exc.code
        assert [call("lab-admin") for _ in range(4)] == [200, 200, 200, 429]
        assert call("lab-other") == 200            # le plafond est par utilisateur
    assert len(handler.bodies) == 4
    assert all(b["query"]["bool"]["filter"][0]["range"]["timestamp"]["gte"] == "now-90d" for b in handler.bodies)
