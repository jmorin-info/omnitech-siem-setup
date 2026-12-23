"""Console API (code audit, 23 December 2026): sign-in while the directory backend is down, confirmation page
of a signed mail link, push secret comparison, per-account rate keys.

Offline: the handler is served on a loopback port, the backend call is replaced.
"""
import hashlib
import hmac
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import HTTPServer

import pytest


@pytest.fixture
def served(api):
    server = HTTPServer(("127.0.0.1", 0), api.H)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield api, f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def _request(url, payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(url, data=data, headers=dict({"Content-Type": "application/json"}, **(headers or {})))
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8")


class _Answer:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _backend(api, monkeypatch, outcome):
    def urlopen(request, timeout=None, context=None):
        if isinstance(outcome, BaseException):
            raise outcome
        return _Answer(outcome)
    monkeypatch.setattr(api.urllib.request, "urlopen", urlopen)


@pytest.mark.parametrize("failure", [urllib.error.URLError("connection refused"), TimeoutError("timed out"),
                                     ConnectionResetError("reset"),
                                     urllib.error.HTTPError("http://x", 502, "Bad Gateway", {}, None)])
def test_backend_outage_is_not_a_refused_password(api, monkeypatch, failure):
    _backend(api, monkeypatch, failure)
    with pytest.raises(api.AuthBackendUnavailable):
        api.graylog_login("analyst", "x")


def test_refused_and_accepted_credentials_are_unchanged(api, monkeypatch):
    _backend(api, monkeypatch, urllib.error.HTTPError("http://x", 401, "Unauthorized", {}, None))
    assert api.graylog_login("analyst", "x") is False
    _backend(api, monkeypatch, 200)
    assert api.graylog_login("analyst", "x") is True


def test_sign_in_during_an_outage_answers_503_and_does_not_lock_the_address(served, monkeypatch):
    api, base = served
    api.LOGIN_FAILS.clear()

    def down(user, password):
        raise api.AuthBackendUnavailable("TimeoutError")
    monkeypatch.setattr(api, "graylog_login", down)
    for _ in range(api.LOGIN_MAX + 2):
        status, body = _request(base + "/m/api/login", {"username": "analyst", "password": "x"})
        assert status == 503 and json.loads(body)["error"] == "auth_unavailable"
    assert api.LOGIN_FAILS == {}
    monkeypatch.setattr(api, "graylog_login", lambda user, password: False)       # a refused password still counts
    for _ in range(api.LOGIN_MAX):
        assert _request(base + "/m/api/login", {"username": "analyst", "password": "x"})[0] == 401
    assert _request(base + "/m/api/login", {"username": "analyst", "password": "x"})[0] == 429


def _quick_url(api, base, action, entity, tag):
    api.CONF["QUICK_SECRET"] = "quick-secret-for-tests"
    exp = str(int(time.time()) + 600)
    sig = hmac.new(b"quick-secret-for-tests", f"{action}|{entity}|{tag}|{exp}".encode(), hashlib.sha256).hexdigest()[:32]
    return base + "/m/api/quick?" + urllib.parse.urlencode({"a": action, "e": entity, "tag": tag, "exp": exp, "sig": sig})


def test_signed_entity_from_log_data_cannot_close_the_script_block(served):
    api, base = served
    entity = "user=x</script><script>alert(1)</script>\u2028y"
    status, page = _request(_quick_url(api, base, "fp", entity, "tag</script><img src=x>"))
    assert status == 200
    assert page.count("<script>") == 1 and page.count("</script>") == 1         # the page's own block only
    assert "<img" not in page and "alert(1)</script>" not in page
    embedded = re.search(r"var P=(\{.*?\});document", page, re.S).group(1)
    assert "<" not in embedded and "\u2028" not in embedded
    assert json.loads(embedded)["e"] == entity                                   # same value once parsed
    assert json.loads(embedded)["tag"] == "tag</script><img src=x>"


def test_json_for_script_keeps_the_value_and_hides_markup(api):
    value = {"e": "a<b>&c\u2028\u2029</script>"}
    text = api._json_for_script(value)
    assert json.loads(text) == value
    assert not set("<>&\u2028\u2029") & set(text)


def test_push_secret_is_compared_without_type_or_partial_match(served):
    api, base = served
    assert api.PUSH_SECRET
    for wrong in ({"secret": api.PUSH_SECRET[:-1]}, {"secret": None}, {"secret": [api.PUSH_SECRET]}, {"secret": "é"}, {}):
        assert _request(base + "/m/api/push", dict(wrong, title="t"))[0] == 403
    status, _ = _request(base + "/m/api/push", {"title": "t"}, headers={"X-Push-Secret": api.PUSH_SECRET[:-1] + "x"})
    assert status == 403


def test_rate_limits_count_one_account_whatever_the_case_typed(api):
    api._DLP_RATE.clear()
    api._SEARCH_RATE.clear()
    names = ["analyst", "Analyst", "ANALYST", " analyst "]
    allowed = sum(1 for i in range(api.DLP_RATE_MAX + 8) if api._dlp_rate_ok(names[i % 4]))
    assert allowed == api.DLP_RATE_MAX
    allowed = sum(1 for i in range(api.SEARCH_RATE_MAX + 8) if api._search_rate_ok(names[i % 4]))
    assert allowed == api.SEARCH_RATE_MAX
