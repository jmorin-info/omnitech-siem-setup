"""Search cost: private request-cache marker, input overview split, idle warm-up (23 December 2026)."""
import json
import time
import urllib.request


class _Resp:
    def __init__(self, body):
        self.body = json.dumps(body).encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, *a):
        return self.body


def _capture(monkeypatch, api):
    sent = []

    def fake(req, timeout=None):
        sent.append((req.full_url, json.loads(req.data)))
        return _Resp({"hits": {"total": {"value": 0}, "hits": []}, "_shards": {"failed": 0}, "aggregations": {}})
    monkeypatch.setattr(api.urllib.request, "urlopen", fake)
    return sent


def test_request_cache_marker_becomes_a_url_parameter_and_is_not_sent(api, monkeypatch):
    sent = _capture(monkeypatch, api)
    api.os_search("omni-*", {"size": 0, "_request_cache": True, "query": {"match_all": {}}})
    api.os_search("omni-*", {"size": 0, "query": {"match_all": {}}})
    assert sent[0][0].endswith("/_search?request_cache=true") and "_request_cache" not in sent[0][1]
    assert sent[1][0].endswith("/_search") and sent[1][1] == {"size": 0, "query": {"match_all": {}}}


def test_inputs_overview_rounds_the_window_and_counts_24h_separately(api, monkeypatch):
    bodies = []

    def search(index, body):
        bodies.append(body)
        if "_request_cache" in body:
            return {"aggregations": {"inp": {"buckets": [{"key": "in1", "doc_count": 70, "last": {"value_as_string": "t"},
                                                          "raw": {"doc_count": 0}}]}}}
        return {"aggregations": {"inp": {"buckets": [{"key": "in1", "doc_count": 10}]}}}
    monkeypatch.setattr(api, "os_search", search)
    monkeypatch.setattr(api, "_graylog_input_states", lambda: {})
    monkeypatch.setattr(api, "site_profile", lambda: {"profile": None})
    out = api.get_inputs_collect()
    heavy = [b for b in bodies if "_request_cache" in b][0]
    # 25 December 2026: same instant as now-7d/h, written as an absolute value (a relative bound is never served from the cache)
    bound = heavy["query"]["range"]["timestamp"]
    assert bound["format"] == "epoch_millis" and bound["gte"] % 3600000 == 0 and "now" not in json.dumps(heavy)
    assert 0 <= (time.time() - 7 * 86400) * 1000 - bound["gte"] < 3600000 + 5000
    assert "d1" not in json.dumps(heavy)
    assert out[0]["n_7d"] == 70 and out[0]["n_24h"] == 10


def test_warm_up_pauses_when_the_console_is_idle(api, monkeypatch):
    monkeypatch.setattr(api, "WARM_IDLE_S", 7200)
    api._LAST_ACTIVITY["t"] = 1000.0
    assert api._warm_due(1000.0 + 7200)
    assert not api._warm_due(1000.0 + 7201)
    monkeypatch.setattr(api, "WARM_IDLE_S", 0)
    assert api._warm_due(10 ** 9)
