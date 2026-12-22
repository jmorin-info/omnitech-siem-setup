"""Collection health robot: light last-seen query, first-seen only for silent hosts, retry on timeout."""
import importlib.machinery
import importlib.util
import socket
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "deploye" / "sbin" / "omni-collect-health"
HOUR_MS = 3600 * 1000


def load(monkeypatch):
    loader = importlib.machinery.SourceFileLoader("omni_collect_health", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "GO_DARK_HOURS", 26.0)
    monkeypatch.setattr(mod, "MANAGED_DAYS", 14)
    monkeypatch.setattr(mod, "BASELINE_DAYS", 30)
    monkeypatch.setattr(mod.time, "sleep", lambda s: None)
    return mod


def test_last_seen_query_is_light_and_first_seen_only_for_silent_hosts(monkeypatch):
    mod = load(monkeypatch)
    now_ms = mod.datetime.now(mod.timezone.utc).timestamp() * 1000
    calls, sent = [], []

    def fake_es(path, body, attempts=2):
        calls.append((path, body))
        if len(calls) == 1:
            return {"aggregations": {"h": {"buckets": [
                {"key": "pc-active", "doc_count": 50, "last": {"value": now_ms - HOUR_MS}},
                {"key": "pc-silent", "doc_count": 7, "last": {"value": now_ms - 40 * HOUR_MS}},
                {"key": "pc-retired", "doc_count": 3, "last": {"value": now_ms - 20 * 24 * HOUR_MS}},
            ]}}}
        return {"aggregations": {"h": {"buckets": [
            {"key": "pc-silent", "first": {"value": now_ms - 10 * 24 * HOUR_MS}}]}}}

    monkeypatch.setattr(mod, "es", fake_es)
    monkeypatch.setattr(mod, "gelf", sent.append)
    mod.main()

    path, body = calls[0]
    assert "request_cache=true" in path
    assert body["query"]["range"]["timestamp"]["gte"] == "now-30d/d"
    assert set(body["aggs"]["h"]["aggs"]) == {"last"}
    assert len(calls) == 2
    second = calls[1][1]["query"]["bool"]["filter"]
    assert {"terms": {"host": ["pc-silent"]}} in second

    summary = sent[0]
    assert (summary["sla_expected"], summary["sla_active_24h"], summary["sla_go_dark"],
            summary["sla_decommissioned"]) == (2, 1, 1, 1)
    dark = sent[1]
    assert dark["dark_host"] == "pc-silent" and dark["host_volume_30d"] == 7
    assert dark["first_seen"].endswith("UTC")


def test_no_second_query_when_nothing_is_silent(monkeypatch):
    mod = load(monkeypatch)
    now_ms = mod.datetime.now(mod.timezone.utc).timestamp() * 1000
    calls = []

    def fake_es(path, body, attempts=2):
        calls.append(body)
        return {"aggregations": {"h": {"buckets": [
            {"key": "pc-active", "doc_count": 5, "last": {"value": now_ms - HOUR_MS}}]}}}

    monkeypatch.setattr(mod, "es", fake_es)
    monkeypatch.setattr(mod, "gelf", lambda f: None)
    mod.main()
    assert len(calls) == 1


def test_first_seen_failure_keeps_the_go_dark_event(monkeypatch):
    mod = load(monkeypatch)
    now_ms = mod.datetime.now(mod.timezone.utc).timestamp() * 1000
    sent, n = [], {"c": 0}

    def fake_es(path, body, attempts=2):
        n["c"] += 1
        if n["c"] == 2:
            raise socket.timeout("timed out")
        return {"aggregations": {"h": {"buckets": [
            {"key": "pc-silent", "doc_count": 7, "last": {"value": now_ms - 40 * HOUR_MS}}]}}}

    monkeypatch.setattr(mod, "es", fake_es)
    monkeypatch.setattr(mod, "gelf", sent.append)
    mod.main()
    assert sent[1]["dark_host"] == "pc-silent" and sent[1]["first_seen"] == ""


def test_es_retries_once_on_timeout_then_gives_up(monkeypatch):
    mod = load(monkeypatch)
    tries = []

    def slow(req, timeout):
        tries.append(timeout)
        raise socket.timeout("timed out")

    monkeypatch.setattr(mod.urllib.request, "urlopen", slow)
    with pytest.raises(socket.timeout):
        mod.es("/x/_search", {})
    assert tries == [mod.ES_TIMEOUT, mod.ES_TIMEOUT]
    assert mod.ES_TIMEOUT >= 180 or "COLLECT_ES_TIMEOUT" in mod.ENV
