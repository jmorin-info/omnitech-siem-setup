"""Collection health robot: light last-seen query, first-seen only for silent hosts, retry on timeout."""
import importlib.machinery
import importlib.util
import json
import socket
import tempfile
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
    # 23/12/2026 : jamais l'etat ni la liste de production pendant un test
    work = Path(tempfile.mkdtemp(prefix="collect-health-test-"))
    monkeypatch.setattr(mod, "STATE_FILE", str(work / "state.json"))
    monkeypatch.setattr(mod, "RETIRED_FILE", str(work / "retired.txt"))
    monkeypatch.setattr(mod, "EMIT_MODE", "change")
    monkeypatch.setattr(mod, "REMINDER_HOURS", 20.0)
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

# ---- 23/12/2026 : classes, hotes retires, emission au changement ----------------------------------------------------
def run(mod, monkeypatch, hosts, sent=None):
    """One pass with `hosts` = {name: hours since the last event}; returns the events sent."""
    now_ms = mod.datetime.now(mod.timezone.utc).timestamp() * 1000
    sent = [] if sent is None else sent
    def fake_es(path, body, attempts=2):
        if "first" in json.dumps(body.get("aggs", {})):
            return {"aggregations": {"h": {"buckets": []}}}
        return {"aggregations": {"h": {"buckets": [
            {"key": h, "doc_count": 10, "last": {"value": now_ms - hrs * HOUR_MS}} for h, hrs in hosts.items()]}}}
    monkeypatch.setattr(mod, "es", fake_es)
    monkeypatch.setattr(mod, "gelf", lambda f: sent.append(f) or True)
    mod.main()
    return sent


def darks(events):
    return [e["dark_host"] for e in events if e.get("alert_tag") == "host_go_dark"]


def test_classes_set_the_silence_threshold(monkeypatch):
    mod = load(monkeypatch)
    ev = run(mod, monkeypatch, {
        "WS-ACTIVE-PC": 1,
        "BX-FILE-VM": 30,            # server: historical 26 h threshold -> dark
        "BX-OLD-LT": 40,             # laptop 40 h: absent (7 days)
        "BX-LOST-LT2": 200,          # laptop 200 h: dark
        "WS-DESK-PC": 50,            # desk PC 50 h: absent (72 h)
        "WS-DESK2-PC": 80,           # desk PC 80 h: dark
        "UNKNOWN-NAME": 30,          # unknown name: historical threshold -> dark
        "BX-OLD-LT.corp.example": 30})   # fully qualified name is classified on its short name
    assert sorted(darks(ev)) == ["BX-FILE-VM", "BX-LOST-LT2", "UNKNOWN-NAME", "WS-DESK2-PC"]
    s = ev[0]
    assert (s["sla_go_dark"], s["sla_absent"], s["sla_retired"]) == (4, 3, 0)
    assert s["sla_expected"] == 8 - 3 and s["sla_expected_legacy"] == 8
    assert s["sla_coverage_pct"] == round(1 / 5 * 100, 1) and s["sla_coverage_legacy_pct"] == round(1 / 8 * 100, 1)
    assert "BX-OLD-LT(40.0h)" in s["sla_absent_hosts"]


def test_a_server_is_never_given_a_longer_threshold(monkeypatch):
    mod = load(monkeypatch)
    for name in ("SRV-A-VM", "SRV-B-SV", "SRV-C-AD", "SRV-D-SRV2", "SRV-E-VM3"):
        assert mod.host_class(name) == "serveur" and mod.threshold_hours("serveur") == 26.0
    assert mod.host_class("BX-X-LT3") == "portable" and mod.host_class("BX-X-PC") == "poste" and mod.host_class("ODD") == "autre"
    assert mod.host_class("10.1.2.3") == "autre"


def test_always_on_workstations_keep_the_server_threshold(monkeypatch):
    import re
    mod = load(monkeypatch)
    assert mod.host_class("BUILD-AGENT1-PC") == "poste"              # default: no always-on name, unchanged behaviour
    monkeypatch.setattr(mod, "RE_ALWAYS_ON", re.compile(r"(?i)^BUILD-AGENT\d+-PC$"))
    assert mod.host_class("BUILD-AGENT1-PC") == "serveur" and mod.host_class("build-agent2-pc.corp.example") == "serveur"
    assert mod.host_class("WS-DESK-PC") == "poste"
    ev = run(mod, monkeypatch, {"WS-ACTIVE-PC": 1, "BUILD-AGENT1-PC": 30, "WS-DESK-PC": 30})
    assert darks(ev) == ["BUILD-AGENT1-PC"]                           # 30 h: dark as a server, a desk PC is only absent


def test_retired_hosts_leave_the_count_and_are_signalled_once(monkeypatch, tmp_path):
    mod = load(monkeypatch)
    (tmp_path / "r.txt").write_text("# retired\nGONE-LT\n  Gone2-PC.corp.example  # note\n", encoding="utf-8")
    monkeypatch.setattr(mod, "RETIRED_FILE", str(tmp_path / "r.txt"))
    hosts = {"WS-ACTIVE-PC": 1, "GONE-LT": 300, "GONE2-PC": 100, "OTHER-LT": 300}
    ev = run(mod, monkeypatch, hosts)
    assert darks(ev) == ["OTHER-LT"]
    assert sorted(e["dark_host"] for e in ev if e.get("sla_type") == "retired") == ["GONE-LT", "GONE2-PC"]
    assert ev[0]["sla_retired"] == 2 and ev[0]["sla_expected"] == 2
    again = run(mod, monkeypatch, hosts)
    assert not [e for e in again if e.get("sla_type") == "retired"], "signalled once"
    assert not [e for e in again if e.get("alert_tag")], "nothing new, nothing re-emitted"


def test_change_mode_emits_on_entry_tier_reminder_and_exit(monkeypatch):
    mod = load(monkeypatch)
    first = run(mod, monkeypatch, {"BX-A-VM": 30, "BX-B-VM": 30})
    assert sorted(darks(first)) == ["BX-A-VM", "BX-B-VM"] and {e["dark_event"] for e in first if e.get("alert_tag")} == {"new"}
    assert not darks(run(mod, monkeypatch, {"BX-A-VM": 31, "BX-B-VM": 31}))          # an hour later: silence
    esc = run(mod, monkeypatch, {"BX-A-VM": 80, "BX-B-VM": 31})                       # A crosses 72 h
    assert darks(esc) == ["BX-A-VM"] and [e["dark_event"] for e in esc if e.get("alert_tag")] == ["escalated"]
    state = mod.load_state()                                                           # age the reminder of B past 20 h
    state["dark|BX-B-VM"]["at"] -= 21 * 3600
    mod.save_state(state)
    rem = run(mod, monkeypatch, {"BX-A-VM": 81, "BX-B-VM": 52})
    assert darks(rem) == ["BX-B-VM"] and [e["dark_event"] for e in rem if e.get("alert_tag")] == ["reminder"]
    assert [e["hours_silent"] for e in rem if e.get("alert_tag")] == [52.0], "reminder carries the CURRENT silence"
    back = run(mod, monkeypatch, {"BX-A-VM": 1, "BX-B-VM": 53})
    assert [e["dark_host"] for e in back if e.get("sla_type") == "go_dark_end"] == ["BX-A-VM"]
    assert not [e for e in back if e.get("sla_type") == "go_dark_end" and e.get("alert_tag")]
    assert "dark|BX-A-VM" not in mod.load_state()


def test_every_24_hour_window_holds_a_go_dark_event_for_each_silent_host(monkeypatch):
    """The console counts silent hosts over 26 h (and 26-52 h) windows: hourly runs with a 20 h reminder must keep
    at least one tagged event per silent host in any 24 h."""
    mod = load(monkeypatch)
    clock = {"t": 1_800_000_000.0}
    emitted = []
    state = {}
    for hour in range(72):
        now_s = clock["t"] + hour * 3600
        if mod.must_emit(state, "dark|H", "serveur|0", now_s, 20 * 3600):
            state["dark|H"] = {"sig": "serveur|0", "at": now_s}
            emitted.append(hour)
    assert emitted == [0, 20, 40, 60]
    assert all(any(h <= t < h + 24 for h in emitted) for t in range(0, 48))


def test_hourly_mode_restores_the_old_behaviour(monkeypatch):
    mod = load(monkeypatch)
    monkeypatch.setattr(mod, "EMIT_MODE", "hourly")
    a = run(mod, monkeypatch, {"BX-A-VM": 30})
    b = run(mod, monkeypatch, {"BX-A-VM": 31})
    assert darks(a) == ["BX-A-VM"] and darks(b) == ["BX-A-VM"]
    assert not Path(mod.STATE_FILE).exists()


def test_a_failed_send_does_not_advance_the_state_and_a_corrupt_state_is_ignored(monkeypatch):
    mod = load(monkeypatch)
    now_ms = mod.datetime.now(mod.timezone.utc).timestamp() * 1000
    monkeypatch.setattr(mod, "es", lambda p, b, attempts=2: {"aggregations": {"h": {"buckets": (
        [] if "first" in json.dumps(b.get("aggs", {})) else
        [{"key": "BX-A-VM", "doc_count": 1, "last": {"value": now_ms - 30 * HOUR_MS}}])}}})
    monkeypatch.setattr(mod, "gelf", lambda f: False)
    mod.main()
    assert "dark|BX-A-VM" not in mod.load_state()
    Path(mod.STATE_FILE).write_text("{not json", encoding="utf-8")
    sent = []
    monkeypatch.setattr(mod, "gelf", lambda f: sent.append(f) or True)
    mod.main()
    assert [e["dark_host"] for e in sent if e.get("alert_tag")] == ["BX-A-VM"]

