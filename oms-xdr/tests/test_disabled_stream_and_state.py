"""Code audit of 23 December 2026: disabled stream alias, session maps, state file, unknown severity, failed scan.

No network: the search client is simulated.
"""
from __future__ import annotations

import json
import logging

import pytest

from oms_xdr import engine, netscan
from oms_xdr.correlation import Correlator, Incident
from oms_xdr.graylog_client import GraylogClient


class Search:
    """Search client double: records which signals were queried, can fail on demand."""

    def __init__(self, streams, fail_pairs=False):
        self.client = GraylogClient({"streams": streams})
        self.fail_pairs = fail_pairs
        self.queried, self.sent = [], []

    def stream_disabled(self, key):
        return self.client.stream_disabled(key)

    def _check(self, query, stream):
        self.client._filters(query, stream, 5)      # same alias check as the real client
        self.queried.append(stream)

    def aggregate(self, query, stream, group_by, minutes):
        self._check(query, stream)
        return {}

    def distinct_aggregate(self, query, stream, group_by, distinct_field, minutes):
        self._check(query, stream)
        return {}

    def pairs(self, query, stream, group_by, sub_field, minutes):
        if self.fail_pairs:
            raise RuntimeError("OpenSearch search unavailable")
        return {}

    def send_gelf(self, payload):
        self.sent.append(payload)
        return True


def _streams(correlator, value="0123456789abcdef01234567"):
    return {sig.get("stream"): value for sig in correlator.signals.values() if sig.get("stream")}


def test_alias_declared_empty_is_disabled_and_missing_alias_is_an_error():
    client = GraylogClient({"streams": {"netscan": "", "windows": "0123456789abcdef01234567"}})
    assert client.stream_disabled("netscan") is True
    assert client.stream_disabled("windows") is False
    assert client.stream_disabled("") is False
    assert client.stream_disabled("typo") is False          # not declared: not "disabled"
    with pytest.raises(ValueError):
        client._filters("x:1", "typo", 5)


def test_signal_on_a_disabled_stream_is_skipped_without_warning_or_health_event(rules_path, caplog):
    probe = Correlator(rules_path, None, 15)
    streams = _streams(probe)
    streams["netscan"] = ""                                  # optional source switched off
    search = Search(streams)
    correlator = Correlator(rules_path, search, 15)
    with caplog.at_level(logging.INFO, logger="oms-xdr.correlation"):
        correlator.evaluate()
    assert correlator.skipped == ["S_PORTSCAN_NET"]
    assert "netscan" not in search.queried
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []
    assert [p for p in search.sent if p.get("_oms_event") == "xdr_health"] == []


def test_alias_missing_from_the_configuration_still_fails_loudly(rules_path, caplog):
    probe = Correlator(rules_path, None, 15)
    streams = _streams(probe)
    del streams["netscan"]                                   # typo or forgotten key: a real fault
    search = Search(streams)
    correlator = Correlator(rules_path, search, 15)
    with caplog.at_level(logging.WARNING, logger="oms-xdr.correlation"):
        correlator.evaluate()
    assert correlator.skipped == []
    assert any("S_PORTSCAN_NET" in r.getMessage() for r in caplog.records)
    health = [p for p in search.sent if p.get("_oms_event") == "xdr_health"]
    assert len(health) == 1 and health[0]["_signals_failed"] == "S_PORTSCAN_NET"


def test_failed_session_maps_are_reported_in_the_health_event(rules_path, caplog):
    probe = Correlator(rules_path, None, 15)
    assert any(r.get("bridge") for r in probe.rules.values()), "the rule file no longer has a bridge rule"
    search = Search(_streams(probe), fail_pairs=True)
    correlator = Correlator(rules_path, search, 15)
    with caplog.at_level(logging.WARNING, logger="oms-xdr.correlation"):
        correlator.evaluate()
    assert correlator.sessions_failed is True
    health = [p for p in search.sent if p.get("_oms_event") == "xdr_health"]
    assert len(health) == 1 and "sessions:user_host" in health[0]["_signals_failed"]


def test_cycle_summary_names_the_inactive_signals(tmp_path, caplog):
    class Corr:
        skipped = ["S_PORTSCAN_NET"]

        def evaluate(self):
            return []

    cfg = {"engine": {"state_dir": str(tmp_path), "dedup_minutes": 60}}
    with caplog.at_level(logging.INFO, logger="oms-xdr.engine"):
        engine.run_cycle(cfg, None, Corr(), None)
    assert any("S_PORTSCAN_NET" in r.getMessage() and r.levelno == logging.INFO for r in caplog.records)


def test_state_is_written_atomically_and_read_back(tmp_path):
    engine._save_state(str(tmp_path), {"R1:a": 12.5})
    assert engine._load_state(str(tmp_path)) == {"R1:a": 12.5}
    assert sorted(p.name for p in tmp_path.iterdir()) == ["incident_state.json"]   # no temporary file left


def test_missing_state_is_a_first_run(tmp_path):
    assert engine._load_state(str(tmp_path)) == {}
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("content", ['{"R1:a": 12.5', "[1, 2]", ""])
def test_unreadable_state_is_kept_aside_and_reported(tmp_path, caplog, content):
    (tmp_path / "incident_state.json").write_text(content, encoding="utf-8")
    with caplog.at_level(logging.ERROR, logger="oms-xdr.engine"):
        assert engine._load_state(str(tmp_path)) == {}
    kept = [p for p in tmp_path.iterdir() if ".corrupt-" in p.name]
    assert len(kept) == 1 and kept[0].read_text(encoding="utf-8") == content
    assert not (tmp_path / "incident_state.json").exists()
    assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_unknown_severity_does_not_stop_the_cycle(tmp_path, caplog):
    class Gelf:
        def __init__(self):
            self.sent = []

        def send_gelf(self, payload):
            self.sent.append(payload)
            return True

    class Responder:
        def execute(self, action, entities):
            return []

    def incident(rule, severity):
        return Incident(rule_id=rule, title=rule, severity=severity, entities=["host-a"], signals=["S"],
                        mitre=[], tactic=[])

    class Corr:
        def evaluate(self):
            return [incident("CR_TYPO", "hihg"), incident("CR_OK", "high"), incident("CR_CASE", " High ")]

    cfg = {"engine": {"state_dir": str(tmp_path), "dedup_minutes": 60, "min_severity_notify": "medium"},
           "ollama": {"enabled": False}}
    gelf = Gelf()
    with caplog.at_level(logging.ERROR, logger="oms-xdr.engine"):
        assert engine.run_cycle(cfg, gelf, Corr(), Responder()) == 2
    incidents = [p for p in gelf.sent if p.get("_oms_event") != "xdr_health"]
    assert [(p["_rule_id"], p["_severity"]) for p in incidents] == [("CR_OK", "high"), ("CR_CASE", "high")]
    assert any("CR_TYPO" in r.getMessage() for r in caplog.records)
    health = [p for p in gelf.sent if p.get("_oms_event") == "xdr_health"]       # visible in the SIEM, once
    assert len(health) == 1 and health[0]["_signals_failed"] == "rule:CR_TYPO"
    assert health[0]["_event_source"] == "xdr_health" and health[0]["_signals_failed_count"] == 1
    assert "CR_OK:host-a" in json.loads((tmp_path / "incident_state.json").read_text(encoding="utf-8"))


def test_failed_scan_keeps_the_baseline_and_emits_nothing(tmp_path, monkeypatch):
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"192.0.2.10": {"22": "ssh"}}), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text("graylog: {streams: {}}\nnetscan:\n  enabled: true\n  binary: /nonexistent/nmap\n"
                      "  targets: ['192.0.2.0/24']\n  baseline_file: '%s'\n" % baseline, encoding="utf-8")
    sent = []
    monkeypatch.setattr(netscan.GraylogClient, "send_gelf", lambda self, payload: sent.append(payload) or True)
    monkeypatch.setattr("sys.argv", ["netscan", "--config", str(config)])
    assert netscan.run_scan({"netscan": {"binary": "/nonexistent/nmap", "targets": []}}, "quick") is None
    with pytest.raises(SystemExit) as stop:
        netscan.main()
    assert stop.value.code == 1
    assert sent == []
    assert json.loads(baseline.read_text(encoding="utf-8")) == {"192.0.2.10": {"22": "ssh"}}


def test_unparsable_scan_output_is_a_failure_not_an_empty_scan():
    assert netscan._parse_nmap_xml("<nmaprun><host>") is None
    assert netscan._parse_nmap_xml("<nmaprun></nmaprun>") == {}
