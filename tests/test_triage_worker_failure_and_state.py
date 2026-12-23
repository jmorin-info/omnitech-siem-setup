"""Alert triage (code audit, 23 December 2026): an alert acknowledged as "queued" whose processing fails must leave
a trace, and an unreadable state or learned false-positive file must not be read as empty and overwritten.

Offline: state paths point into tmp_path, the SIEM trace is recorded instead of sent.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))


@pytest.fixture()
def triage(monkeypatch, tmp_path):
    loader = importlib.machinery.SourceFileLoader("omni_alert_triage_audit", str(ROOT / "triage/omni-alert-triage"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    module.traces = []
    monkeypatch.setattr(module, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(module, "FP_FILE", str(tmp_path / "fp.json"))
    monkeypatch.setattr(module, "gelf", lambda decision, title, tier, score, signals, reason, **kw:
                        module.traces.append((decision, title, reason)))
    return module


def test_failed_processing_of_a_queued_alert_is_traced_and_counted(triage, monkeypatch):
    def broken(handler):
        raise ValueError("invalid literal for int() with base 10: '80  # threshold'")
    monkeypatch.setattr(triage.Handler, "do_POST", broken)
    body = json.dumps({"event_definition_title": "OMNI - Critical test detection", "event": {"priority": 3}}).encode()
    triage._Q.put((("/triage"), {"Content-Length": str(len(body))}, body, ("127.0.0.1", 0)))
    threading.Thread(target=triage._worker, daemon=True).start()
    triage._Q.join()
    assert len(triage.traces) == 1
    decision, title, reason = triage.traces[0]
    assert decision == "erreur" and title == "OMNI - Critical test detection"
    assert "ValueError" in reason and "threshold" in reason
    assert triage.load()["stats"]["erreur"] == 1


def test_failure_trace_survives_a_body_without_title(triage):
    triage._worker_failed(b"[1, 2]", RuntimeError("boom"))
    assert triage.traces[0][0] == "erreur" and triage.traces[0][1] == "(titre inconnu)"


def test_missing_files_are_a_first_start(triage, tmp_path):
    assert triage.load() == {} and triage.load_fp() == []
    assert list(tmp_path.iterdir()) == [] and triage.traces == []


def test_state_round_trip_is_unchanged(triage):
    triage.save({"stats": {"mail": 2}})
    triage.save_fp([{"entity": "host=a", "until": 9999999999}])
    assert triage.load() == {"stats": {"mail": 2}}
    assert triage.load_fp() == [{"entity": "host=a", "until": 9999999999}]


@pytest.mark.parametrize("name,reader,content,empty", [
    ("state.json", "load", '{"stats": {"mail": 2}', {}),
    ("state.json", "load", "[]", {}),
    ("fp.json", "load_fp", '[{"entity": "host=a"', []),
    ("fp.json", "load_fp", '{"entity": "host=a"}', []),
])
def test_unreadable_file_is_kept_aside_and_reported(triage, tmp_path, capsys, name, reader, content, empty):
    (tmp_path / name).write_text(content, encoding="utf-8")
    assert getattr(triage, reader)() == empty
    kept = [p for p in tmp_path.iterdir() if ".corrupt-" in p.name]
    assert len(kept) == 1 and kept[0].name.startswith(name) and kept[0].read_text(encoding="utf-8") == content
    assert not (tmp_path / name).exists()
    assert name in capsys.readouterr().err
    assert [t[0] for t in triage.traces] == ["erreur"] and name in triage.traces[0][2]
