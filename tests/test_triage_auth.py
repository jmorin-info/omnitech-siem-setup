"""Alert triage, shared token (24 December 2026): constant-time comparison, and an optional setting that refuses every
write while no token is configured. Offline: state paths point into tmp_path, the SIEM trace is discarded, the settings
come from the test and never from the real environment file.
"""
from __future__ import annotations
import importlib.machinery
import importlib.util
import json
import sys
import threading
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))
TOKEN = "test-token-not-a-real-secret"
@pytest.fixture()
def triage(monkeypatch, tmp_path):
    loader = importlib.machinery.SourceFileLoader("omni_alert_triage_auth", str(ROOT / "triage/omni-alert-triage"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    monkeypatch.setattr(module, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(module, "FP_FILE", str(tmp_path / "fp.json"))
    monkeypatch.setattr(module, "gelf", lambda *a, **k: None)
    module.settings = {}
    monkeypatch.setattr(module, "env", lambda: dict(module.settings))
    return module
def call(triage, path, body=None, token=None, method="POST"):
    srv = triage._build_server(("127.0.0.1", 0))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        headers = {} if token is None else {"X-Triage-Token": token}
        req = Request(f"http://127.0.0.1:{srv.server_port}{path}", method=method, headers=headers,
                      data=None if body is None else json.dumps(body).encode())
        try:
            return urlopen(req, timeout=30).status
        except HTTPError as e:
            return e.code
    finally:
        srv.shutdown()
        srv.server_close()
RULE = {"entity": "user=carol.test", "tag": "impossible_travel", "by": "test"}
def rules(triage):
    return [r["entity"] for r in triage.load_fp()]
def test_without_a_token_and_without_the_setting_writes_are_accepted_as_before(triage):
    for settings in ({}, {"TRIAGE_TOKEN": ""}, {"TRIAGE_AUTH_REQUIRED": "0"}):
        triage.settings = settings
        assert call(triage, "/fp", RULE) == 200
    assert rules(triage) == ["user=carol.test"]
    assert call(triage, "/fp?entity=user%3Dcarol.test", method="DELETE") == 200 and rules(triage) == []
@pytest.mark.parametrize("value", ["1", "true", "on"])
def test_with_the_setting_a_service_without_a_token_refuses_every_write(triage, value):
    triage.settings = {"TRIAGE_AUTH_REQUIRED": value}
    assert call(triage, "/fp", RULE) == 403
    assert call(triage, "/fp", RULE, token="") == 403
    assert call(triage, "/fp?entity=user%3Dcarol.test", method="DELETE") == 403
    assert call(triage, "/triage", {"event_definition_title": "Test detection", "event": {}}) == 403     # queued path
    assert rules(triage) == [] and triage._Q.qsize() == 0
    assert call(triage, "/fp", method="GET") == 200                       # local reads stay open
@pytest.mark.parametrize("required", ["0", "1"])
def test_a_configured_token_is_required_whatever_the_setting(triage, required):
    triage.settings = {"TRIAGE_TOKEN": TOKEN, "TRIAGE_AUTH_REQUIRED": required}
    for wrong in (None, "", "x", TOKEN[:-1], TOKEN + "x", TOKEN.upper()):
        assert call(triage, "/fp", RULE, token=wrong) == 403, wrong
    assert rules(triage) == []
    assert call(triage, "/fp", RULE, token=TOKEN) == 200 and rules(triage) == ["user=carol.test"]
def test_the_token_is_compared_in_constant_time(triage, monkeypatch):
    seen = []
    real = triage.hmac.compare_digest
    monkeypatch.setattr(triage.hmac, "compare_digest", lambda a, b: seen.append((a, b)) or real(a, b))
    triage.settings = {"TRIAGE_TOKEN": TOKEN}
    assert call(triage, "/fp", RULE, token="wrong") == 403
    assert seen == [(TOKEN.encode(), b"wrong")]
