"""Alert triage, two hardenings delivered switched off (third quality pass, 25 December 2026).

1. `TRIAGE_AUTH_REQUIRED=all`: the local reads `GET /stats` and `GET /fp` need the shared token too. Any other value
   keeps them open, exactly as before.
2. `TRIAGE_FP_NO_DLP=1`: a DLP alert is never dropped by a false-positive exception, wherever the exception comes from
   (rule approved in the administration console, `omni-fp`, rule older than the setting, `TRIAGE_FP_ENTITIES`), unless
   the rule says `"no_dlp": false`. Without the setting every exception behaves as before.
Offline: state in tmp_path or in memory, SIEM trace discarded, settings given by the test.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import sys
import threading
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))
TOKEN = "test-token-not-a-real-secret"
DLP_TITLE = "DLP - upload to a personal storage"
PLAIN_TITLE = "OMNI - Test detection"


@pytest.fixture()
def triage(monkeypatch, tmp_path):
    loader = importlib.machinery.SourceFileLoader("omni_alert_triage_third_pass", str(ROOT / "triage/omni-alert-triage"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    state = {}
    module.traces, module.mails, module.settings = [], [], {"GRAY_BATCH": "0"}
    monkeypatch.setattr(module, "FP_FILE", str(tmp_path / "fp.json"))
    monkeypatch.setattr(module, "env", lambda: dict(module.settings))
    monkeypatch.setattr(module, "load", lambda: json.loads(json.dumps(state)))
    monkeypatch.setattr(module, "save", lambda d: (state.clear(), state.update(json.loads(json.dumps(d)))))
    monkeypatch.setattr(module, "gelf", lambda *a, **k: module.traces.append(a))
    monkeypatch.setattr(module, "corr_gelf", lambda *a, **k: None)
    monkeypatch.setattr(module, "send_mail", lambda e, ctx, r: module.mails.append(r))
    monkeypatch.setattr(module, "lot_enqueue", lambda e, ctx, r: module.mails.append(r))
    monkeypatch.setattr(module, "hist7", lambda ent: ([], 0))
    monkeypatch.setattr(module, "_seal_brut", lambda egid: {})
    monkeypatch.setattr(module, "juge", lambda e, ctx: (None, "llm_absent"))
    return module


def call(triage, path, body=None, token=None, method="GET"):
    srv = triage._build_server(("127.0.0.1", 0))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        headers = {} if token is None else {"X-Triage-Token": token}
        req = Request(f"http://127.0.0.1:{srv.server_port}{path}", method=method, headers=headers,
                      data=None if body is None else json.dumps(body).encode())
        try:
            r = urlopen(req, timeout=30)
            return r.status, json.loads(r.read() or b"null")
        except HTTPError as e:
            return e.code, None
    finally:
        srv.shutdown()
        srv.server_close()


def alert(triage, title, fields):
    """One alert through the synchronous handler (same montage as test_triage_killchain)."""
    ev = {"event_definition_title": title, "timestamp": "2026-12-25T07:00:00.000Z", "priority": 2,
          "fields": fields, "key_tuple": list(fields.values())[:1], "aggregation_conditions": {"count": 1}}
    body = json.dumps({"event_definition_title": title, "event": ev, "backlog": [{"message": fields}]}).encode()
    h = triage.Handler.__new__(triage.Handler)
    h.path, h.client_address = "/triage", ("127.0.0.1", 0)
    h.headers = {"Content-Length": str(len(body))}
    h.rfile, h.wfile = io.BytesIO(body), io.BytesIO()
    h.send_response = h.send_header = h.end_headers = lambda *a, **k: None
    triage.Handler.do_POST(h)
    return json.loads(h.wfile.getvalue())


def entity(triage, fields):
    return triage.entity_of(fields, {"fields": fields})


# ------------------------------------------------------------------ 1. local reads
@pytest.mark.parametrize("settings", [{}, {"TRIAGE_TOKEN": TOKEN}, {"TRIAGE_TOKEN": TOKEN, "TRIAGE_AUTH_REQUIRED": "0"},
                                      {"TRIAGE_TOKEN": TOKEN, "TRIAGE_AUTH_REQUIRED": "1"}, {"TRIAGE_AUTH_REQUIRED": "1"},
                                      {"TRIAGE_TOKEN": TOKEN, "TRIAGE_AUTH_REQUIRED": "ALL OF THEM"}])
def test_reads_stay_open_without_the_new_value(triage, settings):
    triage.settings = settings
    assert call(triage, "/stats")[0] == 200
    assert call(triage, "/fp") == (200, [])


@pytest.mark.parametrize("value", ["all", "ALL", " all "])
def test_with_all_the_reads_need_the_token(triage, value):
    triage.settings = {"TRIAGE_TOKEN": TOKEN, "TRIAGE_AUTH_REQUIRED": value}
    for path in ("/stats", "/fp", "/fp?x=1"):
        for wrong in (None, "", "x", TOKEN + "x"):
            assert call(triage, path, token=wrong)[0] == 403, (path, wrong)
        assert call(triage, path, token=TOKEN)[0] == 200
    assert call(triage, "/other", token=TOKEN)[0] == 404


def test_with_all_and_no_token_configured_everything_is_refused(triage):
    triage.settings = {"TRIAGE_AUTH_REQUIRED": "all"}
    assert call(triage, "/fp")[0] == 403 and call(triage, "/stats", token="anything")[0] == 403
    assert call(triage, "/fp", {"entity": "user=carol.test"}, method="POST")[0] == 403      # all includes what 1 does
    assert triage.load_fp() == []


def test_with_all_the_writes_keep_needing_the_token(triage):
    triage.settings = {"TRIAGE_TOKEN": TOKEN, "TRIAGE_AUTH_REQUIRED": "all"}
    assert call(triage, "/fp", {"entity": "user=carol.test"}, method="POST")[0] == 403
    assert call(triage, "/fp", {"entity": "user=carol.test"}, token=TOKEN, method="POST")[0] == 200
    assert [r["entity"] for r in call(triage, "/fp", token=TOKEN)[1]] == ["user=carol.test"]


# ------------------------------------------------------------------ 2. exceptions and DLP alerts
def test_fp_match_strict_skips_every_rule_that_does_not_say_it_covers_dlp(triage):
    person = "user=dave.test"
    plain, marked, covering = {"entity": person}, {"entity": person, "no_dlp": True}, {"entity": person, "no_dlp": False}
    for rule, dlp, strict, hit in [
        (plain, True, False, True), (plain, False, True, True), (plain, True, True, False),     # the new case
        (marked, True, False, False), (marked, True, True, False), (marked, False, True, True),
        (covering, True, True, True), (covering, True, False, True), (covering, False, False, True),
    ]:
        assert (triage.fp_match([rule], DLP_TITLE if dlp else PLAIN_TITLE, person, "", dlp, strict) is rule) is hit, (rule, dlp, strict)
    assert triage.fp_match([plain], DLP_TITLE, person, "", True) is plain                     # historical signature still works


@pytest.mark.parametrize("value,strict", [("1", True), ("true", True), ("on", True), ("0", False), ("", False), ("no", False)])
def test_the_setting_is_read_like_the_other_switches(triage, value, strict):
    assert triage.fp_dlp_strict({"TRIAGE_FP_NO_DLP": value}) is strict
    assert triage.fp_dlp_strict({}) is False


def _rule(triage, fields, **extra):
    triage.save_fp([dict({"entity": entity(triage, fields), "tag": "", "title_sub": "", "until": time.time() + 3600, "by": "admin.test"}, **extra)])


def test_a_rule_approved_by_the_administration_no_longer_silences_a_dlp_alert_when_the_setting_is_on(triage):
    fields = {"user": "dave.test"}
    _rule(triage, fields)                                         # what the administration console writes: no mark
    assert alert(triage, DLP_TITLE, fields)["reason"].startswith("fp_soc(")              # default: as before
    triage.settings = {"GRAY_BATCH": "0", "TRIAGE_FP_NO_DLP": "1"}
    after = alert(triage, DLP_TITLE, fields)
    assert not after["reason"].startswith("fp_"), after
    assert alert(triage, PLAIN_TITLE, fields)["reason"].startswith("fp_soc(")            # other alerts stay silenced
    assert alert(triage, "Unusual download volume", dict(fields, dlp_rule_id="DLP-009"))["reason"].startswith("fp_") is False


def test_a_rule_that_explicitly_covers_dlp_keeps_silencing_it(triage):
    fields = {"user": "dave.test"}
    triage.settings = {"GRAY_BATCH": "0", "TRIAGE_FP_NO_DLP": "1"}
    _rule(triage, fields, no_dlp=False)
    assert alert(triage, DLP_TITLE, fields)["reason"].startswith("fp_soc(")


def test_the_static_list_follows_the_same_rule(triage):
    fields = {"user": "erin.test"}
    static = {"GRAY_BATCH": "0", "TRIAGE_FP_ENTITIES": entity(triage, fields)}
    triage.settings = dict(static)
    assert alert(triage, DLP_TITLE, fields)["reason"] == "fp_connu"                      # default: as before
    triage.settings = dict(static, TRIAGE_FP_NO_DLP="1")
    assert alert(triage, DLP_TITLE, fields)["reason"] != "fp_connu"
    assert alert(triage, PLAIN_TITLE, fields)["reason"] == "fp_connu"


def test_post_fp_stores_the_explicit_choice_and_traces_it(triage):
    triage.settings = {"TRIAGE_TOKEN": TOKEN}
    assert call(triage, "/fp", {"entity": "user=a.test", "by": "t"}, token=TOKEN, method="POST")[0] == 200
    assert call(triage, "/fp", {"entity": "user=b.test", "by": "t", "no_dlp": True}, token=TOKEN, method="POST")[0] == 200
    assert call(triage, "/fp", {"entity": "user=c.test", "by": "t", "no_dlp": False}, token=TOKEN, method="POST")[0] == 200
    assert call(triage, "/fp", {"entity": "user=d.test", "by": "t", "no_dlp": "false"}, token=TOKEN, method="POST")[0] == 200
    stored = {r["entity"]: r.get("no_dlp", "absent") for r in triage.load_fp()}
    assert stored == {"user=a.test": "absent", "user=b.test": True, "user=c.test": False, "user=d.test": "absent"}
    reasons = [t[5] for t in triage.traces if t[0] == "fp_add"]
    assert [("dlp=couvert" in r) for r in reasons] == [False, False, True, False]
