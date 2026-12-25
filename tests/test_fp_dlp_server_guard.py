"""DLP alerts and the mute rules of the triage (24 December 2026).
The refusal to mute a DLP alert relied on the label sent by the browser. With the qualification switched on, the server
marks every rule it creates and the triage decides on the real alert. Offline: the console API talks to the real triage
code served on a free loopback port, with its state in tmp_path; no real service, token or mail is involved.
"""
from __future__ import annotations
import hashlib
import hmac
import importlib.machinery
import importlib.util
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))
TOKEN = "test-token-not-a-real-secret"
QUICK = "test-quick-secret"
PERSON = "user=carol.test"
DLP_TITLE = "DLP - Upload to a personal cloud storage service"
@contextmanager
def serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
@pytest.fixture()
def triage(monkeypatch, tmp_path):
    loader = importlib.machinery.SourceFileLoader("omni_alert_triage_dlp_guard", str(ROOT / "triage/omni-alert-triage"))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    monkeypatch.setattr(module, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(module, "FP_FILE", str(tmp_path / "fp.json"))
    monkeypatch.setattr(module, "gelf", lambda *a, **k: None)
    monkeypatch.setattr(module, "env", lambda: {"TRIAGE_TOKEN": TOKEN})
    return module
@pytest.fixture()
def console(api, triage, monkeypatch, tmp_path):
    """Console API wired to the triage above; yields (api, base URL of the console, triage module)."""
    env = tmp_path / "triage.env"
    env.write_text(f"TRIAGE_TOKEN={TOKEN}\n", encoding="utf-8")
    monkeypatch.setattr(api, "SOC_TRIAGE_ENV", str(env))
    monkeypatch.setattr(api, "SOC_SOAR_ENV", str(tmp_path / "soar.env"))
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    monkeypatch.setitem(api.CONF, "QUICK_SECRET", QUICK)
    with serve(triage._build_server(("127.0.0.1", 0))) as triage_url:
        monkeypatch.setattr(api, "SOC_TRIAGE_URL", triage_url)
        monkeypatch.setattr(api, "SOC_SOAR_URL", "http://127.0.0.1:9")          # discard port: nothing may reach a real SOAR
        with serve(ThreadingHTTPServer(("127.0.0.1", 0), api.H)) as base:
            yield api, base, triage
def post(api, base, path, body, user="alice"):
    headers = {"Content-Type": "application/json", "Origin": "http://127.0.0.1"}
    if user:
        headers["Cookie"] = "oms_session=" + api.sign_session(user)
    request = urllib.request.Request(base + path, headers=headers, method="POST", data=json.dumps(body).encode())
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.load(error)
        except ValueError:
            return error.code, {}
def signed(action, entity, tag, ttl=3600, secret=QUICK):
    exp = str(int(time.time()) + ttl)
    sig = hmac.new(secret.encode(), f"{action}|{entity}|{tag}|{exp}".encode(), hashlib.sha256).hexdigest()[:32]
    return {"a": action, "e": entity, "tag": tag, "exp": exp, "sig": sig}
def muted(triage, title, tag="", fields=None):
    """What the triage decides for a real alert of the person: the rule that silences it, or None."""
    return triage.fp_match(triage.fp_active(time.time()), title, PERSON, tag, triage.is_dlp_alert(title, fields or {}))
# ----------------------------------------------------------------------------- the triage decides on the real alert
def test_the_triage_recognises_a_dlp_alert_from_the_alert_itself(triage):
    assert triage.is_dlp_alert(DLP_TITLE, {})
    assert triage.is_dlp_alert("Unusual volume of downloads", {"dlp_rule_id": "DLP-009"})
    assert triage.is_dlp_alert("OMNI - dlp transfer", {})
    for title, fields in (("Impossible travel", {}), ("ADLPX handlp", {"user": "carol.test"}), ("", {"dlp_rule_id": ""}), (None, None)):
        assert not triage.is_dlp_alert(title, fields), title
def test_a_marked_rule_never_silences_a_dlp_alert_and_an_unmarked_rule_behaves_as_before(triage):
    wide = {"entity": PERSON, "tag": "", "title_sub": "", "until": time.time() + 60}
    assert triage.fp_match([wide], DLP_TITLE, PERSON, "", True) is wide                        # historical rule: unchanged
    assert triage.fp_match([dict(wide, no_dlp=True)], DLP_TITLE, PERSON, "", True) is None
    marked = dict(wide, no_dlp=True)
    assert triage.fp_match([marked], "Impossible travel", PERSON, "", False) is marked         # other alerts still muted
    by_title = dict(wide, title_sub="upload to a personal", no_dlp=True)
    assert triage.fp_match([by_title], DLP_TITLE, PERSON, "", True) is None
    by_tag = dict(wide, tag="cloud_upload", no_dlp=True)
    assert triage.fp_match([by_tag], "Any title", PERSON, "cloud_upload", True) is None
    assert triage.fp_match([by_tag], "Any title", PERSON, "cloud_upload", False) is by_tag
    source = (ROOT / "triage/omni-alert-triage").read_text(encoding="utf-8")
    assert 'fp_match(fp_active(now), title, entity, f.get("alert_tag", ""), dlp_alert, dlp_strict)' in source and "dlp_alert = is_dlp_alert(title, f)" in source
# ----------------------------------------------------------------------------- POST /m/api/fp
@pytest.mark.parametrize("body", [{"entity": PERSON, "tag": "", "title_sub": ""},                # label hidden by the browser
                                  {"entity": PERSON, "tag": "impossible_travel", "title_sub": ""},
                                  {"entity": PERSON, "tag": "", "title_sub": "upload to a personal"}])
def test_with_the_qualification_on_a_rule_created_by_the_console_cannot_silence_a_dlp_alert(console, monkeypatch, body):
    api, base, triage = console
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    code, out = post(api, base, "/m/api/fp", body)
    assert code == 200 and out["ok"] is True and out["rule"]["no_dlp"] is True
    assert muted(triage, DLP_TITLE, body["tag"]) is None
    assert muted(triage, "Unusual volume of downloads", body["tag"], {"dlp_rule_id": "DLP-009"}) is None
    if not body["title_sub"]:
        assert muted(triage, "Impossible travel", body["tag"]) is not None                        # the mute still works for the rest
def test_with_the_qualification_on_an_alert_labelled_dlp_is_still_refused_with_its_message(console, monkeypatch):
    api, base, triage = console
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    code, out = post(api, base, "/m/api/fp", {"entity": PERSON, "tag": DLP_TITLE, "title_sub": ""})
    assert code == 200 and out["ok"] is False and out["code"] == "dlp_use_qualification"
    assert triage.load_fp() == []
def test_without_the_qualification_the_rule_is_the_one_of_before(console, monkeypatch):
    api, base, triage = console
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", False)
    code, out = post(api, base, "/m/api/fp", {"entity": PERSON, "tag": "", "title_sub": ""})
    assert code == 200 and out["ok"] is True
    (rule,) = triage.load_fp()
    assert set(rule) == {"entity", "tag", "title_sub", "until", "by"} and rule["by"] == "alice"
    assert muted(triage, DLP_TITLE) is not None                                                   # historical behaviour, unchanged
def test_the_mute_route_needs_a_session_an_origin_and_the_analyst_role(console, monkeypatch):
    api, base, triage = console
    body = {"entity": PERSON, "tag": "", "title_sub": ""}
    assert post(api, base, "/m/api/fp", body, user=None)[0] == 401
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "lecteur")
    code, out = post(api, base, "/m/api/fp", body)
    assert code == 403 and triage.load_fp() == []
# ----------------------------------------------------------------------------- POST /m/api/quick (signed link of a mail)
def test_the_signed_link_creates_a_marked_rule_when_the_qualification_is_on(console, monkeypatch):
    api, base, triage = console
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    code, out = post(api, base, "/m/api/quick", signed("fp", PERSON, "impossible_travel"), user=None)
    assert code == 200 and out["ok"] is True
    (rule,) = triage.load_fp()
    assert rule["no_dlp"] is True and rule["by"] == "mail-link" and rule["tag"] == "impossible_travel"
    assert muted(triage, DLP_TITLE, "impossible_travel") is None
def test_the_signed_link_of_a_dlp_alert_is_refused_when_the_qualification_is_on(console, monkeypatch):
    api, base, triage = console
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    code, out = post(api, base, "/m/api/quick", signed("fp", PERSON, "dlp_upload"), user=None)
    assert out["ok"] is False and out["code"] == "dlp_use_qualification" and triage.load_fp() == []
def test_the_signed_link_keeps_its_historical_behaviour_without_the_qualification(console, monkeypatch):
    api, base, triage = console
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", False)
    code, out = post(api, base, "/m/api/quick", signed("fp", PERSON, "dlp_upload"), user=None)
    assert code == 200 and out["ok"] is True
    (rule,) = triage.load_fp()
    assert "no_dlp" not in rule and rule["tag"] == "dlp_upload"
@pytest.mark.parametrize("change", ["entity", "tag", "action", "expired", "other-secret", "no-signature", "exp-not-a-number"])
def test_an_altered_or_expired_signed_link_does_nothing(console, change):
    api, base, triage = console
    link = signed("fp", PERSON, "impossible_travel")
    if change == "entity":
        link["e"] = "user=dave.test"
    elif change == "tag":
        link["tag"] = ""                                    # widening the rule to the whole person
    elif change == "action":
        link["a"] = "block"
    elif change == "expired":
        link = signed("fp", PERSON, "impossible_travel", ttl=-5)
    elif change == "other-secret":
        link = signed("fp", PERSON, "impossible_travel", secret="another-secret")
    elif change == "no-signature":
        link["sig"] = ""
    else:
        link["exp"] = "soon"
    code, out = post(api, base, "/m/api/quick", link, user=None)
    assert code == 403 and out["ok"] is False and triage.load_fp() == []
def test_a_signed_link_with_an_unknown_action_is_refused_and_a_block_link_goes_to_the_soar_only(console, monkeypatch):
    api, base, triage = console
    code, out = post(api, base, "/m/api/quick", signed("purge", PERSON, ""), user=None)
    assert code == 400 and triage.load_fp() == []
    blocked = []
    monkeypatch.setattr(api, "soar_block", lambda ip, by: blocked.append((ip, by)) or {"ok": True, "blocked": ip})
    code, out = post(api, base, "/m/api/quick", signed("block", "93.184.216.50", ""), user=None)
    assert code == 200 and blocked == [("93.184.216.50", "mail-link")] and triage.load_fp() == []
def test_without_the_site_secret_no_signed_link_is_valid(console, monkeypatch):
    api, base, triage = console
    monkeypatch.setitem(api.CONF, "QUICK_SECRET", "")
    code, out = post(api, base, "/m/api/quick", signed("fp", PERSON, "impossible_travel", secret=""), user=None)
    assert code == 403 and triage.load_fp() == []
