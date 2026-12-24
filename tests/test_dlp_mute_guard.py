"""A DLP alert is qualified in the DLP page, never muted by the triage button (the mute silences the person's next alerts, without reason or trace)."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import threading
import urllib.error
import urllib.request
ROOT = Path(__file__).resolve().parents[1]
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
def call(api, base, path, user="alice", method="GET", body=None, headers=None, origin=True):
    hdr = dict(headers or {})
    if user:
        hdr["Cookie"] = "oms_session=" + api.sign_session(user)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdr["Content-Type"] = "application/json"
        if origin:
            hdr["Origin"] = "http://127.0.0.1"
    request = urllib.request.Request(base + path, headers=hdr, method=method, data=data)
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.load(error)
        except ValueError:
            return error.code, {}
def test_a_dlp_alert_is_never_muted_by_the_triage_button(api, monkeypatch):
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    sent = []
    monkeypatch.setattr(api.urllib.request, "urlopen", lambda *a, **k: sent.append(a) or (_ for _ in ()).throw(OSError("no network in tests")))
    for tag, sub in (("DLP - Upload to a personal cloud storage service", ""), ("", "dlp - transfer"), ("DLP-009", ""), ("dlp_upload", "")):
        out = api.triage_fp_add("user=carol.test", sub, "alice", tag)
        assert out["ok"] is False and out["code"] == "dlp_use_qualification" and "page DLP" in out["error"], tag
    assert sent == []
    for tag in ("Impossible travel", "ADLPX", "handlp", ""):            # words that merely contain the letters are not DLP alerts
        assert api.fp_dlp_refusal(tag, "") is None, tag
    api.triage_fp_add("user=carol.test", "", "alice", "Impossible travel")
    assert len(sent) == 1                                                  # a normal alert still reaches the triage service
def test_the_mute_route_refuses_a_dlp_alert_with_a_readable_message(api, monkeypatch):
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", True)
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    with serve(api.H) as base:
        code, body = call(api, base, "/m/api/fp", method="POST", body={"entity": "user=carol.test", "tag": "DLP - Transfer to an AI service", "title_sub": ""})
    assert code == 200 and body["ok"] is False and body["code"] == "dlp_use_qualification" and "page DLP" in body["message"]
def test_without_the_qualification_setting_a_dlp_alert_can_still_be_muted(api, monkeypatch):
    """Review 24/12/2026: with the qualification switched off, refusing the mute left no way at all to silence a noisy DLP alert."""
    monkeypatch.setattr(api, "DLP_CASES_ENABLED", False)
    sent = []
    monkeypatch.setattr(api.urllib.request, "urlopen", lambda *a, **k: sent.append(a) or (_ for _ in ()).throw(OSError("no network in tests")))
    out = api.triage_fp_add("user=carol.test", "", "alice", "DLP - Upload to a personal cloud storage service")
    assert out.get("code") != "dlp_use_qualification" and len(sent) == 1
def test_the_console_leaves_the_dlp_refusal_to_the_server_and_shows_its_message():
    js = (ROOT / "mobile" / "soc" / "app.js").read_text(encoding="utf-8")
    start = js.index("function markFP(i)")
    body = js[start:start + 900]
    assert "page DLP (motif obligatoire) au lieu" not in body          # no local refusal: it would apply even when the setting is off
    assert "serveur" in body
