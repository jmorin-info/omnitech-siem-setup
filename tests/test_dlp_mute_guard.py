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
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "analyste")
    with serve(api.H) as base:
        code, body = call(api, base, "/m/api/fp", method="POST", body={"entity": "user=carol.test", "tag": "DLP - Transfer to an AI service", "title_sub": ""})
    assert code == 200 and body["ok"] is False and body["code"] == "dlp_use_qualification" and "page DLP" in body["message"]
def test_the_console_does_not_offer_the_mute_for_a_dlp_alert():
    js = (ROOT / "mobile" / "soc" / "app.js").read_text(encoding="utf-8")
    start = js.index("function markFP(i)")
    assert "dlp" in js[start:start + 900].lower() and "page DLP" in js[start:start + 900]
