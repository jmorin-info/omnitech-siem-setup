"""SOAR `POST /block` authentication (hardening delivered switched off, 24 December 2026).
Without `SOAR_AUTH` every local caller is accepted, exactly as before. `observe` accepts everything and records the
callers that carry no valid token; `token` refuses them. Offline: the robot is copied into tmp_path with every path
redirected (helpers of test_soar_blocklist_lock), the console API never reaches a real service.
"""
import importlib.util
import json
import threading
from http.server import HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import pytest
from test_soar_blocklist_lock import _site, _soar_module
ROOT = Path(__file__).resolve().parents[1]
IP = "93.184.216.50"
TOKEN = "test-token-not-a-real-secret"
def post(mod, payload, headers=None):
    srv = HTTPServer(("127.0.0.1", 0), mod.Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        req = Request(f"http://127.0.0.1:{srv.server_port}/block", data=json.dumps(payload).encode(), method="POST",
                      headers=dict({"User-Agent": "test-caller"}, **(headers or {})))
        try:
            r = urlopen(req, timeout=30)
            return r.status, json.loads(r.read() or b"{}")
        except HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    finally:
        srv.shutdown()
        srv.server_close()
def soar(tmp_path, settings=""):
    site = _site(tmp_path)
    (tmp_path / "etc" / "soar.env").write_text(settings, encoding="utf-8")
    mod = _soar_module(tmp_path)
    mod.gelf = lambda *a, **k: None
    return mod, site
def decisions(site):
    return [json.loads(l) for l in site["dec"].read_text().splitlines()] if site["dec"].exists() else []
MANUAL = {"manual": True, "ip": IP, "by": "test"}
@pytest.mark.parametrize("settings", ["", "SOAR_AUTH=off\n", "SOAR_AUTH=0\n", f"SOAR_TOKEN={TOKEN}\n"])
def test_without_the_setting_every_local_caller_is_accepted_as_before(tmp_path, settings):
    mod, site = soar(tmp_path, settings)
    code, body = post(mod, MANUAL)
    assert code == 200 and body["ok"] is True and IP in json.loads(site["state"].read_text())
    assert [d["action"] for d in decisions(site)] == ["ip_bloquee_manuel"]
def test_observe_accepts_everything_and_records_the_caller_without_a_token(tmp_path):
    mod, site = soar(tmp_path, f"SOAR_AUTH=observe\nSOAR_TOKEN={TOKEN}\n")
    assert post(mod, MANUAL)[0] == 200
    assert post(mod, MANUAL)[0] == 200                                   # same caller within five minutes: one line only
    seen = [d for d in decisions(site) if d["action"] == "auth_absente"]
    assert len(seen) == 1 and seen[0]["agent"] == "test-caller" and seen[0]["jeton_recu"] is False
    assert TOKEN not in site["dec"].read_text()
    second = tmp_path / "second"
    second.mkdir()
    mod2, site2 = soar(second, f"SOAR_AUTH=observe\nSOAR_TOKEN={TOKEN}\n")
    assert post(mod2, MANUAL, {"X-Soar-Token": TOKEN})[0] == 200
    assert not [d for d in decisions(site2) if d["action"].startswith("auth_")]
def test_token_mode_refuses_a_caller_without_the_token_and_writes_nothing(tmp_path):
    mod, site = soar(tmp_path, f"SOAR_AUTH=token\nSOAR_TOKEN={TOKEN}\n")
    for headers in ({}, {"X-Soar-Token": "wrong"}, {"X-Soar-Token": TOKEN[:-1]}, {"X-Soar-Token": ""}):
        code, body = post(mod, MANUAL, headers)
        assert code == 403 and body["ok"] is False and "X-Soar-Token" in body["error"]
    assert not site["state"].exists() and not site["feed"].exists()
    code, body = post(mod, {"backlog": [{"src_ip": IP}] * 20, "event": {"fields": {"src_ip": IP}}})
    assert code == 403 and not site["state"].exists()                     # the detection path is closed as well
    assert {d["action"] for d in decisions(site)} == {"auth_refusee"}
    assert TOKEN not in site["dec"].read_text()
def test_token_mode_accepts_the_right_token(tmp_path):
    mod, site = soar(tmp_path, f"SOAR_AUTH=token\nSOAR_TOKEN='{TOKEN}'\n")
    code, body = post(mod, MANUAL, {"X-Soar-Token": TOKEN})
    assert code == 200 and body["ok"] is True and IP in json.loads(site["state"].read_text())
def test_a_refused_call_with_an_invalid_body_answers_403_not_400(tmp_path):
    mod, site = soar(tmp_path, f"SOAR_AUTH=token\nSOAR_TOKEN={TOKEN}\n")
    srv = HTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pytest.raises(HTTPError) as err:
            urlopen(Request(f"http://127.0.0.1:{srv.server_port}/block", data=b"{not json", method="POST"), timeout=30)
        assert err.value.code == 403
    finally:
        srv.shutdown()
        srv.server_close()
@pytest.mark.parametrize("settings", ["SOAR_AUTH=token\n", "SOAR_AUTH=token\nSOAR_TOKEN=\n", "SOAR_AUTH=tokn\n", "SOAR_AUTH=on\n"])
def test_a_required_token_that_is_not_configured_or_a_misspelt_mode_closes_the_route(tmp_path, settings):
    mod, site = soar(tmp_path, settings)
    assert post(mod, MANUAL)[0] == 403
    assert post(mod, MANUAL, {"X-Soar-Token": ""})[0] == 403
    assert not site["state"].exists()
def test_force_passes_an_exclusion_by_default_and_no_longer_does_with_the_setting(tmp_path):
    mod, site = soar(tmp_path, "")
    site["fix"].write_text(IP + "  # partner\n")
    code, body = post(mod, MANUAL)
    assert body["ok"] is False and "force=true" in body["error"]
    assert post(mod, dict(MANUAL, force=True))[1]["ok"] is True          # historical behaviour kept
    other = tmp_path / "strict"
    other.mkdir()
    mod2, site2 = soar(other, "SOAR_MANUAL_FORCE=0\n")
    site2["fix"].write_text(IP + "  # partner\n")
    code, body = post(mod2, dict(MANUAL, force=True))
    assert body["ok"] is False and "force=true" not in body["error"] and not site2["state"].exists()
# ----------------------------------------------------------------------------- callers
def test_the_console_sends_the_token_only_when_the_site_has_one(api, monkeypatch, tmp_path):
    env = tmp_path / "soar.env"
    monkeypatch.setattr(api, "SOC_SOAR_ENV", str(env))
    sent = []
    def fake(req, *a, **k):
        sent.append({k.lower(): v for k, v in req.header_items()})
        raise OSError("no network in tests")
    monkeypatch.setattr(api.urllib.request, "urlopen", fake)
    api.soar_block(IP, "mail-link")                                       # no settings file at all
    env.write_text("SOAR_MODE=actif\n")
    api.soar_block(IP, "mail-link")
    assert all("x-soar-token" not in h for h in sent) and len(sent) == 2
    env.write_text(f"SOAR_MODE=actif\nSOAR_TOKEN='{TOKEN}'\n")
    api.soar_block(IP, "mail-link")
    assert sent[-1]["x-soar-token"] == TOKEN
    with pytest.raises(OSError):
        api._x_soar_block({"ip": IP}, "bob", "motif de test", "rid")
    assert sent[-1]["x-soar-token"] == TOKEN
@pytest.mark.parametrize("path", ["oms-xdr/oms_xdr/responder.py", "oms-graph/oms_graph/response.py"])
def test_the_engines_that_delegate_a_block_read_the_same_token(path, tmp_path):
    pytest.importorskip("requests")
    spec = importlib.util.spec_from_file_location("delegating_engine_" + path.split("/")[0].replace("-", "_"), ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    env = tmp_path / "soar.env"
    assert mod.soar_auth_headers(str(env)) == {}
    env.write_text("SOAR_MODE=actif\nSOAR_TOKEN=\n")
    assert mod.soar_auth_headers(str(env)) == {}
    env.write_text(f'SOAR_MODE=actif\nSOAR_TOKEN="{TOKEN}"\n')
    assert mod.soar_auth_headers(str(env)) == {"X-Soar-Token": TOKEN}
    assert "headers=soar_auth_headers(" in (ROOT / path).read_text(encoding="utf-8")
def test_the_installer_gives_the_token_to_the_notification_without_putting_it_on_a_command_line():
    text = (ROOT / "36-soar.sh").read_text(encoding="utf-8")
    block = text[text.index("SOAR_TOK=\"$(grep"):text.index("unset SOAR_TOK")]
    assert ".config.api_key=\"X-Soar-Token\"" in block and "$ENV.SOAR_TOK" in block
    assert "--arg" not in block and 'if [[ -n "${SOAR_TOK}"' in block     # nothing changes on a site without a token
