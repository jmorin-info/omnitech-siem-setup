"""omni-fortidhcp-fetch: optional check of the FortiGate certificate before the API token is sent (24 December 2026).
Offline: a local TLS server stands for the FortiGate, with a certificate issued by a test authority for the name
`fw.example.test` only (no address in it); the lookup and the GELF endpoint of the robot are redirected.
"""
import json
import runpy
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
ROBOT = ROOT / "deploye" / "sbin" / "omni-fortidhcp-fetch"
pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl required to issue the test certificates")
def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True, timeout=60)
@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    for name in ("ca", "other"):
        _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.pem",
                 "-subj", f"/CN=Test authority {name}", "-days", "2", "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=d)
    (d / "ext.cnf").write_text("subjectAltName=DNS:fw.example.test\nbasicConstraints=CA:FALSE\n"
                               "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n")
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.csr", "-subj", "/CN=fw.example.test", cwd=d)
    _openssl("x509", "-req", "-in", "srv.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "srv.pem",
             "-days", "2", "-extfile", "ext.cnf", cwd=d)
    return d
@pytest.fixture()
def fortigate(pki):
    seen = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            seen.append({"path": self.path, "authorization": self.headers.get("Authorization", "")})
            body = json.dumps({"results": [{"ip": "192.0.2.10", "mac": "00:00:5e:00:53:01", "hostname": "pc-test", "status": "leased"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki / "srv.pem"), str(pki / "srv.key"))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_port, seen
    finally:
        srv.shutdown()
        srv.server_close()
def run(tmp_path, monkeypatch, port, settings=""):
    text = ROBOT.read_text(encoding="utf-8")
    assert text.count("http://127.0.0.1:12201/gelf") == 1 and text.count('"/etc/graylog/lookup/dhcp-attribution.csv"') == 1
    lookup = tmp_path / "lookup" / "dhcp-attribution.csv"
    text = text.replace("http://127.0.0.1:12201/gelf", "http://127.0.0.1:9/gelf").replace("/etc/graylog/lookup/dhcp-attribution.csv", str(lookup))
    script = tmp_path / "x-omni-fortidhcp-fetch"
    script.write_text(text, encoding="utf-8")
    env = tmp_path / "vars.env"
    env.write_text(f"FORTI_DHCP_HOST='127.0.0.1'\nFORTI_DHCP_PORT='{port}'\nFORTI_DHCP_TOKEN='test-token'\n" + settings, encoding="utf-8")
    monkeypatch.setenv("OMNI_VARS", str(env))
    for proxy in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(proxy, raising=False)
    runpy.run_path(str(script), run_name="omni_fortidhcp_tls")["main"]()
    return lookup
@pytest.mark.parametrize("settings", ["", "FORTI_DHCP_TLS_VERIFY='0'\n", "FORTI_DHCP_TLS_VERIFY='0'   # historical behaviour\n", "FORTI_DHCP_TLS_VERIFY=non\n"])
def test_without_the_setting_the_certificate_is_not_checked_as_before(tmp_path, monkeypatch, fortigate, settings):
    port, seen = fortigate
    lookup = run(tmp_path, monkeypatch, port, settings)
    assert seen == [{"path": "/api/v2/monitor/system/dhcp", "authorization": "Bearer test-token"}]
    assert '192.0.2.10,"pc-test","00:00:5e:00:53:01"' in lookup.read_text()
def test_with_the_setting_the_right_authority_and_name_are_accepted(tmp_path, monkeypatch, fortigate, pki):
    port, seen = fortigate
    lookup = run(tmp_path, monkeypatch, port, f"FORTI_DHCP_TLS_VERIFY='1'  # checked\nFORTI_DHCP_CA_FILE='{pki / 'ca.pem'}'\nFORTI_DHCP_TLS_NAME='fw.example.test'\n")
    assert seen == [{"path": "/api/v2/monitor/system/dhcp", "authorization": "Bearer test-token"}]
    assert "192.0.2.10" in lookup.read_text()
@pytest.mark.parametrize("case", ["system-store", "name-not-in-certificate", "wrong-authority", "misspelt-setting", "missing-authority-file"])
def test_with_the_setting_a_certificate_that_does_not_match_stops_the_run_before_the_token_is_sent(tmp_path, monkeypatch, fortigate, pki, case):
    port, seen = fortigate
    settings = {
        "system-store": "FORTI_DHCP_TLS_VERIFY='1'\nFORTI_DHCP_TLS_NAME='fw.example.test'\n",
        "name-not-in-certificate": f"FORTI_DHCP_TLS_VERIFY='1'\nFORTI_DHCP_CA_FILE='{pki / 'ca.pem'}'\n",
        "wrong-authority": f"FORTI_DHCP_TLS_VERIFY='1'\nFORTI_DHCP_CA_FILE='{pki / 'other.pem'}'\nFORTI_DHCP_TLS_NAME='fw.example.test'\n",
        "misspelt-setting": "FORTI_DHCP_TLS_VERIFY='yes please'\nFORTI_DHCP_TLS_NAME='fw.example.test'\n",
        "missing-authority-file": f"FORTI_DHCP_TLS_VERIFY='1'\nFORTI_DHCP_CA_FILE='{pki / 'absent.pem'}'\nFORTI_DHCP_TLS_NAME='fw.example.test'\n",
    }[case]
    with pytest.raises((RuntimeError, OSError)) as err:
        run(tmp_path, monkeypatch, port, settings)
    assert seen == [], "the request (and its token) reached the server"
    assert "test-token" not in str(err.value)
    assert not (tmp_path / "lookup" / "dhcp-attribution.csv").exists()
    if case != "missing-authority-file":
        assert "jeton non envoye" in str(err.value)
