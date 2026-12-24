"""Secrets must not be command arguments: any local account reads them in the process list (24 December 2026).
Each script runs with stand-ins that record their arguments; nothing real is contacted or changed.
"""
import json
import os
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
SECRET = "S3cret-test-value_not-real"
pytestmark = pytest.mark.skipif(os.name == "nt" or not shutil.which("bash"), reason="bash required")
# ----------------------------------------------------------------------------- omni-ad-disable
LDAP_STUB = """#!/bin/bash
echo "{name} $*" >> "$CALLS"
prev=""
for a in "$@"; do
  if [ "$prev" = "-y" ]; then cat "$a" > "$CALLS.{name}.password"; fi
  prev="$a"
done
{out}
"""
@pytest.fixture()
def ad(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, out in (("ldapsearch", 'printf "dn: CN=x,DC=example,DC=test\\nuserAccountControl: 512\\n"'), ("ldapmodify", "cat > /dev/null")):
        (bindir / name).write_text(LDAP_STUB.format(name=name, out=out))
        (bindir / name).chmod(0o755)
    for name in ("curl", "logger"):
        (bindir / name).write_text('#!/bin/sh\necho "%s $*" >> "$CALLS"\n' % name)
        (bindir / name).chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    (home / "00-vars.env").write_text(f"LDAP_HOST=ad.example.test\nLDAP_BIND_DN=svc@example.test\nLDAP_BIND_PASS='{SECRET}'\n")
    log = tmp_path / "calls.log"
    # Copy of the robot whose site settings file points into tmp_path: the settings of the machine that runs the tests
    # (directory address, arming switch) are never read.
    text = (ROOT / "deploye/sbin/omni-ad-disable").read_text(encoding="utf-8")
    assert text.count("CONF=/etc/default/omni-ad-response\n") == 1
    script = tmp_path / "x-omni-ad-disable"
    script.write_text(text.replace("CONF=/etc/default/omni-ad-response\n", f"CONF={tmp_path}/absent.conf\n"), encoding="utf-8")
    env = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"], OMNI_SIEM_HOME=str(home), CALLS=str(log), AD_SCRIPT=str(script))
    env.pop("OMNI_AD_DISABLE_ARM", None)
    return env, log
def run_ad(env, *args):
    return subprocess.run(["bash", env["AD_SCRIPT"], *args], env=env, capture_output=True, text=True, timeout=30)
def test_the_ldap_search_reads_the_bind_password_from_a_file_descriptor(ad):
    env, log = ad
    r = run_ad(env, "zz-test-nobody")
    assert r.returncode == 0 and "[DRY-RUN]" in r.stdout
    calls = log.read_text()
    assert "ldapsearch" in calls and SECRET not in calls and " -w " not in calls
    assert Path(str(log) + ".ldapsearch.password").read_text() == SECRET          # the exact password, no trailing newline
    assert "ldapmodify" not in calls
def test_the_ldap_change_reads_the_bind_password_from_a_file_descriptor_too(ad):
    env, log = ad
    r = run_ad(dict(env, OMNI_AD_DISABLE_ARM="1"), "zz-test-nobody")                       # stand-in ldapmodify: nothing real is changed
    assert r.returncode == 0 and "DESACTIVE: zz-test-nobody" in r.stdout
    calls = log.read_text()
    assert "ldapmodify" in calls and SECRET not in calls and " -w " not in calls
    assert Path(str(log) + ".ldapmodify.password").read_text() == SECRET
def test_the_installer_carries_the_same_robot():
    text = (ROOT / "69-ad-response.sh").read_text(encoding="utf-8")
    body = re.search(r"cat > /usr/local/sbin/omni-ad-disable <<'(\w+)'\n(.*?)\n\1\n", text, re.S)
    assert body and body.group(2) + "\n" == (ROOT / "deploye/sbin/omni-ad-disable").read_text(encoding="utf-8")
    assert '-w "$LDAP_BIND_PASS"' not in text
# ----------------------------------------------------------------------------- omni-fp
@pytest.mark.skipif(not (shutil.which("curl") and shutil.which("jq")), reason="curl and jq required")
@pytest.mark.parametrize("command", [["add", "user=carol.test", "Impossible travel", "7", "alice"], ["del", "user=carol.test"]])
def test_omni_fp_sends_the_token_without_putting_it_on_the_curl_command_line(tmp_path, command):
    seen = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.headers.get("X-Triage-Token")))
            body = json.dumps({"ok": True, "rule": {"entity": "user=carol.test"}, "actifs": 1, "removed_entity": "user=carol.test", "restant": 0}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_POST = do_DELETE = answer
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "curl-args.log"
    (bindir / "curl").write_text('#!/bin/bash\nprintf "%%s\\n" "$@" >> "%s"\nexec "%s" "$@"\n' % (log, shutil.which("curl")))
    (bindir / "curl").chmod(0o755)
    settings = tmp_path / "triage.env"
    settings.write_text(f"MAIL_SCORE_THRESHOLD=80\nTRIAGE_TOKEN={SECRET}\n")
    env = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"], OMNI_TRIAGE_ENV=str(settings),
               OMNI_FP_URL=f"http://127.0.0.1:{srv.server_port}/fp", no_proxy="127.0.0.1", NO_PROXY="127.0.0.1")
    try:
        r = subprocess.run(["bash", str(ROOT / "tools/omni-fp"), *command], env=env, capture_output=True, text=True, timeout=30)
    finally:
        srv.shutdown()
        srv.server_close()
    assert r.returncode == 0, r.stderr
    assert seen == [("POST" if command[0] == "add" else "DELETE", SECRET)]
    assert SECRET not in log.read_text() and "X-Triage-Token" not in log.read_text()
def test_omni_fp_keeps_its_production_defaults():
    text = (ROOT / "tools/omni-fp").read_text(encoding="utf-8")
    assert 'ENV="${OMNI_TRIAGE_ENV:-/etc/omni-alert-triage.env}"' in text and 'URL="${OMNI_FP_URL:-http://127.0.0.1:8089/fp}"' in text
# ----------------------------------------------------------------------------- installers: jq reads the secret from its environment
@pytest.mark.parametrize("installer,variable,forbidden", [("38-alert-triage.sh", "$ENV.TRIAGE_TOK", '--arg tok "${TOK}"'),
                                                          ("33-ldaps-auth.sh", "$ENV.OMNI_LDAP_PW", '--arg pw "${LDAP_BIND_PASS}"'),
                                                          ("36-soar.sh", "$ENV.SOAR_TOK", '--arg tok')])
def test_installers_give_secrets_to_jq_through_its_environment(installer, variable, forbidden):
    text = (ROOT / installer).read_text(encoding="utf-8")
    assert variable in text and forbidden not in text
    assert subprocess.run(["bash", "-n", str(ROOT / installer)], capture_output=True).returncode == 0
@pytest.mark.skipif(not shutil.which("jq"), reason="jq required")
def test_jq_builds_the_same_document_from_its_environment():
    out = subprocess.run(["jq", "-c", ".config.api_secret={set_value:$ENV.TRIAGE_TOK}"], input='{"config":{}}', text=True,
                         capture_output=True, env=dict(os.environ, TRIAGE_TOK=SECRET + ' "quoted" $x'), timeout=30)
    assert json.loads(out.stdout) == {"config": {"api_secret": {"set_value": SECRET + ' "quoted" $x'}}}
