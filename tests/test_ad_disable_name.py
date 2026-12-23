"""omni-ad-disable: the account name is validated before it reaches the LDAP filter or the GELF JSON (review finding 15).
The script is only run with stubbed ldapsearch/ldapmodify/curl/logger and ARM unset: nothing real is contacted or changed."""
import os
from pathlib import Path
import subprocess
import pytest
ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploye/sbin/omni-ad-disable"
@pytest.fixture()
def env(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls.log"
    for name, body in {
        "ldapsearch": 'echo "ldapsearch $*" >> "$CALLS"; printf "dn: CN=x,DC=example,DC=test\\nuserAccountControl: 512\\n"',
        "ldapmodify": 'echo "ldapmodify $*" >> "$CALLS"',
        "curl": 'echo "curl $*" >> "$CALLS"',
        "logger": 'echo "logger $*" >> "$CALLS"',
    }.items():
        (bindir / name).write_text("#!/bin/sh\n" + body + "\n")
        (bindir / name).chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    (home / "00-vars.env").write_text("LDAP_HOST=ad.example.test\nLDAP_BIND_DN=svc@example.test\nLDAP_BIND_PASS=x\n")
    e = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"], OMNI_SIEM_HOME=str(home), CALLS=str(log))
    e.pop("OMNI_AD_DISABLE_ARM", None)
    return e, log
def run(env, *args):
    e, log = env
    return subprocess.run(["bash", str(SCRIPT), *args], env=e, capture_output=True, text=True, timeout=30), log
@pytest.mark.parametrize("name", ["a)(uid=*", "bob*", "x\\y", "a b", "a\"b", "a\nb", "x" * 21, "$(id)", "a;b", "*", "a,b"])
def test_invalid_names_are_refused_before_any_ldap_or_gelf_call(env, name):
    r, log = run(env, name)
    assert r.returncode == 2 and "nom de compte invalide" in r.stdout
    calls = log.read_text() if log.exists() else ""
    assert "ldapsearch" not in calls and "curl" not in calls and "ldapmodify" not in calls
@pytest.mark.parametrize("name", ["jdupont", "j.dupont", "svc-app_1", "A" * 20])
def test_ordinary_names_still_reach_the_dry_run(env, name):
    r, log = run(env, name)
    assert r.returncode == 0 and "[DRY-RUN]" in r.stdout
    calls = log.read_text()
    assert "(sAMAccountName=%s)" % name in calls and "ldapmodify" not in calls
def test_reason_cannot_break_the_json(env):
    r, log = run(env, "jdupont", 'x", "_ad_actor":"evil\\')
    assert r.returncode == 0
    gelf = [l for l in log.read_text().splitlines() if l.startswith("curl")][-1]
    assert '"_ad_actor":"evil' not in gelf.replace("'", '"') or 'evil\\"' not in gelf
    assert gelf.count('"_ad_actor"') == 1
