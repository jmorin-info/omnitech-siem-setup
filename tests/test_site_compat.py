"""Compatibilité multi-sites : résolution des paramètres de site (omni_site) et omni-doctor.

Hors ligne, sans /etc/omni-siem ni serveur Graylog : toutes les entrées sont des fixtures.
Les implémentations bash historiques (lib-platform.sh) servent d'oracle de parité.
"""
from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye" / "lib" / "omni-siem"))
import omni_site  # noqa: E402

BASH = shutil.which("bash")


def _doctor():
    if "omni_doctor_test" in sys.modules:
        return sys.modules["omni_doctor_test"]
    spec = importlib.util.spec_from_file_location("omni_doctor_test", ROOT / "tools" / "omni-doctor.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["omni_doctor_test"] = module  # dataclasses résolvent leurs annotations via sys.modules
    spec.loader.exec_module(module)
    return module


def _bash_source(path: Path, keys) -> dict:
    script = 'set -a; source "$1" >/dev/null 2>&1; shift; for k in "$@"; do printf "%s\\0" "${!k-}"; done'
    out = subprocess.run([BASH, "-c", script, "x", str(path), *keys], capture_output=True, text=True,
                         env={"PATH": "/usr/bin:/bin"}, check=True).stdout
    return dict(zip(keys, out.split("\0")))


# ----------------------------------------------------------------------------- 00-vars.env
SAMPLE = """# commentaire
SIEM_HOSTNAME="siem01"               # nom court
SIEM_DOMAIN='corp.example'
SIEM_FQDN="${SIEM_HOSTNAME}.${SIEM_DOMAIN}"
GRAYLOG_API_URL=https://${SIEM_FQDN}:9000
DATA_MOUNT="/data"               # OpenSearch -> /data/opensearch ; l'apostrophe ne compte pas
export BACKUP_DIR=/srv/backup  # sans guillemets
EMPTY=
DEFAULTED="${UNSET_VALUE:-repli}"
LITERAL='${SIEM_FQDN} reste littéral'
ESCAPED="a \\"b\\" \\$c"
"""


@pytest.mark.skipif(not BASH, reason="bash absent")
def test_parse_env_matches_bash_source(tmp_path):
    path = tmp_path / "vars.env"
    path.write_text(SAMPLE, encoding="utf-8")
    parsed = omni_site.parse_env(SAMPLE, environ={})
    assert parsed == _bash_source(path, list(parsed))
    assert parsed["SIEM_FQDN"] == "siem01.corp.example"
    assert parsed["DATA_MOUNT"] == "/data"


@pytest.mark.skipif(not BASH, reason="bash absent")
def test_parse_env_matches_bash_on_the_example_configuration():
    example = ROOT / "00-vars.env.example"
    parsed = omni_site.parse_env(example.read_text(encoding="utf-8"), environ={})
    assert len(parsed) > 30
    assert parsed == _bash_source(example, list(parsed))


def test_load_site_never_raises(tmp_path):
    assert omni_site.load_site(str(tmp_path / "absent.env")) == {}
    assert omni_site.site_vars_path({"OMNI_SIEM_HOME": str(tmp_path)}) in (None, omni_site.DEFAULT_HOME + "/00-vars.env")


# ----------------------------------------------------------------------------- Graylog API
@pytest.mark.parametrize("raw,expected", [
    ("https://siem01.corp.example:9000", "https://siem01.corp.example:9000/api"),
    ("https://siem01.corp.example:9000/", "https://siem01.corp.example:9000/api"),
    ("http://127.0.0.1:9000/api", "http://127.0.0.1:9000/api"),
    ("http://127.0.0.1:9000/api/", "http://127.0.0.1:9000/api"),
    ("https://proxy.corp.example/graylog", "https://proxy.corp.example/graylog/api"),
    ("", ""),
])
def test_normalize_api_url(raw, expected):
    assert omni_site.normalize_api_url(raw) == expected


def _conf(tmp_path, tls: bool, bind="127.0.0.1:9000") -> str:
    path = tmp_path / "server.conf"
    path.write_text(f"# test\nhttp_bind_address = {bind}\nhttp_enable_tls = {str(tls).lower()}\n"
                    "http_publish_uri = https://pub.corp.example:9000/\n", encoding="utf-8")
    return str(path)


def test_api_resolution_order(tmp_path):
    conf = _conf(tmp_path, tls=False)
    site = {"SIEM_FQDN": "siem01.corp.example", "GRAYLOG_API_URL": "https://siem01.corp.example:9000"}
    forced = omni_site.graylog_api(site, environ={"OMNI_GRAYLOG_URL": "http://127.0.0.1:9100"}, server_conf=conf)
    assert forced == ("http://127.0.0.1:9100/api", None, "OMNI_GRAYLOG_URL")
    configured = omni_site.graylog_api(site, environ={}, server_conf=conf)
    assert configured.url == "https://siem01.corp.example:9000/api" and configured.source == "GRAYLOG_API_URL"


def test_empty_api_url_follows_server_conf(tmp_path):
    """Régression SFPI (30/11) : GRAYLOG_API_URL vide ne doit plus supposer HTTPS."""
    site = {"SIEM_FQDN": "siem01.corp.example", "GRAYLOG_API_URL": ""}
    plain = omni_site.graylog_api(site, environ={}, server_conf=_conf(tmp_path, tls=False, bind="0.0.0.0:9100"))
    assert plain == ("http://127.0.0.1:9100/api", None, "server.conf")
    tls = omni_site.graylog_api(site, environ={}, server_conf=_conf(tmp_path, tls=True))
    assert tls.url == "https://siem01.corp.example:9000/api" and tls.source == "server.conf"
    nothing = omni_site.graylog_api({}, environ={}, server_conf=str(tmp_path / "absent.conf"))
    assert nothing == ("http://127.0.0.1:9000/api", None, "default")


def test_local_api_keeps_the_scheme_of_server_conf(tmp_path):
    assert omni_site.graylog_local_api(_conf(tmp_path, tls=True), site={}).url == "https://127.0.0.1:9000/api"
    assert omni_site.graylog_local_api(_conf(tmp_path, tls=False), site={}).url == "http://127.0.0.1:9000/api"
    assert omni_site.graylog_local_api(_conf(tmp_path, tls=False, bind="[::1]:9000"), site={}).url == "http://[::1]:9000/api"
    assert omni_site.ssl_context("http://127.0.0.1:9000/api") is None
    assert omni_site.ssl_context("https://127.0.0.1:9000/api", verify=False).check_hostname is False


@pytest.mark.skipif(not BASH, reason="bash absent")
@pytest.mark.parametrize("tls,url", [(True, ""), (False, ""), (True, "https://siem01.corp.example:9000"),
                                     (False, "http://127.0.0.1:9000/api")])
def test_api_resolution_parity_with_lib_platform(tmp_path, tls, url):
    conf = _conf(tmp_path, tls=tls)
    script = (f'source "{ROOT}/lib-platform.sh"; SIEM_FQDN=siem01.corp.example; GRAYLOG_API_URL="$1"; '
              'GRAYLOG_ADMIN_PASS=x; omni_api_setup >/dev/null 2>&1; printf %s "$GRAYLOG_API_URL"')
    out = subprocess.run([BASH, "-c", script, "x", url], capture_output=True, text=True, check=True,
                         env={"PATH": "/usr/bin:/bin", "OMNI_GRAYLOG_SERVER_CONF": conf}).stdout
    site = {"SIEM_FQDN": "siem01.corp.example", "GRAYLOG_API_URL": url}
    assert out == omni_site.graylog_api(site, environ={}, server_conf=conf).url


# ----------------------------------------------------------------------------- storage
def test_data_volume_states(tmp_path):
    root = tmp_path / "root"
    (root / "data").mkdir(parents=True)
    fstab = tmp_path / "fstab"
    fstab.write_text("UUID=1 / ext4 defaults 0 1\n", encoding="utf-8")
    plain = omni_site.data_volume({"DATA_MOUNT": "/data"}, fstab=str(fstab), root=str(root))
    assert plain == ("/data", "directory", False, None)  # site sans volume dédié : pas une panne
    fstab.write_text("/dev/mapper/cryptdata /data xfs defaults,nofail 0 0\n", encoding="utf-8")
    missing = omni_site.data_volume({"DATA_MOUNT": "/data/"}, fstab=str(fstab), root=str(root))
    assert missing == ("/data", "not-mounted", True, "cryptdata")
    absent = omni_site.data_volume({"DATA_MOUNT": "/srv/siem"}, fstab=str(fstab), root=str(root))
    assert absent.state == "absent" and absent.mapper is None


# ----------------------------------------------------------------------------- doctor policy
@pytest.mark.skipif(not BASH, reason="bash absent")
def test_supported_platforms_match_lib_platform(tmp_path):
    doctor = _doctor()
    for os_id, version in [("ubuntu", "22.04"), ("ubuntu", "24.04"), ("ubuntu", "26.04"), ("debian", "12"),
                           ("debian", "13"), ("debian", "11"), ("ubuntu", "20.04"), ("rocky", "9")]:
        release = tmp_path / f"{os_id}-{version}"
        release.write_text(f'ID={os_id}\nVERSION_ID="{version}"\n', encoding="utf-8")
        rc = subprocess.run([BASH, "-c", f'source "{ROOT}/lib-platform.sh"; omni_platform "$1"', "x", str(release)],
                            capture_output=True, env={"PATH": "/usr/bin:/bin", "OMNI_EXPERIMENTAL_UBUNTU_2604": "1"}).returncode
        assert (rc == 0) == (f"{os_id}:{version}" in doctor.PLATFORMS), (os_id, version)


@pytest.mark.skipif(not BASH, reason="bash absent")
@pytest.mark.parametrize("release,kver,signature", [
    ("6.12.118+deb13-amd64", "#1 SMP Debian", ""), ("6.19.2", "#1", ""), ("7.0.13", "#1", ""),
    ("7.0.14-rc1", "#1", ""), ("7.0.14", "#1", ""), ("6.8.0-90-generic", "#100-Ubuntu", ""),
    ("7.0.0-44-generic", "#44~24.04.1-Ubuntu", "Ubuntu 7.0.0-44.44~24.04.1-generic 7.0.15"),
    ("7.0.0-44-generic", "#44~24.04.1-Ubuntu", "Ubuntu 7.0.0-43.43-generic 7.0.15"),
])
def test_mongodb_kernel_check_parity(release, kver, signature):
    doctor = _doctor()
    script = f'source "{ROOT}/lib-platform.sh"; omni_mongodb_kernel_check "$1" "$2" "$3"'
    rc = subprocess.run([BASH, "-c", script, "x", release, kver, signature], capture_output=True,
                        env={"PATH": "/usr/bin:/bin"}).returncode
    assert (rc == 0) == doctor.mongodb_kernel_ok(release, kver, signature)[0]


def _site_root(tmp_path, tls: bool, api_url: str) -> Path:
    root = tmp_path / "site"
    for rel, text in {
        "etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04.5 LTS"\n',
        "etc/graylog/server/server.conf": f"http_bind_address = 127.0.0.1:9000\nhttp_enable_tls = {str(tls).lower()}\n",
        "etc/fstab": "UUID=1 / ext4 defaults 0 1\n",
        "proc/meminfo": "MemTotal:       16371632 kB\n",
        "etc/opensearch/jvm.options.d/heap.options": "-Xms4g\n-Xmx4g\n",
        "etc/default/graylog-server": 'GRAYLOG_SERVER_JAVA_OPTS="-Xms2g -Xmx2g -server"\n',
        "etc/mongod.conf": "storage:\n  wiredTiger:\n    engineConfig:\n      cacheSizeGB: 1\n",
        "etc/opensearch/opensearch.yml": "path.data: /data/opensearch\npath.repo: [\"/home/siem-backup/snap\"]\n",
        "etc/default/locale": 'LANG="fr_FR.UTF-8"\n',
        "etc/omni-siem/integrations.json": json.dumps({"site": {"modules": ["watchguard"]}}),
        "etc/omni-siem/modules.d/watchguard.enabled": "",
        "opt/omni-siem/repository/00-vars.env":
            f'SIEM_FQDN="siem01.corp.example"\nGRAYLOG_ADMIN_PASS="placeholder"\nGRAYLOG_API_URL="{api_url}"\n'
            'DATA_MOUNT="/data"\nOS_HEAP="4g"\nGL_HEAP="2g"\nSITE_NAME="site-01"\n',
    }.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (root / "data").mkdir()
    return root


def test_doctor_reports_scheme_mismatch_with_fix(tmp_path, monkeypatch):
    doctor = _doctor()
    root = _site_root(tmp_path, tls=False, api_url="https://siem01.corp.example:9000")
    monkeypatch.delenv("OMNI_SITE_VARS", raising=False)
    monkeypatch.delenv("OMNI_GRAYLOG_URL", raising=False)
    report = doctor.diagnose(doctor.Context(root=str(root), vars_file=str(root / "opt/omni-siem/repository/00-vars.env"),
                                            offline=True, environ={}))
    findings = {f["id"]: f for s in report["sections"] for f in s["findings"]}
    assert findings["graylog.api_scheme"]["status"] == "fail"
    assert 'GRAYLOG_API_URL="http://127.0.0.1:9000/api"' in findings["graylog.api_scheme"]["fix"]
    assert findings["platform.os"]["status"] == "ok"
    assert findings["storage.data"]["title"].endswith("directory")
    assert findings["modules.mode"]["status"] == "ok" and "modules.markers" not in findings
    assert findings["sizing.ram"]["status"] == "info" and findings["sizing.heaps"]["status"] == "ok"
    assert report["result"] == "fail"
    assert "placeholder" not in json.dumps(report)  # aucun secret dans le rapport


def test_doctor_consistent_site_has_no_failure(tmp_path):
    doctor = _doctor()
    root = _site_root(tmp_path, tls=False, api_url="http://127.0.0.1:9000/api")
    vars_file = root / "opt/omni-siem/repository/00-vars.env"
    rc = doctor.main(["--root", str(root), "--vars", str(vars_file), "--offline", "--json"])
    assert rc == 0


# ----------------------------------------------------------------------------- Python floor
def _python_sources():
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or ".git" in path.parts or "node_modules" in path.parts:
            continue
        if path.suffix == ".py":
            yield path
        elif path.suffix == "" and path.stat().st_size < 2_000_000:
            with open(path, "rb") as handle:
                if b"python" in handle.readline():
                    yield path


def test_no_backslash_in_fstring_expressions():
    """Python 3.10/3.11 (Ubuntu 22.04, Debian 12) refuse a backslash in an f-string expression,
    raw strings included; ruff does not report the raw-string case."""
    import ast
    found = []
    for path in _python_sources():
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (UnicodeDecodeError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.FormattedValue) and "\\" in (ast.get_source_segment(source, node.value) or ""):
                found.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert not found, found


# ----------------------------------------------------------------------------- robots
ROBOTS = ["deploye/sbin/omni-siem-coherence", "deploye/sbin/omni-weekly-report", "deploye/sbin/omni-drift-check",
          "tools/omni-version-watch", "deploye/sbin/omni-self-health", "deploye/sbin/omni-postboot-check",
          "deploye/sbin/oms-maj-siem", "tools/omni-coherence-check.py", "tools/omni-detection-validate.py"]


@pytest.mark.parametrize("rel", ROBOTS)
def test_robots_take_site_values_from_configuration(rel):
    """Ni nom d'hôte du site de référence, ni schéma d'API figé, ni /data en dur dans le code exécuté."""
    code = [line for line in (ROOT / rel).read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")]
    text = "\n".join(code)
    patterns = _doctor().load_audit_patterns(_doctor().Context())
    assert not patterns["site_hostname"].search(text)
    assert not re.search(r"https?://127\.0\.0\.1:9000", text)
    assert not re.search(r"""["'(\s]/data["'/\s)]""", text)


# ----------------------------------------------------------------------------- modules
def test_lookup_check_accepts_the_manifest_key(tmp_path):
    """`modules verify` ne doit plus lever KeyError quand un manifeste nomme sa table par « lookup »."""
    sys.path.insert(0, str(ROOT))
    from omni_integrations import modules
    table = tmp_path / "etc" / "graylog" / "lookup" / "devices.csv"
    table.parent.mkdir(parents=True)
    assert modules._run_check({"type": "lookup", "lookup": "devices.csv"}, {}, {}, {}, str(tmp_path), False, None).startswith("ÉCHEC")
    table.write_text("a,b\n", encoding="utf-8")
    assert modules._run_check({"type": "lookup", "lookup": "devices.csv"}, {}, {}, {}, str(tmp_path), False, None) == "ok"
    assert modules._run_check({"type": "lookup", "path": str(table)[len(str(tmp_path)):]}, {}, {}, {}, str(tmp_path), False, None) == "ok"
    assert modules._run_check({"type": "lookup"}, {}, {}, {}, str(tmp_path), False, None).startswith("ÉCHEC")


# ----------------------------------------------------------------------------- snapshots
FAKE_OS_CURL = r"""#!/usr/bin/env python3
import json, sys
url = next((a for a in sys.argv[1:] if a.startswith("http")), "")
if url.endswith("/_snapshot/depot/_all"):
    print(json.dumps({"snapshots": [{"snapshot": "oms-sel-20261206-0130", "state": "SUCCESS", "start_time_in_millis": 1}]}))
elif "/_snapshot/depot/oms-sel-" in url:
    print(json.dumps({"snapshots": [{"indices": ["petit_1", "moyen_1", "gros_1", "enorme_1", "actif_2"]}]}))
elif "/_cat/aliases" in url:
    print("actif_2")
elif "/_cat/indices" in url:
    print("petit_1 5000 2000000\nmoyen_1 9000 20000000000\ngros_1 9000 60000000000\nenorme_1 9000 300000000000\n"
          "actif_2 9000 90000000000\nvide_1 10 1000")
elif "/_cat/allocation" in url:
    print(sys.argv[0].endswith("plein") and "799999000000 1000000000000" or "500000000000 1000000000000")
else:
    sys.exit(7)
"""


@pytest.mark.skipif(not BASH or not shutil.which("jq"), reason="bash et jq requis")
@pytest.mark.parametrize("args,used,expected", [
    (["--choix"], "libre", "courant (petit index) : petit_1"),
    (["--gros", "--choix"], "libre", "mensuel (gros index) : gros_1"),   # enorme_1 > 100 Go, actif_2 exclu
    (["--gros", "--choix"], "plein", "courant (petit index) : petit_1"),  # aucune marge sous 80 %
])
def test_restore_drill_picks_a_large_index_monthly(tmp_path, args, used, expected):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    curl = bindir / "curl"
    curl.write_text(FAKE_OS_CURL.replace("sys.argv[0].endswith(\"plein\")", str(used == "plein")), encoding="utf-8")
    curl.chmod(0o755)
    conf = tmp_path / "snap.conf"
    conf.write_text("DEPOT=depot\nDEPOT_CHEMIN=/tmp\nTEST_MENSUEL=0\n", encoding="utf-8")
    env = {"PATH": f"{bindir}:/usr/bin:/bin", "OMS_SNAP_CONF": str(conf), "OMS_SNAP_JOURNAL": str(tmp_path / "j.log"),
           "OMS_SNAP_ETAT": str(tmp_path / "etat"), "OMNI_SITE_VARS": str(tmp_path / "absent.env")}
    out = subprocess.run([BASH, str(ROOT / "deploye/sbin/oms-snap-siem"), "--test-restauration", *args],
                         capture_output=True, text=True, env=env, timeout=60)
    assert out.returncode == 0, out.stdout + out.stderr
    assert expected in out.stdout


# ----------------------------------------------------------------------------- mail label
@pytest.mark.parametrize("site,title", [({"SITE_LABEL": "ACME", "SITE_NAME": "site-01"}, "SIEM ACME"),
                                        ({"SITE_NAME": "site-01"}, "SIEM site-01"), ({}, "SIEM")])
def test_siem_title_follows_the_site(site, title):
    assert omni_site.siem_title(site) == title


# ----------------------------------------------------------------------------- firewall
def _firewall():
    spec = importlib.util.spec_from_file_location("omni_render_firewall", ROOT / "tools" / "render-firewall.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_firewall_opens_module_ports_only_for_active_modules(tmp_path):
    fw = _firewall()
    site = tmp_path / "integrations.json"
    site.write_text(json.dumps({"schema_version": 1, "site": {"modules": ["watchguard", "unifi", "fortigate"]}}), encoding="utf-8")
    active = dict(fw.active_module_ports(str(site)))
    assert active["watchguard"] == [("udp", 1521)] and active["unifi"] == [("udp", 1522)]
    assert "paloalto" not in active and "bitdefender" not in active
    text = fw.render({"NET_ADMIN": "192.0.2.0/24", "NET_WATCHGUARD": "198.51.100.0/24", "IP_FAZ": "203.0.113.5"},
                     sorted(active.items()))
    assert 'udp dport 1521 ip saddr 198.51.100.0/24 accept comment "module watchguard"' in text
    assert "# module unifi: udp 1522 closed (NET_UNIFI not set)" in text
    assert "# module fortigate: tcp 1514 handled by IP_FAZ" in text
    assert "1523" not in text


def test_firewall_historical_site_keeps_pre_contract_modules(tmp_path):
    active = dict(_firewall().active_module_ports(str(tmp_path / "absent.json")))
    assert {"watchguard", "unifi", "paloalto"} <= set(active) and "bitdefender" not in active
