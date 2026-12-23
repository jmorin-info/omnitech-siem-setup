"""36-soar.sh on a fresh installation (review of 22 December 2026, point M1) and site names in the SOAR robots.
The fresh-install block is cut out of the installer and run against a scratch root: nothing real is touched."""
from pathlib import Path
import os
import re
import subprocess
import pytest
ROOT = Path(__file__).resolve().parents[1]
INSTALLER = (ROOT / "36-soar.sh").read_text(encoding="utf-8")
ROBOTS = ["omni-soar", "omni-soar-expire", "omni-soar-debloquer"]
def block():
    m = re.search(r"^# --- BEGIN soar-fresh-install.*?\n(.*?)^# --- END soar-fresh-install ---", INSTALLER, re.S | re.M)
    assert m, "fresh-install block missing"
    return m.group(0)
def install(tmp_path, vars_text=""):
    work, root = tmp_path / "repo", tmp_path / "root"
    work.mkdir(exist_ok=True)
    (work / "00-vars.env").write_text(vars_text, encoding="utf-8")
    (root / "usr/local/sbin").mkdir(parents=True, exist_ok=True)
    (root / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
    (work / "deploye").symlink_to(ROOT / "deploye") if not (work / "deploye").exists() else None
    script = tmp_path / "block.sh"
    script.write_text("set -euo pipefail\n" + block(), encoding="utf-8")
    env = dict(os.environ, OMNI_INSTALL_ROOT=str(root))
    r = subprocess.run(["bash", str(script)], cwd=work, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return root
def test_fresh_install_creates_what_the_robots_expect(tmp_path):
    root = install(tmp_path)
    assert (root / "var/log/omni-soar").is_dir() and oct((root / "var/log/omni-soar").stat().st_mode & 0o777) == "0o700"
    assert (root / "etc/omni-soar/exclusions-statiques.txt").is_file()
    env = (root / "etc/omni-soar/soar.env").read_text(encoding="utf-8")
    assert re.search(r"(?m)^SOAR_MODE=simulation$", env)
    dropin = (root / "etc/systemd/system/omni-soar.service.d/20-journal-decisions.conf").read_text(encoding="utf-8")
    assert dropin == (ROOT / "deploye/systemd/omni-soar.service.d/20-journal-decisions.conf").read_text(encoding="utf-8")
    assert "ReadWritePaths=/var/log/omni-soar" in dropin
    for tool in ("omni-soar-debloquer", "omni-soar-exclusions", "omni-soar-simulation"):
        assert (root / "usr/local/sbin" / tool).read_bytes() == (ROOT / "deploye/sbin" / tool).read_bytes()
        assert os.access(root / "usr/local/sbin" / tool, os.X_OK)
    for unit in ("omni-soar-exclusions.service", "omni-soar-exclusions.timer"):
        assert (root / "etc/systemd/system" / unit).is_file()
    assert not (root / "etc/systemd/system/omni-soar-rapport.timer").exists()   # the daily mail is never installed here
def test_the_exclusion_file_has_no_active_entry_and_robots_read_it_as_empty(tmp_path):
    root = install(tmp_path)
    lines = [l for l in (root / "etc/omni-soar/exclusions-statiques.txt").read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
    assert lines == []
def test_existing_files_are_never_overwritten(tmp_path):
    root = install(tmp_path)
    (root / "etc/omni-soar/soar.env").write_text("SOAR_MODE=actif\nSOAR_MAX=5\n", encoding="utf-8")
    (root / "etc/omni-soar/exclusions-statiques.txt").write_text("192.0.2.1 # mine\n", encoding="utf-8")
    install(tmp_path)
    assert (root / "etc/omni-soar/soar.env").read_text(encoding="utf-8") == "SOAR_MODE=actif\nSOAR_MAX=5\n"
    assert (root / "etc/omni-soar/exclusions-statiques.txt").read_text(encoding="utf-8") == "192.0.2.1 # mine\n"
def test_a_mode_already_set_in_the_site_configuration_is_not_overridden(tmp_path):
    root = install(tmp_path, "SOAR_MODE=actif\n")
    assert "SOAR_MODE=" not in re.sub(r"(?m)^#.*$", "", (root / "etc/omni-soar/soar.env").read_text(encoding="utf-8"))
def test_block_names_no_host_or_site():
    assert not re.search(r"(?i)\b(bx|iv|lc)-|fortigate|\d+\.\d+\.\d+\.\d+", block())
def hote_block(name):
    text = (ROOT / "deploye/sbin" / name).read_text(encoding="utf-8")
    m = re.search(r"# --- BEGIN hote-siem.*?# --- END hote-siem ---", text, re.S)
    assert m, name
    return m.group(0)
def test_the_three_robots_share_one_hostname_block():
    assert len({hote_block(n) for n in ROBOTS}) == 1
@pytest.mark.parametrize("name", ROBOTS)
def test_robots_have_no_hardcoded_host(name):
    code = (ROOT / "deploye/sbin" / name).read_text(encoding="utf-8")
    assert "bx-it-graylog-vm" not in code and "hote_siem()" in code
@pytest.mark.parametrize("content,expected", [('SIEM_HOSTNAME="siem-test"\n', "siem-test"), ("export SIEM_HOSTNAME=abc # c\n", "abc"),
                                              ("SIEM_HOSTNAME='q'\n", "q"), ("OTHER=1\n", None), ("SIEM_HOSTNAME=${X}\n", None)])
def test_hostname_comes_from_the_site_configuration(tmp_path, monkeypatch, content, expected):
    import socket
    ns = {"os": os, "re": re, "socket": socket}
    exec(hote_block("omni-soar"), ns)
    f = tmp_path / "00-vars.env"
    f.write_text(content, encoding="utf-8")
    monkeypatch.setenv("OMNI_SITE_VARS", str(f))
    assert ns["hote_siem"]() == (expected or socket.gethostname().split(".")[0])
def test_hostname_falls_back_to_the_machine_when_the_file_is_missing(tmp_path, monkeypatch):
    import socket
    ns = {"os": os, "re": re, "socket": socket}
    exec(hote_block("omni-soar-expire"), ns)
    monkeypatch.setenv("OMNI_SITE_VARS", str(tmp_path / "absent"))
    assert ns["hote_siem"]() == socket.gethostname().split(".")[0]
