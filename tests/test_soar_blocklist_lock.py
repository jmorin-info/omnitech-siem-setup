"""SOAR blocklist (review item 9): one lock and one atomic write shared by every writer.

Offline: each script is copied into tmp_path with all of its absolute paths redirected and its GELF URL
pointed at a discard port, so nothing real (state, feed, Graylog, secrets file) is ever touched.
"""
import fcntl
import importlib.machinery
import importlib.util
import json
import re
import subprocess
import sys
import threading
import time
from http.server import HTTPServer
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

ROOT = Path(__file__).resolve().parents[1]
SBIN = ROOT / "deploye" / "sbin"
WRITERS = ("omni-soar", "omni-soar-expire", "omni-soar-debloquer")
BEGIN, END = "# --- BEGIN blocklist-lock", "# --- END blocklist-lock"


def _site(tmp_path):
    for d in ("lib", "feed", "log", "etc"):
        (tmp_path / d).mkdir(exist_ok=True)
    return {"state": tmp_path / "lib" / "blocklist.json", "meta": tmp_path / "lib" / "blocklist-meta.json",
            "feed": tmp_path / "feed" / "blocklist.txt", "lock": tmp_path / "lib" / "blocklist.lock",
            "dec": tmp_path / "log" / "decisions.log", "fix": tmp_path / "etc" / "exclusions-statiques.txt"}


def _copy(name, tmp_path):
    """Copy of a script with every absolute path and the GELF endpoint redirected into tmp_path."""
    t = (SBIN / name).read_text(encoding="utf-8")
    t = t.replace("http://127.0.0.1:12201/gelf", "http://127.0.0.1:9/gelf")
    t = t.replace("/opt/omni-siem/repository/00-vars.env", str(tmp_path / "vars.env"))
    t = t.replace("/etc/omni-soar", str(tmp_path / "etc")).replace("/var/lib/omni-soar", str(tmp_path / "lib"))
    t = t.replace("/var/www/siem-kit/soar", str(tmp_path / "feed")).replace("/var/log/omni-soar", str(tmp_path / "log"))
    left = [m for m in re.findall(r"""["'](/(?:var|etc|opt|usr|root)/[^"']*)""", t) if "env" not in m.split("/")[1]]
    left = [m for m in left if not m.startswith(("/usr/bin", "/usr/local", str(tmp_path)))]
    assert not left, f"path left unredirected in {name}: {left}"
    assert "12201" not in t
    out = tmp_path / ("x-" + name)
    out.write_text(t, encoding="utf-8")
    return out


def _run(name, tmp_path, *args, timeout=60):
    return subprocess.run([sys.executable, str(_copy(name, tmp_path)), *args], capture_output=True, text=True, timeout=timeout)


def _soar_module(tmp_path):
    p = _copy("omni-soar", tmp_path)
    loader = importlib.machinery.SourceFileLoader("omni_soar_test", str(p))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _post(mod, payload):
    srv = HTTPServer(("127.0.0.1", 0), mod.Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        req = Request(f"http://127.0.0.1:{srv.server_port}/block", data=json.dumps(payload).encode(), method="POST")
        try:
            r = urlopen(req, timeout=30)
            return r.status, json.loads(r.read() or b"{}")
        except HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")
    finally:
        srv.shutdown()
        srv.server_close()


FUTURE = time.time() + 86400


def _seed(site, ips=("198.51.100.1", "198.51.100.2"), feed=True):
    site["state"].write_text(json.dumps({ip: FUTURE for ip in ips}))
    if feed:
        site["feed"].write_text("# header\n" + "\n".join(sorted(ips)) + "\n")


# ----------------------------------------------------------------------------- shared helper block
def test_helper_block_is_identical_in_all_writers():
    blocks = []
    for n in WRITERS:
        t = (SBIN / n).read_text(encoding="utf-8")
        assert BEGIN in t and END in t, f"{n}: lock helper block missing"
        blocks.append(t[t.index(BEGIN):t.index(END)])
    assert blocks[0] == blocks[1] == blocks[2]


def test_installer_copy_of_expire_matches_deployed_script():
    """36-soar.sh re-installs omni-soar-expire: it must carry the same (locked) version."""
    inst = (ROOT / "36-soar.sh").read_text(encoding="utf-8")
    m = re.search(r"cat > /usr/local/sbin/omni-soar-expire <<'OMNISBIN'\n(.*?)\nOMNISBIN\n", inst, re.S)
    assert m, "embedded omni-soar-expire not found in 36-soar.sh"
    assert m.group(1) + "\n" == (SBIN / "omni-soar-expire").read_text(encoding="utf-8")


# ----------------------------------------------------------------------------- expire
@pytest.mark.parametrize("bad", ["", "{not json", "[1, 2]", "null"])
def test_expire_never_empties_published_list_on_unreadable_state(tmp_path, bad):
    site = _site(tmp_path)
    _seed(site)
    site["state"].write_text(bad)
    feed_before = site["feed"].read_text()
    r = _run("omni-soar-expire", tmp_path)
    assert r.returncode != 0
    assert site["state"].read_text() == bad          # state untouched (not replaced by {})
    assert site["feed"].read_text() == feed_before   # published list untouched
    assert "198.51.100.1" in site["feed"].read_text()


def test_expire_normal_case_unchanged(tmp_path):
    site = _site(tmp_path)
    site["state"].write_text(json.dumps({"198.51.100.1": FUTURE, "198.51.100.9": time.time() - 5}))
    r = _run("omni-soar-expire", tmp_path)
    assert r.returncode == 0 and "1 retirees, 1 actives" in r.stdout
    assert json.loads(site["state"].read_text()) == {"198.51.100.1": FUTURE}
    assert site["feed"].read_text().splitlines()[1:] == ["198.51.100.1"]
    assert oct(site["feed"].stat().st_mode & 0o777) == "0o644"


def test_expire_without_state_file_is_the_normal_empty_case(tmp_path):
    site = _site(tmp_path)
    r = _run("omni-soar-expire", tmp_path)
    assert r.returncode == 0 and "0 retirees, 0 actives" in r.stdout
    assert json.loads(site["state"].read_text()) == {}


def test_expire_waits_for_the_shared_lock(tmp_path):
    site = _site(tmp_path)
    site["state"].write_text(json.dumps({"198.51.100.1": FUTURE, "198.51.100.9": time.time() - 5}))
    before = site["state"].read_text()
    fd = open(site["lock"], "w")
    fcntl.flock(fd, fcntl.LOCK_EX)
    p = subprocess.Popen([sys.executable, str(_copy("omni-soar-expire", tmp_path))], stdout=subprocess.PIPE, text=True)
    time.sleep(1.0)
    assert p.poll() is None and site["state"].read_text() == before   # blocked, nothing written
    fcntl.flock(fd, fcntl.LOCK_UN)
    fd.close()
    assert p.wait(timeout=30) == 0
    assert json.loads(site["state"].read_text()) == {"198.51.100.1": FUTURE}


# ----------------------------------------------------------------------------- unblock tool
def test_unblock_refuses_unreadable_state_and_writes_nothing(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    site["state"].write_text("{broken")
    feed_before = site["feed"].read_text()
    r = _run("omni-soar-debloquer", tmp_path, "198.51.100.1")
    assert r.returncode != 0
    assert site["state"].read_text() == "{broken" and site["feed"].read_text() == feed_before


def test_unblock_normal_case_unchanged(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    site["meta"].write_text(json.dumps({"198.51.100.1": {"detection": "x"}}))
    r = _run("omni-soar-debloquer", tmp_path, "198.51.100.1")
    assert r.returncode == 0 and "debloquee" in r.stdout
    assert list(json.loads(site["state"].read_text())) == ["198.51.100.2"]
    assert json.loads(site["meta"].read_text()) == {}
    assert site["feed"].read_text().splitlines()[1:] == ["198.51.100.2"]
    assert '"ip_debloquee"' in site["dec"].read_text()


def test_unblock_with_corrupt_meta_quarantines_it_and_still_unblocks(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    site["meta"].write_text("garbage")
    r = _run("omni-soar-debloquer", tmp_path, "198.51.100.1")
    assert r.returncode == 0
    assert list(json.loads(site["state"].read_text())) == ["198.51.100.2"]
    assert list(tmp_path.joinpath("lib").glob("blocklist-meta.json.corrupt-*"))


def test_concurrent_writers_lose_no_update(tmp_path):
    """Twelve unblock processes at once: every removal must survive (read-modify-write under one lock)."""
    site = _site(tmp_path)
    ips = [f"198.51.100.{i}" for i in range(1, 25)]
    _seed(site, ips)
    script = _copy("omni-soar-debloquer", tmp_path)
    procs = [subprocess.Popen([sys.executable, str(script), ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
             for ip in ips[:12]]
    for p in procs:
        assert p.wait(timeout=120) == 0
    assert sorted(json.loads(site["state"].read_text())) == sorted(ips[12:])
    assert site["feed"].read_text().splitlines()[1:] == sorted(ips[12:])


# ----------------------------------------------------------------------------- SOAR service
def test_service_manual_block_refused_when_state_unreadable(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    site["state"].write_text("")                      # the empty-file window of the in-place write
    feed_before = site["feed"].read_text()
    mod = _soar_module(tmp_path)
    code, body = _post(mod, {"manual": True, "ip": "93.184.216.50", "by": "test"})
    assert code >= 500 and not body.get("ok")
    assert site["state"].read_text() == "" and site["feed"].read_text() == feed_before


def test_service_webhook_refused_when_state_unreadable(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    site["state"].write_text("{")
    mod = _soar_module(tmp_path)
    code, _ = _post(mod, {"event": {"key_tuple": ["93.184.216.60"], "message": "x : 93.184.216.60 - count()=900.0"},
                          "event_definition_title": "t"})
    assert code >= 500 and site["state"].read_text() == "{"


def test_service_manual_block_normal_case(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    mod = _soar_module(tmp_path)
    code, body = _post(mod, {"manual": True, "ip": "93.184.216.50", "by": "test"})
    assert code == 200 and body["ok"] and body["active"] == 3
    assert "93.184.216.50" in json.loads(site["state"].read_text())
    assert "93.184.216.50" in site["feed"].read_text().splitlines()
    assert json.loads(site["meta"].read_text())["93.184.216.50"]["detection"] == "manuel (test)"


def test_service_waits_for_the_shared_lock(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    mod = _soar_module(tmp_path)
    fd = open(site["lock"], "w")
    fcntl.flock(fd, fcntl.LOCK_EX)
    res = {}
    th = threading.Thread(target=lambda: res.update(r=_post(mod, {"manual": True, "ip": "93.184.216.51", "by": "t"})))
    th.start()
    time.sleep(1.0)
    assert th.is_alive() and "93.184.216.51" not in site["state"].read_text()
    fcntl.flock(fd, fcntl.LOCK_UN)
    fd.close()
    th.join(timeout=30)
    assert res["r"][0] == 200 and "93.184.216.51" in json.loads(site["state"].read_text())


def test_service_startup_does_not_crash_or_wipe_on_unreadable_state(tmp_path):
    site = _site(tmp_path)
    _seed(site)
    site["state"].write_text("{")
    mod = _soar_module(tmp_path)
    mod.publier_au_demarrage()
    assert "198.51.100.1" in site["feed"].read_text()
