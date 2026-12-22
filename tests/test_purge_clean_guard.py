"""53-purge-clean.sh : confirmation obligatoire, refus d'un index actif vide, TLS verifie.

Le script tourne avec de faux curl / sleep : aucun appel reseau, aucune suppression reelle.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
PREFIXES = "graylog gl-events omni-bunkerweb omni-eset omni-fortigate omni-m365 omni-sysmon omni-vsphere omni-winother omni-winsec".split()

FAKE_CURL = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_LOG"
args="$*"
case "$args" in
  *system/indices/index_sets*) cat "$FAKE_SETS" ;;
  *_cat/aliases/*) [[ -n "${FAKE_ACTIVE:-}" ]] && echo "${FAKE_ACTIVE}" ;;
  *_cat/indices/omni-*,graylog_*) echo 5 ;;
  *_cat/indices/*) printf 'OLD_1\\n%s\\n' "${FAKE_ACTIVE:-}" ;;
esac
exit 0
"""


def run_purge(tmp_path, confirm=None, active="ACTIVE_0"):
    work = tmp_path / "w"
    bindir = tmp_path / "bin"
    work.mkdir()
    bindir.mkdir()
    shutil.copy(ROOT / "53-purge-clean.sh", work / "53-purge-clean.sh")
    (work / "00-vars.env").write_text("GRAYLOG_ADMIN_PASS=dummy\n")
    (bindir / "curl").write_text(FAKE_CURL)
    (bindir / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    for name in ("curl", "sleep"):
        (bindir / name).chmod(0o755)
    sets = tmp_path / "sets.json"
    sets.write_text(json.dumps({"index_sets": [{"index_prefix": p, "id": "id-" + p} for p in PREFIXES]}))
    log = tmp_path / "curl.log"
    env = dict(os.environ, PATH=str(bindir) + ":" + os.environ["PATH"], FAKE_LOG=str(log),
               FAKE_SETS=str(sets), FAKE_ACTIVE=active, PURGE_NO_REPOP="1")
    env.pop("CONFIRM", None)
    if confirm is not None:
        env["CONFIRM"] = confirm
    proc = subprocess.run(["bash", str(work / "53-purge-clean.sh")], env=env, cwd=str(work),
                          capture_output=True, text=True, timeout=60)
    return proc, (log.read_text() if log.exists() else "")


@pytest.mark.parametrize("confirm", [None, "", "oui", "1", "YES"])
def test_purge_refuses_without_exact_confirmation(tmp_path, confirm):
    proc, log = run_purge(tmp_path, confirm)
    assert proc.returncode != 0
    assert "CONFIRM=OUI" in proc.stdout + proc.stderr
    assert log == ""            # aucun appel : ni Graylog ni OpenSearch


def test_purge_refuses_to_delete_when_active_index_is_unknown(tmp_path):
    proc, log = run_purge(tmp_path, "OUI", active="")
    assert proc.returncode != 0
    assert "-X DELETE" not in log


def test_purge_deletes_only_inactive_indices_and_verifies_tls(tmp_path):
    proc, log = run_purge(tmp_path, "OUI")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    deletes = [l for l in log.splitlines() if "-X DELETE" in l]
    assert deletes and all(l.endswith("/system/indexer/indices/OLD_1 -o /dev/null") for l in deletes)
    assert not any("ACTIVE_0" in l for l in deletes)
    assert "--cacert" in log
    assert not any(tok in ("-k", "-sk", "--insecure") for l in log.splitlines() for tok in l.split())
