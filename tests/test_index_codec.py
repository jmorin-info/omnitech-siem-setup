"""Gabarit de compression des index (tools/omni-index-codec.sh) : corps JSON et garde-fous."""
import json
import os
import subprocess
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]
OUTIL = RACINE / "tools" / "omni-index-codec.sh"


def lancer(*args, **env):
    e = dict(os.environ)
    e.pop("INDEX_CODEC", None)
    e.pop("INDEX_CODEC_PREFIXES", None)
    e["OPENSEARCH"] = "http://127.0.0.1:9"  # jamais joignable : aucun appel reel
    e.update(env)
    return subprocess.run(["bash", str(OUTIL), *args], capture_output=True, text=True, env=e, timeout=30)


def test_syntaxe_bash():
    assert subprocess.run(["bash", "-n", str(OUTIL)]).returncode == 0


def test_corps_par_defaut_best_compression():
    r = lancer("--body", "omni-fortigate")
    assert r.returncode == 0, r.stderr
    corps = json.loads(r.stdout)
    assert corps["index_patterns"] == ["omni-fortigate_*"]
    assert corps["settings"] == {"index": {"codec": "best_compression"}}
    # ordre superieur au gabarit Graylog (0) pour l'emporter, sans mapping ni analyseur
    assert corps["order"] > 0
    assert "mappings" not in corps


def test_codec_configurable():
    r = lancer("--body", "omni-winsec", INDEX_CODEC="zstd_no_dict")
    assert r.returncode == 0
    assert json.loads(r.stdout)["settings"]["index"]["codec"] == "zstd_no_dict"


def test_codec_inconnu_refuse():
    r = lancer("--body", "omni-winsec", INDEX_CODEC="lz5")
    assert r.returncode == 2


def test_mode_inconnu_refuse():
    r = lancer("--supprimer-tout")
    assert r.returncode == 2
