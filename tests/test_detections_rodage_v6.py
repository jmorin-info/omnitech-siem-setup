"""Rodage par détection (OMNI_RODAGE_REGLES), catalogue des détections v6 et déduplication oms-xdr, sans réseau."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))


def _charger(nom, chemin):
    ld = importlib.machinery.SourceFileLoader(nom, str(chemin))
    spec = importlib.util.spec_from_loader(nom, ld)
    m = importlib.util.module_from_spec(spec)
    ld.exec_module(m)
    return m


@pytest.fixture(scope="module")
def tri():
    return _charger("omni_alert_triage_rodage", ROOT / "triage/omni-alert-triage")


DEMAIN = time.strftime("%Y-%m-%d", time.localtime(time.time() + 86400))
HIER = time.strftime("%Y-%m-%d", time.localtime(time.time() - 86400))


def test_regle_active_met_en_rodage(tri):
    e = {"OMNI_RODAGE_REGLES": f"OMNI v6 -|{DEMAIN}"}
    assert tri._rodage(e, "OMNI v6 - Pare-feu Windows désactivé", "GRAY") == f"rodage(jusqu_au={DEMAIN})"
    assert tri._rodage(e, "OMNI v6 - Pare-feu Windows désactivé", "NOISE")


def test_regle_echue_ou_autre_titre(tri):
    e = {"OMNI_RODAGE_REGLES": f"OMNI v6 -|{HIER};OMNI v5 - TI|{DEMAIN}"}
    assert tri._rodage(e, "OMNI v6 - Pare-feu Windows désactivé", "GRAY") is None
    assert tri._rodage(e, "OMNI - Force brute", "GRAY") is None
    assert tri._rodage(e, "OMNI v5 – TI : trafic sortant", "GRAY")       # tiret long normalisé


def test_critique_jamais_en_rodage_par_regle(tri):
    e = {"OMNI_RODAGE_REGLES": f"OMNI v6 -|{DEMAIN}"}
    assert tri._rodage(e, "OMNI v6 - Service distant PsExec", "CRITICAL") is None


def test_entrees_invalides_ignorees_et_retour_a_chaud(tri):
    e = {"OMNI_RODAGE_REGLES": "sans date;|2026-01-01;OMNI v6 -|demain;OMNI v6 -|" + DEMAIN}
    assert tri._rodage_regles(e) == [("omni v6 -", DEMAIN)]
    e["OMNI_RODAGE"] = "0"
    assert tri._rodage(e, "OMNI v6 - Pare-feu Windows désactivé", "GRAY") is None


def test_regle_historique_inchangee(tri):
    e = {"OMNI_RODAGE_JUSQUA": DEMAIN, "OMNI_RODAGE_PREFIXE": "OMNI v5 -", "OMNI_RODAGE_IMMEDIAT": "dcsync"}
    assert tri._rodage(e, "OMNI v5 - AD Kerberoasting AES", "CRITICAL").startswith("rodage_v5")
    assert tri._rodage(e, "OMNI v5 - AD DCSync par un compte machine", "CRITICAL") is None


# --- catalogue v6 -----------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def v6():
    return _charger("omni_v6_build", ROOT / "tools/detections-v6/v6_build.py")


def test_catalogue_v6_valide(v6):
    cat = v6.charger_catalogue()
    titres = [d["titre"] for d in cat["definitions"]]
    assert len(titres) == len(set(titres)) >= 5
    for d in cat["definitions"]:
        assert d["requete"].strip() and d["flux"] and d["description"] and d["remediation"]
        assert d["seuil"] >= 1 and d["fenetre_min"] >= d["tous_les_min"] >= 1
        assert not re.search(r"10\.(33|94|13)\.|omnitech|bx-|iv-", json.dumps(d, ensure_ascii=False), re.I)


def test_corps_definition_graylog(v6):
    d = v6.charger_catalogue()["definitions"][0]
    c = v6.corps_definition(d, ["s1"], "n1")
    assert c["config"]["type"] == "aggregation-v1" and c["config"]["streams"] == ["s1"]
    assert c["notifications"] == [{"notification_id": "n1", "notification_parameters": None}]
    assert c["config"]["conditions"]["expression"]["right"]["value"] == float(d["seuil"])
    assert set(c["key_spec"]) <= set(c["field_spec"])


# --- oms-xdr : entités valides et déduplication par entité ----------------------------------------
def _engine_helpers():
    src = (ROOT / "oms-xdr/oms_xdr/engine.py").read_text(encoding="utf-8")
    debut = src.index("_ENTITES_VIDES")
    fin = src.index("def _notify_teams")
    ns: dict = {}
    exec(compile("from __future__ import annotations\n" + src[debut:fin], "engine_extrait", "exec"), ns)
    return ns


def test_xdr_entites_valides():
    h = _engine_helpers()
    assert h["_entites_valides"](["hostA", None, "None", "", "hostA", " - ", "hostB"]) == ["hostA", "hostB"]


def test_xdr_dedup_par_entite():
    h = _engine_helpers()
    now = 1_000_000.0
    etat = {"R1|hostA": now - 600, "R1|hostB": now - 600}
    assert h["_entites_nouvelles"](etat, "R1", ["hostA", "hostB"], now, 3600) == []
    assert h["_entites_nouvelles"](etat, "R1", ["hostA", "hostC"], now, 3600) == ["hostC"]
    assert h["_entites_nouvelles"](etat, "R1", ["hostA"], now, 300) == ["hostA"]
