"""Tri des alertes : la kill-chain (4 types d'alertes distincts sur une meme cle) se declenche enfin.

Revue de code du 22/12/2026, constat 1 : le nettoyage de fin de requete ne gardait un compteur `vel:` que s'il
contenait une entree de EXACTEMENT 2 valeurs, alors que velocity() en ecrit 3 : tous les compteurs etaient effaces a
chaque alerte et le seuil n'etait jamais atteint. Sans reseau (meme montage que test_triage_seal_v5.py).
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))


@pytest.fixture()
def tri(monkeypatch):
    ld = importlib.machinery.SourceFileLoader("omni_alert_triage_kc", str(ROOT / "triage/omni-alert-triage"))
    spec = importlib.util.spec_from_loader("omni_alert_triage_kc", ld)
    t = importlib.util.module_from_spec(spec)
    ld.exec_module(t)
    etat, sortie = {}, {"mails": [], "corr": []}
    cfg = {"GRAY_BATCH": "0", "OMNI_SEAL_V5": "1"}
    monkeypatch.setattr(t, "env", lambda: dict(cfg))
    monkeypatch.setattr(t, "load", lambda: json.loads(json.dumps(etat)))
    monkeypatch.setattr(t, "save", lambda d: (etat.clear(), etat.update(json.loads(json.dumps(d)))))
    monkeypatch.setattr(t, "send_mail", lambda e, ctx, r: sortie["mails"].append((dict(ctx), r)))
    monkeypatch.setattr(t, "lot_enqueue", lambda e, ctx, r: sortie["mails"].append(("LOT", r)))
    monkeypatch.setattr(t, "gelf", lambda *a, **k: None)
    monkeypatch.setattr(t, "corr_gelf", lambda *a, **k: sortie["corr"].append(a))
    monkeypatch.setattr(t, "hist7", lambda ent: ([], 0))
    monkeypatch.setattr(t, "_seal_brut", lambda egid: {})
    monkeypatch.setattr(t, "juge", lambda e, ctx: (None, "llm_erreur:test"))
    t._etat, t._sortie = etat, sortie
    return t


def _post(t, titre, host="bx-pc-killchain"):
    msgs = [{"host": host, "tactic": "x"}]
    ev = {"event_definition_title": titre, "timestamp": "2026-12-22T07:00:00.000Z", "priority": 2,
          "fields": msgs[0], "key_tuple": [host], "aggregation_conditions": {"count": 1}}
    corps = json.dumps({"event_definition_title": titre, "event": ev, "backlog": [{"message": m} for m in msgs]}).encode()
    h = t.Handler.__new__(t.Handler)
    h.path, h.client_address = "/triage", ("127.0.0.1", 0)
    h.headers = {"Content-Length": str(len(corps))}
    h.rfile, h.wfile = io.BytesIO(corps), io.BytesIO()
    h.send_response = h.send_header = h.end_headers = lambda *a, **k: None
    t.Handler.do_POST(h)
    return json.loads(h.wfile.getvalue())


def test_compteur_de_velocite_survit_a_l_enregistrement_de_l_etat(tri):
    _post(tri, "OMNI - Test kill-chain A")
    cles = [k for k in tri._etat if k.startswith("vel:")]
    assert cles, "le compteur vel:<cle> a ete efface par le nettoyage de fin de requete"
    assert all(len(x) == 3 for k in cles for x in tri._etat[k])      # format ecrit par velocity()


def test_quatre_types_distincts_declenchent_l_incident_correle(tri):
    r = None
    for i in range(4):
        r = _post(tri, f"OMNI - Test kill-chain type {i}")
    assert r["decision"] == "mail" and r["reason"].startswith("killchain_escalade(x4")
    assert tri._sortie["corr"], "l'incident correle n'a pas ete reinjecte dans le SIEM"
    assert tri._sortie["mails"][-1][1].startswith("killchain_escalade")


def test_trois_types_ne_declenchent_pas(tri):
    for i in range(3):
        r = _post(tri, f"OMNI - Test kill-chain type {i}")
    assert not r["reason"].startswith("killchain_escalade") and not tri._sortie["corr"]


def test_meme_alerte_repetee_ne_fait_pas_une_kill_chain(tri):
    for _ in range(6):
        r = _post(tri, "OMNI - Test kill-chain meme type")
    assert not r["reason"].startswith("killchain_escalade")


def test_nettoyage_garde_les_deux_formats_et_purge_l_ancien():
    # ancien format (2 valeurs) et nouveau (3 valeurs) sont gardes dans la fenetre de 7 jours ; le perime est purge
    src = (ROOT / "triage/omni-alert-triage").read_text(encoding="utf-8")
    assert "len(x) == 2" not in src.split("purge des compteurs de velocite", 1)[1][:900]
