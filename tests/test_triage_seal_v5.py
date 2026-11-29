"""Tri des alertes : alarmes SEAL hors mail sauf alarme critique ouverte longtemps (règle v5 du 29/11/2026), sans réseau."""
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
    ld = importlib.machinery.SourceFileLoader("omni_alert_triage_seal", str(ROOT / "triage/omni-alert-triage"))
    spec = importlib.util.spec_from_loader("omni_alert_triage_seal", ld)
    t = importlib.util.module_from_spec(spec)
    ld.exec_module(t)
    etat, sortie = {}, {"mails": [], "gelf": []}
    cfg = {"OMNI_SEAL_V5": "1", "OMNI_SEAL_MAIL_DUREE_MIN": "240", "OMNI_SEAL_RAPPEL_MIN": "480",
           "OMNI_SEAL_MAIL_CLASSES": "critical", "GRAY_BATCH": "1", "SEAL_QA_SITE": "bx-qa-seal-vm"}
    monkeypatch.setattr(t, "env", lambda: dict(cfg))
    monkeypatch.setattr(t, "load", lambda: json.loads(json.dumps(etat)))
    monkeypatch.setattr(t, "save", lambda d: (etat.clear(), etat.update(json.loads(json.dumps(d)))))
    monkeypatch.setattr(t, "send_mail", lambda e, ctx, r: sortie["mails"].append((dict(ctx), r)))
    monkeypatch.setattr(t, "lot_enqueue", lambda e, ctx, r: sortie["mails"].append(("LOT", r)))
    monkeypatch.setattr(t, "gelf", lambda *a, **k: sortie["gelf"].append((a, k)))
    monkeypatch.setattr(t, "corr_gelf", lambda *a, **k: None)
    monkeypatch.setattr(t, "hist7", lambda ent: ([], 0))
    monkeypatch.setattr(t, "_seal_brut", lambda egid: {})
    monkeypatch.setattr(t, "juge", lambda e, ctx: (None, "llm_erreur:test"))
    t._etat, t._sortie, t._cfg = etat, sortie, cfg
    return t


def _post(t, titre, msgs, cle):
    ev = {"event_definition_title": titre, "timestamp": "2026-11-29T07:00:00.000Z", "priority": 3,
          "fields": msgs[0] if msgs else {}, "key_tuple": cle, "aggregation_conditions": {"count": len(msgs)}}
    corps = json.dumps({"event_definition_title": titre, "event": ev, "backlog": [{"message": m} for m in msgs]}).encode()
    h = t.Handler.__new__(t.Handler)
    h.path, h.client_address = "/triage", ("127.0.0.1", 0)
    h.headers = {"Content-Length": str(len(corps))}
    h.rfile, h.wfile = io.BytesIO(corps), io.BytesIO()
    h.send_response = h.send_header = h.end_headers = lambda *a, **k: None
    del t._sortie["mails"][:]
    t.Handler.do_POST(h)
    return json.loads(h.wfile.getvalue())


SLA1 = "OMNI - SEAL SLA-001 - Alarme CRITIQUE non traitee au-dela du SLA"
SLA2 = "OMNI - SEAL SLA-002 - Alarme severe non traitee au-dela du SLA"
ALM3 = "OMNI - SEAL ALM-003 - Intrusion physique (effraction porte/bouton panique)"


def _suivi(egid, age, etat="open", classe="critical", site="bx-seal-omega"):
    m = {"seal_site": site, "source": "oms-seal-sla", "sla_state": etat, "sla_class": classe, "sla_minutes": 15,
         "age_minutes": age, "EVEN_GROUP_ID": egid, "event_action": "Effraction porte",
         "timestamp": time.strftime("%Y-%m-%d %H:%M:%S.000", time.gmtime())}
    return [m], [site, str(egid)]


def test_alarme_recente_part_au_recapitulatif(tri):
    r = _post(tri, ALM3, [{"seal_site": "bx-seal-omega", "source": "seal", "EVEN_GROUP_ID": 990001,
                           "event_action": "Effraction porte"}], ["bx-seal-omega"])
    assert r["decision"] == "seal_recap" and not tri._sortie["mails"]
    assert tri._sortie["gelf"][-1][1]["extra"]["seal_alarme_id"] == "990001"


def test_un_mail_au_seuil_puis_rappel_au_plus_toutes_les_8_h(tri):
    assert _post(tri, SLA1, *_suivi(990002, 120))["decision"] == "seal_recap"
    r = _post(tri, SLA1, *_suivi(990002, 250))
    assert r["decision"] == "mail"
    ctx, raison = tri._sortie["mails"][0]
    assert ctx["tier"] == "CRITICAL" and ctx["seal_alarme_id"] == "990002" and ctx["seal_rappels"] == 0
    assert raison.startswith("critical|seal_v5(")
    assert _post(tri, SLA1, *_suivi(990002, 310))["decision"] == "seal_recap"      # moins de 8 h : pas de rappel
    tri._etat["seal5:990002"]["last"] -= 481 * 60
    r = _post(tri, SLA1, *_suivi(990002, 790))
    assert r["decision"] == "mail" and tri._sortie["mails"][0][0]["seal_rappels"] == 1   # « Rappel n°1 »


def test_alarme_fermee_ou_non_critique_jamais_en_mail(tri):
    assert _post(tri, SLA1, *_suivi(990003, 900, etat="closed"))["decision"] == "seal_recap"
    assert _post(tri, SLA2, *_suivi(990004, 900, classe="high"))["decision"] == "seal_recap"
    assert not tri._sortie["mails"]


def test_seuil_reglable_a_chaud(tri):
    tri._cfg["OMNI_SEAL_MAIL_DUREE_MIN"] = "420"
    assert _post(tri, SLA1, *_suivi(990005, 300))["decision"] == "seal_recap"
    assert _post(tri, SLA1, *_suivi(990006, 430))["decision"] == "mail"


def test_retour_v4b_par_variable(tri):
    tri._cfg["OMNI_SEAL_V5"] = "0"
    assert _post(tri, SLA1, *_suivi(990007, 30))["decision"] == "mail"


def test_site_de_test_et_autres_alertes_inchanges(tri):
    assert _post(tri, SLA1, *_suivi(990008, 900, site="bx-qa-seal-vm"))["decision"] == "qa_console"
    r = _post(tri, "OMNI - Defender : détection ou désactivation", [{"host": "BX-TEST"}], [])
    assert r["decision"] == "mail" and r["reason"] == "critical"
    r = _post(tri, "OMNI - SEAL ACC-008 - Badge refusé hors plage horaire", [{"seal_site": "bx-seal-omega", "badge_number": "AB"}],
              ["bx-seal-omega", "AB"])
    assert r["decision"] not in ("seal_recap",)
