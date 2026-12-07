"""omni-v5-reponse v2 : playbooks gradués, validation, échéances, confirmations utilisateur, signalements,
crise et retour infra. Hors ligne : aucun appel réseau (GELF désactivé, OpenSearch injoignable), cibles fictives."""
import importlib.util
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CODE = ROOT / "tools" / "omni-v5-reponse" / "omni_v5_reponse.py"
CIBLES = """dc DC01
ip 192.0.2.10
ip-publique 93.184.216.0/24 => IP publique d'un site
hote-rx ^SRV-HERITAGE => serveur à ne jamais toucher
compte compte-supervision
leurre svc-exemple-leurre
"""
IP_PUBLIQUE = "45.33.32.156"


@pytest.fixture
def m(tmp_path, monkeypatch):
    (tmp_path / "cibles").write_text(CIBLES, encoding="utf-8")
    (tmp_path / "admins").write_text("adm-valideur\n", encoding="utf-8")
    env = {"REPONSE_ETAT": str(tmp_path / "etat"), "REPONSE_CONF": str(tmp_path / "absent.env"),
           "REPONSE_CIBLES": str(tmp_path / "cibles"), "REPONSE_SOC_ADMINS_FILE": str(tmp_path / "admins"),
           "REPONSE_DOMAINES_UPN": "exemple.fr", "REPONSE_DOMAINE_MAIL": "exemple.fr", "REPONSE_GELF_URL": "",
           "REPONSE_OS_URL": "http://127.0.0.1:9", "REPONSE_GRAPHE": str(tmp_path / "graphe.json"),
           "REPONSE_SOAR_ETAT": str(tmp_path / "soar"), "REPONSE_HOTES": "soc.example.com",
           "REPONSE_BASE_URL": "https://soc.example.com"}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    spec = importlib.util.spec_from_file_location("omni_v5_reponse_v2_test", CODE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_catalogue_coherent(m):
    assert m.CAT.verifier_catalogue() == []
    for regle in ("CR_CRED_ABUSE", "CR_RISKY_USER_ENDPOINT_THREAT", "CR_M365_ACCOUNT_TARGETED", "CR_PRIV_ESCALATION"):
        assert m.CAT.regle_vers_playbook(regle)
    assert m.CAT.titre_vers_confirmation("OMNI - M365 enregistrement appareil / méthode MFA (T1098.005)") == "methode_mfa"
    assert m.CAT.titre_vers_confirmation("OMNI - M365 connexion réussie hors France") == "connexion_inhabituelle"


def test_garde_fous_ip_et_entite(m):
    assert m.garde_fou("bloquer_ip_fortigate", IP_PUBLIQUE)[0]
    assert not m.garde_fou("bloquer_ip_fortigate", "10.1.2.3")[0]
    assert not m.garde_fou("bloquer_ip_fortigate", "93.184.216.34")[0]
    assert not m.garde_fou("surveiller_entite", "dc01")[0]
    assert not m.garde_fou("surveiller_entite", "svc-exemple-leurre")[0]
    assert m.garde_fou("surveiller_entite", "jdupont")[0]


def test_playbook_validation_et_annulation_auto(m):
    d, lien = m.creer_demande("analyste1", "force brute réussie", playbook="PB-CRED", niveau=2,
                              cibles={"compte": "jdupont", "upn": "jdupont@exemple.fr", "ip": IP_PUBLIQUE})
    assert d["statut"] == "en_attente" and len(d["etapes"]) == 3 and "/m/reponse/confirmer?id=" in lien
    with pytest.raises(m.Refus):
        m.decider(d["id"], "analyste1", "analyste", "valider")          # pas SOC_ADMINS
    r = m.decider(d["id"], "adm-valideur", "administrateur", "valider")
    assert r["simulation"] and all(e["statut"] == "validee_simulee" for e in r["demande"]["etapes"])
    with pytest.raises(m.Refus):
        m.decider(d["id"], "adm-valideur", "administrateur", "valider")   # usage unique
    actives = m._actives()
    assert len(actives) == 1 and actives[0]["action"] == "bloquer_ip_fortigate" and actives[0]["a_echeance"] == "annuler"
    assert m.traiter_echeances(time.time() + 25 * 3600) >= 1
    assert m.lire("actions", actives[0]["id"])["statut"] == "annulee_auto"
    etapes = [e["etape"] for e in m.verifier_audit()["entrees"]]
    assert "annulation_simulee" in etapes and "notification_simulee" in etapes
    assert m.verifier_audit()["chaine_ok"]


def test_separation_et_garde_fou_partiel(m):
    (Path(m.SOC_ADMINS_FILE)).write_text("adm-valideur,analyste1\n", encoding="utf-8")
    d, _ = m.creer_demande("analyste1", "test", playbook="PB-POSTE", niveau=3,
                           cibles={"hote": "WS-FIN-042", "compte": "svc-exemple-leurre", "upn": "jdupont@exemple.fr"})
    statuts = {e["action"]: e["statut"] for e in d["etapes"]}
    assert statuts["desactiver_compte_ad"] == "refusee_garde_fou" and statuts["isoler_poste_eset"] == "proposee"
    with pytest.raises(m.Refus):
        m.decider(d["id"], "analyste1", "administrateur", "valider")     # valideur = demandeur
    with pytest.raises(m.Refus):
        m.creer_demande("analyste1", "test", etapes_brutes=[("isoler_poste_eset", "DC01")])


def test_echeance_rappeler_puis_levee(m):
    d, _ = m.creer_demande("analyste1", "poste suspect", etapes_brutes=[("isoler_poste_eset", "WS-FIN-042")])
    m.decider(d["id"], "adm-valideur", "administrateur", "valider", duree_h=2)
    a = m._actives()[0]
    assert a["a_echeance"] == "rappeler" and a["duree_h"] == 2
    with pytest.raises(m.Refus):
        m.operer_action(a["id"], "adm-valideur", "administrateur", "prolonger", 100)
    m.traiter_echeances(time.time() + 3 * 3600)
    assert m.lire("actions", a["id"])["statut"] == "echeance_atteinte"
    m.operer_action(a["id"], "adm-valideur", "administrateur", "lever", motif="poste nettoyé")
    assert m.lire("actions", a["id"])["statut"] == "levee_simulee"


def test_confirmation_non_declenche_escalade(m):
    c, lien = m.creer_confirmation("analyste1", "connexion_inhabituelle", "jdupont",
                                   {"pays": "Brésil", "ip": IP_PUBLIQUE}, incident="inc-1")
    assert c["adresse"] == "jdupont@exemple.fr" and c["statut"] == "en_attente"
    assert m.creer_confirmation("analyste1", "connexion_inhabituelle", "jdupont", {})[0]["id"] == c["id"]   # dédoublonnage
    tok = lien.split("t=", 1)[1]
    r = m.repondre_confirmation(c["id"], tok, "non", "10.0.0.5")
    assert r["statut"] == "refutee" and r.get("escalade")
    esc = m.lire("demandes", r["escalade"])
    assert esc["playbook"] == "PB-ID-CONNEXION" and esc["niveau"] == 2 and esc["statut"] == "en_attente"
    with pytest.raises(m.Refus):
        m.repondre_confirmation(c["id"], tok, "oui")


def test_confirmation_oui_non_fiable_et_destinataires(m):
    c, lien = m.creer_confirmation("analyste1", "transfert_boite", "jdupont", {})
    assert c["canal"] == "appel"
    r = m.repondre_confirmation(c["id"], lien.split("t=", 1)[1], "oui")
    assert "vérifier" in r["qualification"]
    for compte in ("svc-exemple-leurre", "svc_appli", "001122334455", "gmsa-x$", "partenaire@autre.example"):
        assert not m.garde_fou_destinataire(compte)[0], compte
    ok, dest = m.garde_fou_destinataire("adm-alice")
    assert ok and dest["adresse"] == "alice@exemple.fr"


def test_signalement_priorites(m):
    assert m.priorite_signalement("mail_suspect", []) == "P3"
    assert m.priorite_signalement("mail_suspect", ["clic"]) == "P2"
    assert m.priorite_signalement("poste_etrange", ["fichiers"]) == "P1"
    s = m.creer_signalement({"type": "mot_de_passe_saisi", "declarant": "jdupont", "description": "page étrange"}, "10.0.0.8")
    assert s["priorite"] == "P1" and s["reference"].startswith("SIG-")
    with pytest.raises(m.Refus):
        m.creer_signalement({"type": "autre", "site_web": "robot"}, "10.0.0.8")
    assert m.suivre_signalement(s["id"], "analyste1", "en_cours", "rappelé")["statut"] == "en_cours"


def test_crise_brouillons_complets(m):
    for sc in m.CAT.CRISE:
        b = m.brouillon_crise(sc, {"services": "messagerie"}, "analyste1")
        for txt in b["messages"].values():
            assert not re.search(r"\{[a-z_]+\}", txt)


def test_retour_infra_sources_absentes(m, tmp_path):
    (tmp_path / "graphe.json").write_text(json.dumps({"tier_violations": [{"account": "CORP\\adm-bob", "klass": "admin",
                                                                          "exposed_on_count": 3}],
                                                      "foothold_risk": [{"host": "ws-fin-042", "tier0_hops": 2}]}), encoding="utf-8")
    r = m.CTX.retour_infra(m.OS_URL, m.GRAPHE, m.SOAR_ETAT, m.CAT.SUGGESTIONS_REGLES, m.DIRS["infra"])
    tiering = next(s for s in r["sections"] if s["id"] == "tiering")
    assert len(tiering["items"]) == 2 and r["sources"]["vulnerabilites"].startswith("indisponible")
    cle = tiering["items"][0]["cle"]
    m.CTX.suivre_infra(m.DIRS["infra"], cle, "transmis", "analyste1")
    r2 = m.CTX.retour_infra(m.OS_URL, m.GRAPHE, m.SOAR_ETAT, m.CAT.SUGGESTIONS_REGLES, m.DIRS["infra"])
    assert next(s for s in r2["sections"] if s["id"] == "tiering")["items"][0]["suivi"]["statut"] == "transmis"
    assert "Écarts de tiering" in m.CTX.texte_retour_infra(r2)


@pytest.mark.parametrize("cle,valeur", [("REPONSE_MODE", "reel"), ("REPONSE_CONFIRMATIONS", "reel"),
                                        ("REPONSE_NOTIFICATIONS", "reel"), ("REPONSE_SIGNALEMENT", "public")])
def test_interrupteurs_fail_closed(tmp_path, cle, valeur):
    (tmp_path / "cibles").write_text(CIBLES, encoding="utf-8")
    env = dict(os.environ, REPONSE_ETAT=str(tmp_path / "etat"), REPONSE_CONF=str(tmp_path / "absent.env"),
               REPONSE_CIBLES=str(tmp_path / "cibles"), **{cle: valeur})
    r = subprocess.run([sys.executable, "-I", "-c", "import runpy, sys; runpy.run_path(sys.argv[1])", str(CODE)],
                       env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 78 and "démarrage refusé" in r.stderr


def test_http_api_et_page_utilisateur(m):
    m.H._ident = lambda self: ("analyste1", "analyste")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), m.H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/m/reponse"

    def req(path, data=None, headers=None, method=None):
        h = {"Origin": "https://soc.example.com", **(headers or {})}
        rq = urllib.request.Request(base + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(rq, timeout=10) as f:
                return f.status, f.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
    try:
        code, body = req("/api/etat")
        etat = json.loads(body)
        assert code == 200 and etat["interrupteurs"]["REPONSE_MODE"] == "simulation"
        payload = json.dumps({"action": "isoler_poste_eset", "cible": "WS-FIN-042", "motif": "test api"}).encode()
        assert req("/api/demandes", payload, {"Content-Type": "application/json"})[0] == 403        # sans jeton anti-CSRF
        code, body = req("/api/demandes", payload, {"Content-Type": "application/json", "X-Omni-CSRF": etat["csrf"]})
        assert code == 200 and json.loads(body)["demande"]["statut"] == "en_attente"
        assert req("/api/boite-envoi")[0] == 403                                                      # réservé aux administrateurs
        c, lien = m.creer_confirmation("analyste1", "methode_mfa", "marie.martin", {})
        chemin = lien.split("/m/reponse", 1)[1]
        assert req(chemin)[0] == 200 and m.lire("confirmations", c["id"])["statut"] == "en_attente"   # GET ne consomme pas
        tok = chemin.split("t=", 1)[1]
        code, body = req(f"/c/{c['id']}", f"t={tok}&reponse=oui".encode())
        assert code == 200 and m.lire("confirmations", c["id"])["statut"] == "confirmee_legitime"
        assert req("/signaler")[0] == 200                                     # REPONSE_SIGNALEMENT=soc : session SOC présente
        code, _ = req("/webhook/graylog", b"{}", {"X-Real-IP": "10.0.0.9"})
        assert code == 403
    finally:
        srv.shutdown()
