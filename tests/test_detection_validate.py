"""Validation des détections : analyseur, évaluateur, fixtures, contrôles statiques et vivacité.

Aucun accès réseau : l'API Graylog et OpenSearch sont remplacés par des faux en mémoire
(le faux OpenSearch réutilise l'évaluateur de l'outil pour répondre aux _count).
"""
from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("omni_detection_validate", ROOT / "tools/omni-detection-validate.py")
dv = importlib.util.module_from_spec(_spec)
sys.modules["omni_detection_validate"] = dv
_spec.loader.exec_module(dv)

FIXTURES = dv.charger_fixtures(dv.FIXTURES_PAR_DEFAUT)
MAINTENANT = 1_800_000_000.0


# ----------------------------------------------------------------- analyseur
@pytest.mark.parametrize("requete,doc,attendu", [
    ("alert_tag:canary", {"alert_tag": "canary"}, True),
    ("alert_tag:canary", {"alert_tag": "Canary"}, False),                      # keyword sensible à la casse
    ("a:1 AND b:2 OR c:3", {"a": "1", "b": "2"}, True),
    ("a:1 AND b:2 OR c:3", {"c": "3"}, False),                                 # sémantique Lucene, pas booléenne
    ("a:1 OR b:2", {"b": "2"}, True),
    ("NOT a:1", {"a": "2"}, True),                                             # négatif pur : match_all implicite
    ("NOT a:1", {"a": "1"}, False),
    ("a:1 AND NOT user:*$", {"a": "1", "user": "PC01$"}, False),
    ("a:1 AND NOT user:*$", {"a": "1", "user": "jdupont"}, True),
    ("user:(ninjaone OR ADSyncMSA_*)", {"user": "ADSyncMSA_42"}, True),
    (r"action:tunnel\-up", {"action": "tunnel-up"}, True),
    (r"user:*\\adm\-*", {"user": "OMNI\\adm-x"}, True),
    (r"user:*\\adm\-*", {"user": "adm-x"}, False),
    ('client_app:("Other clients" OR "IMAP4")', {"client_app": "Other clients"}, True),
    ("_exists_:src_ip", {"src_ip": "10.0.0.1"}, True),
    ("_exists_:src_ip", {"src_ip": ""}, False),
    ("age_days:>=7", {"age_days": 9}, True),
    ("age_days:>=7", {"age_days": 3}, False),
    ("http_status:[400 TO 499]", {"http_status": 404}, True),
    ("http_status:{400 TO 404}", {"http_status": 404}, False),
    ("event_id:4625", {"event_id": 4625}, True),
    ("src_ip_reserved_ip:true", {"src_ip_reserved_ip": True}, True),
    ('message:"is now off-line"', {"message": "Port 12 is now OFF-LINE"}, True),
    ("message:offline", {"message": "Port is now off-line"}, False),
    ("+a:1 b:2", {"a": "1"}, True),
    ("-a:1 b:2", {"b": "2", "a": "1"}, False),
    ("", {"x": 1}, True),
    ("*", {"x": 1}, True),
])
def test_semantique_requete(requete, doc, attendu):
    assert dv.correspond(dv.analyser(requete), doc) is attendu


@pytest.mark.parametrize("requete", ["(a:1", "a:1)", 'a:"x', "a:[1 TO", "a:1 AND", "a:"])
def test_requete_invalide(requete):
    with pytest.raises(dv.ErreurRequete):
        dv.analyser(requete)


def test_toutes_les_requetes_des_fixtures_sont_analysables():
    for fx in FIXTURES:
        dv.analyser(fx["definition"]["query"])


def test_champs_et_polarite():
    champs = dv.champs_requete(dv.analyser("a:1 AND NOT b:2 AND _exists_:c"))
    assert champs["a"] == {"positif": True, "negatif": False}
    assert champs["b"] == {"positif": False, "negatif": True}
    assert champs["c"]["positif"]


@pytest.mark.parametrize("requete,absents,attendu", [
    ("a:1 AND b:2", {"b"}, "non"),
    ("a:1 OR b:2", {"b"}, "peut-etre"),
    ("a:1 OR b:2", {"a", "b"}, "non"),
    ("a:1 AND NOT b:2", {"b"}, "peut-etre"),
])
def test_satisfiable(requete, absents, attendu):
    assert dv.satisfiable(dv.analyser(requete), absents) == attendu


# --------------------------------------------------------------- évaluateur
def _defn(**kw):
    base = {"query": "x:1", "streams": ["F"], "group_by": [],
            "series": [{"type": "count", "id": "count()", "field": None}],
            "conditions": {"expression": {"expr": ">=", "left": {"expr": "number-ref", "ref": "count()"},
                                          "right": {"expr": "number", "value": 2.0}}},
            "search_within_ms": 600000, "execute_every_ms": 600000}
    base.update(kw)
    return base


def _docs(*champs, flux="F", age=10):
    return [dict(c, _flux=flux, _ts=MAINTENANT - age) for c in champs]


def test_seuil_regroupement_et_fenetre():
    d = _defn(group_by=["u"])
    docs = _docs({"x": "1", "u": "a"}, {"x": "1", "u": "a"}, {"x": "1", "u": "b"}, {"x": "1"})
    docs += [dict(x="1", u="b", _flux="F", _ts=MAINTENANT - 3600)]           # hors fenêtre
    res = dv.evaluer_definition(d, docs, MAINTENANT)
    assert [e["cle"] for e in res["evenements"]] == [["a"]]


def test_series_card_sum_et_condition_composee():
    d = _defn(group_by=["ip"], series=[{"type": "card", "id": "card(u)", "field": "u"},
                                       {"type": "sum", "id": "sum(n)", "field": "n"}],
              conditions={"expression": {"expr": "&&",
                                         "left": {"expr": ">=", "left": {"expr": "number-ref", "ref": "card(u)"},
                                                  "right": {"expr": "number", "value": 2}},
                                         "right": {"expr": ">", "left": {"expr": "number-ref", "ref": "sum(n)"},
                                                   "right": {"expr": "number", "value": 4}}}})
    docs = _docs({"x": "1", "ip": "1.1.1.1", "u": "a", "n": 2}, {"x": "1", "ip": "1.1.1.1", "u": "b", "n": 3},
                 {"x": "1", "ip": "2.2.2.2", "u": "a", "n": 9})
    res = dv.evaluer_definition(d, docs, MAINTENANT)
    assert [e["cle"] for e in res["evenements"]] == [["1.1.1.1"]]
    assert res["evenements"][0]["series"] == {"card(u)": 2.0, "sum(n)": 5.0}


def test_absence_sans_regroupement_declenche_sur_fenetre_vide():
    d = _defn(conditions={"expression": {"expr": "<", "left": {"expr": "number-ref", "ref": "count()"},
                                         "right": {"expr": "number", "value": 1}}})
    assert len(dv.evaluer_definition(d, [], MAINTENANT)["evenements"]) == 1
    assert dv.evaluer_definition(d, _docs({"x": "1"}), MAINTENANT)["evenements"] == []


def test_definition_sans_agregation_un_evenement_par_message():
    d = _defn(series=[], conditions={"expression": None})
    assert len(dv.evaluer_definition(d, _docs({"x": "1"}, {"x": "1"}, {"x": "2"}), MAINTENANT)["evenements"]) == 2


def test_flux_vide_vise_tous_les_flux():
    d = _defn(streams=[], series=[], conditions={"expression": None})
    assert len(dv.evaluer_definition(d, _docs({"x": "1"}, flux="Autre"), MAINTENANT)["evenements"]) == 1


# ----------------------------------------------------------------- fixtures
def test_bibliotheque_de_fixtures_complete():
    assert len(FIXTURES) >= 15
    for fx in FIXTURES:
        assert fx["titre"].startswith("OMNI")
        assert fx["justification"] and fx["mitre"]
        noms = [c["attendu"]["evenements"] > 0 for c in fx["cas"]]
        assert any(noms) and not all(noms), f"{fx['_fichier']} : il faut au moins un cas positif et un négatif"


@pytest.mark.parametrize("fx", FIXTURES, ids=[f["_fichier"] for f in FIXTURES])
def test_fixture_passe_hors_ligne(fx):
    res = dv.executer_fixtures([fx], None, MAINTENANT)[0]
    assert all(c["ok"] for c in res["cas"]), res["cas"]


@pytest.mark.parametrize("fx", FIXTURES, ids=[f["_fichier"] for f in FIXTURES])
def test_fixture_detecte_une_requete_cassee(fx):
    """Sensibilité : une requête qui ne peut plus correspondre doit faire échouer un cas
    (cas positif muet, ou, pour une détection d'absence, alerte permanente sur le cas négatif)."""
    casse = copy.deepcopy(fx)
    casse["definition"]["query"] = "alert_tag:__detection_cassee__"
    res = dv.executer_fixtures([casse], None, MAINTENANT)[0]
    assert not all(c["ok"] for c in res["cas"])


def _fx(debut):
    return next(f for f in FIXTURES if f["titre"].startswith(debut))


def test_fixture_detecte_la_perte_d_une_exclusion():
    fx = copy.deepcopy(_fx("OMNI - Accès mémoire LSASS"))
    fx["definition"]["query"] = "alert_tag:lsass_access"
    res = dv.executer_fixtures([fx], None, MAINTENANT)[0]
    assert [c["cas"] for c in res["cas"] if not c["ok"]] == [
        "accès légitime de l'agent NinjaOne (exclusion)", "WerFaultSecure (exclusion)"]


def test_fixture_detecte_un_seuil_modifie():
    fx = copy.deepcopy(_fx("OMNI - Force brute (>=10"))
    fx["definition"]["conditions"]["expression"]["right"]["value"] = 11.0
    res = dv.executer_fixtures([fx], None, MAINTENANT)[0]
    assert not res["cas"][0]["ok"]


def test_fixture_rejouee_sur_definition_de_production_et_ecart_signale():
    fx = _fx("OMNI - COMPTE CANARI")
    live = copy.deepcopy(fx["definition"])
    live["search_within_ms"] = 900000
    res = dv.executer_fixtures([fx], {fx["titre"]: live}, MAINTENANT)[0]
    assert res["source_definition"] == "production"
    assert res["ecarts_instantane"] == ["search_within_ms"]
    assert dv.executer_fixtures([fx], {}, MAINTENANT)[0]["absente"]


# ------------------------------------------------- faux Graylog / OpenSearch
class FauxOpenSearch:
    """Index en mémoire {préfixe: [docs]} ; docs avec `streams` (ids) et `_age_j`."""

    def __init__(self, index, refus=None, jetable=False, nom="test", url="http://opensearch-jetable:9200"):
        self.index, self.refus, self.appels = index, refus or {}, []
        self.url, self.jetable, self.nom, self.crees = url, jetable, nom, {}

    def _docs(self, motif):
        prefixes = [p[:-2] for p in motif.split(",")]
        return [d for p in prefixes for d in self.index.get(p, [])]

    def appel(self, methode, chemin, corps=None, ndjson=None, timeout=120):
        self.appels.append((methode, chemin))
        nu = chemin.split("?", 1)[0]
        if methode not in ("GET",) and not nu.endswith(("/_count", "/_search")) and not self.jetable:
            raise AssertionError(f"écriture interdite : {methode} {chemin}")
        if nu == "/":
            return {"cluster_name": self.nom}
        if nu == "/_cat/indices":
            return [{"index": p + "_0"} for p in self.index]
        motif = nu.split("/")[1]
        if "/_mapping/field/" in nu:
            demandes = set(nu.split("/_mapping/field/")[1].split(","))
            res = {}
            for p in [m[:-2] for m in motif.split(",")]:
                champs = {k for d in self.index.get(p, []) for k in d if not k.startswith("_")}
                res[p + "_0"] = {"mappings": {c: {} for c in champs & demandes}}
            return res
        if nu.endswith("/_validate/query"):
            q = corps["query"]["bool"]["must"][0].get("query_string", {}).get("query", "")
            if q in self.refus:
                return {"valid": False, "explanations": [{"error": self.refus[q]}]}
            return {"valid": True}
        if nu.endswith("/_count"):
            return {"count": len(self._filtrer(self._docs(motif), corps))}
        if nu.endswith("/_search") and "aggs" in corps:
            return {"aggregations": {"d": {"buckets": [{"key": "def-vivante", "doc_count": 4}]}}}
        raise AssertionError(f"appel inattendu {methode} {chemin}")

    @staticmethod
    def _filtrer(docs, corps):
        b = corps["query"].get("bool")
        if b is None:
            return docs
        q = b["must"][0].get("query_string", {}).get("query", "")
        arbre = dv.analyser(q)
        jours = None
        flux = None
        for f in b.get("filter", []):
            if "range" in f:
                jours = int(re.match(r"now-(\d+)d", f["range"]["timestamp"]["gte"]).group(1))
            if "terms" in f:
                flux = set(f["terms"]["streams"])
        return [d for d in docs if (jours is None or d.get("_age_j", 0) <= jours)
                and (flux is None or flux & set(d.get("streams", []))) and dv.correspond(arbre, {**d, "_ts": MAINTENANT - d.get("_age_j", 0) * 86400, "_now": MAINTENANT})]


S_WIN, S_OFF, S_VIDE = "a" * 24, "b" * 24, "c" * 24


def _definition(id_, titre, query, streams=(S_WIN,), prio=3, notifs=("n1",), **cfg):
    config = {"type": "aggregation-v1", "query": query, "query_parameters": [], "filters": [],
              "streams": list(streams), "group_by": [], "series": [{"type": "count", "id": "count()", "field": None}],
              "conditions": {"expression": {"expr": ">=", "left": {"expr": "number-ref", "ref": "count()"},
                                            "right": {"expr": "number", "value": 1.0}}},
              "search_within_ms": 300000, "execute_every_ms": 300000, "use_cron_scheduling": False}
    config.update(cfg)
    return {"id": id_, "title": titre, "priority": prio, "state": "ENABLED", "config": config,
            "notifications": [{"notification_id": n} for n in notifs]}


def _inventaire(definitions, planif=None):
    maintenant = dt_iso(time.time() - 60)
    return {
        "definitions": definitions,
        "planificateur": planif if planif is not None else
        {d["id"]: {"status": "runnable", "is_scheduled": True, "triggered_at": maintenant} for d in definitions},
        "flux": [{"id": S_WIN, "title": "OMNI - Windows Security", "disabled": False, "index_set_id": "i1"},
                 {"id": S_OFF, "title": "OMNI - Off", "disabled": True, "index_set_id": "i1"},
                 {"id": S_VIDE, "title": "OMNI - Vide", "disabled": False, "index_set_id": "i3"}],
        "index_sets": [{"id": "i1", "index_prefix": "omni-winsec"}, {"id": "i3", "index_prefix": "omni-vide"},
                       {"id": "ev", "index_prefix": "gl-events", "index_template_type": "events"}],
        "notifications": [{"id": "n1", "title": "Mail"}],
        "regles": [{"title": "r-canary", "source": 'rule "r" when true then set_field("alert_tag", "canary"); end'},
                   {"title": "r-orpheline", "source": 'then set_field("alert_tag", "orpheline"); end'},
                   {"title": "r-zone", "source": 'then set_field("zone", lookup_value("t", "k")); end'}],
        "pipelines": [{"id": "p1", "stages": [{"rules": ["r-canary", "r-zone"]}]}],
        "connexions": [{"stream_id": S_WIN, "pipeline_ids": ["p1"]}],
    }


def dt_iso(ts):
    import datetime
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def _index_win():
    return {"omni-winsec": [
        {"streams": [S_WIN], "alert_tag": "canary", "user": "u", "_age_j": 2},
        {"streams": [S_WIN], "event_id": "4625", "user": "u", "_age_j": 20},
        {"streams": [S_WIN], "event_action": "battement", "_age_j": 15},
        {"streams": [S_WIN], "event_id": "1", "_age_j": 1},
    ], "omni-vide": []}


def _valider(defs, index=None, planif=None, **kw):
    inv = _inventaire(defs, planif)
    kw.setdefault("exceptions", {})
    return dv.valider(inv, FauxOpenSearch(index if index is not None else _index_win()),
                      controles={"statique", "vivacite", "fixtures"}, fixtures=kw.pop("fixtures", []),
                      depot=None, **kw)


def _par_titre(res):
    return {r.titre: r for r in res["resultats"]}


def _defauts(r):
    return {(d.controle, d.gravite) for d in r.defauts}


def test_definition_saine_ok_et_vivante():
    res = _valider([_definition("def-vivante", "OMNI - Canari", "alert_tag:canary")])
    r = _par_titre(res)["OMNI - Canari"]
    assert r.statut == "OK", r.defauts
    assert r.vivacite["etat"] == "vivante"
    assert r.vivacite["evenements_fenetre"] == 4


def test_vivacite_rare_muette_source_absente_et_battement():
    absence = {"expression": {"expr": "<", "left": {"expr": "number-ref", "ref": "count()"},
                              "right": {"expr": "number", "value": 1.0}}}
    res = _valider([
        _definition("d1", "OMNI - Rare", "event_id:4625"),
        _definition("d2", "OMNI - Muette", "event_id:4625 AND user:personne"),
        _definition("d3", "OMNI - Battement", "event_action:battement", conditions=absence,
                    search_within_ms=93600000, execute_every_ms=93600000),
        _definition("d4", "OMNI - Aveugle", "event_id:1", streams=(S_VIDE,)),
    ])
    p = _par_titre(res)
    assert p["OMNI - Rare"].vivacite["etat"] == "rare"
    assert p["OMNI - Muette"].vivacite["etat"] == "muette"
    assert p["OMNI - Muette"].statut == "OK"                          # une attaque rare peut ne rien voir
    assert p["OMNI - Battement"].vivacite["etat"] == "battement_absent"
    assert ("vivacite", "elevee") in _defauts(p["OMNI - Battement"])
    assert p["OMNI - Aveugle"].vivacite["etat"] == "source_absente"
    assert ("flux", "elevee") in _defauts(p["OMNI - Aveugle"])
    assert res["resume"]["mortes"] == 3


def test_flux_inexistant_desactive_et_notification_manquante():
    res = _valider([
        _definition("d1", "OMNI - Flux inexistant", "alert_tag:canary", streams=("f" * 24,)),
        _definition("d2", "OMNI - Flux off", "alert_tag:canary", streams=(S_OFF,)),
        _definition("d3", "OMNI - Notif fantome", "alert_tag:canary", notifs=("zzz",)),
        _definition("d4", "OMNI - Sans notif", "alert_tag:canary", notifs=()),
        _definition("d5", "OMNI - Sans notif P1", "alert_tag:canary", notifs=(), prio=1),
    ])
    p = _par_titre(res)
    assert p["OMNI - Flux inexistant"].statut == "CASSEE"
    assert p["OMNI - Flux inexistant"].vivacite["etat"] == "non_mesuree"
    assert p["OMNI - Flux off"].statut == "CASSEE"
    assert ("notifications", "critique") in _defauts(p["OMNI - Notif fantome"])
    assert ("notifications", "elevee") in _defauts(p["OMNI - Sans notif"])
    assert ("notifications", "moyenne") in _defauts(p["OMNI - Sans notif P1"])


def test_planification_incoherente_et_planificateur_bloque():
    defs = [_definition("d1", "OMNI - Trou", "alert_tag:canary", search_within_ms=60000, execute_every_ms=300000),
            _definition("d2", "OMNI - Bloquee", "alert_tag:canary"),
            _definition("d3", "OMNI - En retard", "alert_tag:canary"),
            _definition("d4", "OMNI - Non planifiee", "alert_tag:canary")]
    planif = {"d1": {"status": "runnable", "triggered_at": dt_iso(time.time())},
              "d2": {"status": "error", "triggered_at": dt_iso(time.time())},
              "d3": {"status": "runnable", "triggered_at": dt_iso(time.time() - 86400)}}
    p = _par_titre(_valider(defs, planif=planif))
    assert ("planification", "elevee") in _defauts(p["OMNI - Trou"])
    assert p["OMNI - Bloquee"].statut == "CASSEE"
    assert any("dernière exécution" in d.constat for d in p["OMNI - En retard"].defauts)
    assert any("aucune tâche planifiée" in d.constat for d in p["OMNI - Non planifiee"].defauts)


def test_champs_absents_critique_sans_producteur_elevee_avec_regle():
    res = _valider([
        _definition("d1", "OMNI - Champ inconnu", "alert_tag:canary AND champ_fantome:x"),
        _definition("d2", "OMNI - Champ de lookup", "alert_tag:canary AND zone:*", group_by=["zone"]),
        _definition("d3", "OMNI - Branche morte", "alert_tag:canary OR champ_fantome:x"),
        _definition("d4", "OMNI - Exclusion", "alert_tag:canary AND NOT champ_fantome:x"),
        _definition("d5", "OMNI - Serie", "alert_tag:canary",
                    series=[{"type": "sum", "id": "sum(fantome)", "field": "fantome"}],
                    conditions={"expression": {"expr": ">=", "left": {"expr": "number-ref", "ref": "sum(fantome)"},
                                               "right": {"expr": "number", "value": 1.0}}}),
    ])
    p = _par_titre(res)
    assert p["OMNI - Champ inconnu"].statut == "CASSEE"
    assert ("champs", "elevee") in _defauts(p["OMNI - Champ de lookup"])
    assert p["OMNI - Champ de lookup"].statut == "DEFAUT"
    assert any("r-zone" in d.constat for d in p["OMNI - Champ de lookup"].defauts)
    assert ("champs", "elevee") in _defauts(p["OMNI - Branche morte"])
    assert ("champs", "faible") in _defauts(p["OMNI - Exclusion"])
    assert p["OMNI - Exclusion"].statut == "OK"
    assert p["OMNI - Serie"].statut == "CASSEE"


def test_requete_refusee_par_opensearch_et_non_analysable():
    inv = _inventaire([_definition("d1", "OMNI - Refusee", "alert_tag:canary AND user:/[/"),
                       _definition("d2", "OMNI - Syntaxe", "alert_tag:(canary")])
    faux = FauxOpenSearch(_index_win(), refus={"alert_tag:canary AND user:/[/": "regex invalide"})
    faux._filtrer = lambda docs, corps: []
    res = dv.valider(inv, faux, controles={"statique"}, fixtures=[], exceptions={}, depot=None)
    p = _par_titre(res)
    assert any("refusée par OpenSearch" in d.constat for d in p["OMNI - Refusee"].defauts)
    assert p["OMNI - Syntaxe"].statut == "CASSEE"


def test_producteur_absent_ou_regle_non_connectee():
    p = _par_titre(_valider([
        _definition("d1", "OMNI - Orpheline", "alert_tag:orpheline"),
        _definition("d2", "OMNI - Introuvable", "alert_tag:inconnue"),
    ], index={"omni-winsec": [{"streams": [S_WIN], "alert_tag": "x", "_age_j": 1}]}))
    assert ("producteur", "elevee") in _defauts(p["OMNI - Orpheline"])
    assert ("producteur", "moyenne") in _defauts(p["OMNI - Introuvable"])


def test_doublon_de_titre_et_exception_documentee():
    defs = [_definition("d1", "OMNI - Double", "alert_tag:canary"),
            _definition("d2", "OMNI - Double", "alert_tag:canary"),
            _definition("d3", "OMNI - Chasse", "alert_tag:canary", notifs=())]
    res = _valider(defs, exceptions={"OMNI - Chasse": {"ignorer": ["notifications"], "motif": "base de chasse"}})
    lots = [r for r in res["resultats"] if r.titre == "OMNI - Double"]
    assert all(("inventaire", "moyenne") in _defauts(r) for r in lots)
    chasse = _par_titre(res)["OMNI - Chasse"]
    assert chasse.statut == "OK"
    assert any(d.controle == "exception" for d in chasse.defauts)


def test_fixture_en_echec_sur_la_production_rend_la_definition_cassee():
    fx = copy.deepcopy(_fx("OMNI - COMPTE CANARI"))
    fx["definition"]["streams"] = ["OMNI - Windows Security"]
    live = _definition("d1", fx["titre"], "alert_tag:canari_renomme", prio=2)
    res = _valider([live], fixtures=[fx])
    r = _par_titre(res)[fx["titre"]]
    assert r.critique and r.statut == "CASSEE"
    assert res["resume"]["cassees_critiques"] == 1
    assert res["resume"]["fixtures"]["echec"] == 1


def test_definitions_hors_perimetre_et_inactives():
    inactive = _definition("d2", "OMNI - Inactive", "alert_tag:canary")
    inactive["state"] = "DISABLED"
    systeme = {"id": "s", "title": "System notification events", "state": "ENABLED",
               "config": {"type": "system-notifications-v1"}}
    res = _valider([_definition("d1", "OMNI - Canari", "alert_tag:canary"), inactive, systeme])
    assert res["resume"]["definitions_actives_controlees"] == 1
    assert [h["titre"] for h in res["hors_perimetre"]] == ["System notification events"]


def test_tri_les_plus_graves_en_tete():
    res = _valider([_definition("d1", "OMNI - A saine", "alert_tag:canary"),
                    _definition("d2", "OMNI - B cassee", "alert_tag:canary", streams=("f" * 24,), prio=1),
                    _definition("d3", "OMNI - C defaut", "alert_tag:canary", notifs=())])
    assert [r.statut for r in res["resultats"]] == ["CASSEE", "DEFAUT", "OK"]


# --------------------------------------------------------- traduction / sorties
def test_traduction_query_string():
    corps = dv.corps_requete("alert_tag:canary", [S_WIN], "now-30d")
    qs = corps["query"]["bool"]["must"][0]["query_string"]
    assert qs == {"query": "alert_tag:canary", "allow_leading_wildcard": True, "analyze_wildcard": True}
    assert {"terms": {"streams": [S_WIN]}} in corps["query"]["bool"]["filter"]
    assert dv.corps_requete("", [], "now-1d")["query"]["bool"]["must"] == [{"match_all": {}}]


def test_main_ecrit_les_rapports_dates_et_code_retour(tmp_path, capsys):
    inv = _inventaire([_definition("d1", "OMNI - Cassee", "alert_tag:canary", streams=("f" * 24,))])
    reponses = {"/events/definitions?per_page=100&page=1": {"event_definitions": inv["definitions"], "total": 1,
                                                            "context": {"scheduler": inv["planificateur"]}},
                "/events/notifications?per_page=500&page=1": {"notifications": inv["notifications"]},
                "/streams": {"streams": inv["flux"]},
                "/system/indices/index_sets?skip=0&limit=500": {"index_sets": inv["index_sets"]},
                "/system/pipelines/rule": inv["regles"], "/system/pipelines/pipeline": inv["pipelines"],
                "/system/pipelines/connections": inv["connexions"]}
    code = dv.main(["--sortie", str(tmp_path / "rapports"), "--fixtures", str(tmp_path / "aucune"),
                    "--depot", str(tmp_path)], gl_get=reponses.__getitem__, os_client=FauxOpenSearch(_index_win()))
    assert code == 2
    fichiers = sorted(p.name for p in (tmp_path / "rapports").iterdir())
    assert any(re.fullmatch(r"validation-detections-\d{8}-\d{4}\.json", f) for f in fichiers)
    assert "dernier.md" in fichiers
    doc = json.loads((tmp_path / "rapports" / "dernier.json").read_text())
    assert doc["resume"]["cassees_critiques"] == 1
    assert "Les 15 plus graves" in capsys.readouterr().out


def test_main_api_injoignable_code_3(tmp_path):
    def panne(_):
        raise OSError("connexion refusée")
    assert dv.main(["--fixtures", str(tmp_path)], gl_get=panne, os_client=FauxOpenSearch({})) == 3


def test_main_hors_ligne_sans_reseau(capsys):
    assert dv.main(["--hors-ligne"]) == 0
    assert "0 échec(s)" in capsys.readouterr().out


# ------------------------------------------------------------ garde-fous
@pytest.mark.parametrize("methode,chemin", [("PUT", "/x"), ("DELETE", "/omni-winsec_1"), ("POST", "/_bulk"),
                                            ("POST", "/x/_delete_by_query")])
def test_client_opensearch_refuse_les_ecritures(methode, chemin):
    with pytest.raises(PermissionError):
        dv.ClientOpenSearch("http://127.0.0.1:1").appel(methode, chemin, {})


@pytest.mark.parametrize("url,nom,index,motif", [
    ("http://127.0.0.1:9200", "test", {}, "boucle locale"),
    ("http://localhost:9200", "test", {}, "boucle locale"),
    ("http://os-jetable:9200", "graylog", {}, "graylog"),
    ("http://os-jetable:9200", "test", {"omni-winsec": []}, "index Graylog"),
])
def test_replay_refuse_la_production(url, nom, index, motif):
    faux = FauxOpenSearch(index, jetable=True, nom=nom, url=url)
    with pytest.raises(PermissionError, match=motif):
        dv.replay(FIXTURES[:1], faux)


def test_main_replay_exige_la_confirmation(capsys):
    assert dv.main(["--replay", "http://os-jetable:9200"]) == 3


def test_replay_compare_evaluateur_et_opensearch():
    """Le faux OpenSearch jetable répond avec l'évaluateur : aucun écart attendu, index supprimé."""
    class Jetable(FauxOpenSearch):
        def appel(self, methode, chemin, corps=None, ndjson=None, timeout=120):
            nu = chemin.split("?", 1)[0]
            if methode == "PUT":
                self.crees[nu.strip("/")] = []
                return {"acknowledged": True}
            if nu == "/_bulk":
                lignes = [json.loads(x) for x in ndjson.splitlines() if x]
                for meta, doc in zip(lignes[::2], lignes[1::2]):
                    self.crees[meta["index"]["_index"]].append((meta["index"]["_id"], doc))
                return {"errors": False}
            if methode == "DELETE":
                self.crees.pop(nu.strip("/"))
                return {"acknowledged": True}
            if nu.endswith("/_search"):
                index = nu.split("/")[1]
                b = corps["query"]["bool"]
                q = b["must"][0].get("query_string", {}).get("query", "")
                flux = next((set(f["terms"]["streams"]) for f in b["filter"] if "terms" in f), None)
                depuis = next(f["range"]["timestamp"]["gte"] for f in b["filter"] if "range" in f)
                hits = [{"_id": i} for i, d in self.crees[index]
                        if d["timestamp"] >= depuis and (flux is None or flux & set(d["streams"]))
                        and dv.correspond(dv.analyser(q), d)]
                return {"hits": {"hits": hits}}
            return super().appel(methode, chemin, corps, ndjson, timeout)

    faux = Jetable({}, jetable=True)
    res = dv.replay(FIXTURES, faux, maintenant=MAINTENANT, journal=lambda *_: None)
    assert res and all(x["ok"] for x in res), [x for x in res if not x["ok"]]
    assert faux.crees == {}


# ----------------------------------------------------------------- correctifs de novembre 2026
ANCIENNES_REQUETES = {
    # fixture : requête de production du 22/11/2026, avant correctif
    "OMNI - Logiciel d'acces distant": (
        'event_source:sysmon AND winlogbeat_winlog_event_id:1 AND (winlogbeat_winlog_event_data_OriginalFileName:'
        '("AnyDesk.exe" OR "RustDesk.exe" OR "ngrok.exe") OR winlogbeat_winlog_event_data_Image:(*anydesk* OR '
        '*screenconnect* OR *splashtop* OR *atera* OR *rustdesk* OR *gotoassist* OR *remoteutilities* OR *zohoassist* '
        'OR *action1* OR *pulseway* OR *quickassist*)) AND NOT winlogbeat_winlog_event_data_Image:*ninjarmm* '
        'AND NOT source:bx\\-hl\\-*'),
    "OMNI - IP malveillante (Tor": "alert_tag:threat_intel AND action:accept AND src_ip_reserved_ip:true",
    "OMNI - SEAL HYP-002": "event_domain:hypervisor_audit AND alert_tag:seal_bf_then_success",
}


@pytest.mark.parametrize("debut,ancienne", ANCIENNES_REQUETES.items(), ids=list(ANCIENNES_REQUETES))
def test_fixtures_novembre_echouent_sur_l_ancienne_requete(debut, ancienne):
    """Les fixtures des détections corrigées prouvent le correctif : l'ancienne requête échoue."""
    fx = copy.deepcopy(_fx(debut))
    fx["definition"]["query"] = ancienne
    res = dv.executer_fixtures([fx], None, MAINTENANT)[0]
    assert not all(c["ok"] for c in res["cas"])


def test_regex_a_classes_insensible_a_la_casse_et_joker_signale():
    arbre = dv.analyser("img:(/.*[aA][nN][yY][dD][eE][sS][kK].*/ OR /.*[qQ][uU][iI][cC][kK].*/)")
    assert dv.correspond(arbre, {"img": "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe"})
    assert dv.correspond(arbre, {"img": "c:\\outils\\anydesk.exe"})
    assert not dv.correspond(arbre, {"img": "C:\\Windows\\notepad.exe"})
    res = _valider([
        _definition("d1", "OMNI - Casse mixte", "alert_tag:canary AND winlogbeat_winlog_event_data_Image:*WinRAR.exe"),
        _definition("d2", "OMNI - Regex", "alert_tag:canary AND winlogbeat_winlog_event_data_Image:/.*[wW][iI][nN][rR][aA][rR][.][eE][xX][eE]/"),
    ])
    p = _par_titre(res)
    assert any("sensible à la casse" in d.constat for d in p["OMNI - Casse mixte"].defauts)
    assert not any("sensible à la casse" in d.constat for d in p["OMNI - Regex"].defauts)


def test_champ_emis_par_un_robot_gelf_reconnu_comme_producteur(tmp_path):
    (tmp_path / "robot.py").write_text('payload["_TEST_SIEM"] = 1\nmsg = {"_autre_champ": 2}\n', encoding="utf-8")
    inv = _inventaire([_definition("d1", "OMNI - Exclusion test", "alert_tag:canary AND NOT _exists_:TEST_SIEM"),
                       _definition("d2", "OMNI - Lecture seule", "alert_tag:canary AND NOT _exists_:lu_seulement")])
    res = dv.valider(inv, FauxOpenSearch(_index_win()), controles={"statique"}, fixtures=[], exceptions={},
                     depot=tmp_path)
    p = _par_titre(res)
    assert any("robot GELF" in d.constat for d in p["OMNI - Exclusion test"].defauts)
    assert any("aucun producteur connu" in d.constat for d in p["OMNI - Lecture seule"].defauts)


def test_fichier_d_exceptions_livre_est_valide_et_motive():
    doc = json.loads(dv.EXCEPTIONS_PAR_DEFAUT.read_text(encoding="utf-8"))
    for e in doc["exceptions"]:
        assert e["titre"].startswith("OMNI - ") and len(e["motif"]) > 40
        assert set(e.get("ignorer", [])) <= {"notifications", "flux", "planification", "champs", "producteur",
                                             "requete", "inventaire", "vivacite"}

def test_requete_avec_plage_sur_horodatage_graylog():
    """Regression: a definition narrowed with `gl2_receive_timestamp:>=now-12m` must still match the
    synthetic documents of a fixture (they carry no receive timestamp; it is derived from their age)."""
    defn = {"query": "(a:1) AND gl2_receive_timestamp:>=now-12m", "search_within_ms": 3600000}
    recents = dv.documents_cas({"documents": [{"champs": {"a": "1"}, "age_s": 60}]}, MAINTENANT)
    anciens = dv.documents_cas({"documents": [{"champs": {"a": "1"}, "age_s": 900}]}, MAINTENANT)
    assert len(dv.evaluer_definition(defn, recents, MAINTENANT)["evenements"]) == 1
    assert len(dv.evaluer_definition(defn, anciens, MAINTENANT)["evenements"]) == 0


@pytest.mark.parametrize("borne,attendu", [("now", 1000.0), ("now-12m", 280.0), ("now+1h", 4600.0), ("now-2d", 1000.0 - 172800),
                                           ("42", 42.0), ("n'importe quoi", None)])
def test_borne_temps(borne, attendu):
    assert dv._borne_temps(borne, 1000.0) == attendu


def test_la_fixture_legacy_passe_sur_la_requete_resserree_de_production():
    fx = next(f for f in FIXTURES if f["_fichier"].startswith("13-"))
    prod = copy.deepcopy(fx["definition"])
    prod["query"] = f"({prod['query']}) AND gl2_receive_timestamp:>=now-12m"
    prod["search_within_ms"] = 900000
    assert all(dv.verifier_cas(prod, c, MAINTENANT)["ok"] for c in fx["cas"])
# ------------------------------------------------ 23/12/2026 : deux défauts du validateur
def test_borne_de_reception_relative_ne_rend_plus_la_definition_muette():
    """Une définition M365 ne lit que les messages reçus depuis son dernier passage (`gl2_receive_timestamp:>=now-17m`) :
    rejouée sur 30 jours, la borne ne laissait que 17 minutes et la classait « muette »."""
    res = _valider([
        _definition("def-m365", "OMNI - M365 borne", "(alert_tag:canary) AND gl2_receive_timestamp:>=now-17m"),
        _definition("def-m365b", "OMNI - M365 borne 62", "alert_tag:canary AND gl2_receive_timestamp:>=now-62m"),
        _definition("def-m365c", "OMNI - M365 borne 7", "alert_tag:canary AND gl2_receive_timestamp:>=now-7m"),
    ])
    p = _par_titre(res)
    for titre in ("OMNI - M365 borne", "OMNI - M365 borne 62", "OMNI - M365 borne 7"):
        assert p[titre].vivacite["etat"] in ("vivante", "rare"), (titre, p[titre].vivacite)
        assert p[titre].vivacite["correspondances_fenetre"] == 1


def test_une_vraie_definition_muette_reste_muette_avec_borne_de_reception():
    res = _valider([_definition("def-m365", "OMNI - M365 muette", "alert_tag:jamais AND gl2_receive_timestamp:>=now-17m")])
    assert _par_titre(res)["OMNI - M365 muette"].vivacite["etat"] == "muette"


@pytest.mark.parametrize("avant,apres", [
    ("a:1 AND gl2_receive_timestamp:>=now-17m", "a:1 AND gl2_receive_timestamp:>=now-3650d"),
    ("gl2_receive_timestamp:>now-62m AND a:1", "gl2_receive_timestamp:>now-3650d AND a:1"),
    ("a:1 AND gl2_receive_timestamp:[now-32m TO now]", "a:1 AND gl2_receive_timestamp:[now-3650d TO now]"),
    ("a:1 AND timestamp:>=now-1h", "a:1 AND timestamp:>=now-1h"),              # autre champ : inchangé
    ("a:1", "a:1"),
    ("", ""),
])
def test_neutralisation_des_bornes_de_reception(avant, apres):
    assert dv.sans_borne_de_reception(avant) == apres


def test_la_requete_de_production_est_inchangee_pour_les_controles_statiques():
    """La neutralisation ne vaut que pour le comptage : l'analyseur voit toujours la requête telle que déployée."""
    q = "alert_tag:canary AND gl2_receive_timestamp:>=now-17m"
    assert dv.analyser(q) is not None
    assert "now-17m" in _definition("d", "t", q)["config"]["query"]


def _ctx_v5():
    regles = {
        "r-adcs": 'rule "a" when true then set_field("v5_tag", "adcs_modele_ca"); set_field("v5_ttp", "T1649"); end',
        "r-lsass": 'rule "l" when true then set_field("v5_tag", "lsass_lecture"); end',
        "r-calcul": 'rule "c" when true then set_field("v5_tag", concat("x_", to_string($message.k))); end',
        "r-inconnue": 'rule "i" when true then set_field("autre", "y"); end',
    }
    return {"regles": regles, "regles_connectees": set(regles), "corpus": ""}


def test_producteur_attribue_a_la_regle_qui_pose_la_valeur_recherchee():
    ctx = _ctx_v5()
    assert "r-lsass" in dv.producteur_champ("v5_tag", ctx, ("lsass_lecture",))
    assert "r-adcs" in dv.producteur_champ("v5_tag", ctx, ("adcs_modele_ca",))
    # comportement historique conservé sans valeur : première règle qui pose le champ
    assert "r-adcs" in dv.producteur_champ("v5_tag", ctx)


def test_producteur_valeur_inconnue_retient_une_regle_a_valeur_calculee_jamais_une_autre_valeur_litterale():
    ctx = _ctx_v5()
    assert "r-calcul" in dv.producteur_champ("v5_tag", ctx, ("valeur_construite",))
    ctx["regles"].pop("r-calcul"); ctx["regles_connectees"].discard("r-calcul")
    # plus de règle calculée : le champ reste posé par une règle, la première (pas de faux positif sur l'absence)
    assert dv.producteur_champ("v5_tag", ctx, ("valeur_construite",)) is not None
    assert dv.producteur_champ("v5_tag", ctx, ("a*",)) is not None          # joker : valeur ignorée
    assert dv.producteur_champ("champ_nulle_part", ctx, ("x",)) is None


def test_le_constat_de_champ_absent_nomme_la_bonne_regle():
    inv = _inventaire([_definition("d1", "OMNI - Lsass", "alert_tag:canary AND v5_tag:lsass_lecture")])
    inv["regles"] = [{"title": "r-canary", "source": 'then set_field("alert_tag", "canary"); end'},
                     {"title": "r-adcs", "source": 'then set_field("v5_tag", "adcs_modele_ca"); end'},
                     {"title": "r-lsass", "source": 'then set_field("v5_tag", "lsass_lecture"); end'}]
    inv["pipelines"] = [{"id": "p1", "stages": [{"rules": ["r-canary", "r-adcs", "r-lsass"]}]}]
    res = dv.valider(inv, FauxOpenSearch(_index_win()), controles={"statique"}, fixtures=[], exceptions={}, depot=None)
    constat = " ".join(d.constat for d in _par_titre(res)["OMNI - Lsass"].defauts)
    assert "r-lsass" in constat and "r-adcs" not in constat
