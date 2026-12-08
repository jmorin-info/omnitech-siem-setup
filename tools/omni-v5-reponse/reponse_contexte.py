# -*- coding: utf-8 -*-
"""Lectures SEULES pour omni-v5-reponse : contexte d'une cible (SIEM, chemins d'attaque, SOAR)
et retour d'information à l'équipe infrastructure (vulnérabilités KEV, écarts de tiering,
règles d'incident récurrentes, état du SOAR).

Aucune écriture hors du dossier d'état du service ; toute source indisponible est signalée,
jamais bloquante. Fonctions pures paramétrées (URL OpenSearch, chemins) : testables hors ligne.
"""
import hashlib, json, os, time, urllib.request


def _os(os_url, index, body, timeout=8):
    r = urllib.request.Request(f"{os_url}/{index}/_search?request_cache=false&timeout=5s",
                               data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=timeout) as f:
        return json.load(f)


def _json(path, defaut=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return defaut


def _compte_os(os_url, index, should, heures):
    body = {"size": 0, "track_total_hits": 10000, "query": {"bool": {"filter": [
        {"bool": {"should": should, "minimum_should_match": 1}}, {"range": {"timestamp": {"gte": f"now-{heures}h"}}}]}}}
    n = _os(os_url, index, body)["hits"]["total"]["value"]
    return f"{n}{'+' if n >= 10000 else ''}"


def contexte_cible(os_url, action, type_cible, cible, graphe, soar_etat):
    """Résumé lisible (une ligne) ; chaque source en échec est notée « indisponible »."""
    morceaux = []
    try:
        if type_cible == "hote" or (type_cible == "entite" and "@" not in cible and cible.upper() == cible):
            v = [cible, cible.lower(), cible.upper()]
            morceaux.append("Windows 24 h : " + _compte_os(os_url, "omni-winsec_*", [{"terms": {"host": v}},
                            {"terms": {"winlogbeat_winlog_computer_name": v}}], 24))
            morceaux.append("ESET 7 j : " + _compte_os(os_url, "omni-eset_*", [{"terms": {"eset_hostname": v}}], 168))
        elif type_cible == "ip":
            morceaux.append("FortiGate 24 h : " + _compte_os(os_url, "omni-fortigate_*", [{"term": {"src_ip": cible}},
                            {"term": {"dest_ip": cible}}], 24))
        else:
            u = cible.split("@")[0]
            morceaux.append("Windows 24 h : " + _compte_os(os_url, "omni-winsec_*", [{"terms": {"user": [u, u.upper()]}},
                            {"terms": {"winlogbeat_winlog_event_data_TargetUserName": [u, u.upper()]}}], 24))
            morceaux.append("M365 7 j : " + _compte_os(os_url, "omni-m365_*", [{"terms": {"upn": [cible.lower()]}},
                            {"terms": {"user": [u, u.lower()]}}], 168))
    except Exception as ex:
        morceaux.append(f"SIEM indisponible ({type(ex).__name__})")
    g = _json(graphe, {}) or {}
    c = cible.lower().split("@")[0]
    if any(str(x.get("host", "")).lower().split(".")[0] == c for x in g.get("foothold_risk") or []):
        morceaux.append("chemins d'attaque : point d'entrée vers le Tier 0")
    if any(str(x.get("account", "")).lower().split("\\")[-1] == c for x in g.get("tier_violations") or []):
        morceaux.append("chemins d'attaque : écart de tiering")
    if type_cible == "ip":
        bl = _json(os.path.join(soar_etat, "blocklist.json"), {}) or {}
        try:
            actif = float(bl.get(cible, 0)) > time.time()
        except (TypeError, ValueError):
            actif = False
        morceaux.append("SOAR : déjà bloquée" if actif else "SOAR : non bloquée")
    return " ; ".join(morceaux) or "aucun contexte"


# --------------------------------------------------------------------------- retour infra
def _cle(*parts):
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]


def retour_infra(os_url, graphe, soar_etat, suggestions, dossier, cache_s=3600):
    """Fiche « retour infra » calculée à la demande (cache 1 h) puis fusionnée avec le suivi."""
    cache = os.path.join(dossier, "dernier.json")
    r = _json(cache)
    if not r or time.time() - r.get("genere_ts", 0) > cache_s:
        r = {"genere_ts": time.time(), "genere_le": time.strftime("%d/%m/%Y %H:%M"), "sections": [], "sources": {}}
        items = []
        try:   # vulnérabilités KEV par machine (dernier passage sur 8 jours)
            res = _os(os_url, "omni-vuln*", {"size": 0, "query": {"bool": {"filter": [
                {"range": {"timestamp": {"gte": "now-8d"}}}, {"range": {"vuln_kev_count": {"gt": 0}}}]}},
                "aggs": {"m": {"terms": {"field": "vuln_machine", "size": 25, "order": {"k": "desc"}},
                               "aggs": {"k": {"max": {"field": "vuln_kev_count"}}, "c": {"max": {"field": "vuln_cvss_max"}}}}}},
                timeout=20)
            for b in res["aggregations"]["m"]["buckets"]:
                items.append({"cle": _cle("kev", b["key"]), "sujet": b["key"],
                              "constat": f"{int(b['k']['value'] or 0)} vulnérabilité(s) exploitée(s) (KEV), CVSS max {b['c']['value'] or '?'}",
                              "action": "Appliquer les correctifs (NinjaOne) ou isoler l'application concernée."})
            r["sources"]["vulnerabilites"] = "ok"
        except Exception as ex:
            r["sources"]["vulnerabilites"] = f"indisponible ({type(ex).__name__})"
        r["sections"].append({"id": "kev", "titre": "Correctifs prioritaires (KEV)", "items": items})
        items = []
        g = _json(graphe)
        if g:
            for v in g.get("tier_violations") or []:
                items.append({"cle": _cle("tier", str(v.get("account"))), "sujet": str(v.get("account", "?")),
                              "constat": f"compte {v.get('klass', 'privilégié')} exposé sur {v.get('exposed_on_count', '?')} poste(s)",
                              "action": "Retirer les sessions et droits d'administration hors Tier 0 (modèle de tiering)."})
            for f in (g.get("foothold_risk") or [])[:10]:
                items.append({"cle": _cle("foothold", str(f.get("host"))), "sujet": str(f.get("host", "?")),
                              "constat": f"atteint le Tier 0 en {f.get('tier0_hops', '?')} saut(s)",
                              "action": "Supprimer les sessions privilégiées et les droits locaux qui ouvrent le chemin."})
            r["sources"]["chemins_attaque"] = "ok"
        else:
            r["sources"]["chemins_attaque"] = "indisponible"
        r["sections"].append({"id": "tiering", "titre": "Écarts de tiering (chemins d'attaque)", "items": items})
        items = []
        try:
            res = _os(os_url, "omni-*", {"size": 0, "query": {"bool": {"filter": [{"term": {"event_source": "xdr_incident"}},
                      {"range": {"timestamp": {"gte": "now-30d"}}}]}}, "aggs": {"r": {"terms": {"field": "rule_id", "size": 12}}}},
                      timeout=20)
            for b in res["aggregations"]["r"]["buckets"]:
                if b["key"] in suggestions:
                    items.append({"cle": _cle("regle", b["key"]), "sujet": b["key"], "constat": f"{b['doc_count']} incident(s) sur 30 jours",
                                  "action": suggestions[b["key"]]})
            r["sources"]["incidents"] = "ok"
        except Exception as ex:
            r["sources"]["incidents"] = f"indisponible ({type(ex).__name__})"
        r["sections"].append({"id": "recurrents", "titre": "Incidents récurrents : action structurelle", "items": items})
        bl = _json(os.path.join(soar_etat, "blocklist.json"))
        if bl is not None:
            try:
                n = sum(1 for v in bl.values() if float(v) > time.time())
            except (TypeError, ValueError, AttributeError):
                n = "?"
            r["soar_ip_bloquees"] = n
        r["sections"].append({"id": "comptes_inactifs", "titre": "Comptes inactifs", "items": [],
                              "note": "Non collecté par le SIEM : rapprocher du rapport des comptes inactifs de l'annuaire."})
        try:
            tmp = cache + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(r, f, ensure_ascii=False)
            os.replace(tmp, cache)
        except OSError:
            pass
    suivi = _json(os.path.join(dossier, "suivi.json"), {}) or {}
    for s in r["sections"]:
        for it in s["items"]:
            it["suivi"] = suivi.get(it["cle"], {"statut": "a_transmettre"})
    return r


STATUTS_INFRA = ("a_transmettre", "transmis", "corrige", "risque_accepte")


def suivre_infra(dossier, cle, statut, user, note=""):
    if statut not in STATUTS_INFRA or not (isinstance(cle, str) and len(cle) == 16 and cle.isalnum()):
        raise ValueError("clé ou statut invalide")
    p = os.path.join(dossier, "suivi.json")
    s = _json(p, {}) or {}
    s[cle] = {"statut": statut, "par": user, "le": time.strftime("%d/%m/%Y %H:%M"), "note": " ".join(str(note).split())[:300]}
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False)
    os.replace(tmp, p)
    return s[cle]


def texte_retour_infra(r):
    """Corps du mail hebdomadaire à l'équipe infra (aperçu ; jamais envoyé par ce service)."""
    lignes = [f"Retour d'information SOC -> infrastructure ({r.get('genere_le', '')})", ""]
    for s in r.get("sections", []):
        ouverts = [i for i in s["items"] if i.get("suivi", {}).get("statut") in ("a_transmettre", "transmis")]
        lignes.append(f"## {s['titre']} : {len(ouverts)} point(s) ouvert(s)")
        for i in ouverts:
            lignes.append(f"- {i['sujet']} : {i['constat']} -> {i['action']}")
        if s.get("note"):
            lignes.append(f"  ({s['note']})")
        lignes.append("")
    return "\n".join(lignes)
