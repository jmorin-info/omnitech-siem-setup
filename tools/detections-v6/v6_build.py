#!/usr/bin/env python3
"""Détections v6 : création idempotente des définitions d'événements décrites dans
objets-graylog/v6/omni-v6-detections.json.

Modes :
  --plan       (défaut) lecture seule : définitions à créer / déjà présentes, et volume de
               messages que chaque requête aurait trouvés sur --fenetre-jours (OpenSearch _count).
  --appliquer  crée les définitions absentes (titre exact), planifiées, notifiées par la seule
               notification du catalogue (le tri) ; les identifiants créés sont écrits dans
               <--sauvegardes>/v6-crees.txt pour le retour.
  --retour     supprime les définitions listées dans <--sauvegardes>/v6-crees.txt.

Les nouvelles détections passent par le tri, qui les met en rodage (récapitulatif quotidien,
jamais de mail unitaire) tant que OMNI_RODAGE_REGLES contient « OMNI v6 -|AAAA-MM-JJ ».
Aucune valeur propre au site n'est codée : flux et notification sont résolus par leur titre.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import re
import ssl
import sys
import urllib.request
from pathlib import Path

http.client._MAXHEADERS = 10000
DEPOT = Path(__file__).resolve().parents[2]
CATALOGUE = DEPOT / "objets-graylog" / "v6" / "omni-v6-detections.json"


def lire_vars(chemin: str) -> dict:
    d = {}
    for ligne in Path(chemin).read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", ligne.strip())
        if m:
            v = m.group(2).strip()
            if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                v = v[1:-1]
            d[m.group(1)] = v
    # références ${VAR} / $VAR entre variables du fichier (ex. GRAYLOG_API_URL=https://${SIEM_FQDN}:9000)
    for k, v in d.items():
        d[k] = re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: d.get(m.group(1), m.group(0)), v)
    return d


def charger_catalogue(chemin: Path = CATALOGUE) -> dict:
    cat = json.loads(chemin.read_text(encoding="utf-8"))
    for d in cat["definitions"]:
        if not d["titre"].startswith("OMNI v6 - "):
            raise ValueError(f"titre hors préfixe de rodage : {d['titre']}")
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", d["mitre"]) or d["mitre"] not in d["titre"]:
            raise ValueError(f"technique ATT&CK absente du titre : {d['titre']}")
    return cat


def corps_definition(d: dict, flux_ids: list[str], notif_id: str) -> dict:
    """Corps attendu par POST /api/events/definitions (Graylog 7 : enveloppe {"entity": …})."""
    return {
        "title": d["titre"],
        "description": d["description"],
        "priority": int(d["priorite"]),
        "alert": True,
        "config": {
            "type": "aggregation-v1",
            "query": d["requete"],
            "query_parameters": [],
            "filters": [],
            "streams": flux_ids,
            "group_by": list(d.get("regroupement") or []),
            "series": [{"type": "count", "id": "count()", "field": None}],
            "conditions": {"expression": {"expr": ">=", "left": {"expr": "number-ref", "ref": "count()"},
                                          "right": {"expr": "number", "value": float(d["seuil"])}}},
            "search_within_ms": int(d["fenetre_min"]) * 60000,
            "execute_every_ms": int(d["tous_les_min"]) * 60000,
            "use_cron_scheduling": False,
            "event_limit": 50,
        },
        "field_spec": {"source": {"data_type": "string", "providers": [
            {"type": "template-v1", "template": "${source.source}", "require_values": False, "exclude_empty_fields": False}]}},
        "key_spec": [],
        "notification_settings": {"grace_period_ms": 0, "backlog_size": 5},
        "notifications": [{"notification_id": notif_id, "notification_parameters": None}],
        "storage": [{"type": "persist-to-streams-v1", "streams": ["000000000000000000000002"]}],
    }


class Graylog:
    def __init__(self, v: dict, url: str | None):
        self.base = (url or v.get("GRAYLOG_API_URL") or "https://127.0.0.1:9000").rstrip("/")
        if not self.base.endswith("/api"):
            self.base += "/api"
        self.auth = "Basic " + base64.b64encode(("admin:" + v["GRAYLOG_ADMIN_PASS"]).encode()).decode()
        # autorité du site : GRAYLOG_API_CA, sinon la racine déposée par l'installation dans /etc/graylog/certs
        ca = v.get("GRAYLOG_API_CA") or next((str(p) for p in sorted(Path("/etc/graylog/certs").glob("*root*.crt"))), None)
        self.ctx = ssl.create_default_context(cafile=ca) if ca and Path(ca).exists() else ssl.create_default_context()

    def appel(self, chemin: str, methode: str = "GET", corps=None):
        req = urllib.request.Request(self.base + chemin, method=methode, data=json.dumps(corps).encode() if corps is not None else None,
                                     headers={"Authorization": self.auth, "Accept": "application/json", "Content-Type": "application/json",
                                              "X-Requested-By": "omni-v6"})
        with urllib.request.urlopen(req, context=self.ctx, timeout=120) as r:
            brut = r.read()
            return json.loads(brut) if brut else None


def compter(opensearch: str, idx: str, requete: str, jours: int) -> int:
    corps = {"query": {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{jours}d"}}},
             {"query_string": {"query": requete, "allow_leading_wildcard": True, "analyze_wildcard": True}}]}}}
    req = urllib.request.Request(f"{opensearch}/{idx}/_count", data=json.dumps(corps).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=600) as r:
        return json.loads(r.read())["count"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--vars", default="/opt/omni-siem/repository/00-vars.env")
    ap.add_argument("--graylog-url")
    ap.add_argument("--opensearch", default="http://127.0.0.1:9200")
    ap.add_argument("--catalogue", default=str(CATALOGUE))
    ap.add_argument("--fenetre-jours", type=int, default=30)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--appliquer", action="store_true")
    g.add_argument("--retour", action="store_true")
    ap.add_argument("--sauvegardes")
    a = ap.parse_args(argv)
    if (a.appliquer or a.retour) and not a.sauvegardes:
        print("--sauvegardes est obligatoire avec --appliquer et --retour", file=sys.stderr)
        return 3
    gl = Graylog(lire_vars(a.vars), a.graylog_url)
    if a.retour:
        f = Path(a.sauvegardes) / "v6-crees.txt"
        for ligne in (f.read_text().split() if f.exists() else []):
            gl.appel(f"/events/definitions/{ligne}", "DELETE")
            print("supprimée", ligne)
        return 0
    cat = charger_catalogue(Path(a.catalogue))
    flux = {s["title"]: s for s in gl.appel("/streams")["streams"]}
    isets = {i["id"]: i["index_prefix"] for i in gl.appel("/system/indices/index_sets?skip=0&limit=200")["index_sets"]}
    notifs = {n["title"]: n["id"] for n in gl.appel("/events/notifications?per_page=500")["notifications"]}
    existantes = {d["title"]: d["id"] for d in gl.appel("/events/definitions?per_page=2000")["event_definitions"]}
    notif_id = notifs[cat["notification"]]
    crees = []
    for d in cat["definitions"]:
        ids = [flux[t]["id"] for t in d["flux"]]
        idx = ",".join(sorted({isets[flux[t]["index_set_id"]] + "_*" for t in d["flux"]}))
        n = compter(a.opensearch, idx, d["requete"], a.fenetre_jours)
        etat = "PRESENTE" if d["titre"] in existantes else "A_CREER"
        print(f"[{etat}] {d['titre']} | {n} message(s) sur {a.fenetre_jours} j (seuil {d['seuil']})")
        if a.appliquer and etat == "A_CREER":
            r = gl.appel("/events/definitions?schedule=true", "POST", {"entity": corps_definition(d, ids, notif_id)})
            crees.append(r["id"])
            print("   créée", r["id"])
    if a.appliquer:
        Path(a.sauvegardes).mkdir(parents=True, exist_ok=True)
        with open(Path(a.sauvegardes) / "v6-crees.txt", "a") as fh:
            fh.write("".join(i + "\n" for i in crees))
    return 0


if __name__ == "__main__":
    sys.exit(main())
