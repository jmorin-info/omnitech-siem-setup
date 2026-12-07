#!/usr/bin/env python3
# =============================================================================
# oms-regroupe-index-20261114.py - Regroupement ponctuel des anciens index quotidiens d'un index set
# passé en rotation mensuelle (P1M) dans son index d'écriture courant, sans perte :
#   reindex -> contrôle des comptes -> suppression par l'API Graylog -> rétention exprimée en mois.
# Exécuté une fois le 14/11/2026 sur une installation de production (petits index sets passés en P1M) ;
# conservé pour traçabilité. Ne pas relancer sans relecture.
#
# Usage (simulation par défaut, n'écrit rien) :
#   set -a; . ./00-vars.env; set +a
#   python3 tools/ponctuel/oms-regroupe-index-20261114.py <préfixe_index_set> [...] [--appliquer]
# Environnement :
#   GRAYLOG_API_URL     URL de l'API Graylog (avec ou sans suffixe /api ; défaut https://127.0.0.1:9000)
#   GRAYLOG_ADMIN_USER  compte administrateur Graylog (défaut admin)
#   GRAYLOG_ADMIN_PASS  mot de passe (obligatoire)
#   OPENSEARCH_URL      défaut http://127.0.0.1:9200
#   GRAYLOG_CA          certificat de l'autorité du certificat Graylog ; sans lui, la vérification TLS
#                       n'est désactivée que pour une API en boucle locale (127.0.0.1, localhost)
#   REGROUPEMENT_JOURNAL journal des opérations (défaut /var/log/oms-regroupe-index.log)
# =============================================================================
import base64
import http.client
import json
import math
import os
import ssl
import sys
import time
import urllib.parse
import urllib.request

http.client._MAXHEADERS = 100000
ES = os.environ.get("OPENSEARCH_URL", "http://127.0.0.1:9200").rstrip("/")
GL = os.environ.get("GRAYLOG_API_URL", "https://127.0.0.1:9000").rstrip("/")
GL = GL if GL.endswith("/api") else GL + "/api"
APPLY = "--appliquer" in sys.argv
SETS = [a for a in sys.argv[1:] if not a.startswith("--")]


def contexte_tls():
    ca = os.environ.get("GRAYLOG_CA")
    if ca:
        return ssl.create_default_context(cafile=ca)
    if urllib.parse.urlparse(GL).hostname in ("127.0.0.1", "localhost", "::1"):
        return ssl._create_unverified_context()
    return ssl.create_default_context()


CTX = contexte_tls()
AUTH = "Basic " + base64.b64encode((os.environ.get("GRAYLOG_ADMIN_USER", "admin") + ":"
                                    + os.environ["GRAYLOG_ADMIN_PASS"]).encode()).decode()
LOG = open(os.environ.get("REGROUPEMENT_JOURNAL", "/var/log/oms-regroupe-index.log"), "a", encoding="utf-8")


def log(*a):
    m = time.strftime("%H:%M:%S ") + " ".join(str(x) for x in a)
    print(m)
    LOG.write(m + "\n")
    LOG.flush()


def es(method, path, body=None, timeout=600):
    r = urllib.request.Request(ES + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=timeout))


def gl(method, path, body=None):
    r = urllib.request.Request(GL + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                               headers={"Authorization": AUTH, "Content-Type": "application/json",
                                        "Accept": "application/json", "X-Requested-By": "oms"})
    b = urllib.request.urlopen(r, context=CTX, timeout=120).read()
    return json.loads(b) if b else {}


def main():
    if not SETS:
        print(__doc__ or "usage : oms-regroupe-index-20261114.py <préfixe> [...] [--appliquer]")
        return 2
    sets = {s["index_prefix"]: s for s in gl("GET", "/system/indices/index_sets?limit=200")["index_sets"]}
    for p in SETS:
        s = sets[p]
        rs, rt = s["rotation_strategy"], s["retention_strategy"]
        if rs.get("rotation_period") != "P1M":
            log(p, "ARRET: rotation", rs.get("rotation_period"))
            continue
        w = list(es("GET", f"/_alias/{p}_deflector").keys())[0]
        indices = [x["index"] for x in es("GET", f"/_cat/indices/{p}_*?format=json&h=index")]
        old = sorted((i for i in indices if i != w and i.rsplit("_", 1)[1].isdigit()),
                     key=lambda i: int(i.rsplit("_", 1)[1]))
        cnt = {i: es("GET", f"/{i}/_count")["count"] for i in old}
        tot = sum(cnt.values())
        w0 = es("GET", f"/{w}/_count")["count"]
        newmax = math.ceil(rt["max_number_of_indices"] / 30) + 1
        log(p, f"ecriture={w} ({w0} docs) anciens={len(old)} index / {tot} docs ; "
               f"retention {rt['max_number_of_indices']} index -> {newmax} mois")
        if not APPLY:
            continue
        moved, bad = 0, []
        for i in old:
            if cnt[i] == 0:
                continue
            es("PUT", f"/{i}/_settings", {"index.blocks.write": True})
            r = es("POST", "/_reindex?wait_for_completion=true&refresh=true",
                   {"source": {"index": i}, "dest": {"index": w, "op_type": "create"}, "conflicts": "proceed"},
                   timeout=3600)
            ok = r.get("created", 0) + r.get("version_conflicts", 0)  # déjà copiés lors d'un passage interrompu
            if r.get("failures") or ok != cnt[i]:
                log(p, i, "ECHEC reindex created", ok, "attendu", cnt[i], "failures", str(r.get("failures"))[:300])
                bad.append(i)
            else:
                moved += r.get("created", 0)
        es("POST", f"/{w}/_refresh")
        w1 = es("GET", f"/{w}/_count")["count"]
        log(p, f"ecriture apres: {w1} docs (avant {w0} + deplaces {moved} = {w0 + moved}, "
               "ecart du a l'ecriture en cours possible)")
        if bad:
            log(p, "ARRET: echecs, aucun index source supprime, doublons possibles dans", w, ":", bad)
            continue
        if w1 < w0 + moved:
            log(p, "ARRET: compte insuffisant, aucune suppression")
            continue
        for i in old:
            gl("DELETE", f"/system/indexer/indices/{i}")
        try:
            gl("POST", f"/system/indices/ranges/index_set/{s['id']}/rebuild")
        except Exception as e:
            log(p, "rebuild ranges:", e)
        s2 = dict(s)
        s2["retention_strategy"] = dict(rt, max_number_of_indices=newmax)
        for k in ("default", "can_be_default"):
            s2.pop(k, None)
        gl("PUT", f"/system/indices/index_sets/{s['id']}", s2)
        log(p, f"OK: {len(old)} index supprimes, retention = {newmax} index mensuels")
    return 0


if __name__ == "__main__":
    sys.exit(main())
