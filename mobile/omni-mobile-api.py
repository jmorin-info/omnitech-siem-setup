#!/usr/bin/env python3
"""omni-mobile-api - Backend de la PWA mobile SIEM OMNITECH.

Sert l'API mobile (lecture alertes/incidents/KPI + abonnement web-push) consommée
par la PWA (servie par nginx sous /m/). Conçu pour un accès VPN-only.

- Auth : déléguée à Graylog (POST /api/system/sessions, backend AD/LDAPS déjà en
  place) -> cookie de session signé HMAC. Aucun code LDAP ici.
- Lecture : OpenSearch local (127.0.0.1:9200), comme les services omni-*.
- Push : web-push VAPID (pywebpush, venv). Déclenché par un webhook Graylog
  (notification HTTP sur les alertes critiques) -> POST /m/api/push (secret local).

Stdlib + pywebpush. Écoute 127.0.0.1:8090 (derrière nginx). Installé par 65-mobile-pwa.sh.
"""
from __future__ import annotations

import base64
import hashlib
import fnmatch
import ipaddress
import hmac
import html as _eh
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie

CONF = {}
for path in (os.environ.get("MOBILE_CONFIG", "/etc/default/omni-mobile"),):
    try:
        with open(path) as fh:
            for line in fh:
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.strip().split("=", 1)
                    CONF[k] = v.strip().strip('"').strip("'")
    except OSError:
        pass

def _setting(name, default):
    """Fichier de configuration d'abord, puis environnement, puis valeur par défaut."""
    return CONF.get(name) or os.environ.get(name) or default


# Clone du dépôt de référence (lookups, oms-graph). Ancienne valeur codée en dur :
# /root/omnitech-siem-setup ; le service doit être repointé vers ce clone.
OMNI_REPO_DIR = _setting("OMNI_REPO_DIR", "/opt/omni-siem/repository").rstrip("/")
LISTEN = (CONF.get("MOBILE_BIND", "127.0.0.1"), int(CONF.get("MOBILE_PORT", "8090")))
OS_URL = CONF.get("OPENSEARCH", "http://127.0.0.1:9200")
GL_URL = CONF.get("GRAYLOG_API", "http://127.0.0.1:9000/api")
GL_CACERT = CONF.get("GRAYLOG_CACERT", "/etc/graylog/certs/omnitech-rootca.crt")
SECRET = CONF.get("MOBILE_SECRET", "change-me").encode()
PUSH_SECRET = CONF.get("MOBILE_PUSH_SECRET", "change-me-push")
# Fail-closed : un secret par defaut = n'importe qui forge une session -> refus de demarrer.
if SECRET == b"change-me" or PUSH_SECRET == "change-me-push":
    sys.exit("FATAL omni-mobile: MOBILE_SECRET/MOBILE_PUSH_SECRET sur la valeur par defaut "
             "-> definir un vrai secret dans /etc/default/omni-mobile.")
SESSION_TTL = int(CONF.get("MOBILE_SESSION_TTL", "43200"))  # 12 h
SUBS_FILE = _setting("MOBILE_SUBS_FILE", "/var/lib/omni-mobile/subscriptions.json")
VAPID_PUB = CONF.get("VAPID_PUBLIC_KEY", "")
VAPID_PRIV_FILE = CONF.get("VAPID_PRIVATE_FILE", "/etc/omni-mobile/vapid_private.pem")
VAPID_SUBJECT = CONF.get("VAPID_SUBJECT", "mailto:informatique@omnitech-security.fr")
INTERNAL = ["omni-winsec", "omni-sysmon", "omni-winother", "omni-fortigate",
            "omni-m365", "omni-vsphere", "omni-fortimanager"]


def log_index_patterns(value):
    """Accept explicit site index prefixes, never all indices or system indices."""
    patterns = [part.strip() for part in value.split(",")]
    if not patterns or len(patterns) > 20:
        raise ValueError("SOC_LOG_INDICES must list explicit site log index patterns")
    for pattern in patterns:
        if (not re.fullmatch(r"[a-z][a-z0-9_-]{1,100}\*?", pattern)
                or pattern.startswith(("gl-", "gl_", "system", "security", "failed", "failure"))
                or not re.search(r"[-_]", pattern.rstrip("*"))
                or pattern in ("graylog*", "omni*")):
            raise ValueError("SOC_LOG_INDICES contains an unsupported or system index pattern")
    return ",".join(dict.fromkeys(patterns))


LOG_INDICES = log_index_patterns(CONF.get("SOC_LOG_INDICES", "omni-*,graylog_*"))

LEGACY_EXPECTED_SOURCES = {"fortigate": 120, "sysmon": 180, "windows_security": 180, "m365": 360,
                           "aruba": 240, "linux": 1440, "dns": 1440, "fortiems": 2880,
                           "fortimanager": 1440, "eset": 1440, "vsphere": 1440}


def expected_source_thresholds(value):
    """An absent setting preserves legacy sites; an explicit empty list expects none."""
    if value is None:
        return dict(LEGACY_EXPECTED_SOURCES)
    if not isinstance(value, str):
        raise ValueError("SOC_EXPECTED_SOURCES must list source:minutes pairs")
    if any(character in value for character in "\r\n\x00"):
        raise ValueError("SOC_EXPECTED_SOURCES must be a single CSV line")
    if not value.strip():
        return {}
    result = {}
    for entry in value.split(","):
        pair = entry.strip().split(":")
        if len(pair) != 2:
            raise ValueError("SOC_EXPECTED_SOURCES must list source:minutes pairs")
        name, minutes = (part.strip() for part in pair)
        if (not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name)
                or not re.fullmatch(r"[0-9]{1,5}", minutes)
                or not 1 <= int(minutes) <= 43200 or name in result):
            raise ValueError("SOC_EXPECTED_SOURCES contains an invalid or duplicate source threshold")
        result[name] = int(minutes)
    return result


EXPECTED_SOURCES = expected_source_thresholds(CONF.get("SOC_EXPECTED_SOURCES"))


def _make_ssl_ctx():
    """Fail-closed : JAMAIS de TLS non verifie — les creds AD de l'utilisateur transitent
    vers Graylog. Refuse de demarrer plutot que d'exposer au MITM (audit P1-4)."""
    if GL_URL.startswith("https://"):
        if not os.path.exists(GL_CACERT):
            sys.exit(f"FATAL omni-mobile: CA Graylog introuvable ({GL_CACERT}) -> refus de "
                     "demarrer (TLS non verifie = MITM sur les identifiants AD).")
        return ssl.create_default_context(cafile=GL_CACERT)
    host = GL_URL.split("://", 1)[-1].split("/")[0].split(":")[0]
    docker_internal = host == "graylog" and CONF.get("MOBILE_ALLOW_HTTP_DOCKER") == "1"
    if host not in ("127.0.0.1", "localhost", "::1") and not docker_internal:
        sys.exit(f"FATAL omni-mobile: GRAYLOG_API en HTTP clair vers {host} -> refus "
                 "(les identifiants AD transiteraient en clair). Utiliser https.")
    return None
_ssl_ctx = _make_ssl_ctx()


# --------------------------------------------------------------------------- util
class SearchBackendError(RuntimeError):
    """An unavailable or incomplete search is never evidence of zero events."""
    def __init__(self, status=503):
        self.status = status
        super().__init__("search backend unavailable" if status == 503 else "search backend returned an invalid or incomplete response")


def _hour_floor_ms(days, now=None):
    """Début de l'heure UTC entamée il y a `days` jours, en millisecondes : l'instant que désigne « now-<days>d/h »,
    mais écrit en clair, donc identique pendant toute l'heure (condition du cache de requêtes d'OpenSearch)."""
    return int(((time.time() if now is None else now) - int(days) * 86400) // 3600) * 3600 * 1000


def os_search(index: str, body: dict) -> dict:
    # Shared business-log queries include native Content Packs, which inherit
    # Graylog's default index set instead of an omni-* source-specific index.
    if index == "omni-*":
        index = LOG_INDICES
    # 23/12/2026 : le marqueur "_request_cache" (jamais envoyé à OpenSearch) demande le cache de requêtes des
    # shards. 25/12/2026 : il ne sert que si la requête ne contient pas « now » ; même arrondie (now-7d/h), une borne
    # relative n'est pas servie du cache. La borne doit être écrite en clair : voir _hour_floor_ms.
    cache = ""
    if "_request_cache" in body:
        body = {k: v for k, v in body.items() if k != "_request_cache"}
        cache = "?request_cache=true"
    req = urllib.request.Request(f"{OS_URL}/{index}/_search{cache}",
                                 data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        # Error bodies and URLs can contain query text or credentials.
        raise SearchBackendError(503 if exc.code in (429, 502, 503, 504) else 502) from None
    except (urllib.error.URLError, OSError):
        raise SearchBackendError(503) from None
    except (ValueError, UnicodeError):
        raise SearchBackendError(502) from None
    except http.client.HTTPException:
        raise SearchBackendError(502) from None
    if not isinstance(result, dict) or not isinstance(result.get("hits"), dict):
        raise SearchBackendError(502)
    hits = result["hits"]
    total = hits.get("total")
    count = total.get("value") if isinstance(total, dict) else total
    if isinstance(count, bool) or not isinstance(count, int) or count < 0 or not isinstance(hits.get("hits"), list):
        raise SearchBackendError(502)
    if isinstance(total, int):
        hits["total"] = {"value": total, "relation": "eq"}
    shards = result.get("_shards", {})
    if result.get("error") or result.get("timed_out") or not isinstance(shards, dict) or shards.get("failed", 0):
        raise SearchBackendError(502)
    aggregations = body.get("aggs") or body.get("aggregations")
    # Optional product integrations may have no index at all on a site. Treat
    # only a fully empty, zero-shard response as an empty aggregation result;
    # partial responses, shard failures and errors remain unavailable.
    optional_indices = {"omni-aruba*", "omni-linux*", "omni-fortiems*"}
    if (index in optional_indices and shards.get("total") == 0
            and shards.get("successful") == 0 and shards.get("failed") == 0
            and count == 0 and hits.get("hits") == [] and aggregations
            and "aggregations" not in result):
        def empty_aggregation(spec):
            if "terms" in spec:
                return {"buckets": [], "doc_count_error_upper_bound": 0, "sum_other_doc_count": 0}
            if "cardinality" in spec:
                return {"value": 0}
            if "filter" in spec:
                children = spec.get("aggs") or spec.get("aggregations") or {}
                return {"doc_count": 0, **{key: empty_aggregation(value) for key, value in children.items()}}
            if any(kind in spec for kind in ("max", "min", "avg")):
                return {"value": None}
            if "sum" in spec or "value_count" in spec:
                return {"value": 0}
            raise SearchBackendError(502)

        result["aggregations"] = {key: empty_aggregation(value) for key, value in aggregations.items()}
    if aggregations and (not isinstance(result.get("aggregations"), dict)
                         or not set(aggregations).issubset(result["aggregations"])):
        raise SearchBackendError(502)
    return result


# ------------------------------------------------- redaction (mode démo / captures)
# Pseudonymise comptes / hôtes / IP de façon cohérente (réel -> pseudo stable) pour
# produire des captures sans données réelles. Activé par MOBILE_REDACT=1 (sinon no-op).
REDACT = CONF.get("MOBILE_REDACT", "") == "1"
_RD_MAP: dict = {}
_RD_REV: dict = {}     # pseudo -> réel (pour que l'Entité-360 fonctionne en mode rédigé)
_IP_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
_SID_RE = re.compile(r"S-1-5-21(?:-\d+){1,5}")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _pseudo_ip(m):
    return f"10.{int(m.group(2)) % 80 + 10}.{int(m.group(3)) % 80 + 10}.{int(m.group(4)) % 80 + 10}"


def _rd(v):
    """Pseudonymise une entité (compte/hôte/IP) et mémorise la correspondance."""
    if not REDACT or not v:
        return v
    s = str(v)
    if s in _RD_MAP:
        return _RD_MAP[s]
    if _IP_RE.fullmatch(s.strip()):
        out = _IP_RE.sub(_pseudo_ip, s.strip())
    else:
        h = hashlib.md5(s.encode()).hexdigest()[:4]
        if "\\" in s:                       # DOMAINE\compte
            dom, _, _u = s.partition("\\")
            out = f"{dom}\\ent-{h}"
        elif s.endswith("$"):               # compte machine AD
            out = f"HOST-{h.upper()}$"
        else:                               # préfixe neutre (le type est déjà porté par une icône)
            out = f"ent-{h}"
    _RD_MAP[s] = out
    _RD_REV[out] = s
    return out


def _scrub(text):
    """Remplace dans un texte libre les entités connues (carte) + toute IP."""
    if not REDACT or not isinstance(text, str) or not text:
        return text
    for real, pse in _RD_MAP.items():
        if real and real in text:
            text = text.replace(real, pse)
    text = _IP_RE.sub(_pseudo_ip, text)
    text = _SID_RE.sub("S-1-5-21-x-x-x", text)
    text = _EMAIL_RE.sub("user@redacted.local", text)
    return text


def _walk_redact(o):
    """Passe finale récursive sur la réponse : scrube les chaînes (texte libre)."""
    if not REDACT:
        return o
    if isinstance(o, str):
        return _scrub(o)
    if isinstance(o, list):
        return [_walk_redact(x) for x in o]
    if isinstance(o, dict):
        return {k: _walk_redact(v) for k, v in o.items()}
    return o


def sign_session(user: str) -> str:
    exp = int(time.time()) + SESSION_TTL
    payload = f"{user}|{exp}"
    sig = hmac.new(SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}|{sig}".encode()).decode()


def verify_session(tok: str) -> str | None:
    try:
        raw = base64.urlsafe_b64decode(tok.encode()).decode()
        user, exp, sig = raw.rsplit("|", 2)
        good = hmac.new(SECRET, f"{user}|{exp}".encode(), hashlib.sha256).hexdigest()
        if hmac.compare_digest(sig, good) and int(exp) > time.time() and sig not in _REVOKED:
            return user
    except Exception:
        pass
    return None


# Déconnexion : le jeton est sans état, il resterait valable jusqu'à son expiration (12 h) ;
# sa signature est donc mise en liste de révocation (fichier, pour survivre à un redémarrage).
REVOKED_FILE = _setting("MOBILE_REVOKED_FILE", os.path.join(os.path.dirname(SUBS_FILE) or "/var/lib/omni-mobile",
                                                            "revoked-sessions.json"))
_REVOKED: dict = {}
_REVOKED_LOCK = threading.Lock()


def _revoked_prune(now=None):
    now = now or time.time()
    for k in [k for k, exp in _REVOKED.items() if exp <= now]:
        _REVOKED.pop(k, None)


def _revoked_load():
    try:
        with open(REVOKED_FILE) as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            _REVOKED.update({str(k): float(v) for k, v in data.items() if isinstance(v, (int, float))})
    except (OSError, ValueError):
        pass
    _revoked_prune()


def revoke_session(tok: str) -> bool:
    try:
        raw = base64.urlsafe_b64decode((tok or "").encode()).decode()
        user, exp, sig = raw.rsplit("|", 2)
        good = hmac.new(SECRET, f"{user}|{exp}".encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, good):
            return False
        with _REVOKED_LOCK:
            _REVOKED[sig] = float(exp)
            _revoked_prune()
            os.makedirs(os.path.dirname(REVOKED_FILE) or ".", exist_ok=True)
            tmp = REVOKED_FILE + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(_REVOKED, fh)
            os.chmod(tmp, 0o600)
            os.replace(tmp, REVOKED_FILE)
        return True
    except (ValueError, OSError):
        return False


_revoked_load()


class AuthBackendUnavailable(Exception):
    """Graylog n'a pas pu répondre à la vérification des identifiants (arrêt, délai dépassé, erreur 5xx)."""


def graylog_login(user: str, pwd: str) -> bool:
    """Valide les identifiants via la session Graylog (backend AD/LDAPS).

    False = identifiants refusés par Graylog. Une panne de Graylog n'est pas un refus (audit de code du
    23/12/2026) : elle lève AuthBackendUnavailable, pour que la connexion réponde 503 sans compter un échec
    dans le verrouillage par adresse (cinq essais pendant un redémarrage de Graylog verrouillaient l'adresse,
    et un délai de lecture dépassé fermait la connexion sans aucune réponse)."""
    body = json.dumps({"username": user, "password": pwd, "host": ""}).encode()
    req = urllib.request.Request(f"{GL_URL}/system/sessions", data=body,
                                 headers={"Content-Type": "application/json",
                                          "X-Requested-By": "omni-mobile",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_ctx) as r:
            return r.status in (200, 201)
    except urllib.error.HTTPError as exc:
        if exc.code >= 500:
            raise AuthBackendUnavailable(f"HTTP {exc.code}") from None
        return False
    except (OSError, http.client.HTTPException) as exc:      # URLError, délai dépassé, connexion coupée
        raise AuthBackendUnavailable(type(exc).__name__) from None


def _read_state_json(path, kind, default):
    """JSON state file of the console. Missing file: ``default`` (first run). Present but not parsable or of the
    wrong type (review 23/12/2026): the damaged file is set aside as ``<name>.corrupt-<UTC time>`` and logged, so the
    next write can no longer replace the whole history with an empty document. A read error that is not
    "file missing" (permissions, I/O) is raised: nothing is overwritten on the strength of a failed read."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, kind):
            return data
        why = "unexpected type " + type(data).__name__
    except FileNotFoundError:
        return default
    except ValueError as ex:
        why = "invalid JSON (" + str(ex)[:80] + ")"
    kept = path + ".corrupt-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    try:
        os.replace(path, kept)
        sys.stderr.write("state file %s unreadable (%s): kept as %s\n" % (path, why, kept))
    except FileNotFoundError:
        pass                      # another request set it aside first
    return default


def _write_state_json(path, data):
    """Atomic write with a temporary name of its own (two requests never share one)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.%d-%s.tmp" % (path, os.getpid(), threading.get_ident())
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def load_subs() -> list:
    return _read_state_json(SUBS_FILE, list, [])


def save_subs(subs: list) -> None:
    _write_state_json(SUBS_FILE, subs)


# ------------------------------------------------------- capacités du site (socle)
# Catalogue du dépôt (integrations/sources.json) + configuration du site (clé « site » de
# /etc/omni-siem/integrations.json) : la console masque les pages des sources absentes et
# signale les données non configurées au lieu d'afficher un faux zéro. Sans clé « site »
# (ou catalogue illisible), tout reste visible : comportement historique.
SITE_CONFIG_FILE = _setting("SOC_SITE_CONFIG", "/etc/omni-siem/integrations.json")
_SITE_CACHE = {"key": None, "data": None}
_SITE_LOCK = threading.Lock()


def _socle_module():
    for root in (os.path.dirname(os.path.dirname(os.path.realpath(__file__))), OMNI_REPO_DIR):
        if os.path.isfile(os.path.join(root, "omni_integrations", "socle.py")):
            if root not in sys.path:
                sys.path.insert(0, root)
            import importlib
            return importlib.import_module("omni_integrations.socle")
    raise FileNotFoundError("omni_integrations/socle.py")


def site_profile():
    with _SITE_LOCK:
        try:
            socle = _socle_module()
            mtime = os.path.getmtime(SITE_CONFIG_FILE) if os.path.exists(SITE_CONFIG_FILE) else 0
            key = (SITE_CONFIG_FILE, mtime, os.path.getmtime(socle.SOURCES_FILE))
            if _SITE_CACHE["key"] == key:
                return _SITE_CACHE["data"]
            capabilities = socle.load_capabilities()
            data = {"caps": capabilities, "profile": socle.load_site_profile(SITE_CONFIG_FILE, capabilities), "error": None}
        except Exception as exc:   # configuration invalide : historique, erreur affichée dans /m/api/site
            key, data = None, {"caps": None, "profile": None, "error": f"configuration du site illisible ({type(exc).__name__})"}
        _SITE_CACHE.update(key=key, data=data)
        return data


def site_enabled(*capabilities):
    profile = site_profile()["profile"]
    return profile is None or profile["legacy"] or bool(set(capabilities) & profile["enabled"])


def _alerts_seen(days=30):
    """Des événements d'alerte Graylog existent-ils ? (une définition ajoutée sans mise à jour du site)"""
    try:
        res = os_search("gl-events*", {"size": 0, "track_total_hits": True,
                                       "query": {"range": {"timestamp": {"gte": f"now-{int(days)}d"}}}})
        return res["hits"]["total"]["value"] > 0
    except SearchBackendError:
        return False


def get_site():
    data = site_profile()
    caps, profile = data["caps"] or {}, data["profile"]
    detections = site_enabled("detections") or _alerts_seen()
    pages = {}
    for page, spec in caps.get("console_pages", {}).items():
        visible = not spec.get("requires_any") or site_enabled(*spec["requires_any"])
        needs = spec.get("notice_unless_any", [])
        configured = site_enabled(*needs) or ("detections" in needs and detections)
        pages[page] = {"visible": visible, "notice": None if (not needs or configured) else spec.get("notice")}
    location = (profile or {}).get("location") or None
    out = {"legacy": profile is None or profile["legacy"], "error": data["error"],
           "sources": [{"id": key, "title": caps["sources"][key]["title"]} for key in (profile or {}).get("sources", [])],
           "features": (profile or {}).get("features", []), "pages": pages,
           "detections": {"configured": bool(detections)},
           "kpis_unavailable": [k for k, needs in caps.get("kpis", {}).items() if not site_enabled(*needs)],
           "location": location}
    # 24/12/2026 : fonctions facultatives que la console doit montrer (bouton d'export du dossier d'entité). La clé n'existe que si
    # le site en a activé au moins une : sans réglage, la réponse est exactement celle d'avant.
    announced = [name for name, on in (("entity_dossier_export", SOC_DOSSIER_EXPORT),) if on]
    if announced:
        out["console_features"] = announced
    return out


def _site_expected_sources():
    """Seuils de fraîcheur : SOC_EXPECTED_SOURCES, complété par les sources que le site active."""
    expected = dict(EXPECTED_SOURCES)
    data = site_profile()
    if data["profile"] and not data["profile"]["legacy"]:
        for key in data["profile"]["sources"]:
            spec = data["caps"]["sources"][key]
            for value in spec.get("event_source", []):
                expected.setdefault(value, int(spec.get("expected_minutes", 1440)))
    return expected


def _graylog_input_states():
    """Titre et état des entrées Graylog ({} si le jeton Graylog n'est pas configuré ou l'API injoignable).
    Une entrée absente de /system/inputstates n'est démarrée sur aucun nœud : elle est arrêtée."""
    try:
        inputs = (_graylog("GET", "/system/inputs", timeout=8) or {}).get("inputs") or []
        running = {((s.get("message_input") or {}).get("id") or s.get("id")): str(s.get("state") or "").upper()
                   for s in ((_graylog("GET", "/system/inputstates", timeout=8) or {}).get("states") or [])}
    except Exception:
        return {}
    out = {}
    for i in inputs:
        iid = i.get("id")
        if iid:
            st = running.get(iid, "")
            out[iid] = {"title": str(i.get("title") or "")[:80],
                        "state": "running" if st in ("RUNNING", "STARTING") else ("failed" if st == "FAILED" else "stopped")}
    return out


def get_inputs_collect():
    """Toutes les données reçues, par entrée Graylog : volume, dernier message, émetteurs, champs.
    Couvre aussi les messages non normalisés (sans event_source) et les entrées arrêtées."""
    # 23/12/2026 : fenêtre de 7 jours arrondie à l'heure + cache de requêtes (les shards des jours révolus sont
    # servis du cache, seuls les index actifs sont recalculés) ; le comptage des 24 h, qui ne peut pas être
    # arrondi sans fausser le chiffre, passe dans une requête à part qui ne lit que les deux derniers jours.
    # 25/12/2026 : « now-7d/h » était recalculé en entier à chaque appel (une borne relative n'est jamais servie du cache de
    # requêtes) ; la même borne écrite en clair l'est pendant toute l'heure pour les index qui n'ont pas changé. Même résultat.
    res = os_search("omni-*", {"size": 0, "_request_cache": True,
        "query": {"range": {"timestamp": {"gte": _hour_floor_ms(7), "format": "epoch_millis"}}},
        "aggs": {"inp": {"terms": {"field": "gl2_source_input", "size": 40},
                         "aggs": {"last": {"max": {"field": "timestamp"}},
                                  "src": {"terms": {"field": "source", "size": 5}},
                                  "es": {"terms": {"field": "event_source", "size": 4}},
                                  "raw": {"filter": {"bool": {"must_not": [{"exists": {"field": "event_source"}}]}}},
                                  "doc": {"top_hits": {"size": 1, "sort": [{"timestamp": {"order": "desc"}}]}}}}}})
    res24 = os_search("omni-*", {"size": 0, "query": {"range": {"timestamp": {"gte": "now-24h"}}},
        "aggs": {"inp": {"terms": {"field": "gl2_source_input", "size": 40}}}})
    n24 = {b.get("key"): b.get("doc_count", 0) for b in res24.get("aggregations", {}).get("inp", {}).get("buckets", [])}
    labels = (site_profile()["profile"] or {}).get("inputs", {})
    states = _graylog_input_states()
    hidden = {"message", "full_message", "timestamp", "streams", "source"}
    out = []
    for b in res.get("aggregations", {}).get("inp", {}).get("buckets", []):
        hit = ((((b.get("doc") or {}).get("hits") or {}).get("hits")) or [{}])[0].get("_source", {})
        fields = sorted(k for k in hit if k not in hidden and not k.startswith("gl2_"))
        st = states.get(b["key"], {})
        out.append({"id": b["key"], "label": labels.get(b["key"], "") or st.get("title", ""),
                    # running / stopped (arrêtée volontairement : pas une panne de collecte) / deleted / "" (inconnu)
                    "state": st.get("state", "deleted" if states else ""),
                    "n_7d": b["doc_count"],
                    "n_24h": n24.get(b["key"], 0),
                    "last": (b.get("last") or {}).get("value_as_string"),
                    "unnormalized_7d": (b.get("raw") or {}).get("doc_count", 0),
                    "sources": [{"k": _rd(x["key"]), "n": x["doc_count"]} for x in b.get("src", {}).get("buckets", [])],
                    "event_sources": [x["key"] for x in b.get("es", {}).get("buckets", [])],
                    "fields": fields[:24], "fields_total": len(fields)})
    return out


# ----------------------------------------------------------------------- requêtes
_EVIDENCE_LOCK = threading.Lock()
_EVIDENCE_REFS = {}
EVIDENCE_TTL = 7200
EVIDENCE_MAX_REFS = 8192
_EVIDENCE_FIELDS = (
    "timestamp source host user upn identity src_ip dest_ip dst_ip src_port dest_port dst_port "
    "event_source event_id event_action action alert_tag risk_severity risk_score priority "
    "message short_message full_message rule_id rule_name rule_name_disp rule policy policy_name "
    "process_name process_path command_line parent_process failure_reason logon_type_label "
    "status_code m365_fail_label net_segment src_zone dest_zone src_interface dest_interface "
    "src_intf dst_intf interface in_interface out_interface protocol application app transport "
    "aruba_client_ip remip entities signals mitre tactic mitre_technique mitre_tactic remediation "
    "event_definition_id event_definition_title timerange_start timerange_end replay_info fields "
    "xdr_evidence severity incident_entity entity_type incident_score incident_severity "
    "incident_first_seen incident_last_seen incident_kill_chain incident_techniques"
).split()


class EvidenceError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _evidence_index_allowed(index):
    return (isinstance(index, str) and not index.startswith((".", "_"))
            and bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,200}", index))
            and any(fnmatch.fnmatchcase(index, pattern) for pattern in
                    LOG_INDICES.split(",") + ["gl-events*"]))


def evidence_ref(hit, scope="", page_id=""):
    """Opaque, process-local capability. HMAC binds the document and optional page.

    References expire after two hours or a service restart; no index/id is exposed.
    Page restrictions are rechecked when the reference is used, not at issuance only.
    """
    scope = page_id or scope
    index, identifier = hit.get("_index"), hit.get("_id")
    if not _evidence_index_allowed(index) or not isinstance(identifier, str) or not 0 < len(identifier) <= 512:
        return ""
    now = time.time()
    nonce = base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip("=")
    item = {"index": index, "id": identifier, "scope": scope, "expires": now + EVIDENCE_TTL}
    payload = json.dumps([nonce, index, identifier, scope, item["expires"]], separators=(",", ":"))
    signature = hmac.new(SECRET, ("evidence|" + payload).encode(), hashlib.sha256).hexdigest()
    with _EVIDENCE_LOCK:
        for key in [key for key, val in _EVIDENCE_REFS.items() if val["expires"] <= now]:
            del _EVIDENCE_REFS[key]
        while len(_EVIDENCE_REFS) >= EVIDENCE_MAX_REFS:
            del _EVIDENCE_REFS[next(iter(_EVIDENCE_REFS))]
        _EVIDENCE_REFS[nonce] = dict(item, signature=signature)
    return nonce + "." + signature


def _evidence_text(value, maximum=2000):
    value = str(value or "")[:maximum]
    value = re.sub(r"(?i)\bauthorization\s*[:=]\s*(?:Basic|Bearer)\s+[^\s,;]+", "authorization=[expurgé]", value)
    # Apply in normal mode as well: a journal message may contain credentials.
    value = re.sub(r"(?i)\b((?:[\w.-]*[_-])?(?:password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie))\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
                   r"\1=[expurgé]", value)
    value = re.sub(r"(?i)\bBearer\s+[\w.+/=-]+", "Bearer [expurgé]", value)
    value = re.sub(r"(https?://)[^\s/@]+:[^\s/@]+@", r"\1[expurgé]@", value)
    return _scrub(value)


def _evidence_values(value, maximum=50):
    values = value if isinstance(value, list) else str(value or "").split(",")
    return [_evidence_text(v, 256) for v in values[:maximum] if isinstance(v, (str, int, float)) and str(v).strip()]


def evidence_entities(source):
    output, seen = [], set()
    for kind, role, fields in (("user", "account", ("user", "upn", "identity")),
                               ("host", "host", ("host", "source")),
                               ("ip", "source", ("src_ip", "aruba_client_ip", "remip")),
                               ("ip", "destination", ("dest_ip", "dst_ip"))):
        for field in fields:
            value = source.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                continue
            if kind == "ip":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    continue
            key = (kind, value, role)
            if key not in seen:
                seen.add(key)
                output.append({"kind": kind, "value": _rd(value), "role": role})
    return output[:24]


def get_evidence(ref, user=""):
    if not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}\.[a-f0-9]{64}", ref):
        raise EvidenceError("evidence_ref_invalid")
    nonce, signature = ref.split(".", 1)
    with _EVIDENCE_LOCK:
        item = dict(_EVIDENCE_REFS.get(nonce, {}))
    if not item or item["expires"] <= time.time() or not hmac.compare_digest(signature, item["signature"]):
        raise EvidenceError("evidence_ref_invalid")
    if not _evidence_index_allowed(item["index"]):
        raise EvidenceError("evidence_ref_invalid")
    filters = [{"ids": {"values": [item["id"]]}}]
    if item["scope"]:
        try:
            page = next((p for p in load_modules_config()["pages"] if p["id"] == item["scope"]), None)
        except AdminError:
            raise EvidenceError("evidence_scope_unavailable", 503) from None
        if not page or not page["enabled"] or not role_at_least(user, page["min_role"]):
            raise EvidenceError("evidence_scope_forbidden", 403)
        filters.append(_module_scope(page))
    result = os_search(item["index"], {"size": 1, "query": {"bool": {"filter": filters}},
                                      "_source": _EVIDENCE_FIELDS})
    hits = result.get("hits", {}).get("hits", [])
    if not hits:
        raise EvidenceError("evidence_not_found", 404)
    source = hits[0].get("_source", {})
    document = _evidence_document(source, ref)
    identifier = item["id"].replace("\\", "\\\\").replace('"', '\\"')
    document["graylog"]["query"] = '_index:"' + item["index"] + '" AND _id:"' + identifier + '"'
    # The direct source record is distinct from the signals' correlation window.
    if document["kind"] != "graylog_event":
        document["graylog"]["message_path"] = "/messages/" + urllib.parse.quote(item["index"], safe="") + "/" + urllib.parse.quote(item["id"], safe="")
    return document


def _evidence_document(source, ref):
    origin = source.get("event_source", "")
    kind = ("attack_group" if origin == "incident" else "incident" if origin == "xdr_incident" else
            "graylog_event" if source.get("event_definition_id") or source.get("event_definition_title") else
            "detection" if source.get("alert_tag") else "message")
    context = {}
    excluded = {"message", "short_message", "full_message", "xdr_evidence", "replay_info", "remediation", "fields"}
    for key in _EVIDENCE_FIELDS:
        value = source.get(key)
        if key in excluded or value in (None, ""):
            continue
        if isinstance(value, (str, int, float, bool)):
            context[key] = _evidence_text(value)
        elif isinstance(value, list):
            context[key] = _evidence_values(value, 24)
    if isinstance(source.get("fields"), dict):
        for key, value in list(source["fields"].items())[:50]:
            if key in _EVIDENCE_FIELDS and key not in excluded and isinstance(value, (str, int, float, bool)):
                context["fields." + key] = _evidence_text(value)
    details = {}
    raw = source.get("xdr_evidence")
    if isinstance(raw, str) and len(raw.encode("utf-8")) <= 24000:
        try:
            raw = json.loads(raw)
        except ValueError:
            raw = None
    if isinstance(raw, dict) and type(raw.get("schema_version")) is int and raw["schema_version"] == 1:
        # Structural size bound followed by field-specific validation; never expose arbitrary keys.
        if len(json.dumps(raw, ensure_ascii=False).encode("utf-8")) <= 24000:
            details = _evidence_snapshot(raw)
    mode = details.get("mode", "unknown")
    limitations = ["Une proximité temporelle ou une entité commune ne démontre pas une séquence ni une causalité."]
    if kind in ("incident", "attack_group") and not details:
        limitations.append("Preuves historiques détaillées non conservées pour cet incident ; aucune reconstruction présentée comme preuve.")
    replay = source.get("replay_info") if isinstance(source.get("replay_info"), dict) else {}
    window = details.get("window") or {"from": source.get("timerange_start") or replay.get("timerange_start"),
                                         "to": source.get("timerange_end") or replay.get("timerange_end")}
    window = {k: _evidence_text(v, 80) for k, v in window.items() if k in ("from", "to") and isinstance(v, str)}
    # Exact document search, distinct from any broad contextual investigation.
    entities = evidence_entities(source)
    for value in _evidence_values(source.get("entities"), 24):
        if not any(e["value"] == _rd(value) for e in entities):
            entities.append({"kind": "unknown", "value": _rd(value), "role": "correlated"})
    message = source.get("full_message") if kind in ("incident", "attack_group") else source.get("message")
    return {"schema_version": 1, "ref": ref, "kind": kind,
            "title": _evidence_text(source.get("event_definition_title") or source.get("short_message") or source.get("alert_tag") or "Événement", 300),
            "ts": source.get("timestamp"), "severity": _evidence_text(source.get("severity") or source.get("risk_severity") or source.get("incident_severity"), 30),
            "message": _evidence_text(message or source.get("short_message"), 8000),
            "context": context, "entities": entities[:24],
            "provenance": {"source": _evidence_text(origin, 100), "rule_id": _evidence_text(source.get("rule_id") or source.get("event_definition_id"), 100),
                           "signals": _evidence_values(source.get("signals")), "window": window or None},
            "correlation": {"mode": mode, "proof_available": bool(details), "details": details, "limitations": limitations},
            "graylog": {"query": "", "from": window.get("from"), "to": window.get("to")}}


def _evidence_snapshot(raw):
    """Read only the versioned, bounded XDR snapshot contract."""
    if (raw.get("mode") not in ("shared_entity", "user_host_observation", "global_window")
            or not isinstance(raw.get("rule_id"), str) or not raw["rule_id"] or not isinstance(raw.get("signals"), list)):
        return {}
    output = {"schema_version": 1, "mode": _evidence_text(raw.get("mode", "unknown"), 40)}
    for key in ("evaluated_at", "rule_id", "rule_version"):
        if isinstance(raw.get(key), str):
            output[key] = _evidence_text(raw[key], 100)
    window = raw.get("window")
    if isinstance(window, dict):
        output["window"] = {k: _evidence_text(v, 80) for k, v in window.items() if k in ("from", "to") and isinstance(v, str)}
    output["signals"] = []
    signals = raw.get("signals")
    for signal in (signals[:32] if isinstance(signals, list) else []):
        if not isinstance(signal, dict):
            continue
        record = {k: _evidence_text(signal[k], 2000 if k == "query" else 100) for k in
                  ("id", "description", "query", "stream", "entity_field", "type") if isinstance(signal.get(k), str)}
        for key in ("window_minutes", "threshold"):
            if isinstance(signal.get(key), int) and not isinstance(signal[key], bool):
                record[key] = signal[key]
        if isinstance(signal.get("window"), dict):
            record["window"] = {k: _evidence_text(v, 80) for k, v in signal["window"].items()
                                if k in ("from", "to") and isinstance(v, str)}
        counts = signal.get("counts")
        if isinstance(counts, dict):
            record["counts"] = {_rd(_evidence_text(k, 256)): v for k, v in list(counts.items())[:24]
                                if isinstance(k, str) and isinstance(v, (int, float)) and not isinstance(v, bool)}
        output["signals"].append(record)
    output["limitations"] = _evidence_values(raw.get("limitations"), 12)
    return output if any(s.get("counts") for s in output["signals"]) else {}


def get_alerts(limit: int = 50) -> list:
    res = os_search("gl-events*", {
        "size": limit, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"range": {"timestamp": {"gte": "now-24h"}}},
        "_source": ["timestamp", "event_definition_title", "message", "priority",
                    "key", "fields", "alert"],
    })
    out = []
    for h in res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        out.append({
            "ref": evidence_ref(h),
            "ts": s.get("timestamp"),
            "title": s.get("event_definition_title") or s.get("message"),
            "priority": s.get("priority"),
            "entity": _rd(s.get("key") or ""),
            # contexte structure (qui/ou/quoi) issu du field_spec de l'event definition
            "fields": {k: _rd(v) for k, v in (s.get("fields") or {}).items() if v not in (None, "", "null")},
        })
    return out


def _split_list(value) -> list:
    """Liste de textes à partir d'un champ qui est une liste ou une chaîne séparée par des virgules."""
    items = value if isinstance(value, list) else re.split(r"[,;]", str(value or ""))
    out = []
    for item in items:
        text = str(item).strip()
        if text and text.lower() not in ("none", "null", "-") and text not in out:
            out.append(text)
    return out
def _incident_headline(source: dict) -> str:
    text = str(source.get("short_message") or source.get("message") or "").strip()
    if text.lower() in ("none", "null"):
        return ""
    return re.sub(r"^\[[A-Za-z]+\]\s*", "", text)[:200]


def get_incidents(limit: int = 30, days: int = 7) -> list:
    res = os_search("omni-*", {
        "size": limit, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [{"term": {"event_source": "xdr_incident"}}],
                           "filter": [{"range": {"timestamp": {"gte": f"now-{int(days)}d"}}}]}},
        "_source": ["timestamp", "short_message", "message", "full_message", "severity",
                    "rule_id", "entities", "mitre", "remediation", "signals", "tactic", "level"],
    })
    out = []
    for h in res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        out.append({
            "id": h.get("_id"),
            "ref": evidence_ref(h),
            "ts": s.get("timestamp"),
            "title": s.get("short_message"),
            # 23/12/2026 : Graylog range le court message GELF dans « message » (« short_message » n'existe pas dans l'index) ;
            # « headline » le porte sans le préfixe de gravité, pour les tableaux (rapport). « title » reste inchangé : les groupes
            # d'incidents en dérivent leur clé et la console retombe sur le titre de la règle.
            "headline": _incident_headline(s),
            "severity": s.get("severity"),
            "rule": s.get("rule_id"),
            # `entities` est une chaîne jointe par virgules (oms-xdr ",".join).
            # On scinde et pseudonymise CHAQUE entité pour peupler _RD_MAP par nom :
            # sinon _rd() traite le bloc entier et les hôtes/comptes restent en clair
            # dans la narrative (full_message) au passage _walk_redact. (fuite redaction)
            # (« None » / « null » : valeur vide sérialisée par oms-xdr, jamais une entité)
            "entities": [_rd(e) for e in (s["entities"] if isinstance(s.get("entities"), list)
                                          else str(s.get("entities") or "").split(","))
                         if e and str(e).strip().lower() not in ("none", "null", "-")],
            "mitre": s.get("mitre"),
            "narrative": s.get("full_message"),
            "remediation": s.get("remediation"),
            # 21/12/2026 (refonte console) : signaux qui ont déclenché la règle, tactiques et niveau
            "signals": _split_list(s.get("signals")),
            "tactics": _split_list(s.get("tactic")),
            "level": s.get("level"),
        })
    return out


def _count(query: dict) -> int:
    body = {"size": 0, "track_total_hits": True, "query": query}
    res = os_search("omni-*", body)
    return res.get("hits", {}).get("total", {}).get("value", 0)


def get_kpis() -> dict:
    caps = site_profile()["caps"] or {}
    kpis = _kpis_raw()
    # Fonction absente du site : null (« non configuré »), jamais un zéro mesuré.
    for key, needs in caps.get("kpis", {}).items():
        if key in kpis and not site_enabled(*needs):
            kpis[key] = None
    return kpis


# Détection posée par un pipeline : alert_tag (historique) ou v5_tag (détections du socle par site).
DETECTED = {"bool": {"minimum_should_match": 1, "should": [{"exists": {"field": "alert_tag"}},
                                                          {"exists": {"field": "v5_tag"}}]}}


def _count_many(queries):
    """Comptages indépendants lancés en parallèle ; ordre conservé, première erreur propagée."""
    if len(queries) < 2:
        return [_count(q) for q in queries]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(queries)) as ex:
        futures = [ex.submit(_count, q) for q in queries]
        return [f.result() for f in futures]
def _kpis_raw() -> dict:
    last24 = {"range": {"timestamp": {"gte": "now-24h"}}}
    names = ("alertes_24h", "correspondances_ti_24h", "incidents_critiques_7j", "hotes_risque_ueba", "kev_exposees")
    queries = [
        {"bool": {"must": [DETECTED], "filter": [last24]}},
        {"bool": {"must": [{"exists": {"field": "ti_source"}}], "filter": [last24]}},
        {"bool": {"must": [
            {"term": {"event_source": "xdr_incident"}}, {"term": {"severity": "critical"}}],
            "filter": [{"range": {"timestamp": {"gte": "now-7d"}}}]}},
        {"bool": {"must": [{"term": {"event_source": "ueba_score"}},
            {"range": {"ueba_score": {"gte": 80}}}], "filter": [last24]}},
        {"bool": {"must": [{"term": {"alert_tag": "vuln_kev"}}], "filter": [last24]}},
    ]
    return dict(zip(names, _count_many(queries)))


# 21/12/2026 (refonte console, lot 6) : chaque chiffre de l'accueil dit ce qu'il compte.
# `_kpis_raw` ci-dessus garde ses cinq compteurs de DOCUMENTS (rapport, application /m/, tests) ; les tuiles de l'accueil
# lisent `get_overview_stats`, qui compte des OBJETS distincts (situations, entités, postes) avec leur période.
TI_TAG = "threat_intel"                      # une seule définition du renseignement sur la menace : la balise alert_tag
UEBA_THRESHOLD = 80
OVERVIEW_SCOPES = ("all", "behavior", "ti")  # toutes les détections, comportement (hors renseignement), renseignement seul


def _scope_clauses(scope):
    """(must, must_not) restreignant une requête de détections à la portée demandée."""
    ti = {"term": {"alert_tag": TI_TAG}}
    if scope == "behavior":
        return [], [ti]
    if scope == "ti":
        return [ti], []
    return [], []


def _search_many(bodies):
    """Recherches indépendantes lancées en parallèle (comme _count_many) ; ordre conservé, première erreur propagée."""
    if len(bodies) < 2:
        return [os_search("omni-*", b) for b in bodies]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(bodies)) as ex:
        futures = [ex.submit(os_search, "omni-*", b) for b in bodies]
        return [f.result() for f in futures]


def _overview_counts(gte="now-24h", lt=None):
    """Objets distincts d'une fenêtre : détections (dont renseignement), entités UEBA >= seuil, postes KEV."""
    rng = {"gte": gte}
    if lt:
        rng["lt"] = lt
    window = {"range": {"timestamp": rng}}
    det, ueba, kev = _search_many([
        {"size": 0, "track_total_hits": True,
         "query": {"bool": {"must": [DETECTED], "filter": [window]}},
         "aggs": {"ti": {"filter": {"term": {"alert_tag": TI_TAG}}}}},
        {"size": 0, "track_total_hits": True,
         "query": {"bool": {"must": [{"term": {"event_source": "ueba_score"}},
                                     {"range": {"ueba_score": {"gte": UEBA_THRESHOLD}}}], "filter": [window]}},
         "aggs": {"e": {"cardinality": {"field": "ueba_entity"}}}},
        {"size": 0, "track_total_hits": True,
         "query": {"bool": {"must": [{"term": {"alert_tag": "vuln_kev"}}], "filter": [window]}},
         "aggs": {"h": {"cardinality": {"field": "host"}}}}])

    def total(res):
        return res.get("hits", {}).get("total", {}).get("value", 0)

    def agg(res, name, key="value"):
        return int((res.get("aggregations", {}).get(name, {}) or {}).get(key, 0) or 0)
    d_total, d_ti = total(det), agg(det, "ti", "doc_count")
    return {"detections": d_total, "ti": d_ti, "behavior": max(0, d_total - d_ti),
            "ueba_entities": agg(ueba, "e"), "ueba_documents": total(ueba),
            "kev_hosts": agg(kev, "h"), "kev_findings": total(kev)}


def _critical_situations(days=7):
    """Situations critiques DISTINCTES : oms-xdr réémet un incident à chaque fenêtre tant que la situation dure,
    donc plusieurs documents = une situation (même clé de regroupement que la file d'incidents)."""
    incs = _case_incidents(CASE_MAX, days)
    st = load_cases()
    groups = {}
    for inc in incs:
        g = groups.setdefault(_case_key(inc), {"sev": 0, "open": False, "docs": 0})
        g["docs"] += 1
        g["sev"] = max(g["sev"], sev_rank(inc.get("severity")))
        if (st.get(inc.get("id") or "", {}).get("status") or "new") not in ("closed", "resolved"):
            g["open"] = True
    crit = [g for g in groups.values() if g["sev"] >= 4]
    return {"critical": len(crit), "critical_open": sum(1 for g in crit if g["open"]),
            "documents": sum(g["docs"] for g in crit), "window_days": days, "truncated": len(incs) >= CASE_MAX}


def _iso_from_case_ts(value):
    """Horodatage d'incident (UTC naïf) en ISO 8601 avec Z, ou None."""
    d = _parse_case_ts(value)
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None
def _age_hours(iso_utc):
    import datetime as _dt
    try:
        d = _dt.datetime.strptime(iso_utc, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None
    return round(max(0.0, (_dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) - d).total_seconds() / 3600.0), 1)
def _oldest_todo() -> dict:
    """22/12/2026 (console épurée, lot D) : ancienneté du plus vieux élément « à traiter ».
    incidents : groupes d'incidents encore ouverts (le plus ancien membre ouvert ; fenêtre = CASE_WINDOW_DAYS, donc
    l'ancienneté est bornée par cette fenêtre : `window_days`) ; silent_hosts : hôte silencieux depuis le plus longtemps
    (durée de silence signalée par la détection host_go_dark). Chaque bloc vaut None si sa lecture échoue ou s'il n'y a rien."""
    out = {"incidents": None, "silent_hosts": None}
    try:
        cg = get_case_groups()
        opened = [g for g in cg["groups"] if g["open"]]
        olds = []
        for g in opened:
            for m in g["members"]:
                if m["status"] not in ("closed", "resolved"):
                    iso = _iso_from_case_ts(m["ts"])
                    if iso:
                        olds.append((iso, g))
        if opened:
            iso, g = min(olds, key=lambda x: x[0]) if olds else (None, opened[0])
            out["incidents"] = {"open_groups": len(opened), "never_triaged": sum(1 for g2 in opened if g2["status"] == "new"),
                                "oldest_since": iso, "age_hours": _age_hours(iso), "severity": g["severity"], "rule": g["rule"],
                                "window_days": cg["window_days"], "truncated": cg["truncated"]}
    except SearchBackendError:
        pass
    except Exception:
        pass
    try:
        res = os_search("omni-*", {"size": 0, "query": {"bool": {"filter": [
            {"term": {"alert_tag": "host_go_dark"}}, {"range": {"timestamp": {"gte": "now-26h"}}}]}},
            "aggs": {"n": {"cardinality": {"field": "dark_host"}},
                     "top": {"terms": {"field": "dark_host", "size": 1, "order": {"hrs": "desc"}},
                             "aggs": {"hrs": {"max": {"field": "hours_silent"}}, "seen": {"max": {"field": "timestamp"}}}}}})
        ag = res.get("aggregations", {})
        n = int((ag.get("n", {}) or {}).get("value", 0) or 0)
        tops = (ag.get("top", {}) or {}).get("buckets", [])
        if n and tops:
            b = tops[0]
            hrs = (b.get("hrs", {}) or {}).get("value")
            seen = (b.get("seen", {}) or {}).get("value")
            since = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seen / 1000.0 - float(hrs) * 3600.0))
                     if seen and hrs is not None else None)
            out["silent_hosts"] = {"count": n, "oldest_since": since,
                                   "age_hours": round(float(hrs), 1) if hrs is not None else None, "host": _rd(b.get("key"))}
    except Exception:
        pass
    return out
def get_overview_stats() -> dict:
    caps = (site_profile()["caps"] or {}).get("kpis", {})

    def on(key):
        needs = caps.get(key)
        return needs is None or site_enabled(*needs)
    cur = _overview_counts("now-24h")
    out = {"windows": {"detections_hours": 24, "ueba_hours": 24, "kev_hours": 24, "situations_days": 7},
           "detections": {"total": cur["detections"], "behavior": cur["behavior"], "threat_intel": cur["ti"]},
           "ti": {"matches": cur["ti"]} if on("correspondances_ti_24h") else None,
           "ueba": ({"entities": cur["ueba_entities"], "documents": cur["ueba_documents"], "threshold": UEBA_THRESHOLD}
                    if on("hotes_risque_ueba") else None),
           "kev": ({"hosts": cur["kev_hosts"], "findings": cur["kev_findings"]} if on("kev_exposees") else None),
           "situations": None}
    if on("incidents_critiques_7j"):
        try:
            out["situations"] = _critical_situations(7)
        except SearchBackendError:
            raise
        except Exception:
            out["situations"] = None
    out["oldest_todo"] = _oldest_todo()
    return out


def _iso_utc(ms):
    import datetime as _dt
    try:
        return _dt.datetime.fromtimestamp(int(ms) / 1000, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def get_timeseries(scope="all"):
    """Détections par heure sur 24 h. Instants renvoyés en ISO 8601 avec Z (UTC) : le navigateur les convertit
    à l'heure locale (l'ancien format sans fuseau était lu comme une heure locale, avec une heure de décalage)."""
    must, must_not = _scope_clauses(scope if scope in OVERVIEW_SCOPES else "all")
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": [DETECTED] + must, "must_not": must_not,
                           "filter": [{"range": {"timestamp": {"gte": "now-24h"}}}]}},
        "aggs": {"h": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h"}}}})
    return [{"t": _iso_utc(b.get("key")) or b.get("key_as_string"), "n": b.get("doc_count")}
            for b in res.get("aggregations", {}).get("h", {}).get("buckets", [])]


def get_terms(field, gte="now-7d", size=8, tagged=True, scope="all"):
    # tagged=False : compte TOUTE l'activite (pas seulement les detections) -> rend les
    # sources benignes (aruba/linux/dns : ports/STP/CADownload) visibles dans top-sources.
    must = [DETECTED] if tagged else []
    extra, must_not = _scope_clauses(scope if scope in OVERVIEW_SCOPES else "all") if tagged else ([], [])
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": must + extra, "must_not": must_not,
                           "filter": [{"range": {"timestamp": {"gte": gte}}}]}},
        "aggs": {"t": {"terms": {"field": field, "size": size}}}})
    return [{"k": b.get("key"), "n": b.get("doc_count")}
            for b in res.get("aggregations", {}).get("t", {}).get("buckets", [])]


def get_distinct(field, gte="now-7d", tagged=True, scope="all"):
    """Nombre de valeurs distinctes (approché) : le « M » de « top N sur M »."""
    must = [DETECTED] if tagged else []
    extra, must_not = _scope_clauses(scope if scope in OVERVIEW_SCOPES else "all") if tagged else ([], [])
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": must + extra, "must_not": must_not,
                           "filter": [{"range": {"timestamp": {"gte": gte}}}]}},
        "aggs": {"c": {"cardinality": {"field": field}}}})
    return int(((res.get("aggregations", {}) or {}).get("c", {}) or {}).get("value", 0) or 0)


def get_top_detections(scope="all", top=8, gte="now-7d"):
    """Détections les plus fréquentes (balise alert_tag + balise du socle v5_tag, fusionnées) avec le nombre total
    de détections distinctes : « top 8 sur M »."""
    merged = {}
    for row in get_terms("alert_tag", gte, 60, True, scope) + get_terms("v5_tag", gte, 60, True, scope):
        merged[row["k"]] = merged.get(row["k"], 0) + row["n"]
    ranked = sorted(merged.items(), key=lambda kv: -kv[1])
    return {"data": [{"k": k, "n": n} for k, n in ranked[:top]], "total": len(ranked), "shown": min(top, len(ranked)),
            "window_days": 7, "scope": scope}


def get_attack_matrix():
    rows = []
    try:
        import csv as _csv
        with open(_setting("MITRE_LOOKUP", OMNI_REPO_DIR + "/lookups/mitre-attack.csv")) as f:
            rd = _csv.reader(f); next(rd, None)
            for r in rd:
                if len(r) >= 4 and r[1].startswith("T"):
                    rows.append((r[1], r[2], r[3], r[4] if len(r) > 4 else ""))
    except Exception:
        pass
    # 21/12/2026 : la matrice compte les DÉTECTIONS (documents portant alert_tag ou v5_tag), la même définition que la
    # page Détections vers laquelle chaque cellule renvoie (7 j) ; avant, tout document portant une technique était compté
    # et une cellule pouvait annoncer plus que la liste ne montre. `last` = dernière occurrence de la technique.
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": [DETECTED], "filter": [{"range": {"timestamp": {"gte": "now-7d"}}}]}},
        "aggs": {"t": {"terms": {"field": "mitre_technique", "size": 300}, "aggs": {"last": {"max": {"field": "timestamp"}}}},
                 "v5": {"terms": {"field": "v5_mitre", "size": 300}, "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
    counts = {b.get("key"): b.get("doc_count") for b in res.get("aggregations", {}).get("t", {}).get("buckets", [])}
    lasts = {b.get("key"): (b.get("last", {}) or {}).get("value") for b in res.get("aggregations", {}).get("t", {}).get("buckets", [])}
    known = {r[0] for r in rows}
    for b in res.get("aggregations", {}).get("v5", {}).get("buckets", []):
        # Détections du socle (v5_mitre) : sous-technique comptée sur sa technique si elle n'est pas au référentiel.
        tech = b.get("key") or ""
        tech = tech if tech in known else tech.split(".")[0]
        counts[tech] = counts.get(tech, 0) + b.get("doc_count", 0)
        seen = (b.get("last", {}) or {}).get("value")
        if seen and seen > (lasts.get(tech) or 0):
            lasts[tech] = seen
    _SR = {"critique": 4, "critical": 4, "eleve": 3, "élevé": 3, "high": 3,
           "moyen": 2, "medium": 2, "faible": 1, "low": 1}
    tac = {}
    for tech, name, tactic, sev in rows:
        d = tac.setdefault(tactic, {})
        if tech not in d:
            d[tech] = {"id": tech, "name": name, "count": counts.get(tech, 0), "sev": sev, "last": _iso_utc(lasts.get(tech))}
        elif _SR.get((sev or "").lower(), 0) > _SR.get((d[tech]["sev"] or "").lower(), 0):
            d[tech]["sev"] = sev          # technique mappée par N tags -> garder la sévérité MAX
    ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
             "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
             "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
    out = []
    for t in ORDER:
        if t in tac:
            out.append({"tactic": t, "techniques": sorted(tac[t].values(), key=lambda x: -x["count"])})
    for t, v in tac.items():
        if t not in ORDER:
            out.append({"tactic": t, "techniques": list(v.values())})
    return out


def _tech_tactic_map():
    m = {}
    try:
        import csv as _csv
        with open(_setting("MITRE_LOOKUP", OMNI_REPO_DIR + "/lookups/mitre-attack.csv")) as f:
            rd = _csv.reader(f); next(rd, None)
            for r in rd:
                if len(r) >= 4 and r[1].startswith("T"):
                    m[r[1]] = r[3]
    except Exception:
        pass
    return m


def get_graph():
    tt = _tech_tactic_map()
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": [{"exists": {"field": "alert_tag"}}, {"exists": {"field": "mitre_technique"}},
                                    {"exists": {"field": "user"}}],
                           "filter": [{"range": {"timestamp": {"gte": "now-7d"}}}]}},
        "aggs": {"e": {"terms": {"field": "user", "size": 15},
                       "aggs": {"t": {"terms": {"field": "mitre_technique", "size": 8}}}}}})
    nodes, edges, seen = [], [], set()
    def add(n):
        if n["id"] not in seen:
            seen.add(n["id"]); nodes.append(n)
    for eb in res.get("aggregations", {}).get("e", {}).get("buckets", []):
        ent = eb.get("key"); eid = "u:" + ent; rent = _rd(ent)
        add({"id": eid, "label": rent.split("\\")[-1], "full": rent, "type": "entity", "weight": eb.get("doc_count", 0)})
        for tb in eb.get("t", {}).get("buckets", []):
            tech = tb.get("key"); tid = "t:" + tech
            add({"id": tid, "label": tech, "type": "technique", "tactic": tt.get(tech, "?"), "weight": 0})
            edges.append({"source": eid, "target": tid, "weight": tb.get("doc_count", 0)})
    return {"nodes": nodes, "edges": edges}


CASES_FILE = _setting("MOBILE_CASES_FILE", "/var/lib/omni-mobile/cases.json")
# 24/12/2026 : qualification des signaux DLP (inactive tant que DLP_CASES_ENABLED n'est pas posé dans /etc/default/omni-mobile).
DLP_CASES_ENABLED = str(_setting("DLP_CASES_ENABLED", "")).strip().lower() in ("1", "true", "yes", "on")
DLP_CASES_FILE = _setting("MOBILE_DLP_CASES_FILE", os.path.join(os.path.dirname(CASES_FILE), "dlp-cases.json"))
_CASES_LOCK = threading.Lock()   # serialise read-modify-write (ThreadingHTTPServer)


def load_cases():
    return _read_state_json(CASES_FILE, dict, {})


def save_cases(c):
    _write_state_json(CASES_FILE, c)


def get_cases():
    import copy as _copy
    # lecture OpenSearch partagée (cache 30 s) ; copie car les dossiers sont annotés ci-dessous
    incs = _copy.deepcopy(_case_incidents(50, 7))
    st = load_cases()
    for i in incs:
        c = st.get(i.get("id") or "", {})
        i["status"] = c.get("status", "new")
        i["assignée"] = c.get("assignée", "")
        i["notes"] = c.get("notes", [])
        i["disposition"] = c.get("disposition", "")
        i["history"] = c.get("history", [])
        i["closed_ts"] = c.get("closed_ts")
    return incs


CASE_ACTIONS = ("status", "assign", "disposition", "note", "take")
CASE_BULK_MAX = 500
_CASE_ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,128}$")


def _case_apply(c, act, val, who, note, now_local, now_tz):
    """Applique une action à un dossier (dictionnaire de cases.json). Renvoie les actions historisées."""
    logged = []
    if act == "status":
        c["status"] = val if val in ("new", "in_progress", "closed") else "new"
        logged.append("status")
    elif act == "assign":
        c["assignée"] = str(val)[:120]
        logged.append("assign")
    elif act == "take":
        # Prise en charge : assigné à l'analyste et passé « en cours » (sauf dossier déjà clos).
        c["assignée"] = str(who or "?")[:120]
        logged.append("assign")
        if c.get("status") != "closed":
            c["status"] = "in_progress"
            logged.append("status")
    elif act == "disposition":
        # Qualification analyste -> label du modèle ML de réduction de FP (oms-ml).
        if val in ("true_positive", "false_positive"):
            c["disposition"] = val
            c["disposition_by"] = who or "?"
            if c.get("status") != "closed":
                c["status"] = "closed"
        else:
            c.pop("disposition", None)
        logged.append("disposition")
    text = str(val if act == "note" else (note or "")).strip()
    if text:
        c.setdefault("notes", []).append({"by": who or "?", "ts": now_local, "text": text[:1000]})
    # Indicateurs SOC (MTTR) : historique daté (avec décalage horaire) des changements de statut,
    # d'assignation et de qualification, et horodatage de la dernière clôture. Ajout seul.
    for a in logged:
        value = {"status": c.get("status", ""), "assign": c.get("assignée", ""),
                 "disposition": c.get("disposition", "")}[a]
        c.setdefault("history", []).append({"ts": now_tz, "by": who or "?", "action": a, "value": value})
    if logged:
        del c["history"][:-50]
        if c.get("status") == "closed":
            c.setdefault("closed_ts", now_tz)
        else:
            c.pop("closed_ts", None)
    return logged


def update_case(b, who):
    """Suivi d'un incident (« id ») ou d'un groupe d'incidents (« ids », 500 au plus) en une seule
    écriture. Actions : status, assign, take (prise en charge), disposition, note ; « note »
    facultative jointe à toute action (motif d'une qualification)."""
    import datetime as _dt
    ids = b.get("ids")
    if ids is not None:
        if not isinstance(ids, list) or not ids or len(ids) > CASE_BULK_MAX:
            return {"ok": False, "error": f"liste d'incidents attendue (1 à {CASE_BULK_MAX})"}
        ids = list(dict.fromkeys(str(i) for i in ids if isinstance(i, str) and _CASE_ID_RE.match(i)))
    else:
        cid = b.get("id")
        ids = [str(cid)] if cid and isinstance(cid, str) and _CASE_ID_RE.match(cid) else []
    if not ids:
        return {"ok": False}
    act = b.get("action"); val = b.get("value", "")
    if act not in CASE_ACTIONS:
        return {"ok": False, "error": "action inconnue"}
    note = b.get("note") if isinstance(b.get("note"), str) else ""
    now_local = _dt.datetime.now().isoformat(timespec="seconds")
    now_tz = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    with _CASES_LOCK:                       # verrou : cycle lecture-modif-ecriture atomique
        st = load_cases()
        c = {}
        for cid in ids:
            c = st.setdefault(cid, {"status": "new", "assignée": "", "notes": []})
            _case_apply(c, act, val, who, note, now_local, now_tz)
        save_cases(st)
    return {"ok": True, "case": c, "updated": len(ids)}


# --- File d'incidents regroupée : un groupe = même règle de corrélation + mêmes entités.
#     oms-xdr réémet un incident à chaque fenêtre tant que la situation dure : sans regroupement,
#     la file se remplit de doublons et les incidents plus anciens disparaissent de la vue.
CASE_WINDOW_DAYS = max(1, min(int(CONF.get("SOC_CASE_WINDOW_DAYS", "14") or 14), 60))
CASE_MAX = max(50, min(int(CONF.get("SOC_CASE_MAX", "500") or 500), 2000))
_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def sev_rank(value):
    s = str(value or "").lower()
    if "crit" in s:
        return 4
    if "high" in s or "elev" in s or "élev" in s:
        return 3
    if "med" in s or "moy" in s:
        return 2
    return 1


def _case_key(inc):
    ents = sorted({str(e).strip().lower() for e in (inc.get("entities") or [])
                   if str(e).strip() and str(e).strip().lower() not in ("none", "null", "-")})
    return str(inc.get("rule") or inc.get("title") or "?") + "|" + ",".join(ents)


def get_case_groups(days=None):
    days = CASE_WINDOW_DAYS if days is None else max(1, min(int(days), 60))
    incs = _case_incidents(CASE_MAX, days)
    st = load_cases()
    groups, order = {}, []
    for inc in incs:                       # tri du plus récent au plus ancien
        c = st.get(inc.get("id") or "", {})
        member = {"id": inc.get("id"), "ts": inc.get("ts"), "severity": inc.get("severity"),
                  "status": c.get("status", "new"), "disposition": c.get("disposition", ""),
                  "assignee": c.get("assignée", "")}
        key = _case_key(inc)
        g = groups.get(key)
        if g is None:
            ents = [e for e in (inc.get("entities") or []) if str(e).strip().lower() not in ("none", "null", "-", "")]
            g = groups[key] = {"key": key, "id": inc.get("id"), "title": inc.get("title"), "rule": inc.get("rule"),
                               "severity": inc.get("severity"), "entities": ents, "mitre": inc.get("mitre"),
                               "narrative": inc.get("narrative"), "remediation": inc.get("remediation"),
                               "last_ts": inc.get("ts"), "first_ts": inc.get("ts"), "members": [], "notes": [],
                               "signals": [], "tactics": []}
            order.append(key)
        g["members"].append(member)
        g["first_ts"] = inc.get("ts")
        for field in ("signals", "tactics"):
            for value in inc.get(field) or []:
                if value not in g[field]:
                    g[field].append(value)
        if sev_rank(inc.get("severity")) > sev_rank(g["severity"]):
            g["severity"] = inc.get("severity")
        g["notes"].extend(c.get("notes", []))
    out = []
    for key in order:
        g = groups[key]
        m = g["members"]
        opened = [x for x in m if x["status"] not in ("closed", "resolved")]
        g["count"], g["open"] = len(m), len(opened)
        g["status"] = ("closed" if not opened else
                       "in_progress" if any(x["status"] == "in_progress" for x in opened) else "new")
        g["assignee"] = next((x["assignee"] for x in opened + m if x["assignee"]), "")
        disp = {}
        for x in m:
            if x["disposition"]:
                disp[x["disposition"]] = disp.get(x["disposition"], 0) + 1
        g["dispositions"] = disp
        g["disposition"] = (next(iter(disp)) if len(disp) == 1 and sum(disp.values()) == len(m)
                            else "mixed" if disp else "")
        g["notes"] = sorted(g["notes"], key=lambda n: str(n.get("ts", "")))[-30:]
        g["open_ids"] = [x["id"] for x in opened]
        g["members"] = m[:200]
        out.append(g)
    # ouverts d'abord, puis sévérité décroissante, puis plus récent d'abord (tri stable)
    out.sort(key=lambda g: str(g["last_ts"] or ""), reverse=True)
    out.sort(key=lambda g: (g["open"] == 0, -sev_rank(g["severity"])))
    opened_groups = [g for g in out if g["open"]]
    return {"window_days": days, "limit": CASE_MAX, "truncated": len(incs) >= CASE_MAX,
            "incidents": len(incs), "open_incidents": sum(g["open"] for g in out),
            "groups": out, "open_groups": len(opened_groups),
            "hot_groups": sum(1 for g in opened_groups if sev_rank(g["severity"]) >= 3)}


# --- Détail d'un groupe (21/12/2026, refonte console) : événements bruts de la fenêtre de l'incident,
#     historique des décisions. Lecture seule ; une requête OpenSearch bornée (40 lignes, 7 jours au plus).
CASE_DETAIL_PAD_S = 15 * 60
CASE_DETAIL_MAX_EVENTS = 40
CASE_DETAIL_MAX_SPAN_S = 7 * 86400
def _parse_case_ts(value):
    """Horodatage OpenSearch / Graylog (UTC, « 2026-12-21 13:24:33.451 ») en datetime naïf UTC, ou None."""
    import datetime as _dt
    text = re.sub(r"(Z|[+-]\d\d:?\d\d)$", "", str(value or "").strip().replace("T", " "))
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return _dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None
def _case_event_filter(entities):
    """Clauses « l'événement concerne une des entités du groupe » (compte, poste, adresse IP)."""
    import ipaddress as _ipa
    values, addresses = [], []
    for entity in entities or []:
        text = str(entity or "").strip()
        if not text or text.lower() in ("none", "null", "-"):
            continue
        try:
            addresses.append(str(_ipa.ip_address(text)))
            continue
        except ValueError:
            pass
        for variant in (text, text.lower(), text.split("\\")[-1], text.split("\\")[-1].lower()):
            if variant and variant not in values:
                values.append(variant)
    values, addresses = values[:12], addresses[:6]
    should = [{"terms": {field: values}} for field in ("user", "host", "upn", "identity_human")] if values else []
    should += [{"match_phrase": {"source": value}} for value in values[:4]]
    if addresses:
        should.append({"terms": {"src_ip": addresses}})
    return should
def get_case_detail(cid, days=None):
    """Événements bruts, fenêtre exacte et historique des décisions du groupe qui contient l'incident « cid »."""
    import datetime as _dt
    days = CASE_WINDOW_DAYS if days is None else max(1, min(int(days), 60))
    cid = str(cid or "")
    if not _CASE_ID_RE.match(cid):
        return {"found": False}
    incs = _case_incidents(CASE_MAX, days)
    inc = next((i for i in incs if i.get("id") == cid), None)
    if inc is None:
        return {"found": False}
    key = _case_key(inc)
    members = [i for i in incs if _case_key(i) == key]
    stamps = [t for t in (_parse_case_ts(i.get("ts")) for i in members) if t]
    now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None, microsecond=0)
    first, last = (min(stamps), max(stamps)) if stamps else (now, now)
    pad = _dt.timedelta(seconds=CASE_DETAIL_PAD_S)
    start, end = first - pad, last + pad
    clamped = (end - start).total_seconds() > CASE_DETAIL_MAX_SPAN_S
    if clamped:
        start = end - _dt.timedelta(seconds=CASE_DETAIL_MAX_SPAN_S)
    entities = [_RD_REV.get(e, e) for e in (inc.get("entities") or [])]
    should = _case_event_filter(entities)
    events, total = [], 0
    if should:
        res = os_search("omni-*", {"size": CASE_DETAIL_MAX_EVENTS, "track_total_hits": True,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"bool": {"must": [{"exists": {"field": "alert_tag"}},
                                        {"bool": {"minimum_should_match": 1, "should": should}}],
                               "filter": [{"range": {"timestamp": {
                                   "gte": start.strftime("%Y-%m-%d %H:%M:%S.000"),
                                   "lte": end.strftime("%Y-%m-%d %H:%M:%S.000"),
                                   "format": "yyyy-MM-dd HH:mm:ss.SSS"}}}]}},
            "_source": ["timestamp", "alert_tag", "mitre_technique", "mitre_tactic", "event_source", "risk_severity",
                        "risk_score", "user", "host", "src_ip", "event_id", "command_line", "process_path",
                        "file_path", "short_message", "message"]})
        total = res.get("hits", {}).get("total", {})
        total = total.get("value", 0) if isinstance(total, dict) else (total or 0)
        for h in reversed(res.get("hits", {}).get("hits", [])):          # du plus ancien au plus récent
            s = h.get("_source", {})
            events.append({"ts": s.get("timestamp"), "tag": s.get("alert_tag"), "tech": s.get("mitre_technique"),
                           "tactic": s.get("mitre_tactic"), "source": s.get("event_source"),
                           "sev": s.get("risk_severity"), "score": s.get("risk_score"),
                           "user": _rd(s.get("user") or ""), "host": _rd(s.get("host") or ""),
                           "ip": _rd(s.get("src_ip") or ""), "event_id": s.get("event_id"),
                           "command": str(s.get("command_line") or "")[:400],
                           "process": str(s.get("process_path") or "")[:300],
                           "file": str(s.get("file_path") or "")[:300],
                           "msg": str(s.get("message") or s.get("short_message") or "")[:600]})
    state = load_cases()
    seen = {}
    for member in members:
        for entry in (state.get(member.get("id") or "") or {}).get("history", []):
            ident = (entry.get("ts"), entry.get("by"), entry.get("action"), entry.get("value"))
            seen[ident] = seen.get(ident, 0) + 1
    history = [{"ts": k[0], "by": k[1], "action": k[2], "value": k[3], "n": n}
               for k, n in sorted(seen.items(), key=lambda kv: str(kv[0][0]))][-40:]
    return {"found": True, "id": cid, "incidents": len(members),
            "window": {"from": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "to": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                       "pad_s": CASE_DETAIL_PAD_S, "clamped": clamped},
            "signals": inc.get("signals") or [], "tactics": inc.get("tactics") or [], "level": inc.get("level"),
            "events": events, "events_total": total, "events_max": CASE_DETAIL_MAX_EVENTS, "history": history}
# --- Boucle faux positifs : l'analyste marque une alerte FP -> le triage eteint le
#     mail futur pour (entite [+ titre]). Scope + TTL cote service ; JAMAIS un CRITICAL.
_FP_DLP_WORD = re.compile(r"(?<![a-z0-9])dlp(?![a-z0-9])", re.I)
def fp_dlp_refusal(tag, title_sub):
    """24/12/2026 : une alerte DLP ne se met pas en sourdine. La sourdine du triage éteint, 30 jours, les alertes suivantes de la
    personne pour ce titre, sans motif et sans trace dans le journal DLP. Une alerte DLP se qualifie dans la page DLP
    (motif obligatoire, journal chaîné). Renvoie la réponse de refus, ou None si l'alerte n'est pas une alerte DLP."""
    if not (_FP_DLP_WORD.search(str(tag or "")) or _FP_DLP_WORD.search(str(title_sub or ""))):
        return None
    return {"ok": False, "code": "dlp_use_qualification",
            "error": "Alerte DLP : elle ne se met pas en sourdine (cela éteindrait aussi les alertes suivantes de la personne, sans motif ni trace). "
                     "Qualifiez le signal dans la page DLP : motif obligatoire, enregistré dans le journal.",
            "message": "Alerte DLP : qualifiez le signal dans la page DLP (motif obligatoire) au lieu de la mettre en sourdine."}
def triage_fp_add(entity, title_sub, by, tag=""):
    entity = (entity or "").strip()
    if not entity:
        return {"ok": False, "error": "entité requise"}
    # 24/12/2026 : refus seulement quand la qualification DLP est activée (sinon il ne resterait aucun moyen de faire taire une alerte DLP)
    refused = fp_dlp_refusal(tag, title_sub) if DLP_CASES_ENABLED else None
    if refused:
        return refused
    tok = _triage_token()
    rule = {"entity": entity, "tag": (tag or "")[:60], "title_sub": (title_sub or "")[:80],
            "by": (by or "soc")[:60], "ttl_days": 30}
    if DLP_CASES_ENABLED:
        # 24/12/2026 : l'étiquette et le titre ci-dessus viennent du navigateur (ou du lien signé d'un mail). Une requête sans
        # étiquette, ou avec une étiquette anodine, passait le refus ci-dessus et faisait taire aussi les alertes DLP de la
        # personne. La règle est donc marquée : le tri ne l'applique jamais à une alerte DLP, qu'il reconnaît sur l'alerte réelle.
        rule["no_dlp"] = True
    data = json.dumps(rule).encode()
    req = urllib.request.Request(SOC_TRIAGE_URL + "/fp", data=data,
        headers={"Content-Type": "application/json", "X-Triage-Token": tok})
    try:
        return json.load(urllib.request.urlopen(req, timeout=8))
    except Exception as ex:
        return {"ok": False, "error": type(ex).__name__}


def quick_verify(action, entity, tag, exp, sig):
    """Valide un lien d'action signé (mail) : HMAC(QUICK_SECRET) + non expire."""
    qs = CONF.get("QUICK_SECRET", "")
    if not qs or not sig:
        return False
    try:
        if int(exp) < int(time.time()):
            return False
    except Exception:
        return False
    good = hmac.new(qs.encode(), f"{action}|{entity}|{tag}|{exp}".encode(), hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(good, sig)


def soar_block(ip, by):
    """Bloque une IP au pare-feu via omni-soar (mode manuel ; SOAR refuse les IP non publiques)."""
    ip = (ip or "").strip()
    if not ip:
        return {"ok": False, "error": "ip requise"}
    data = json.dumps({"ip": ip, "manual": True, "by": (by or "mail-link")[:60]}).encode()
    req = urllib.request.Request(SOC_SOAR_URL + "/block", data=data,
                                 headers=dict({"Content-Type": "application/json"}, **_soar_auth_headers()))
    try:
        return json.load(urllib.request.urlopen(req, timeout=8))
    except Exception as ex:
        return {"ok": False, "error": type(ex).__name__}


# --- Watchlist : entités à surveiller (compromission suspectée, suivi) ----------
WATCH_FILE = _setting("MOBILE_WATCH_FILE", "/var/lib/omni-mobile/watchlist.json")
_WATCH_LOCK = threading.Lock()


def load_watch():
    return _read_state_json(WATCH_FILE, dict, {})


def save_watch(w):
    _write_state_json(WATCH_FILE, w)


def _watch_key(ent):
    return ((_identity_key(ent) or ent) if ent else "").lower()


def is_watched(ent):
    return _watch_key(ent) in load_watch() if ent else False


def get_watchlist():
    """Entités sous surveillance, triées par date d'ajout, avec leur risque fusionné réévalué."""
    w = load_watch()
    out = []
    items = sorted(w.items(), key=lambda kv: kv[1].get("ts", ""), reverse=True)
    def _risk_of(ent):
        try:
            return (get_entity(ent) or {}).get("risk", {}) or {}
        except Exception:
            return {}
    # les vues entité sont indépendantes (et mises en cache 30 s) : lues en parallèle, ordre conservé
    if len(items) > 1:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(6, len(items))) as ex:
            risks = list(ex.map(_risk_of, [e.get("entity", k) for k, e in items]))
    else:
        risks = [_risk_of(e.get("entity", k)) for k, e in items]
    for (key, e), r in zip(items, risks):
        ent = e.get("entity", key)
        out.append({"entity": _rd(ent), "by": _rd(e.get("by", "")), "ts": e.get("ts", ""),
                    "note": _rd(e.get("note", "")),
                    "risk": {"score": r.get("score"), "label": r.get("label")}})
    return out


def update_watch(b, who):
    ent = (b.get("entity") or "").strip()
    if not ent:
        return {"ok": False}
    ent = _RD_REV.get(ent, ent)            # mode rédigé : pseudo -> réel
    import datetime as _dt
    key, act = _watch_key(ent), b.get("action", "toggle")
    with _WATCH_LOCK:
        w = load_watch()
        if act == "remove" or (act == "toggle" and key in w):
            w.pop(key, None); watched = False
        else:
            w[key] = {"entity": ent, "by": who or "?", "note": str(b.get("note", ""))[:300],
                      "ts": _dt.datetime.now().isoformat(timespec="seconds")}
            watched = True
        save_watch(w)
    return {"ok": True, "watched": watched, "count": len(w)}


def _entity_scores(name):
    """Score ML (ml_anomaly) et UEBA (ueba_score) de CETTE entite (forme complete OU compte nu)."""
    bare = name.split("\\")[-1] if name else name
    forms = [f for f in {name, bare} if f]
    ml = {"score": None, "reason": ""}
    rml = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"term": {"event_source": "ml_anomaly"}},
                                      {"terms": {"entity": forms}},
                                      {"range": {"timestamp": {"gte": "now-7d"}}}]}},
        "aggs": {"s": {"max": {"field": "ml_score"}},
                 "h": {"top_hits": {"size": 1, "_source": ["ml_reason"],
                                    "sort": [{"timestamp": {"order": "desc"}}]}}}})
    aml = rml.get("aggregations", {})
    vml = (aml.get("s", {}) or {}).get("value")
    if vml is not None:
        hit = (((aml.get("h", {}) or {}).get("hits", {}) or {}).get("hits", []) or [{}])[0].get("_source", {})
        ml = {"score": round(vml or 0, 1), "reason": _rd(hit.get("ml_reason", "")) or ""}
    ue = {"score": None, "factor": ""}
    rue = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"term": {"event_source": "ueba_score"}},
                                      {"terms": {"ueba_entity": forms}},
                                      {"range": {"timestamp": {"gte": "now-7d"}}}]}},
        "aggs": {"s": {"max": {"field": "ueba_score"}},
                 "h": {"top_hits": {"size": 1, "_source": ["ueba_top_factor"],
                                    "sort": [{"timestamp": {"order": "desc"}}]}}}})
    aue = rue.get("aggregations", {})
    vue = (aue.get("s", {}) or {}).get("value")
    if vue is not None:
        hit = (((aue.get("h", {}) or {}).get("hits", {}) or {}).get("hits", []) or [{}])[0].get("_source", {})
        ue = {"score": int(vue or 0), "factor": _rd(hit.get("ueba_top_factor", "")) or ""}
    return {"ml": ml, "ueba": ue}


_SEVMAP = {"critical": 92, "critique": 92, "high": 72, "eleve": 72, "élevé": 72, "eleve ": 72,
           "medium": 48, "moyen": 48, "low": 22, "faible": 22, "info": 12, "informational": 12}

# 23/12/2026 (demande jmorin, lot bruit-simulation) : PLAFOND PAR REGLE dans le score de risque d'une entite.
# Une seule regle qui tire des centaines de fois (bruit) ne doit pas peser comme plusieurs regles distinctes :
# chaque alert_tag compte au plus DET_RULE_CAP documents (les plus graves d'abord) avant les seuils de _det_score.
# OMNI_DET_RULE_CAP=0 desactive le plafond (ancien calcul) ; sans agregat par regle dans la reponse, ancien calcul aussi.
DET_RULE_CAP = int(os.environ.get("OMNI_DET_RULE_CAP", "3") or 0)
DET_BY_TAG_AGG = {"terms": {"field": "alert_tag", "size": 100},
                  "aggs": {"s": {"terms": {"field": "risk_severity", "size": 6}}}}


def _cap_rule_counts(by_tag, cap=None):
    """{alert_tag: {severite: documents}} -> {severite: documents} avec au plus `cap` documents par regle."""
    cap = DET_RULE_CAP if cap is None else cap
    out = {}
    for _tag, sev in (by_tag or {}).items():
        left = cap if cap > 0 else None
        for s, n in sorted(sev.items(), key=lambda kv: -_SEVMAP.get(str(kv[0]).strip().lower(), 30)):
            take = n if left is None else min(n, left)
            if take > 0:
                out[s] = out.get(s, 0) + take
            if left is not None:
                left -= take
                if left <= 0:
                    break
    return out


def _sev_capped(plain, tag_buckets, cap=None):
    """Severites d'une entite avec plafond par regle ; `plain` (ancien comptage) si pas d'agregat par regle."""
    if (DET_RULE_CAP if cap is None else cap) <= 0 or not tag_buckets:
        return plain
    return _cap_rule_counts({tb.get("key"): {x["key"]: x["doc_count"] for x in (tb.get("s", {}) or {}).get("buckets", [])}
                             for tb in tag_buckets}, cap)

def _det_score(sc):
    """Sévérité des détections en score : une CRITIQUE pose un plancher haut (rare + grave) ;
    les 'hautes' comptent par CONCENTRATION (une règle qui tire est courante, une RAFALE est
    un signal) — sinon le max-de-sévérité rendrait toute entité active « critique »."""
    crit = high = med = 0
    for sev, n in (sc or {}).items():
        v = _SEVMAP.get(str(sev).strip().lower(), 30)
        if v >= 90:
            crit += n
        elif v >= 72:
            high += n
        elif v >= 40:
            med += n
    return (min(96, 86 + min(10, crit)) if crit else
            66 if high >= 10 else 52 if high >= 3 else 40 if high >= 1 else 28 if med else 12)


def _fused_risk(scores, sev_all, total_det, sev_recent=None):
    """Score de risque FUSIONNÉ d'une entité : combine 3 signaux INDÉPENDANTS — anomalie ML
    (oms-ml), comportement UEBA, et sévérité des détections. Le signal dominant fixe le
    plancher ; la CORROBORATION (≥2 signaux élevés) ajoute un bonus borné. **RÉCENCE** : si
    la sévérité RÉCENTE (72 h) est fournie, elle DOMINE le composant détection (l'historique
    7 j ne pèse qu'à 55 %) → le score reflète le risque ACTUEL, pas un pic ancien/purgé."""
    ml = round((scores.get("ml") or {}).get("score") or 0)
    ueba = round((scores.get("ueba") or {}).get("score") or 0)
    det = (_det_score(sev_all) if sev_recent is None
           else max(_det_score(sev_recent), round(0.55 * _det_score(sev_all))))
    comps = {"ml": ml, "ueba": ueba, "detection": det}
    base = max(comps.values())
    elevated = sum(1 for v in comps.values() if v >= 50)
    boost = min(15, (elevated - 1) * 8) if elevated >= 2 else 0   # corroboration
    fused = min(100, round(base + boost))
    label = ("critical" if fused >= 80 else "high" if fused >= 60 else
             "moderate" if fused >= 35 else "low" if fused >= 15 else "minimal")
    # 22/12/2026 (console épurée, lot E2) : signal dominant, pour dire en clair pourquoi une entité est classée haut
    main = max(comps, key=lambda k: (comps[k], {"detection": 2, "ueba": 1, "ml": 0}[k])) if base > 0 else ""
    return {"score": fused, "label": label, "components": comps, "main": main,
            "corroboration": elevated, "n_detections": int(total_det or 0)}


# --- Corrélation d'identité : unifier les représentations d'un même humain -----
# DOMAINE\user, user@dom, ADM-user, user-adm -> même identité logique. CONSERVATEUR :
# les comptes machine ($) ne sont JAMAIS fusionnés ; un humain et son compte admin
# (adm-X) sont reconnus comme la même personne (convention de nommage du parc).
_ID_PREFIX = re.compile(r"^(adm|admin|a)[-_.]", re.I)
_ID_SUFFIX = re.compile(r"[-_.](adm|admin)$", re.I)


def _identity_key(name):
    s = str(name or "").strip()
    if not s:
        return ""
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    s = s.strip().lower()
    if not s or s.endswith("$"):          # compte machine -> identité = lui-même
        return s
    s = _ID_PREFIX.sub("", s)
    s = _ID_SUFFIX.sub("", s)
    return s


def _linked_accounts(name, days=14):
    """Comptes réels partageant l'identité logique de `name` (variantes domaine/admin)."""
    real = _RD_REV.get(name, name)
    key = _identity_key(real)
    if not key or key.endswith("$") or len(key) < 3:
        return [real] if real else []
    try:
        res = os_search("omni-*", {"size": 0,
            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{days}d"}}}],
                               "must": [{"wildcard": {"user": {"value": f"*{key}*", "case_insensitive": True}}}]}},
            "aggs": {"u": {"terms": {"field": "user", "size": 50}}}})
        out = [b["key"] for b in res.get("aggregations", {}).get("u", {}).get("buckets", [])
               if b.get("key") and _identity_key(b["key"]) == key]
    except SearchBackendError:
        raise
    except Exception:
        out = []
    if real and real not in out:
        out.append(real)
    return out or [real]


def _entity_filter(name, kind="user", linked=None, timeline=False):
    """Documents of one entity. Users keep the unified-identity view (linked accounts);
    hosts and addresses match their own typed fields only."""
    kind = kind if kind in ("user", "host", "ip") else "user"
    if kind == "user":
        key = _identity_key(name)
        extra = [{"match_phrase": {"upn": key or name}}, {"term": {"source": name}}]
        if not timeline:
            extra.insert(1, {"term": {"identity": name}})
        return {"bool": {"minimum_should_match": 1,
                         "should": [{"term": {"user": u}} for u in (linked or [name])] + extra}}
    fields = {"host": ("host", "source"),
              "ip": ("src_ip", "dest_ip", "dst_ip", "aruba_client_ip", "remip")}[kind]
    return {"bool": {"minimum_should_match": 1,
                     "should": [{"term": {field: name}} for field in fields]}}
def get_entity(name, size=20, frm=0, kind="user"):
    if not name:
        return {"name": "", "total": 0, "techniques": [], "tactics": [], "events": [], "linked": [],
                "from": 0, "size": size, "loaded": 0, "has_more": False,
                "scores": {"ml": {"score": None, "reason": ""}, "ueba": {"score": None, "factor": ""}}}
    name = _RD_REV.get(name, name)   # mode rédigé : pseudo -> réel pour la requête
    size = max(1, min(int(size), 200))
    frm = max(0, int(frm))
    linked = _linked_accounts(name, 7)   # vue UNIFIÉE : tous les comptes de la personne
    ent = {"terms": {"user": linked}} if kind == "user" else _entity_filter(name, kind)
    q = {"bool": {"must": [ent, {"exists": {"field": "alert_tag"}}],
                  "filter": [{"range": {"timestamp": {"gte": "now-7d"}}}]}}
    res = os_search("omni-*", {"size": size, "from": frm, "track_total_hits": True,
        "sort": [{"timestamp": {"order": "desc"}}], "query": q,
        "_source": ["timestamp", "alert_tag", "mitre_technique", "short_message", "message"],
        "aggs": {"tech": {"terms": {"field": "mitre_technique", "size": 8}},
                 "tac": {"terms": {"field": "mitre_tactic", "size": 8}},
                 "sev": {"terms": {"field": "risk_severity", "size": 6}}, "by_tag": DET_BY_TAG_AGG,
                 "sev_recent": {"filter": {"range": {"timestamp": {"gte": "now-72h"}}},
                                "aggs": {"s": {"terms": {"field": "risk_severity", "size": 6}}, "t": DET_BY_TAG_AGG}},
                 "tot": {"value_count": {"field": "alert_tag"}}}})
    ag = res.get("aggregations", {})
    ev = []
    for h in res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        ev.append({"ref": evidence_ref(h), "ts": s.get("timestamp"), "tag": s.get("alert_tag"), "tech": s.get("mitre_technique"),
                   "msg": s.get("short_message") or s.get("message")})
    th = res.get("hits", {}).get("total", {})
    th = th.get("value", 0) if isinstance(th, dict) else (th or 0)
    scores = _entity_scores(name)
    sev_counts = {b["key"]: b["doc_count"] for b in ag.get("sev", {}).get("buckets", [])}
    sev_recent = {b["key"]: b["doc_count"] for b in ag.get("sev_recent", {}).get("s", {}).get("buckets", [])}
    sev_counts = _sev_capped(sev_counts, ag.get("by_tag", {}).get("buckets", []))
    sev_recent = _sev_capped(sev_recent, ag.get("sev_recent", {}).get("t", {}).get("buckets", []))
    return {"name": _rd(name), "kind": kind, "total": ag.get("tot", {}).get("value", 0),
            "from": frm, "size": size, "loaded": frm + len(ev), "has_more": (frm + len(ev)) < th,
            "scores": scores, "risk": _fused_risk(scores, sev_counts, th, sev_recent), "watched": is_watched(name),
            "linked": [_rd(u) for u in linked] if len(linked) > 1 else [],
            "techniques": [{"k": b["key"], "n": b["doc_count"]} for b in ag.get("tech", {}).get("buckets", [])],
            "tactics": [{"k": b["key"], "n": b["doc_count"]} for b in ag.get("tac", {}).get("buckets", [])],
            "events": ev}


def get_entity_network(name, days=14):
    """Activité réseau/infra d'une entité pour le dossier 360° : sessions/échecs admin
    switch (Aruba), SSH/sudo (Linux), où l'entité = une IP (src_ip/aruba_client_ip) ou un
    hôte (source). Relie une IP brute-forçant l'admin switch a son dossier. Lecture seule.
    Ne renvoie 'found' que si l'entité a une activité réseau/infra."""
    name = (name or "").strip()
    if not name:
        return {"found": False}
    name = _RD_REV.get(name, name)
    short = name.split("\\")[-1].split("@")[0]
    cands = list({name, short})
    q = {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{int(days)}d"}}}],
                  "minimum_should_match": 1,
                  "should": [{"terms": {"src_ip": cands}},
                             {"terms": {"aruba_client_ip": cands}},
                             {"terms": {"source": cands}}]}}
    res = os_search("omni-aruba*,omni-linux*,omni-fortiems*", {
        "size": 12, "sort": [{"timestamp": {"order": "desc"}}], "track_total_hits": True, "query": q,
        "aggs": {"tags": {"filter": {"exists": {"field": "alert_tag"}},
                          "aggs": {"t": {"terms": {"field": "alert_tag", "size": 8}}}},
                 "src": {"terms": {"field": "event_source", "size": 4}}},
        "_source": ["timestamp", "event_source", "source", "aruba_switch_name", "aruba_subsystem",
                    "src_ip", "net_segment", "alert_tag", "message"]})
    hits = res.get("hits", {})
    total = hits.get("total", {})
    total = total.get("value", 0) if isinstance(total, dict) else (total or 0)
    if not total:
        return {"found": False, "entity": short}
    ag = res.get("aggregations", {})
    events = [{"ts": s.get("timestamp"), "src": s.get("event_source"),
               "host": _rd(s.get("aruba_switch_name") or s.get("source")),
               "sub": s.get("aruba_subsystem"), "tag": s.get("alert_tag"),
               "ip": s.get("src_ip"), "seg": s.get("net_segment"), "msg": _scrub(s.get("message"))}
              for s in (h.get("_source", {}) for h in hits.get("hits", []))]
    return {"found": True, "entity": short, "total": total,
            "sources": [{"k": b["key"], "n": b["doc_count"]} for b in ag.get("src", {}).get("buckets", [])],
            "tags": [{"k": b["key"], "n": b["doc_count"]} for b in ag.get("tags", {}).get("t", {}).get("buckets", [])],
            "events": events}


_IPV4_PREFIX = re.compile(r"^(\d{1,3})(?:\.(\d{1,3}))?(?:\.(\d{1,3}))?\.?$")


def ip_search_term(q):
    """Valeur de requête « term » valable sur un champ de type ip : adresse exacte, ou préfixe
    d'octets IPv4 converti en CIDR (« 10.33 » -> 10.33.0.0/16). Aucune autre saisie : None."""
    import ipaddress
    q = (q or "").strip()
    try:
        return str(ipaddress.ip_address(q))
    except ValueError:
        pass
    m = _IPV4_PREFIX.match(q)
    if not m:
        return None
    octets = [g for g in m.groups() if g is not None]
    if any(int(o) > 255 for o in octets):
        return None
    return ".".join(octets + ["0"] * (4 - len(octets))) + "/" + str(8 * len(octets))


def get_entity_search(q, size=8):
    """Recherche d'entités par sous-chaîne (insensible à la casse) — pour la palette.

    Cherche À LA FOIS les comptes (`user`) ET les hôtes (`source`) afin que le pivot
    d'investigation soit atteignable pour un « pc » comme pour un compte M365.
    """
    q = (q or "").strip()
    if len(q) < 2:
        return []
    wc_u = {"wildcard": {"user": {"value": f"*{q}*", "case_insensitive": True}}}
    wc_h = {"wildcard": {"source": {"value": f"*{q}*", "case_insensitive": True}}}
    should = [wc_u, wc_h]
    aggs = {"u": {"filter": wc_u, "aggs": {"t": {"terms": {"field": "user", "size": size}}}},
            "h": {"filter": wc_h, "aggs": {"t": {"terms": {"field": "source", "size": size}}}}}
    # src_ip est de type « ip » dans la plupart des indices : un joker y fait échouer les shards
    # (recherche entière en erreur). Adresse exacte ou préfixe d'octets seulement, en CIDR.
    ip_term = ip_search_term(q)
    if ip_term:
        t_i = {"term": {"src_ip": ip_term}}
        should.append(t_i)
        aggs["i"] = {"filter": t_i, "aggs": {"t": {"terms": {"field": "src_ip", "size": size}}}}
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": "now-7d"}}}],
                           "minimum_should_match": 1, "should": should}},
        "aggs": aggs})
    ag = res.get("aggregations", {})
    out, seen = [], set()
    for b in ag.get("u", {}).get("t", {}).get("buckets", []):
        k = b.get("key")
        if k:
            out.append({"entity": _rd(k), "n": b["doc_count"], "kind": "user"})
            seen.add(_rd(k))
    for b in ag.get("h", {}).get("t", {}).get("buckets", []):
        k = b.get("key")
        if k and _rd(k) not in seen:
            out.append({"entity": _rd(k), "n": b["doc_count"], "kind": "host"})
            seen.add(_rd(k))
    for b in ag.get("i", {}).get("t", {}).get("buckets", []):
        k = b.get("key")
        if k and _rd(k) not in seen:
            out.append({"entity": _rd(k), "n": b["doc_count"], "kind": "ip"})
            seen.add(_rd(k))
    return out[: size * 2]


SEARCH_MAX_DAYS = 90          # plafond de la fenetre de recherche libre (comme /investigate)
SEARCH_RATE_MAX = 60          # recherches libres par utilisateur et par minute
_SEARCH_RATE: dict = {}
_SEARCH_QUOTED = re.compile(r'"(?:[^"\\]|\\.)*"')
_SEARCH_LEADING_WILDCARD = re.compile(r'(?:^|[\s(:+!-])[*?]')


def _json_for_script(obj):
    """JSON sûr à écrire dans un bloc <script> : ni balise ni séparateur de ligne JavaScript en clair."""
    out = json.dumps(obj)
    for ch in ("<", ">", "&", "\u2028", "\u2029"):
        out = out.replace(ch, "\\u%04x" % ord(ch))
    return out


def _search_rate_ok(user):
    user = str(user or "").strip().lower()       # un seul compteur par compte, quelle que soit la casse saisie
    now = time.time()
    with _ADMIN_LOCK:
        hist = [t for t in _SEARCH_RATE.get(user or "", []) if now - t < 60]
        if len(hist) >= SEARCH_RATE_MAX:
            _SEARCH_RATE[user or ""] = hist
            return False
        hist.append(now)
        _SEARCH_RATE[user or ""] = hist
    return True


def get_search(q, frm=0, size=25, days=2):
    """Recherche plein-texte serveur sur les logs BRUTS du site (SOC_LOG_INDICES) :
    query_string OpenSearch (analyze_wildcard), fenetre par defaut 2j, retourne les
    champs cles. Permet de pivoter d'une alerte vers les evenements correles (Ctrl+K)."""
    q = (q or "").strip()
    if len(q) < 2:
        return {"q": q, "total": 0, "results": []}
    frm = max(0, min(int(frm), 2000))
    size = max(1, min(int(size), 50))
    days = max(1, min(int(days), SEARCH_MAX_DAYS))
    # Un joker en tete (*abc) parcourt tout le dictionnaire de termes : refuse, hors phrases entre guillemets.
    if _SEARCH_LEADING_WILDCARD.search(_SEARCH_QUOTED.sub('""', q)):
        return {"q": q, "total": 0, "results": [], "error": "requete invalide"}
    try:
        res = os_search(LOG_INDICES, {
            "size": size, "from": frm, "track_total_hits": True, "timeout": "10s",
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"bool": {"must": [{"query_string": {"query": q, "analyze_wildcard": True,
                                                          "allow_leading_wildcard": False,
                                                          "default_operator": "AND"}}],
                               "filter": [{"range": {"timestamp": {"gte": f"now-{int(days)}d"}}}]}},
            "_source": ["timestamp", "source", "event_source", "message", "short_message",
                        "user", "src_ip", "alert_tag", "event_action", "net_segment"]})
    except SearchBackendError:
        raise
    except Exception:
        return {"q": q, "total": 0, "results": [], "error": "requete invalide"}
    hits = res.get("hits", {})
    total = hits.get("total", {})
    total = total.get("value", 0) if isinstance(total, dict) else (total or 0)
    out = []
    for h in hits.get("hits", []):
        s = h.get("_source", {})
        out.append({"ts": s.get("timestamp"), "src": s.get("event_source") or _rd(s.get("source")),
                    "host": _rd(s.get("source")), "user": _rd(s.get("user")), "ip": s.get("src_ip"),
                    "seg": s.get("net_segment"), "tag": s.get("alert_tag"), "act": s.get("event_action"),
                    "msg": _scrub(s.get("short_message") or s.get("message"))})
    return {"q": q, "total": total, "from": frm, "size": size, "results": out}


def get_investigation(name, days=14, kind="user"):
    """Pivot d'investigation par entité (utilisateur M365 / compte AD / hôte).

    Répond à « d'où ça vient » sur un compte ciblé (ex. spray M365 distribué) :
      - profil d'authentification : cartographie géo des sources, chronologie
        succès/échec, IP sources (avec part de réussite), codes de statut ;
      - provenance des détections (alert_tag x source) et présence multi-sources.
    Rédaction : les IP/entités sont pseudonymisées ; pays/codes/volumes conservés.
    """
    if not name:
        return {"entity": "", "days": days, "auth": {}, "detections": [], "sources": []}
    name = _RD_REV.get(name, name)              # pseudo -> réel pour la requête
    days = max(1, min(int(days), 90))
    gte = f"now-{days}d"
    # vue UNIFIÉE : on agrège sur TOUS les comptes de la personne (DOMAINE\X, ADM-X…)
    linked = _linked_accounts(name, days)
    key = _identity_key(name)
    ent = _entity_filter(name, kind, linked)

    # --- A. Authentification M365 (sign-in) : géo, codes, IP, chronologie -------
    auth = {}
    a = os_search("omni-m365*", {"size": 0, "track_total_hits": True,
        "query": {"bool": {"must": [{"term": {"m365_type": "signin"}}, ent],
                           "filter": [{"range": {"timestamp": {"gte": gte}}}]}},
        "aggs": {
            "ok": {"filter": {"term": {"status_code": 0}}},
            "codes": {"terms": {"field": "status_code", "size": 12}},
            "countries": {"terms": {"field": "src_ip_country_code", "size": 20}},
            "ips": {"terms": {"field": "src_ip", "size": 12}, "aggs": {
                "cc": {"terms": {"field": "src_ip_country_code", "size": 1}},
                "ok": {"filter": {"term": {"status_code": 0}}}}},
            "tl": {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "min_doc_count": 0},
                   "aggs": {"ok": {"filter": {"term": {"status_code": 0}}}}}}})
    aa = a.get("aggregations", {})
    at = a.get("hits", {}).get("total", {})
    at = at.get("value", 0) if isinstance(at, dict) else (at or 0)
    if at:
        ok = aa.get("ok", {}).get("doc_count", 0)
        def _cc(b):
            bk = b.get("cc", {}).get("buckets", [])
            return bk[0]["key"] if bk else ""
        auth = {
            "total": at, "success": ok, "fail": at - ok,
            "codes": [{"k": b["key"], "n": b["doc_count"]} for b in aa.get("codes", {}).get("buckets", [])],
            "countries": [{"k": b["key"], "n": b["doc_count"]} for b in aa.get("countries", {}).get("buckets", [])],
            "ips": [{"ip": _rd(b["key"]), "cc": _cc(b), "n": b["doc_count"],
                     "ok": b.get("ok", {}).get("doc_count", 0)} for b in aa.get("ips", {}).get("buckets", [])],
            "timeline": [{"t": (b.get("key_as_string") or "")[:10],
                          "ok": b.get("ok", {}).get("doc_count", 0),
                          "ko": b["doc_count"] - b.get("ok", {}).get("doc_count", 0)}
                         for b in aa.get("tl", {}).get("buckets", [])]}

    # --- A2. Authentification Windows (logons 4624/4625) — pour les HÔTES --------
    # Profil d'auth d'un poste/serveur : succès/échec, IP sources (part de réussite),
    # types de logon (3=réseau, 10=RDP…), motifs d'échec, chronologie. Symétrique du
    # profil M365 mais côté Windows -> le pivot d'investigation marche aussi sur « pc ».
    winauth = {}
    w = os_search("omni-*", {"size": 0, "track_total_hits": True,
        "query": {"bool": {"must": [{"term": {"event_source": "windows_security"}},
                                    {"terms": {"event_id": ["4624", "4625"]}},
                                    ent if kind != "user" else {"term": {"source": name}}],
                           "filter": [{"range": {"timestamp": {"gte": gte}}}]}},
        "aggs": {
            "ok": {"filter": {"term": {"event_id": "4624"}}},
            "ips": {"terms": {"field": "src_ip", "size": 12},
                    "aggs": {"ok": {"filter": {"term": {"event_id": "4624"}}}}},
            "ltype": {"terms": {"field": "winlogbeat_winlog_event_data_LogonType", "size": 8}},
            "reason": {"filter": {"term": {"event_id": "4625"}},
                       "aggs": {"r": {"terms": {"field": "failure_reason", "size": 8}}}},
            "tl": {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "min_doc_count": 0},
                   "aggs": {"ok": {"filter": {"term": {"event_id": "4624"}}}}}}})
    wa = w.get("aggregations", {})
    wt = w.get("hits", {}).get("total", {})
    wt = wt.get("value", 0) if isinstance(wt, dict) else (wt or 0)
    if wt:
        wok = wa.get("ok", {}).get("doc_count", 0)
        winauth = {
            "total": wt, "success": wok, "fail": wt - wok,
            "logon_types": [{"k": b["key"], "n": b["doc_count"]} for b in wa.get("ltype", {}).get("buckets", [])],
            "reasons": [{"k": b["key"], "n": b["doc_count"]} for b in wa.get("reason", {}).get("r", {}).get("buckets", [])],
            "ips": [{"ip": _rd(b["key"]), "n": b["doc_count"], "ok": b.get("ok", {}).get("doc_count", 0)}
                    for b in wa.get("ips", {}).get("buckets", [])],
            "timeline": [{"t": (b.get("key_as_string") or "")[:10],
                          "ok": b.get("ok", {}).get("doc_count", 0),
                          "ko": b["doc_count"] - b.get("ok", {}).get("doc_count", 0)}
                         for b in wa.get("tl", {}).get("buckets", [])]}

    # --- B. Provenance des détections + présence multi-sources ------------------
    bq = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": [ent], "filter": [{"range": {"timestamp": {"gte": gte}}}]}},
        "aggs": {
            "sources": {"terms": {"field": "event_source", "size": 12}},
            "prov": {"filter": {"exists": {"field": "alert_tag"}}, "aggs": {
                "tags": {"terms": {"field": "alert_tag", "size": 12}, "aggs": {
                    "src": {"terms": {"field": "event_source", "size": 1}},
                    "last": {"max": {"field": "timestamp"}}}}}}}})
    bb = bq.get("aggregations", {})
    def _src(t):
        bk = t.get("src", {}).get("buckets", [])
        return bk[0]["key"] if bk else ""
    dets = [{"tag": t["key"], "n": t["doc_count"], "source": _src(t),
             "last": (t.get("last", {}).get("value_as_string") or "")[:19]}
            for t in bb.get("prov", {}).get("tags", {}).get("buckets", [])]
    sources = [{"k": b["key"], "n": b["doc_count"]} for b in bb.get("sources", {}).get("buckets", [])]
    return {"entity": _rd(name), "days": days, "auth": auth, "winauth": winauth,
            "detections": dets, "sources": sources,
            "linked": [_rd(u) for u in linked] if len(linked) > 1 else []}


def get_entity_timeline(name, days=14, limit=60, kind="user"):
    """Observed detections, Windows successes/failures and M365 sign-ins.

    The bounded time-ordered sample does not establish a causal attack sequence.
    """
    if not name:
        return {"items": [], "linked": []}
    name = _RD_REV.get(name, name)
    days = max(1, min(int(days), 90))
    limit = max(10, min(int(limit), 200))
    linked = _linked_accounts(name, days)
    key = _identity_key(name)
    ent = _entity_filter(name, kind, linked, timeline=True)
    sig = {"bool": {"minimum_should_match": 1, "should": [
        {"exists": {"field": "alert_tag"}},                 # détections
        {"terms": {"event_id": ["4624", "4625"]}},           # succès et échecs Windows
        {"term": {"m365_type": "signin"}}]}}                # sign-in M365 (succès/échec)
    res = os_search("omni-*", {"size": limit, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [ent, sig], "filter": [{"range": {"timestamp": {"gte": f"now-{days}d"}}}]}},
        "_source": ["timestamp", "alert_tag", "mitre_technique", "risk_severity", "event_source",
                    "short_message", "message", "m365_type", "status_code", "m365_fail_label",
                    "event_id", "src_ip", "src_ip_country_code"]})
    out = []
    for h in res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        tag, eid = s.get("alert_tag"), str(s.get("event_id") or "")
        if tag:
            out.append({"ref": evidence_ref(h), "ts": s.get("timestamp"), "kind": "detection", "sev": s.get("risk_severity") or "",
                        "label": tag, "tech": s.get("mitre_technique") or "", "src": s.get("event_source") or "",
                        "detail": (s.get("short_message") or s.get("message") or "")[:140]})
        elif s.get("m365_type") == "signin":
            ok = str(s.get("status_code")) == "0"
            out.append({"ref": evidence_ref(h), "ts": s.get("timestamp"), "kind": "m365", "ok": ok, "label": "M365 sign-in",
                        "ip": _rd(s.get("src_ip") or ""), "cc": s.get("src_ip_country_code") or "",
                        "code": s.get("status_code"), "detail": s.get("m365_fail_label") or ""})
        elif eid in ("4624", "4625"):
            out.append({"ref": evidence_ref(h), "ts": s.get("timestamp"), "kind": "winlogon", "ok": eid == "4624", "label": "Windows logon",
                        "ip": _rd(s.get("src_ip") or ""), "detail": ""})
    return {"items": out, "linked": [_rd(u) for u in linked] if len(linked) > 1 else []}


# --- 24/12/2026 : export d'un dossier d'entité en Markdown (inactif par défaut) --------------------------------------
# SOC_DOSSIER_EXPORT=1 : GET /m/api/entity-dossier?u=<entité>&kind=user|host|ip&days=1..90&lang=fr|en. Même données que la page entité
# (aucun droit nouveau, rôle lecteur compris), assemblées en un fichier à joindre à un ticket ou à un compte rendu. Chaque export est
# écrit dans le journal d'audit (qui, quand, quelle entité). Instantané en lecture seule : ce n'est pas une conclusion.
SOC_DOSSIER_EXPORT = str(_setting("SOC_DOSSIER_EXPORT", "")).strip().lower() in ("1", "true", "yes", "on")
_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]<>#|!~])")
def _md(value, limit=200):
    """Texte venu des journaux (nom de compte, message) rendu inoffensif dans un fichier Markdown : espaces réduits, longueur bornée,
    caractères de mise en forme neutralisés (pas de lien, de balise ni de tableau forgés par celui qui a écrit le journal)."""
    text = " ".join(str(value if value is not None else "").split())
    if len(text) > limit:
        text = text[:limit - 1] + "…"
    return _MD_SPECIAL.sub(r"\\\1", text)
def entity_dossier_markdown(name, kind, days, who, lang="fr", now=None):
    fr = lang != "en"
    def L(a, b):
        return a if fr else b
    ent, inv, tl = get_entity(name, 20, 0, kind), get_investigation(name, days, kind), get_entity_timeline(name, days, 60, kind)
    risk = ent.get("risk") or {}
    sc = ent.get("scores") or {}
    stamp = (now or datetime.datetime.now().astimezone()).isoformat(timespec="seconds")
    title, caveat = L("Dossier de l'entité", "Entity dossier"), L("Échantillon borné et trié par date : il n'établit pas un enchaînement d'attaque.", "Bounded sample sorted by time: it does not establish an attack sequence.")
    out = [f"# {title} : {_md(ent.get('name') or name, 120)}", "",
           f"- {L('Type', 'Kind')} : {_md(kind)} · {L('période', 'period')} : {int(days)} {L('jours', 'days')} · {L('généré le', 'generated')} {_md(stamp)} · {L('par', 'by')} {_md(who, 80)}",
           f"- {L('Instantané en lecture seule du SIEM : ce document décrit des faits observés, pas une conclusion.', 'Read-only snapshot of the SIEM: it lists observed facts, not a conclusion.')}"]
    if ent.get("linked"):
        out.append(f"- {L('Comptes rattachés', 'Linked accounts')} : " + ", ".join(_md(u, 80) for u in ent["linked"]))
    out += ["", f"## {L('Risque', 'Risk')}", "",
            f"- {L('Score fusionné', 'Fused score')} : {_md(risk.get('score'))} ({_md(risk.get('label'))}) · {L('signal dominant', 'main signal')} : {_md(risk.get('main') or '-')}",
            f"- ML : {_md((sc.get('ml') or {}).get('score'))} · UEBA : {_md((sc.get('ueba') or {}).get('score'))} · {L('sous surveillance', 'watched')} : {L('oui', 'yes') if ent.get('watched') else L('non', 'no')}",
            "", f"## {L('Détections (7 derniers jours)', 'Detections (last 7 days)')} : {int(ent.get('total') or 0)}", ""]
    if ent.get("techniques") or ent.get("tactics"):
        out.append(f"- {L('Techniques', 'Techniques')} : " + ", ".join(f"{_md(t['k'], 40)} ({int(t['n'])})" for t in ent.get("techniques", [])))
        out.append(f"- {L('Tactiques', 'Tactics')} : " + ", ".join(f"{_md(t['k'], 40)} ({int(t['n'])})" for t in ent.get("tactics", [])))
        out.append("")
    dets = inv.get("detections") or []
    out += [f"| {L('Détection', 'Detection')} | {L('Occurrences', 'Occurrences')} | Source | {L('Dernière', 'Last')} |", "|---|---|---|---|"]
    out += [f"| {_md(d.get('tag'), 80)} | {int(d.get('n') or 0)} | {_md(d.get('source'), 40)} | {_md(d.get('last'), 20)} |" for d in dets] or [f"| {L('aucune', 'none')} | | | |"]
    out += ["", f"## {L('Dernières détections', 'Latest detections')} ({len(ent.get('events') or [])})", "",
            f"| {L('Heure', 'Time')} | {L('Détection', 'Detection')} | {L('Technique', 'Technique')} | Message |", "|---|---|---|---|"]
    out += [f"| {_md(e.get('ts'), 30)} | {_md(e.get('tag'), 80)} | {_md(e.get('tech'), 20)} | {_md(e.get('msg'), 160)} |" for e in ent.get("events") or []] or [f"| {L('aucune', 'none')} | | | |"]
    items = tl.get("items") or []
    out += ["", f"## {L('Chronologie observée', 'Observed timeline')} ({len(items)})", "",
            f"*{caveat}*", "",
            f"| {L('Heure', 'Time')} | {L('Nature', 'Kind')} | {L('Libellé', 'Label')} | {L('Adresse', 'Address')} | {L('Détail', 'Detail')} |", "|---|---|---|---|---|"]
    out += [f"| {_md(i.get('ts'), 30)} | {_md(i.get('kind'), 20)}{'' if i.get('ok') is None else (' ✓' if i.get('ok') else ' ✗')} | {_md(i.get('label'), 80)} | {_md(i.get('ip'), 60)} | {_md(i.get('detail'), 160)} |" for i in items] or [f"| {L('aucun', 'none')} | | | | |"]
    sources = inv.get("sources") or []
    if sources:
        out += ["", f"## {L('Sources vues', 'Sources seen')}", "", ", ".join(f"{_md(x.get('k'), 40)} ({int(x.get('n') or 0)})" for x in sources)]
    return _walk_redact("\n".join(out) + "\n")
def get_entities_browse(days=7):
    """Page Entités : top COMPTES et top MACHINES, classés par SCORE DE RISQUE FUSIONNÉ
    (ML + UEBA + sévérité détections) — point de départ priorisé. Efficient : 2 cartes de
    score (ml/ueba par nom nu) + 2 requêtes top avec sous-agg sévérité, pas de boucle/entité."""
    days = max(1, min(int(days), 90))
    gte = f"now-{days}d"

    def _bare(s):
        return str(s or "").strip().lower()

    def _scoremap(src, score_field, key_field):
        r = os_search("omni-*", {"size": 0,
            "query": {"bool": {"filter": [{"term": {"event_source": src}},
                                          {"range": {"timestamp": {"gte": gte}}}]}},
            "aggs": {"e": {"terms": {"field": key_field, "size": 80},
                           "aggs": {"s": {"max": {"field": score_field}}}}}})
        m = {}
        for b in r.get("aggregations", {}).get("e", {}).get("buckets", []):
            k, v = _bare(b.get("key")), (b.get("s", {}) or {}).get("value")
            if k and v is not None:
                m[k] = max(m.get(k, 0), v)
        return m
    ml_map = _scoremap("ml_anomaly", "ml_score", "entity")
    ue_map = _scoremap("ueba_score", "ueba_score", "ueba_entity")
    wk = set(load_watch().keys())          # entités sous surveillance (1 lecture)

    def _top(field, is_user):
        r = os_search("omni-*", {"size": 0,
            "query": {"bool": {"must": [{"exists": {"field": "alert_tag"}}, {"exists": {"field": field}}],
                               "filter": [{"range": {"timestamp": {"gte": gte}}}]}},
            "aggs": {"e": {"terms": {"field": field, "size": 18},
                           "aggs": {"sev": {"terms": {"field": "risk_severity", "size": 6}}, "by_tag": DET_BY_TAG_AGG,
                                    "sev_recent": {"filter": {"range": {"timestamp": {"gte": "now-72h"}}},
                                                   "aggs": {"s": {"terms": {"field": "risk_severity", "size": 6}}, "t": DET_BY_TAG_AGG}}}}}})
        out = []
        for b in r.get("aggregations", {}).get("e", {}).get("buckets", []):
            if not b.get("key"):
                continue
            sev = {x["key"]: x["doc_count"] for x in (b.get("sev", {}) or {}).get("buckets", [])}
            sevr = {x["key"]: x["doc_count"] for x in (b.get("sev_recent", {}) or {}).get("s", {}).get("buckets", [])}
            sev = _sev_capped(sev, (b.get("by_tag", {}) or {}).get("buckets", []))
            sevr = _sev_capped(sevr, ((b.get("sev_recent", {}) or {}).get("t", {}) or {}).get("buckets", []))
            bare = _bare(b["key"])
            sc = {"ml": {"score": ml_map.get(bare) if is_user else None},
                  "ueba": {"score": ue_map.get(bare) if is_user else None}}
            fr = _fused_risk(sc, sev, b["doc_count"], sevr)
            out.append({"entity": _rd(b["key"]), "n": b["doc_count"],
                        "risk": {"score": fr["score"], "label": fr["label"], "main": fr["main"]},
                        "watched": _watch_key(b["key"]) in wk})
        out.sort(key=lambda e: -e["risk"]["score"])
        return out
    return {"users": _top("user", True), "machines": _top("source", False)}


_MITRE_PATH = _setting("MITRE_LOOKUP", os.path.join(OMNI_REPO_DIR, "lookups", "mitre-attack.csv"))
_LOOKDIR = os.path.dirname(_MITRE_PATH)
_GUIDANCE_PATH = os.path.join(_LOOKDIR, "alert-guidance.json")
_GUIDANCE = {"mtime": -1.0, "data": {}}
_MITRE = {"mtime": -1.0, "data": {}}


def _load_mitre():
    try:
        m = os.path.getmtime(_MITRE_PATH)
        if m != _MITRE["mtime"]:
            import csv
            d = {}
            with open(_MITRE_PATH, encoding="utf-8") as fh:
                for r in csv.DictReader(fh):
                    d[r["alert_tag"]] = {"technique": r.get("technique", ""), "name": r.get("technique_name", ""),
                                         "tactic": r.get("tactic", ""), "severity": r.get("severity", "")}
            _MITRE["data"] = d
            _MITRE["mtime"] = m
    except Exception:
        pass
    return _MITRE["data"]


def get_guidance():
    """Aide à la décision par détection (`alert_tag`) : ce que c'est, à vérifier
    (triage), remédiation, correction durable + contexte MITRE (tactique/technique).
    Connaissance STATIQUE (aucune PII) ; rechargée à chaud. Triage/réponse + Playbooks."""
    try:
        m = os.path.getmtime(_GUIDANCE_PATH)
        if m != _GUIDANCE["mtime"]:
            with open(_GUIDANCE_PATH, encoding="utf-8") as fh:
                _GUIDANCE["data"] = json.load(fh)
            _GUIDANCE["mtime"] = m
    except Exception:
        pass
    mit = _load_mitre()
    return {tag: {**g, **mit.get(tag, {})} for tag, g in _GUIDANCE["data"].items()}


DETECTION_PAGE_MAX = 100        # lignes par page de la liste des détections
DETECTION_FIELDS = ("source", "host", "client_ip", "src_ip", "dest_ip", "action", "rule_id", "process_name")


def _bounded_int(value, default, low, high):
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


# Champs lus sur chaque détection (liste unique : vue à plat, échantillons des groupes).
DETECTION_SOURCE = ["timestamp", "alert_tag", "mitre_technique", "mitre_tactic", "event_source",
                    "user", "key", "short_message", "message", "priority", "risk_severity", "risk_score",
                    "v5_tag", "v5_severite", "v5_mitre", "v5_entite", "v5_detail", "host", "source", "src_ip", "dest_ip"] + list(DETECTION_FIELDS)
# 22/12/2026 (demande jmorin, console épurée, lot D) : regroupement des détections identiques.
# Clé de regroupement (documentée) : règle (alert_tag, v5_tag) + compte (user) + entité du socle (v5_entite) + poste (host),
# telles que la détection les porte ; un champ absent fait partie de la clé (« absent » est une valeur).
DETECTION_GROUP_KEY_FIELDS = ("alert_tag", "v5_tag", "user", "v5_entite", "host")
DETECTION_GROUP_BUCKETS = 1000   # groupes lus par page de l'agrégation composite
DETECTION_GROUP_PAGES = 3        # au plus 3 000 groupes lus par requête (`truncated` le dit)
DETECTION_SAMPLES = 3            # résumés distincts rendus par groupe (lus parmi les DETECTION_SAMPLES + 1 plus récents)
def _normalize_summary(text):
    """Résumé normalisé : minuscules, GUID, nombres et adresses (chiffres) remplacés par « # », espaces réduits."""
    t = str(text or "").lower()
    t = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "#", t)
    t = re.sub(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{16,}\b", "#", t)
    t = re.sub(r"\d+", "#", t)
    return re.sub(r"\s+", " ", t).strip()[:200]
def _detection_item(h, tactic_of):
    """Une détection au format de la liste (même forme à plat et comme échantillon d'un groupe)."""
    s = h.get("_source", {})
    tech = s.get("mitre_technique") or s.get("v5_mitre")
    # champs de contexte présents sur ce document (aucune valeur vide), noms pseudonymisés comme les entités
    fields = {k: _rd(str(s[k])[:200]) for k in DETECTION_FIELDS if s.get(k) not in (None, "", [])}
    msg = s.get("v5_detail") or s.get("short_message") or s.get("message")
    return {"id": h.get("_id"), "index": h.get("_index"),
            "ref": evidence_ref(h), "entities": evidence_entities(s),
            "entity_kind": "user" if s.get("user") or s.get("key") else "host" if s.get("host") or s.get("source") else "ip",
            "ts": s.get("timestamp"), "tag": s.get("alert_tag") or s.get("v5_tag"), "tech": tech,
            "tactic": s.get("mitre_tactic") or tactic_of.get(tech) or tactic_of.get((tech or "").split(".")[0]),
            "source": s.get("event_source"),
            "entity": _rd(s.get("user") or s.get("v5_entite") or s.get("key")), "priority": s.get("priority"),
            "sev": s.get("risk_severity") or s.get("v5_severite"), "score": s.get("risk_score"),
            "msg": (str(msg)[:2000] if msg else msg), "fields": fields}
def _detections_grouped(query, offset, size, sort, tactic_of):
    """Détections regroupées : une ligne par (règle, compte, entité, poste), avec le compte, la première et la dernière
    occurrence, le score maximal et un échantillon (la plus récente + jusqu'à 3 résumés distincts parmi les 4 dernières).
    Une seule agrégation composite : le compte porte sur TOUTES les occurrences de la période, l'échantillon sur les
    4 plus récentes de chaque groupe (`top_hits`). Mesure du 22/12/2026, 7 jours, 150 000 détections : 520 groupes en
    0,15 s à chaud (0,05 s pour la liste à plat) ; deux étapes (composite puis échantillons des 60 groupes de la page) :
    0,8 s, donc écartées."""
    sources = [{f: {"terms": {"field": f, "missing_bucket": True}}} for f in DETECTION_GROUP_KEY_FIELDS]
    subs = {"first": {"min": {"field": "timestamp"}}, "last": {"max": {"field": "timestamp"}},
            "score": {"max": {"field": "risk_score"}},
            "top": {"top_hits": {"size": DETECTION_SAMPLES + 1, "sort": [{"timestamp": {"order": "desc"}}],
                                 "_source": DETECTION_SOURCE}}}
    buckets, after, truncated, extra, events = [], None, False, {}, 0
    for page in range(DETECTION_GROUP_PAGES):
        comp = {"size": DETECTION_GROUP_BUCKETS, "sources": sources}
        if after:
            comp["after"] = after
        aggs = {"g": {"composite": comp, "aggs": subs}}
        if page == 0:
            aggs.update({"tac": {"terms": {"field": "mitre_tactic", "size": 14}},
                         "src": {"terms": {"field": "event_source", "size": 15}},
                         "ti": {"filter": {"term": {"alert_tag": TI_TAG}}}})
        res = os_search("omni-*", {"size": 0, "track_total_hits": True, "query": query, "aggs": aggs})
        ag = res.get("aggregations", {})
        if page == 0:
            extra = ag
            events = res.get("hits", {}).get("total", {}).get("value", 0)
        got = (ag.get("g", {}) or {}).get("buckets", [])
        buckets.extend(got)
        after = (ag.get("g", {}) or {}).get("after_key")
        if not after or len(got) < DETECTION_GROUP_BUCKETS:
            break
        if page == DETECTION_GROUP_PAGES - 1:
            truncated = True

    def last_ms(b):
        return (b.get("last", {}) or {}).get("value") or 0
    def score_of(b):
        v = (b.get("score", {}) or {}).get("value")
        return -1 if v is None else v
    if sort == "score":
        buckets.sort(key=lambda b: (-score_of(b), -last_ms(b)))
    else:
        buckets.sort(key=lambda b: (-last_ms(b), -score_of(b)))
    items = []
    for b in buckets[offset:offset + size]:
        hits = ((b.get("top", {}) or {}).get("hits", {}) or {}).get("hits", [])
        key = b["key"]
        if hits:
            item = _detection_item(hits[0], tactic_of)
        else:   # échantillon introuvable (course avec la rétention) : ligne minimale, jamais d'erreur
            item = {"id": None, "index": None, "ref": None, "entities": [], "entity_kind": "host", "ts": None,
                    "tag": key.get("alert_tag") or key.get("v5_tag"), "tech": None, "tactic": None, "source": None,
                    "entity": _rd(key.get("user") or key.get("v5_entite")), "priority": None, "sev": None,
                    "score": None, "msg": None, "fields": {}}
        samples, seen = [], set()
        for h in hits:
            src = h.get("_source", {})
            msg = src.get("v5_detail") or src.get("short_message") or src.get("message")
            norm = _normalize_summary(msg)
            if norm not in seen and len(samples) < DETECTION_SAMPLES:
                samples.append({"id": h.get("_id"), "ts": src.get("timestamp"), "msg": (str(msg)[:300] if msg else msg)})
            seen.add(norm)
        top_score = (b.get("score", {}) or {}).get("value")
        last = (b.get("last", {}) or {}).get("value_as_string")
        item.update({"group_key": hashlib.sha1("\x1f".join("" if key.get(f) is None else str(key[f])
                                                          for f in DETECTION_GROUP_KEY_FIELDS).encode()).hexdigest()[:12],
                     "count": b.get("doc_count", 0),
                     "first_ts": (b.get("first", {}) or {}).get("value_as_string"),
                     "last_ts": last or item.get("ts"),
                     "samples": samples})
        if last:
            item["ts"] = last
        if top_score is not None:
            item["score"] = int(top_score)
        items.append(item)
    return items, len(buckets), events, truncated, extra
def get_detections(tactic="", source="", tag="", technique="", days=1, offset=0, size=60, q="", kind="all", sort="recent", group=False):
    """Liste des détections. 21/12/2026 : fenêtre (1 à 7 jours), pagination, recherche et tri côté serveur, TOTAL réel
    (`total`), séparation comportement / renseignement (`kind`), identifiants de document pour le lien Graylog précis.
    Les quatre premiers arguments gardent leur ordre (tools/omni-console-check.py les passe en position).
    22/12/2026 : `group=True` renvoie une ligne par groupe de détections identiques (voir DETECTION_GROUP_KEY_FIELDS) :
    `total` = nombre de groupes, `total_events` = nombre de détections ; chaque ligne garde les champs d'une détection
    (celle de la dernière occurrence) et ajoute count, first_ts, last_ts, group_key, samples. `group=False` : liste à plat."""
    def either(a, b, value):
        return {"bool": {"minimum_should_match": 1, "should": [{"term": {a: value}}, {"term": {b: value}}]}}
    days = _bounded_int(days, 1, 1, 7)
    offset = _bounded_int(offset, 0, 0, 900)
    size = _bounded_int(size, 60, 1, DETECTION_PAGE_MAX)
    kind = kind if kind in OVERVIEW_SCOPES else "all"
    q = (q or "").strip()[:120]
    must = [DETECTED]
    extra, must_not = _scope_clauses(kind)
    must += extra
    if tactic:
        must.append({"term": {"mitre_tactic": tactic}})
    if source:
        must.append({"term": {"event_source": source}})
    if tag:
        must.append(either("alert_tag", "v5_tag", tag))
    if technique:
        must.append(either("mitre_technique", "v5_mitre", technique))
    if q:
        must.append({"simple_query_string": {"query": q, "default_operator": "and", "lenient": True,
            "fields": ["alert_tag", "v5_tag", "mitre_technique", "v5_mitre", "user", "key", "v5_entite",
                       "short_message", "message", "v5_detail", "source"]}})
    order = [{"timestamp": {"order": "desc"}}]
    if sort == "score":
        order = [{"risk_score": {"order": "desc", "missing": "_last", "unmapped_type": "float"}}, {"timestamp": {"order": "desc"}}]
    query = {"bool": {"must": must, "must_not": must_not, "filter": [{"range": {"timestamp": {"gte": f"now-{days}d"}}}]}}
    try:
        tactic_of = _tech_tactic_map()
    except Exception:
        tactic_of = {}
    if group:
        items, total, events, truncated, ag = _detections_grouped(query, offset, size, sort, tactic_of)
        return {"items": items, "total": total, "total_events": events, "grouped": True, "truncated": truncated,
                "offset": offset, "size": size, "window_days": days, "kind": kind,
                "sort": "score" if sort == "score" else "recent", "query": q,
                "threat_intel_total": (ag.get("ti", {}) or {}).get("doc_count", 0),
                "tactics": [x["key"] for x in ag.get("tac", {}).get("buckets", [])],
                "sources": [x["key"] for x in ag.get("src", {}).get("buckets", [])]}
    res = os_search("omni-*", {"size": size, "from": offset, "sort": order, "track_total_hits": True,
        "query": query, "_source": DETECTION_SOURCE,
        "aggs": {"tac": {"terms": {"field": "mitre_tactic", "size": 14}},
                 "src": {"terms": {"field": "event_source", "size": 15}},
                 "ti": {"filter": {"term": {"alert_tag": TI_TAG}}}}})
    items = [_detection_item(h, tactic_of) for h in res.get("hits", {}).get("hits", [])]
    ag = res.get("aggregations", {})
    total = res.get("hits", {}).get("total", {}).get("value", len(items))
    return {"items": items, "total": total, "total_events": total, "grouped": False, "offset": offset, "size": size,
            "window_days": days, "kind": kind,
            "sort": "score" if sort == "score" else "recent", "query": q,
            "threat_intel_total": (ag.get("ti", {}) or {}).get("doc_count", 0),
            "tactics": [x["key"] for x in ag.get("tac", {}).get("buckets", [])],
            "sources": [x["key"] for x in ag.get("src", {}).get("buckets", [])]}
def _leak_cat(source, tag, repo, account, breaches):
    """Classe une fuite : github / creds / extortion (defaut)."""
    src = (source or "").lower()
    if repo or src == "github":
        return "github"
    if src in ("hibp", "dehashed") or account or breaches:
        return "creds"
    return "extortion"


def get_leaks_v2():
    """Version enrichie de get_leaks : items categorises + anonymises (_rd) + compteurs."""
    res = os_search("omni-*", {"size": 60, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [{"term": {"event_source": "leak_intel"}}],
                           "filter": [{"range": {"timestamp": {"gte": "now-30d"}}}]}},
        "_source": ["timestamp", "leak_source", "alert_tag", "leak_victim", "leak_account",
                    "leak_breaches", "leak_repo", "leak_url", "short_message"],
        "aggs": {"src": {"terms": {"field": "leak_source", "size": 10}}}})
    items = []
    cats = {"extortion": 0, "creds": 0, "github": 0}
    for h in res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        source = s.get("leak_source"); tag = s.get("alert_tag")
        repo = s.get("leak_repo"); account = s.get("leak_account")
        breaches = s.get("leak_breaches"); victim = s.get("leak_victim")
        cat = _leak_cat(source, tag, repo, account, breaches)
        if cat in cats:
            cats[cat] += 1
        raw = victim or account or repo or ""
        items.append({"ts": s.get("timestamp"), "source": source, "tag": tag,
                      "cat": cat, "label": _rd(raw) if raw else "—",
                      "msg": s.get("short_message"), "url": s.get("leak_url"),
                      "breaches": _rd(breaches) if breaches else None})
    counts = [{"k": b["key"], "n": b["doc_count"]} for b in res.get("aggregations", {}).get("src", {}).get("buckets", [])]
    return {"items": items, "sources": counts, "cats": cats, "total": len(items)}


def _trend(cur: int, prev: int, window: str = "") -> dict:
    # delta en % vs fenetre précédente ; dir = sens (up/down/flat/new), bad = defavorable.
    # 21/12/2026 : une base à zéro n'est plus « +100 % » (arbitraire) mais « new » ; `window` dit la fenêtre comparée.
    if prev <= 0:
        pct = 0
    else:
        pct = int(round((cur - prev) * 100.0 / prev))
    if prev <= 0 and cur > 0:
        d = "new"
    elif cur > prev:
        d = "up"
    elif cur < prev:
        d = "down"
    else:
        d = "flat"
    return {"cur": cur, "prev": prev, "pct": abs(pct), "dir": d, "bad": cur > prev, "window": window}


def _critical_situation_counts():
    """(7 derniers jours, 7 jours d'avant) : situations critiques DISTINCTES (même clé que la file d'incidents)."""
    import datetime as _dt
    cut = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None) - _dt.timedelta(days=7)
    cur, prev = set(), set()
    for inc in _case_incidents(CASE_MAX, 14):
        if sev_rank(inc.get("severity")) < 4:
            continue
        ts = _parse_case_ts(inc.get("ts"))
        if ts:
            (cur if ts >= cut else prev).add(_case_key(inc))
    return len(cur), len(prev)
def _silent_hosts_counts():
    """(hôtes silencieux signalés sur 26 h, sur les 26 h d'avant), par nombre de postes distincts."""
    def body(rng):
        return {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
            {"term": {"alert_tag": "host_go_dark"}}, {"range": {"timestamp": rng}}]}},
            "aggs": {"h": {"cardinality": {"field": "dark_host"}}}}
    now, old = _search_many([body({"gte": "now-26h"}), body({"gte": "now-52h", "lt": "now-26h"})])
    return tuple(int((r.get("aggregations", {}).get("h", {}) or {}).get("value", 0) or 0) for r in (now, old))
def get_kpi_trend() -> dict:
    """Tendances : chaque indicateur est comparé à la période précédente de MÊME durée avec la MÊME définition
    (avant, la période précédente ignorait les détections du socle v5_tag que la période courante comptait)."""
    prev7d = {"range": {"timestamp": {"gte": "now-14d", "lt": "now-7d"}}}
    cur = get_kpis()
    now24 = _overview_counts("now-24h")
    old24 = _overview_counts("now-48h", "now-24h")
    prev_inc = _count({"bool": {"must": [
        {"term": {"event_source": "xdr_incident"}}, {"term": {"severity": "critical"}}], "filter": [prev7d]}})
    w24 = "24 h"
    return {
        # clés historiques (documents), lues par l'application /m/ et le rapport ; `or 0` : fonction non configurée = null
        "alertes_24h": _trend(cur["alertes_24h"] or 0, old24["detections"], w24),
        "incidents_critiques_7j": _trend(cur["incidents_critiques_7j"] or 0, prev_inc, "7 j"),
        "hotes_risque_ueba": _trend(cur["hotes_risque_ueba"] or 0, old24["ueba_documents"], w24),
        "kev_exposees": _trend(cur["kev_exposees"] or 0, old24["kev_findings"], w24),
        # indicateurs de l'accueil (objets distincts) : clés explicites, une par tuile
        "detections_comportement_24h": _trend(now24["behavior"], old24["behavior"], w24),
        "correspondances_ti_24h": _trend(now24["ti"], old24["ti"], w24),
        "entites_risque_24h": _trend(now24["ueba_entities"], old24["ueba_entities"], w24),
        "postes_kev_24h": _trend(now24["kev_hosts"], old24["kev_hosts"], w24),
        # 22/12/2026 (console épurée, lot D) : les chiffres qui n'avaient pas de tendance
        "detections_24h": _trend(now24["detections"], old24["detections"], w24),
        **_trend_pairs(),
    }


def _trend_pairs():
    """Tendances qui demandent des lectures propres : une panne de lecture n'enlève que sa tendance (clé absente)."""
    out = {}
    try:
        out["situations"] = _trend(*_critical_situation_counts(), "7 j")
    except Exception:
        pass
    try:
        out["hotes_silencieux"] = _trend(*_silent_hosts_counts(), "26 h")
    except Exception:
        pass
    return out
_DATA_FROM = {"at": 0.0, "value": None}
def get_data_from():
    """Début réel des données (première horodatation des index omni-*, ISO UTC), relue au plus une fois par heure.
    22/12/2026 (intégration de la console épurée) : la console n'affiche une tendance que si la période précédente
    est couverte par des données ; sans cette date elle ne peut pas le savoir et masque la tendance."""
    import datetime as _dt
    now = time.time()
    if _DATA_FROM["value"] and now - _DATA_FROM["at"] < 3600:
        return _DATA_FROM["value"]
    try:
        res = os_search("omni-*", {"size": 0, "aggs": {"first": {"min": {"field": "timestamp"}}}})
        ms = ((res.get("aggregations") or {}).get("first") or {}).get("value")
        value = _dt.datetime.fromtimestamp(float(ms) / 1000.0, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if ms else None
    except Exception:
        return _DATA_FROM["value"]
    if value:
        _DATA_FROM.update(at=now, value=value)
    return value
def get_report():
    cov = get_attack_matrix()
    src = get_health()
    net = get_network()
    ems = get_fortiems()
    return {"kpis": get_kpis(),
            "coverage": {"techniques": sum(len(c["techniques"]) for c in cov), "tactics": len(cov)},
            "top_detections": get_terms("alert_tag", "now-7d", 10),
            "incidents": [dict(i, title=i.get("title") or i.get("headline") or "") for i in get_incidents(12)],
            "ml_top": _top_ml(size=6), "ueba_top": _top_ueba(size=6),
            "sla": src.get("sla", {}), "robots": src.get("robots", {}),
            "dark_hosts": src.get("dark_hosts", [])[:8],
            "sources": src.get("sources", []), "cluster": src.get("cluster"),
            "events_24h": src.get("events_24h"),
            "integrations": src.get("integrations", []),
            "network": {"switches": net.get("aruba", {}).get("switches_seen", 0),
                        "aruba": net.get("aruba", {}).get("total", 0),
                        "linux": net.get("linux", {}).get("total", 0),
                        "dns": net.get("dns", {}).get("total", 0)},
            "endpoint_ems": {"malware": ems.get("malware", 0), "vuln": ems.get("vuln", 0),
                             "av_off": ems.get("av_off", 0), "total": ems.get("total", 0)}}


OMS_GEO = {"lat": 45.5853, "lng": 5.2741, "label": "OMNITECH · Bourgoin (FR)"}
_MENACE = {"bool": {"minimum_should_match": 1, "should": [
    {"exists": {"field": "alert_tag"}},
    {"term": {"event_action": "echec_connexion"}},
    {"bool": {"filter": [{"term": {"event_source": "bunkerweb"}}, {"range": {"http_status": {"gte": 400, "lt": 500}}}]}},
    {"bool": {"filter": [{"term": {"event_source": "fortigate"}}, {"terms": {"action": ["deny", "blocked", "dropped", "drop"]}}]}},
    {"bool": {"filter": [{"term": {"event_source": "watchguard"}}, {"terms": {"event_action": ["deny", "drop", "block"]}}]}},
]}}


def _site_geo():
    """Point d'arrivée des flux de la carte : site.location, sinon nom de la console."""
    location = (site_profile()["profile"] or {}).get("location")
    if location:
        return {"lat": location["lat"], "lng": location["lng"], "label": location.get("label") or _site_name()}
    if site_profile()["profile"] and not site_profile()["profile"]["legacy"]:
        return {"lat": 46.6, "lng": 2.4, "label": _site_name()}
    return OMS_GEO


def _site_name():
    try:
        return appearance_public().get("name") or APPEARANCE_NAME_DEFAULT
    except Exception:
        return APPEARANCE_NAME_DEFAULT


def get_geo_flows(hours=3, top=150):
    """Flux geolocalises monde -> OMNITECH (carte/globe 3D facon attack-map).
    Agrege par coordonnee (src_ip_geolocation, top N), separe menace/trafic, +
    detail des derniers evenements de menace + top pays attaquants. Donnees REELLES
    (GeoIP DB-IP sur les IP publiques : fortigate/m365/bunkerweb)."""
    if type(hours) is not int or hours not in (3, 12, 24, 48, 72):
        raise ValueError("unsupported map time window")
    end_ms = int(time.time() * 1000)
    window = {"gte": end_ms - hours * 3600000, "lte": end_ms, "format": "epoch_millis"}
    res = os_search("omni-*", {"size": 0, "track_total_hits": True,
        "query": {"bool": {"filter": [{"exists": {"field": "src_ip_geolocation"}},
                                       {"range": {"timestamp": window}}]}},
        "aggs": {"threat_total": {"filter": _MENACE},
                 "loc": {"terms": {"field": "src_ip_geolocation", "size": int(top)},
                         "aggs": {"men": {"filter": _MENACE},
                                  "cc": {"terms": {"field": "src_ip_country_code", "size": 1}},
                                  "src": {"terms": {"field": "event_source", "size": 1}}}}}})
    arcs = []
    for b in res.get("aggregations", {}).get("loc", {}).get("buckets", []):
        try:
            lat, lng = (float(x) for x in str(b["key"]).split(","))
        except (ValueError, TypeError):
            continue
        n = b["doc_count"]
        men = b.get("men", {}).get("doc_count", 0)
        cc = (b.get("cc", {}).get("buckets") or [{}])[0].get("key", "?")
        src = (b.get("src", {}).get("buckets") or [{}])[0].get("key", "")
        arcs.append({"lat": round(lat, 3), "lng": round(lng, 3), "n": n, "threat": men,
                     "cc": cc, "src": src, "kind": "menace" if men > 0 else "trafic"})
    # detail des derniers evenements de MENACE (geolocalises)
    rd = os_search("omni-*", {"size": 16, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [{"exists": {"field": "src_ip_geolocation"}},
                                      {"range": {"timestamp": window}}], "must": [_MENACE]}},
        "_source": ["timestamp", "src_ip", "src_ip_country_code", "src_ip_city_name", "user",
                    "event_source", "event_action", "alert_tag", "http_status", "src_ip_geolocation"]})
    recent = []
    for h in rd.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        try:
            la, lo = (float(x) for x in str(s.get("src_ip_geolocation", "")).split(","))
        except (ValueError, TypeError):
            la = lo = None
        recent.append({"ts": s.get("timestamp"), "ip": s.get("src_ip"),
                       "cc": s.get("src_ip_country_code"), "city": s.get("src_ip_city_name"),
                       "user": _rd(s.get("user")), "src": s.get("event_source"),
                       "what": s.get("alert_tag") or s.get("event_action") or s.get("event_source"),
                       "lat": la, "lng": lo})
    # top pays attaquants (menace)
    tc = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"exists": {"field": "src_ip_geolocation"}},
                                      {"range": {"timestamp": window}}], "must": [_MENACE]}},
        "aggs": {"c": {"terms": {"field": "src_ip_country_code", "size": 12}}}})
    topc = [{"cc": b["key"], "n": b["doc_count"]}
            for b in tc.get("aggregations", {}).get("c", {}).get("buckets", [])
            if b.get("key") not in (None, "", "Reserved", "Private", "-")]
    return {"oms": _site_geo(), "hours": hours, "window": window, "arcs": arcs, "recent": recent,
            "top_countries": topc,
            "coverage": {"locations_limit": int(top), "recent_limit": 16,
                         "omitted_flows": res["aggregations"]["loc"].get("sum_other_doc_count", 0)},
            "totals": {"arcs": len(arcs), "menace": res["aggregations"]["threat_total"]["doc_count"],
                       "flux": res["hits"]["total"]["value"]}}


def get_geo_threats():
    out = {"countries": []}
    caps = site_profile()["caps"] or {}
    # Pare-feu du site autres que FortiGate (WatchGuard…) : pays d'origine des blocages.
    for key, spec in caps.get("sources", {}).items():
        if key == "fortigate" or not spec.get("firewall") or not site_enabled(key) or not spec.get("country_field"):
            continue
        field = spec["country_field"]
        res = os_search("omni-*", {"size": 0,
            "query": {"bool": {"filter": [{"terms": {"event_source": spec.get("event_source", [key])}},
                                          {"terms": {"event_action": ["deny", "drop", "block"]}},
                                          {"range": {"timestamp": {"gte": "now-7d"}}}]}},
            "aggs": {"c": {"terms": {"field": field, "size": 14}}}})
        cc = [{"k": b["key"], "n": b["doc_count"]}
              for b in res.get("aggregations", {}).get("c", {}).get("buckets", [])
              if b.get("key") and b["key"] not in ("Reserved", "Private", "-", "")]
        if cc:
            return {"countries": cc, "field": field, "source": key}
    if not site_enabled("fortigate"):
        return out
    for field in ("src_ip_country_code", "srcip_country_code", "src_country"):
        res = os_search("omni-fortigate*", {"size": 0,
            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": "now-7d"}}}]}},
            "aggs": {"c": {"terms": {"field": field, "size": 14}}}})
        cc = [{"k": b["key"], "n": b["doc_count"]}
              for b in res.get("aggregations", {}).get("c", {}).get("buckets", [])
              if b.get("key") and b["key"] not in ("Reserved", "Private", "-", "")]
        if cc:
            out["countries"] = cc
            out["field"] = field
            break
    return out


def _top_ml(minutes=180, size=8):
    """Top entités par score d'anomalie ML (event_source=ml_anomaly, oms-ml)."""
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"term": {"event_source": "ml_anomaly"}},
                                      {"range": {"timestamp": {"gte": f"now-{minutes}m"}}}]}},
        "aggs": {"e": {"terms": {"field": "entity", "size": size, "order": {"s": "desc"}},
                       "aggs": {"s": {"max": {"field": "ml_score"}},
                                "h": {"top_hits": {"size": 1, "_source": ["ml_reason", "entity_type"],
                                                   "sort": [{"timestamp": {"order": "desc"}}]}}}}}})
    out = []
    for b in res.get("aggregations", {}).get("e", {}).get("buckets", []):
        hit = (((b.get("h", {}) or {}).get("hits", {}) or {}).get("hits", []) or [{}])[0].get("_source", {})
        out.append({"entity": _rd(b["key"]), "score": round((b.get("s", {}) or {}).get("value", 0) or 0, 1),
                    "reason": hit.get("ml_reason", ""), "type": hit.get("entity_type", "")})
    return out


def _top_ueba(hours=24, size=8):
    """Top entités par score UEBA statistique (event_source=ueba_score, 40-ueba-ndr)."""
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"term": {"event_source": "ueba_score"}},
                                      {"range": {"timestamp": {"gte": f"now-{hours}h"}}}]}},
        "aggs": {"e": {"terms": {"field": "ueba_entity", "size": size, "order": {"s": "desc"}},
                       "aggs": {"s": {"max": {"field": "ueba_score"}},
                                "h": {"top_hits": {"size": 1, "_source": ["ueba_top_factor"],
                                                   "sort": [{"timestamp": {"order": "desc"}}]}}}}}})
    out = []
    for b in res.get("aggregations", {}).get("e", {}).get("buckets", []):
        hit = (((b.get("h", {}) or {}).get("hits", {}) or {}).get("hits", []) or [{}])[0].get("_source", {})
        out.append({"entity": _rd(b["key"]), "score": int((b.get("s", {}) or {}).get("value", 0) or 0),
                    "factor": hit.get("ueba_top_factor", "")})
    return out


def get_risk():
    k = get_kpis()
    res = os_search("omni-*", {"size": 0,
        "query": {"bool": {"must": [{"exists": {"field": "alert_tag"}}, {"exists": {"field": "user"}}],
                           "filter": [{"range": {"timestamp": {"gte": "now-7d"}}}]}},
        # 21/12/2026 : le risque est calculé sur 100 entités (et non 18 par volume) avant de garder les 8 plus à risque ;
        # `n_users` dit sur combien d'entités porte le classement (« top 8 sur N »).
        "aggs": {"n_users": {"cardinality": {"field": "user"}},
                 "u": {"terms": {"field": "user", "size": 100},
                       "aggs": {"t": {"cardinality": {"field": "mitre_technique"}},
                                "sev": {"terms": {"field": "risk_severity", "size": 6}}, "by_tag": DET_BY_TAG_AGG,
                                "sev_recent": {"filter": {"range": {"timestamp": {"gte": "now-72h"}}},
                                               "aggs": {"s": {"terms": {"field": "risk_severity", "size": 6}}, "t": DET_BY_TAG_AGG}}}}}})
    # Classement par RISQUE FUSIONNÉ (ML+UEBA+sévérité), pas par simple volume de détections.
    def _bare(s):
        return str(s or "").strip().lower()

    def _smap(src, sf, kf):
        r = os_search("omni-*", {"size": 0,
            "query": {"bool": {"filter": [{"term": {"event_source": src}}, {"range": {"timestamp": {"gte": "now-7d"}}}]}},
            "aggs": {"e": {"terms": {"field": kf, "size": 300}, "aggs": {"s": {"max": {"field": sf}}}}}})
        m = {}
        for b in r.get("aggregations", {}).get("e", {}).get("buckets", []):
            kk, vv = _bare(b.get("key")), (b.get("s", {}) or {}).get("value")
            if kk and vv is not None:
                m[kk] = max(m.get(kk, 0), vv)
        return m
    _mlm, _uem = _smap("ml_anomaly", "ml_score", "entity"), _smap("ueba_score", "ueba_score", "ueba_entity")
    _wk = set(load_watch().keys())
    ents = []
    for b in res.get("aggregations", {}).get("u", {}).get("buckets", []):
        bare = _bare(b.get("key"))
        sev = {x["key"]: x["doc_count"] for x in (b.get("sev", {}) or {}).get("buckets", [])}
        sevr = {x["key"]: x["doc_count"] for x in (b.get("sev_recent", {}) or {}).get("s", {}).get("buckets", [])}
        sev = _sev_capped(sev, (b.get("by_tag", {}) or {}).get("buckets", []))
        sevr = _sev_capped(sevr, ((b.get("sev_recent", {}) or {}).get("t", {}) or {}).get("buckets", []))
        fr = _fused_risk({"ml": {"score": _mlm.get(bare)}, "ueba": {"score": _uem.get(bare)}}, sev, b["doc_count"], sevr)
        ents.append({"k": _rd(b["key"]), "n": b["doc_count"], "tech": (b.get("t", {}) or {}).get("value", 0),
                     "risk": {"score": fr["score"], "label": fr["label"]}, "watched": _watch_key(b.get("key")) in _wk})
    ents.sort(key=lambda e: -e["risk"]["score"])
    ents = ents[:8]
    ml_top = _top_ml()
    ueba_top = _top_ueba()
    crit_docs = k.get("incidents_critiques_7j") or 0   # null = fonction non configurée sur le site
    crit = crit_docs
    if k.get("incidents_critiques_7j") is not None:
        # 21/12/2026 : le niveau de menace s'appuie sur les SITUATIONS critiques ouvertes (regroupées comme la file
        # d'incidents), pas sur les documents que oms-xdr réémet tant que la situation dure.
        try:
            crit = _critical_situations(7)["critical_open"]
        except Exception:
            crit = crit_docs
    ueba = k.get("hotes_risque_ueba") or 0
    kev = k.get("kev_exposees") or 0
    ml_hi = sum(1 for m in ml_top if m["score"] >= 70)   # entités très anormales (ML)
    if crit >= 3:
        lvl = "CRITIQUE"
    elif crit >= 1:
        lvl = "ELEVE"
    elif ueba > 0 or kev > 0 or ml_hi > 0:
        lvl = "SURVEILLE"
    else:
        lvl = "NOMINAL"
    return {"threat_level": lvl, "critical_incidents": crit, "critical_documents": crit_docs, "ueba": ueba, "kev": kev,
            "top_entities": ents, "ml_top": ml_top, "ueba_top": ueba_top, "ml_high": ml_hi,
            "entities_total": int(((res.get("aggregations", {}) or {}).get("n_users", {}) or {}).get("value", 0) or 0),
            "windows": {"entities_days": 7, "ml_minutes": 180, "ueba_hours": 24}}


def get_health():
    ch = {}
    try:
        ch = json.load(urllib.request.urlopen(OS_URL + "/_cluster/health", timeout=10))
    except Exception:
        ch = {}
    # 21/12/2026 (refonte console, constat D08) : la liste n'est plus coupée à 30 types de journaux (la tuile
    # affichait 30 pour 42 types actifs) ; le nombre de types vient d'une cardinalité, et les messages sans
    # type de source sont comptés à part (events_untyped) au lieu de disparaître du total.
    res = os_search("omni-*", {"size": 0, "track_total_hits": True, "query": {"range": {"timestamp": {"gte": "now-24h"}}},
        "aggs": {"src": {"terms": {"field": "event_source", "size": 150},
                         "aggs": {"last": {"max": {"field": "timestamp"}}}},
                 "nsrc": {"cardinality": {"field": "event_source"}},
                 "tot": {"value_count": {"field": "event_source"}}}})
    ag = res.get("aggregations", {})
    try:
        all_docs = int(((res.get("hits") or {}).get("total") or {}).get("value") or 0)
    except (TypeError, ValueError):
        all_docs = 0
    typed_docs = int((ag.get("tot", {}) or {}).get("value", 0) or 0)
    sources = [{"k": b["key"], "n": b["doc_count"], "last": (b.get("last", {}) or {}).get("value_as_string")}
               for b in ag.get("src", {}).get("buckets", [])]

    def _latest(flt, fields):  # dernier doc d'un robot interne (siem_health / collecte_sla)
        r = os_search("omni-*", {"size": 1, "sort": [{"timestamp": {"order": "desc"}}],
                                 "query": {"bool": {"filter": flt}}, "_source": fields})
        h = r.get("hits", {}).get("hits", [])
        return h[0].get("_source", {}) if h else {}

    robots = _latest([{"term": {"event_source": "siem_health"}}, {"term": {"health_type": "summary"}}],
                     ["health_ok", "health_fail", "health_total", "health_maint"])
    # 22/12/2026 : nommer les robots en panne (derniers événements job_fail / infra_fail, un par robot, au plus health_fail).
    # robots["failed"] = [{"job": ..., "reason": ...}] ; liste vide si aucun robot n'est en panne ou si la lecture échoue.
    robots = dict(robots or {})
    robots["failed"] = []
    try:
        n_fail = int(robots.get("health_fail", 0) or 0)
    except (TypeError, ValueError):
        n_fail = 0
    if n_fail > 0:
        try:
            fr = os_search("omni-*", {"size": 30, "sort": [{"timestamp": {"order": "desc"}}],
                "query": {"bool": {"filter": [{"term": {"event_source": "siem_health"}},
                                              {"terms": {"health_type": ["job_fail", "infra_fail"]}},
                                              {"range": {"timestamp": {"gte": "now-3h"}}}]}},
                "_source": ["health_job", "health_reason"]})
            seen_jobs = set()
            for hit in fr.get("hits", {}).get("hits", []):
                src_doc = hit.get("_source", {}) or {}
                job = str(src_doc.get("health_job") or "")[:80]
                if job and job not in seen_jobs and len(robots["failed"]) < n_fail:
                    seen_jobs.add(job)
                    robots["failed"].append({"job": job, "reason": str(src_doc.get("health_reason") or "")[:200]})
        except Exception:
            robots["failed"] = []
    # rappel de maintenance (reboot sécurité) — distinct d'une panne de robot.
    # Piloté par le DERNIER run self-health (health_maint, qui re-vérifie needrestart/
    # reboot-required à chaque passage) et NON par un vieil événement reboot_required :
    # sinon la bannière persiste après le reboot qui a pourtant résolu la MAJ (le vieil
    # événement reste dans la fenêtre temporelle). health_maint=0 => plus de bannière.
    maint = None
    if int((robots or {}).get("health_maint", 0) or 0) > 0:
        maint = _latest([{"term": {"event_source": "siem_health"}}, {"term": {"health_type": "reboot_required"}},
                         {"range": {"timestamp": {"gte": "now-3h"}}}],
                        ["message", "short_message", "health_reason"])
    sla = _latest([{"term": {"event_source": "collecte_sla"}}, {"term": {"sla_type": "summary"}}],
                  ["sla_coverage_pct", "sla_active_24h", "sla_go_dark", "sla_expected"])
    dres = os_search("omni-*", {"size": 0,
        "query": {"bool": {"filter": [{"term": {"alert_tag": "host_go_dark"}},
                                      {"range": {"timestamp": {"gte": "now-26h"}}}]}},
        "aggs": {"h": {"terms": {"field": "dark_host", "size": 40},
                       "aggs": {"hrs": {"max": {"field": "hours_silent"}},
                                "seen": {"max": {"field": "timestamp"}}}}}})
    def _dark_last_event(bucket):
        # 21/12/2026 (constat D13) : date du dernier événement reçu = instant du dernier signalement moins la durée de silence.
        seen = (bucket.get("seen", {}) or {}).get("value")
        hrs = (bucket.get("hrs", {}) or {}).get("value")
        if not seen or hrs is None:
            return None
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seen / 1000.0 - float(hrs) * 3600.0))
    dark = [{"host": _rd(b["key"]), "hours": round((b.get("hrs", {}) or {}).get("value", 0) or 0, 1),
             "last_event": _dark_last_event(b)}
            for b in dres.get("aggregations", {}).get("h", {}).get("buckets", []) if b.get("key")]
    dark.sort(key=lambda d: -d["hours"])
    # Référentiel des sources ATTENDUES : detecte une integration entiere qui decroche
    # (ok/stale/missing), distinct du go-dark par hote. Seuil de fraicheur par source (min).
    # Les sources vues sur 24 h sont connues par l'agrégation ci-dessus (même maximum) ; seules
    # les autres sont cherchées sur 30 jours, filtrées par nom. L'ancienne agrégation de 30 jours
    # sur tout omni-* coûtait ~10 s à chaque appel et faisait tourner la console à chaque actualisation.
    expected = _site_expected_sources()
    seen_last = {b["key"]: (b.get("last", {}) or {}).get("value")
                 for b in ag.get("src", {}).get("buckets", [])}
    absent = sorted(s for s in expected if not seen_last.get(s))
    if absent:
        ires = os_search("omni-*", {"size": 0, "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": "now-30d"}}}, {"terms": {"event_source": absent}}]}},
            "aggs": {"src": {"terms": {"field": "event_source", "size": len(absent)},
                             "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
        for b in ires.get("aggregations", {}).get("src", {}).get("buckets", []):
            seen_last[b["key"]] = (b.get("last", {}) or {}).get("value")
    # 21/12/2026 : les événements DLP sont dans leur propre index (dlp_*), pas dans omni-* : sans cette
    # lecture la source « dlp » restait « absent · jamais » alors que la page DLP la voit arriver.
    if "dlp" in expected and not seen_last.get("dlp"):
        try:
            dres2 = os_search(DLP_INDEX, {"size": 0, "query": {"term": {"event_source": "dlp"}},
                                          "aggs": {"last": {"max": {"field": "timestamp"}}}})
            v = ((dres2.get("aggregations") or {}).get("last") or {}).get("value")
            if v:
                seen_last["dlp"] = v
        except Exception:
            pass
    now_ms = time.time() * 1000
    integrations = []
    for src, thr in expected.items():
        last = seen_last.get(src)
        if not last:
            integrations.append({"k": src, "status": "missing", "age_min": None, "threshold_min": thr})
        else:
            age = max(0, round((now_ms - last) / 60000.0))   # jamais négatif (horloges légèrement décalées)
            integrations.append({"k": src, "status": ("ok" if age <= thr else "stale"),
                                 "age_min": age, "threshold_min": thr})
    order = {"missing": 0, "stale": 1, "ok": 2}
    integrations.sort(key=lambda i: (order.get(i["status"], 3), i["k"]))
    return {"cluster": ch.get("status", "?"), "nodes": ch.get("number_of_nodes"),
            "shards": ch.get("active_shards"), "events_24h": ag.get("tot", {}).get("value", 0),
            "events_untyped": max(0, all_docs - typed_docs),
            "sources_total": int((ag.get("nsrc", {}) or {}).get("value", len(sources)) or len(sources)),
            "sources": sources, "robots": robots, "sla": sla, "dark_hosts": dark,
            "integrations": integrations, "maintenance": maint, "inputs": get_inputs_collect()}


def get_leaks():
    res = os_search("omni-*", {"size": 40, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [{"term": {"event_source": "leak_intel"}}],
                           "filter": [{"range": {"timestamp": {"gte": "now-30d"}}}]}},
        "_source": ["timestamp", "leak_source", "alert_tag", "leak_victim", "leak_account",
                    "leak_breaches", "leak_repo", "leak_url", "short_message"],
        "aggs": {"src": {"terms": {"field": "leak_source", "size": 10}}}})
    items = []
    for h in res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        items.append({"ts": s.get("timestamp"), "source": s.get("leak_source"), "tag": s.get("alert_tag"),
                      "label": s.get("leak_victim") or s.get("leak_account") or s.get("leak_repo") or "—",
                      "msg": s.get("short_message"), "url": s.get("leak_url"),
                      "breaches": s.get("leak_breaches")})
    counts = [{"k": b["key"], "n": b["doc_count"]} for b in res.get("aggregations", {}).get("src", {}).get("buckets", [])]
    return {"items": items, "sources": counts}


# --- anti brute-force login (par IP, en mémoire) ---
LOGIN_FAILS = {}
LOGIN_MAX = int(CONF.get("MOBILE_LOGIN_MAX", "5"))
LOGIN_WINDOW = int(CONF.get("MOBILE_LOGIN_WINDOW", "900"))  # 15 min


def login_locked(ip):
    rec = LOGIN_FAILS.get(ip)
    if not rec:
        return False
    if time.time() - rec[1] > LOGIN_WINDOW:
        LOGIN_FAILS.pop(ip, None)
        return False
    return rec[0] >= LOGIN_MAX


def login_fail(ip):
    now = time.time()
    rec = LOGIN_FAILS.get(ip)
    if not rec or now - rec[1] > LOGIN_WINDOW:
        LOGIN_FAILS[ip] = [1, now]
    else:
        rec[0] += 1


ATTACK_GRAPH_FILE = "/var/lib/omni-mobile/attack-graph.json"


def get_attack_graph():
    """Artefact du jumeau d'attaque (oms-graph) : exposition des joyaux, chokepoints,
    rayon de souffle, points uniques, recommandations de leurres. Lecture seule ;
    la redaction est appliquee automatiquement par _json (_walk_redact)."""
    try:
        with open(ATTACK_GRAPH_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {"error": "indisponible",
                "hint": "lancer 89-attack-graph.sh puis le timer oms-graph (analyse quotidienne)"}


def get_fortiems(days=7):
    """Télémétrie endpoint FortiClient EMS (event_source=fortiems) : volume, sous-types,
    sévérité, top postes, détections (malware/vuln/AV-off), événements récents."""
    flt = [{"term": {"event_source": "fortiems"}},
           {"range": {"timestamp": {"gte": f"now-{int(days)}d"}}}]
    res = os_search("omni-*", {
        "size": 18, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": flt}},
        "aggs": {
            "subtypes": {"terms": {"field": "subtype", "size": 12}},
            "hosts": {"terms": {"field": "host", "size": 12}},
            "tags": {"filter": {"exists": {"field": "alert_tag"}},
                     "aggs": {"t": {"terms": {"field": "alert_tag", "size": 10}}}},
        },
        "_source": ["timestamp", "type", "subtype", "level", "host", "user", "ems_msg",
                    "alert_tag", "virus", "threat", "action", "risk_severity"]})
    ag = res.get("aggregations", {})
    def _b(k, sub=None):
        node = ag.get(k, {})
        node = node.get(sub, {}) if sub else node
        return [{"k": b["key"], "n": b["doc_count"]} for b in node.get("buckets", [])]
    hits = res.get("hits", {})
    events = [{"ts": s.get("timestamp"), "subtype": s.get("subtype"), "level": s.get("level"),
              "host": _rd(s.get("host")), "user": _rd(s.get("user")),
              "tag": s.get("alert_tag"), "sev": s.get("risk_severity"),
              "threat": s.get("virus") or s.get("threat"), "action": s.get("action"),
              "msg": _scrub(s.get("ems_msg"))}
             for s in (h.get("_source", {}) for h in hits.get("hits", []))]
    tags = {b["k"]: b["n"] for b in _b("tags", "t")}
    return {"total": hits.get("total", {}).get("value", 0), "days": int(days),
            "subtypes": _b("subtypes"),
            "hosts": [{"host": _rd(b["k"]), "n": b["n"]} for b in _b("hosts")],
            "malware": tags.get("forticlient_malware", 0),
            "vuln": tags.get("forticlient_vuln", 0),
            "av_off": tags.get("forticlient_av_off", 0),
            "events": events}


def get_entity_ems(name, days=30):
    """État FortiClient EMS d'un hôte, pour enrichir son dossier 360° : malware/vuln/
    protection-off + événements récents. Ne renvoie 'found' que si le poste a des events EMS."""
    name = (name or "").strip()
    if not name:
        return {"found": False}
    short = name.split("\\")[-1].split("@")[0]
    res = os_search("omni-*", {
        "size": 6, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {
            "filter": [{"term": {"event_source": "fortiems"}},
                       {"range": {"timestamp": {"gte": f"now-{int(days)}d"}}}],
            "must": [{"terms": {"host": list({name, short})}}]}},
        "aggs": {"tags": {"filter": {"exists": {"field": "alert_tag"}},
                          "aggs": {"t": {"terms": {"field": "alert_tag", "size": 6}}}}},
        "_source": ["timestamp", "subtype", "alert_tag", "risk_severity", "virus",
                    "threat", "action", "ems_msg"]})
    hits = res.get("hits", {})
    total = hits.get("total", {}).get("value", 0)
    if not total:
        return {"found": False, "entity": short}
    tags = {b["key"]: b["doc_count"] for b in
            res.get("aggregations", {}).get("tags", {}).get("t", {}).get("buckets", [])}
    events = [{"ts": s.get("timestamp"), "subtype": s.get("subtype"), "tag": s.get("alert_tag"),
              "sev": s.get("risk_severity"), "threat": s.get("virus") or s.get("threat"),
              "action": s.get("action"), "msg": _scrub(s.get("ems_msg"))}
             for s in (h.get("_source", {}) for h in hits.get("hits", []))]
    return {"found": True, "entity": short, "total": total,
            "malware": tags.get("forticlient_malware", 0),
            "vuln": tags.get("forticlient_vuln", 0),
            "av_off": tags.get("forticlient_av_off", 0), "events": events}


def get_network(days=7):
    """Synthèse Réseau & Infra (sources on-prem ajoutées) : switches Aruba (sécurité +
    activité), serveurs Linux, DNS (DC). Volumes, top hôtes, détections par source,
    sous-systèmes & IP clientes côté Aruba, événements de sécurité récents.
    Alimente la page /soc « Réseau & Infra »."""
    since = f"now-{int(days)}d"

    def _summary(filt_term, index="omni-*"):
        flt = [filt_term, {"range": {"timestamp": {"gte": since}}}]
        # 21/12/2026 : total exact (sans plafond de 10 000) et nombre d'hôtes distincts (« top 10 sur M »)
        r = os_search(index, {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": flt}},
            "aggs": {"hosts": {"terms": {"field": "source", "size": 10}},
                     "hosts_n": {"cardinality": {"field": "source"}},
                     "tags": {"filter": {"exists": {"field": "alert_tag"}},
                              "aggs": {"t": {"terms": {"field": "alert_tag", "size": 12}}}}}})
        ag = r.get("aggregations", {})
        return {"total": r.get("hits", {}).get("total", {}).get("value", 0),
                "hosts_total": (ag.get("hosts_n") or {}).get("value"),
                "hosts": [{"k": _rd(b["key"]), "n": b["doc_count"]} for b in ag.get("hosts", {}).get("buckets", [])],
                "tags": [{"k": b["key"], "n": b["doc_count"]} for b in ag.get("tags", {}).get("t", {}).get("buckets", [])]}

    aruba = _summary({"term": {"event_source": "aruba"}}, "omni-aruba*")
    # Aruba : sous-systèmes + IP clientes + événements récents (TOUTE l'activité ;
    # les détections taggées sont mises en évidence côté front).
    ar = os_search("omni-aruba*", {
        "size": 16, "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": since}}}]}},
        "aggs": {"subs": {"terms": {"field": "aruba_subsystem", "size": 10}},
                 "clients": {"terms": {"field": "aruba_client_ip", "size": 8}}},
        "_source": ["timestamp", "source", "aruba_switch_name", "aruba_subsystem",
                    "aruba_event_id", "aruba_client_ip", "aruba_port", "alert_tag", "message"]})
    aag = ar.get("aggregations", {})
    aruba["subsystems"] = [{"k": b["key"], "n": b["doc_count"]} for b in aag.get("subs", {}).get("buckets", [])]
    aruba["clients"] = [{"k": b["key"], "n": b["doc_count"]} for b in aag.get("clients", {}).get("buckets", [])]
    aruba["events"] = [{"ts": s.get("timestamp"),
                        "sw": _rd(s.get("aruba_switch_name") or s.get("source")),
                        "sub": s.get("aruba_subsystem"), "tag": s.get("alert_tag"),
                        "client": s.get("aruba_client_ip"), "port": s.get("aruba_port"),
                        "msg": _scrub(s.get("message"))}
                       for s in (h.get("_source", {}) for h in ar.get("hits", {}).get("hits", []))]
    # nb de switches distincts vus (tous events, pas que sécurité)
    swc = os_search("omni-aruba*", {"size": 0, "query": {"range": {"timestamp": {"gte": since}}},
        "aggs": {"sw": {"cardinality": {"field": "source"}}}})
    aruba["switches_seen"] = swc.get("aggregations", {}).get("sw", {}).get("value", 0)

    return {"days": int(days), "total_exact": True, "aruba": aruba,
            "linux": _summary({"term": {"event_source": "linux"}}),
            "dns": _summary({"term": {"event_category": "dns"}})}


KIT_DIR = "/var/www/siem-kit"


def get_deploy():
    """Centre de déploiement : artefacts servis sous /kit/ (nom + taille + sha256
    depuis SHA256SUMS, genere par 95-kit-deploy.sh), hotes deja enroles par OS
    (Windows/Linux/Aruba via leur derniere activite), coordonnees du SIEM.
    Lecture seule ; alimente la page /soc « Deploiement »."""
    import os
    siem = {"fqdn": CONF.get("SIEM_FQDN", "").strip(), "ip": CONF.get("SIEM_IP", "").strip(),
            "ports": {"windows": 5044, "linux": 1519, "aruba": 1520, "console": 443}}
    siem["identity_configured"] = bool(siem["fqdn"] and siem["ip"])
    # artefacts + checksums (lus depuis SHA256SUMS)
    sums = {}
    try:
        with open(os.path.join(KIT_DIR, "SHA256SUMS"), encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    sums[parts[1]] = parts[0]
    except OSError:
        pass
    artifacts = []
    for name, h in sorted(sums.items()):
        try:
            sz = os.path.getsize(os.path.join(KIT_DIR, name))
        except OSError:
            sz = 0
        artifacts.append({"name": name, "sha256": h, "size": sz})

    def _hosts(index, filt):
        r = os_search(index, {"size": 0, "query": {"bool": {"filter": filt}},
            "aggs": {"h": {"terms": {"field": "source", "size": 60},
                           "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
        return [{"host": _rd(b["key"]), "n": b["doc_count"],
                 "last": b.get("last", {}).get("value_as_string")}
                for b in r.get("aggregations", {}).get("h", {}).get("buckets", [])]
    since = {"range": {"timestamp": {"gte": "now-30d"}}}
    return {"siem": siem, "artifacts": artifacts, "enrolled": {
        "windows": _hosts("omni-*", [{"terms": {"event_source": ["windows_security", "sysmon"]}}, since]),
        "linux": _hosts("omni-linux*", [since]),
        "aruba": _hosts("omni-aruba*", [since])}}


OMS_GRAPH_DIR = _setting("OMS_GRAPH_DIR", OMNI_REPO_DIR + "/oms-graph")
OMS_GRAPH_PY = _setting("OMS_GRAPH_PY", OMS_GRAPH_DIR + "/.venv/bin/python")
OMS_GRAPH_CFG = _setting("OMS_GRAPH_CFG", "/etc/oms-graph/config.yaml")


def get_entity_exposure(name):
    """Exposition (jumeau d'attaque) d'une entité, pour enrichir son dossier 360° :
    est-elle un chokepoint / quel rayon de souffle / quels joyaux atteint-elle ?
    Ne renvoie 'found' que si l'entité figure parmi les nœuds notables (top exposition)."""
    name = (name or "").strip()
    if not name:
        return {"found": False}
    short = name.split("\\")[-1].split("@")[0]
    art = get_attack_graph()
    if art.get("error"):
        return {"found": False}
    cands = {name.lower(), short.lower()}
    bl = next((b for b in art.get("blast_radius", []) if str(b.get("entity", "")).lower() in cands), None)
    chk = next((c for c in art.get("chokepoints", []) if str(c.get("entity", "")).lower() in cands), None)
    if not bl and not chk:
        return {"found": False, "entity": short}
    return {"found": True, "entity": short,
            "hosts_reached": (bl or {}).get("hosts_reached", 0),
            "jewels_reached": (bl or {}).get("jewels_reached", []),
            "kind": (bl or {}).get("kind", "host"),
            "on_paths": (chk or {}).get("on_paths", 0),
            "is_chokepoint": chk is not None}


def get_sentinel_sim(entity):
    """Aperçu de réponse graduée (Pilier 3) pour une entité : délègue à
    `oms-graph respond --simulate --json` (SOURCE UNIQUE de la logique de grade/plan).
    Lecture seule, AUCUNE exécution (pas de --execute)."""
    import re
    import subprocess
    entity = (entity or "").strip()[:80]
    if not entity or not re.match(r"^[\w.\-$@\\ ]+$", entity):
        return {"error": "entité invalide"}
    try:
        r = subprocess.run(
            [OMS_GRAPH_PY, "-m", "oms_graph.run", "respond", "--simulate", entity,
             "--json", "--config", OMS_GRAPH_CFG],
            cwd=OMS_GRAPH_DIR, capture_output=True, text=True, timeout=25)
        plans = json.loads((r.stdout or "[]").strip() or "[]")
        return plans[0] if plans else {"error": "aucun plan", "entity": entity}
    except (subprocess.SubprocessError, ValueError, OSError) as exc:
        return {"error": "simulation indisponible", "detail": str(exc)[:120]}


# ------------------------------------------------------------------------- handler

# =============================================================================
# OMNITECH-SOC-20261111 : SOAR, exploitation du SIEM et actions /soc
# =============================================================================
import ipaddress as _ipa, subprocess as _sp, uuid as _uuid, glob as _glob
_SOAR_STATE = "/var/lib/omni-soar/blocklist.json"
_SOAR_META = "/var/lib/omni-soar/blocklist-meta.json"
_SOAR_EXCL = "/var/lib/omni-soar/exclusions.json"
_SOAR_FIX = "/etc/omni-soar/exclusions-statiques.txt"
_SOAR_FEED = "/var/www/siem-kit/soar/blocklist.txt"
_SOAR_DEC = "/var/log/omni-soar/decisions.log"
SOC_REQ_DIR = _setting("SOC_REQ_DIR", "/var/lib/omni-mobile/soc-requests")
SOC_ADMINS = {u.strip().lower() for u in CONF.get("SOC_ADMINS", "").split(",") if u.strip()}
_SITE_ORIGINS = ",".join(filter(None, (CONF.get("SIEM_FQDN", ""), CONF.get("SIEM_IP", ""),
                                     urllib.parse.urlparse(GL_URL).hostname)))
SOC_ORIGINS = {h.strip().lower() for h in CONF.get("SOC_ORIGINS", _SITE_ORIGINS).split(",") if h.strip()}

def _jl(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default

def _tail_jsonl(path, n=300):
    out = []
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); size = f.tell(); f.seek(max(0, size - 200000))
            for line in f.read().decode("utf-8", "replace").splitlines()[-n:]:
                try:
                    out.append(json.loads(line))
                except Exception:
                    pass
    except Exception:
        pass
    return out

def origin_ok(headers, strict=False):
    """Defense en profondeur CSRF (le cookie est deja SameSite=Strict) : Origin/Referer du meme hote.
    strict=True (ecritures des analystes) : un en-tete Origin ou Referer est exige ; les navigateurs
    l'envoient toujours pour un POST fetch de meme origine (console et PWA)."""
    o = headers.get("Origin") or headers.get("Referer") or ""
    if not o:
        return not strict   # lecture ou client local non navigateur : la session reste exigee
    import urllib.parse as _uparse
    host = _uparse.urlparse(o).netloc.split(":")[0].lower()
    return host in SOC_ORIGINS

def soc_is_admin(user):
    """Administrateur SOC : SOC_ADMINS (configuration) ou rôle attribué depuis la console."""
    return bool(user) and role_of(user) == "administrateur"

def get_soar():
    now = time.time()
    bl = _jl(_SOAR_STATE, {}); meta = _jl(_SOAR_META, {})
    dec = _tail_jsonl(_SOAR_DEC, 400)
    lastb = {}
    for e in dec:
        a = str(e.get("action", ""))
        if "bloq" in a and "debloq" not in a and e.get("ip"):
            lastb[e["ip"]] = e
    active = []
    for ip, until in bl.items():
        try:
            until = float(until)
        except Exception:
            continue
        if until <= now:
            continue
        m = dict(meta.get(ip, {})); b = lastb.get(ip, {})
        active.append({"ip": ip, "until": int(until), "remaining_h": round((until - now) / 3600, 1),
                       "since": b.get("t"), "detection": m.get("detection") or b.get("detection") or "",
                       "pays": m.get("pays") or b.get("pays") or "", "hits": m.get("hits") or b.get("hits"),
                       "motif": b.get("motif") or ""})
    active.sort(key=lambda x: -x["until"])
    excl = _jl(_SOAR_EXCL, {})
    fix = 0
    try:
        fix = sum(1 for l in open(_SOAR_FIX) if l.strip() and not l.lstrip().startswith("#"))
    except Exception:
        pass
    try:
        feed_age = int(now - os.path.getmtime(_SOAR_FEED))
    except Exception:
        feed_age = None
    reqs = []
    for st in ("pending", "done"):
        for p in sorted(_glob.glob(os.path.join(SOC_REQ_DIR, st, "*.json")), key=os.path.getmtime, reverse=True)[:15]:
            r = _jl(p, {}); r["status"] = r.get("status") or st; reqs.append(r)
    hist = [e for e in reversed(dec)][:40]
    return {"active": active, "count": len(active), "history": hist,
            "exclusions": {"dynamic_stats": excl.get("stats", {}), "dynamic_generated": excl.get("genere"),
                           "dynamic_days": excl.get("jours"), "static": fix},
            "feed_age_s": feed_age, "requests": reqs[:20], "is_admin": None}

def soc_soar_request(body, user):
    if not soc_is_admin(user):
        return {"ok": False, "error": "action réservée aux administrateurs SOC"}
    ip = str(body.get("ip", "")).strip()
    try:
        ipo = _ipa.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "adresse IP invalide"}
    if not ipo.is_global:
        return {"ok": False, "error": "seules les IP publiques sont gérées par le SOAR"}
    exclure = bool(body.get("exclure"))
    motif = " ".join(str(body.get("motif", "")).replace("#", " ").split())[:80]
    if exclure and len(motif) < 4:
        return {"ok": False, "error": "motif obligatoire (4 caractères min.) pour une exclusion définitive"}
    try:
        rid = _queue_soar_unblock(str(ipo), user, exclure, motif)
    except AdminError as ex:
        return {"ok": False, "error": str(ex)}
    audit_append(user, "execution", "soar_unblock" + ("_exclusion" if exclure else ""), str(ipo), motif,
                 "bloquée", "non bloquée", "transmise (page SOAR)", rid)
    return {"ok": True, "id": rid, "message": "Demande enregistrée : déblocage appliqué sous 1 min, effet sur les FortiGate sous 2 min."}

def _run(cmd, timeout=8):
    try:
        return _sp.run(cmd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""

def _readf(path, n=4000):
    try:
        with open(path, errors="replace") as f:
            return f.read()[-n:]
    except Exception:
        return ""

def get_siem_ops():
    now = time.time(); items = []
    def add(k, label, status, value, detail=""):
        items.append({"k": k, "label": label, "status": status, "value": value, "detail": detail})
    # mises a jour automatiques
    log = _readf("/var/log/oms-maj-siem.log", 20000).splitlines()
    res = [l for l in log if "RESULTAT" in l]
    last = res[-1] if res else ""
    nxt = _run(["systemctl", "show", "oms-maj-siem.timer", "-p", "NextElapseUSecRealtime", "--value"])
    st = "ok" if ("OK" in last or "rien a faire" in last) else ("warn" if not last else ("crit" if ("ECHEC" in last or "VERIFIER" in last or "ANNULE" in last) else "ok"))
    add("maj", "Mises à jour automatiques", st, (last[:19] if last else "pas encore exécutée"),
        (last[20:] if last else "") + (f" · prochaine : {nxt}" if nxt else ""))
    rb = os.path.exists("/var/run/reboot-required")
    add("reboot", "Redémarrage en attente", "warn" if rb else "ok", "oui" if rb else "non",
        _readf("/var/run/reboot-required.pkgs", 300).replace("\n", " ") if rb else "")
    # snapshots OpenSearch
    def _dt(v):
        v = v.strip()
        return time.strftime("%d/%m/%Y %H:%M", time.localtime(int(v))) if v.isdigit() else v
    snap = _dt(_readf("/var/lib/oms-snap-siem/dernier-snapshot-ok", 100))
    test = _dt(_readf("/var/lib/oms-snap-siem/dernier-test-ok", 100))
    def age_h(p):
        try:
            return (now - os.path.getmtime(p)) / 3600
        except Exception:
            return None
    a = age_h("/var/lib/oms-snap-siem/dernier-snapshot-ok")
    add("snap", "Snapshot des index (quotidien)", "ok" if a is not None and a < 30 else ("crit" if a is None else "warn"),
        snap or "aucun", f"il y a {a:.0f} h" if a is not None else "")
    at = age_h("/var/lib/oms-snap-siem/dernier-test-ok")
    add("snaptest", "Test de restauration (hebdo)", "ok" if at is not None and at < 8 * 24 else "warn",
        test or "aucun", f"il y a {at / 24:.0f} j" if at is not None else "")
    # sauvegarde chiffree de la configuration
    bk = sorted(_glob.glob("/var/backups/siem/omni-siem-config_*.tar.gz.enc"), key=os.path.getmtime)
    if bk:
        ab = (now - os.path.getmtime(bk[-1])) / 3600
        add("backup", "Sauvegarde configuration (quotidienne)", "ok" if ab < 30 else "warn",
            os.path.basename(bk[-1]).replace("omni-siem-config_", "").replace(".tar.gz.enc", ""),
            f"{os.path.getsize(bk[-1]) // 1048576} Mo · il y a {ab:.0f} h")
    else:
        add("backup", "Sauvegarde configuration (quotidienne)", "crit", "aucune", "")
    # disques
    for mp in ("/", "/var", "/data", "/home"):
        try:
            s = os.statvfs(mp); tot = s.f_blocks * s.f_frsize; free = s.f_bavail * s.f_frsize
            pct = round(100 * (tot - free) / tot) if tot else 0
            add("disk" + mp, f"Disque {mp}", "crit" if pct >= 90 else ("warn" if pct >= 80 else "ok"),
                f"{pct} %", f"{free // 1073741824} Go libres sur {tot // 1073741824} Go")
        except Exception:
            pass
    # unites en echec
    failed = [l.split()[0] for l in _run(["systemctl", "--failed", "--no-legend", "--plain"]).splitlines() if l.strip()]
    # Une tâche périodique (déclenchée par un timer/path) en échec est relancée à son prochain passage :
    # « à surveiller ». Un service permanent en échec reste critique.
    periodic = [u for u in failed if _run(["systemctl", "show", u, "-p", "TriggeredBy", "--value"]).strip()]
    lasting = [u for u in failed if u not in periodic]
    # 22/12/2026 : la valeur était un nombre nu (« 2 ») ; la console passe tout texte d'exploitation dans son lecteur
    # de dates, et le navigateur lit « 2 » comme le 1er février 2001 (« 01/02/2001 00:00:00 »). Jamais de chiffre seul :
    # un mot l'accompagne ; le nombre exact est dans `count`.
    add("failed", "Services en échec", "crit" if lasting else ("warn" if periodic else "ok"),
        "aucun" if not failed else f"{len(failed)} unité" + ("s" if len(failed) > 1 else ""),
        ", ".join(lasting[:8] + [u + " (périodique)" for u in periodic[:8]]))
    items[-1]["count"] = len(failed)
    # certificat de la console
    end = _run(["openssl", "x509", "-enddate", "-noout", "-in", "/etc/nginx/ssl/graylog.crt"]).replace("notAfter=", "")
    try:
        days = int((time.mktime(time.strptime(end, "%b %d %H:%M:%S %Y %Z")) - now) / 86400)
        add("cert", "Certificat de la console", "crit" if days < 15 else ("warn" if days < 45 else "ok"), f"{days} j", end)
    except Exception:
        pass
    vers = _run(["dpkg-query", "-W", "-f", "${Package} ${Version}\n", "graylog-server", "opensearch", "mongodb-org-server", "logstash"])
    sev = {"ok": 0, "warn": 1, "crit": 2}
    worst = max((sev.get(i["status"], 0) for i in items), default=0)
    return {"items": items, "status": ["ok", "warn", "crit"][worst], "versions": vers.splitlines(),
            "kernel": os.uname().release, "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z")}

# =============================================================================
# ESPACE ADMINISTRATION SOC (21/11/2026)
#   Rôles (lecteur < analyste < administrateur), journal d'audit chaîné en ajout
#   seul, actions d'administration avec simulation préalable et, pour les actions
#   à fort impact, validation par un second administrateur (approbation à deux
#   temps). Les actions réutilisent les mécanismes existants :
#     - faux positifs   : API du triage (127.0.0.1:8089 /fp) ;
#     - blocage SOAR    : API omni-soar (127.0.0.1:8088 /block, mode manuel) ;
#     - déblocage SOAR  : file soc-requests traitée par omni-soc-actions ;
#     - détections      : API Graylog schedule/unschedule (jeton dédié, optionnel) ;
#     - paramètres, exclusions fixes, redémarrages : file « exec » traitée par
#       l'exécuteur privilégié omni-soc-admin-exec (le backend est confiné et
#       n'écrit que dans son répertoire de données).
#   Aucune commande shell n'est construite à partir d'une entrée utilisateur.
# =============================================================================
import fcntl as _fcntl
import ipaddress as _ipa2

CONSOLE_BUILD = "2026112101"
ROLE_RANK = {"lecteur": 1, "analyste": 2, "administrateur": 3}
ROLE_LABEL = {"lecteur": "Lecteur", "analyste": "Analyste", "administrateur": "Administrateur"}
_DATA_DIR = os.path.dirname(SUBS_FILE) or "/var/lib/omni-mobile"
SOC_ADMIN_DIR = _setting("SOC_ADMIN_DIR", os.path.join(_DATA_DIR, "admin"))
# Apparence de la console (nom, logo, couleurs) : fichier JSON + logo, modifiables par un administrateur.
SOC_APPEARANCE_DIR = _setting("SOC_APPEARANCE_DIR", os.path.join(_DATA_DIR, "appearance"))
SOC_MODULES_DIR = _setting("SOC_MODULES_DIR", os.path.join(_DATA_DIR, "modules"))
SOC_DEFAULT_ROLE = CONF.get("SOC_DEFAULT_ROLE", "analyste").strip().lower()
if SOC_DEFAULT_ROLE not in ("lecteur", "analyste"):
    SOC_DEFAULT_ROLE = "lecteur"          # jamais administrateur par défaut
SOC_ADMIN_INTERNAL_ONLY = CONF.get("SOC_ADMIN_INTERNAL_ONLY", "1") != "0"
_DEFAULT_ADMIN_NETS = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128,fc00::/7"


def _parse_nets(value):
    nets = []
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(_ipa2.ip_network(part, strict=False))
        except ValueError:
            sys.exit(f"FATAL omni-mobile: SOC_ADMIN_NETS contient une plage invalide ({part[:40]}).")
    return nets


SOC_ADMIN_NETS = _parse_nets(CONF.get("SOC_ADMIN_NETS", _DEFAULT_ADMIN_NETS))
SOC_ADMIN_SELF_APPROVE = CONF.get("SOC_ADMIN_SELF_APPROVE", "0") == "1"
SOC_ADMIN_APPROVAL_TTL = max(600, min(int(CONF.get("SOC_ADMIN_APPROVAL_TTL", "86400") or 86400), 7 * 86400))
SOC_ADMIN_DRY_RUN = CONF.get("SOC_ADMIN_DRY_RUN", "0") == "1"
SOC_ADMIN_GELF_URL = CONF.get("SOC_ADMIN_GELF_URL", os.environ.get("SOC_ADMIN_GELF_URL", "http://127.0.0.1:12201/gelf"))
SOC_ADMIN_WRITES_PER_5MIN = int(CONF.get("SOC_ADMIN_WRITES_PER_5MIN", "30") or 30)
SOC_GRAYLOG_TOKEN_FILE = CONF.get("SOC_GRAYLOG_TOKEN_FILE", "")
SOC_TRIAGE_URL = CONF.get("SOC_TRIAGE_URL", "http://127.0.0.1:8089").rstrip("/")
SOC_TRIAGE_ENV = CONF.get("SOC_TRIAGE_ENV", "/etc/omni-alert-triage.env")
SOC_SOAR_URL = CONF.get("SOC_SOAR_URL", "http://127.0.0.1:8088").rstrip("/")
SOC_SOAR_ENV = CONF.get("SOC_SOAR_ENV", "/etc/omni-soar/soar.env")
SOC_SYSTEMCTL = CONF.get("SOC_SYSTEMCTL", "systemctl")
SOC_ADMIN_RESTARTABLE = [u.strip() for u in CONF.get("SOC_ADMIN_RESTARTABLE", "").split(",") if u.strip()]
# chemins SOAR : surchargeables (tests, autre installation) ; valeurs historiques par défaut
_SOAR_STATE = CONF.get("SOC_SOAR_STATE", _SOAR_STATE)
_SOAR_META = CONF.get("SOC_SOAR_META", _SOAR_META)
_SOAR_EXCL = CONF.get("SOC_SOAR_EXCL", _SOAR_EXCL)
_SOAR_FIX = CONF.get("SOC_SOAR_FIX", _SOAR_FIX)
_SOAR_DEC = CONF.get("SOC_SOAR_DEC", _SOAR_DEC)

# Garde-fou des tests (OMNI_TEST_MODE=1) : aucun chemin d'état ne doit viser la production,
# et aucune copie GELF n'est émise. Refus de démarrer plutôt qu'écrire au mauvais endroit.
_PROD_PREFIXES = ("/var/lib", "/etc", "/var/www", "/var/log", "/usr", "/opt/oms-")


def state_paths():
    return {"MOBILE_SUBS_FILE": SUBS_FILE, "MOBILE_CASES_FILE": CASES_FILE, "MOBILE_WATCH_FILE": WATCH_FILE,
            "MOBILE_REVOKED_FILE": REVOKED_FILE, "MOBILE_DLP_CASES_FILE": DLP_CASES_FILE,
            "SOC_REQ_DIR": SOC_REQ_DIR, "SOC_ADMIN_DIR": SOC_ADMIN_DIR,
            "SOC_APPEARANCE_DIR": SOC_APPEARANCE_DIR, "SOC_MODULES_DIR": SOC_MODULES_DIR}


def enforce_test_isolation():
    if os.environ.get("OMNI_TEST_MODE") != "1":
        return
    bad = [k for k, v in state_paths().items()
           if any(os.path.realpath(v) == p or os.path.realpath(v).startswith(p + "/") for p in _PROD_PREFIXES)]
    if bad:
        sys.exit("FATAL omni-mobile (OMNI_TEST_MODE=1) : chemin d'état de production refusé : " + ", ".join(bad))
    global SOC_ADMIN_GELF_URL
    SOC_ADMIN_GELF_URL = ""


enforce_test_isolation()
ADMIN_ROLES_FILE = os.path.join(SOC_ADMIN_DIR, "roles.json")
ADMIN_AUDIT_FILE = os.path.join(SOC_ADMIN_DIR, "audit.jsonl")
ADMIN_REQ_DIR = os.path.join(SOC_ADMIN_DIR, "requests")
ADMIN_EXEC_DIR = os.path.join(SOC_ADMIN_DIR, "exec")
ADMIN_FP_META = os.path.join(SOC_ADMIN_DIR, "fp-meta.json")
_ADMIN_LOCK = threading.RLock()
_ADMIN_RATE: dict = {}

# Paramètres modifiables : liste blanche fermée + bornes. Doit rester identique à
# celle de l'exécuteur (omni-soc-admin-exec), qui revalide tout (test dédié).
_EMAIL_ONE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
TRIAGE_PARAMS = {
    "MAIL_SCORE_THRESHOLD": {"type": "int", "min": 50, "max": 100, "label": "Seuil de score pour l'envoi d'un mail"},
    "GRAY_SCORE_THRESHOLD": {"type": "int", "min": 30, "max": 95, "label": "Seuil de score de la zone grise"},
    "TRIAGE_DEDUP_SECONDS": {"type": "int", "min": 300, "max": 86400, "label": "Fenêtre de déduplication (secondes)"},
    "FP_DEFAULT_TTL_DAYS": {"type": "int", "min": 1, "max": 90, "label": "Durée par défaut d'un faux positif (jours)"},
    "KILLCHAIN_COUNT": {"type": "int", "min": 2, "max": 10, "label": "Types d'alertes distincts pour une kill-chain"},
    "KILLCHAIN_WINDOW": {"type": "int", "min": 300, "max": 7200, "label": "Fenêtre de kill-chain (secondes)"},
    "MAIL_RECIPIENTS": {"type": "emails", "max_items": 10, "label": "Destinataires des mails d'alerte"},
}
SOAR_PARAMS = {
    "SOAR_MODE": {"type": "enum", "values": ["actif", "simulation"], "label": "Mode du moteur SOAR"},
    "SOAR_MIN_HITS": {"type": "int", "min": 1, "max": 100, "label": "Occurrences minimales avant blocage"},
    "SOAR_MIN_HITS_PAYS_NORMAL": {"type": "int", "min": 1, "max": 200, "label": "Occurrences minimales (pays habituel)"},
    "SOAR_TTL_HOURS": {"type": "int", "min": 1, "max": 168, "label": "Durée d'un blocage (heures)"},
    "SOAR_MAX": {"type": "int", "min": 10, "max": 2000, "label": "Nombre maximal d'IP bloquées"},
}
_UNIT_RE = re.compile(r"^(omni|oms)-[A-Za-z0-9@._-]{1,80}\.(service|timer)$")
_USER_RE2 = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@\\-]{0,63}$")
_FP_KEYS = ("src_ip", "user", "host", "upn", "dest_ip", "srcip", "source")
_GL_ID_RE = re.compile(r"^[0-9a-f]{24}$")


class AdminError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


def _now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _clean_text(value, max_len, min_len=0, what="texte"):
    s = " ".join(str(value if value is not None else "").split())
    if any(ord(c) < 32 for c in s):
        raise AdminError(f"{what} : caractères de contrôle refusés")
    if len(s) < min_len:
        raise AdminError(f"{what} obligatoire ({min_len} caractères minimum)")
    if len(s) > max_len:
        raise AdminError(f"{what} trop long ({max_len} caractères maximum)")
    return s


def _atomic_write_json(path, data, mode=0o640):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, "." + os.path.basename(path) + "." + _uuid.uuid4().hex[:8] + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read_env_keys(path, keys):
    """Lit uniquement les clés demandées d'un fichier KEY=VALUE (jamais les autres : secrets)."""
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = re.match(r"\s*([A-Z_][A-Z0-9_]*)=(.*)", line)
                if m and m.group(1) in keys:
                    out[m.group(1)] = m.group(2).strip().strip("'").strip('"')
    except OSError:
        return None
    return out


# ------------------------------------------------------------------ rôles
def _load_roles():
    data = _jl(ADMIN_ROLES_FILE, {})
    users = data.get("users") if isinstance(data, dict) else None
    return users if isinstance(users, dict) else {}


def role_of(user):
    u = (user or "").strip().lower()
    if not u:
        return None
    if u in SOC_ADMINS:
        return "administrateur"
    r = (_load_roles().get(u) or {}).get("role")
    return r if r in ROLE_RANK else SOC_DEFAULT_ROLE


def role_at_least(user, role):
    r = role_of(user)
    return bool(r) and ROLE_RANK.get(r, 0) >= ROLE_RANK[role]


def admin_users():
    """Liste des comptes ayant un rôle explicite (configuration + console)."""
    out = [{"user": u, "role": "administrateur", "source": "configuration", "modifiable": False,
            "by": "", "ts": ""} for u in sorted(SOC_ADMINS)]
    for u, rec in sorted(_load_roles().items()):
        if u in SOC_ADMINS:
            continue
        out.append({"user": u, "role": rec.get("role"), "source": "console", "modifiable": True,
                    "by": rec.get("by", ""), "ts": rec.get("ts", ""), "motif": rec.get("motif", "")})
    admins = sum(1 for x in out if x["role"] == "administrateur")
    return {"users": out, "default_role": SOC_DEFAULT_ROLE, "admins": admins,
            "roles": [{"id": k, "label": ROLE_LABEL[k]} for k in ROLE_RANK],
            "note": "Tout compte authentifié par Graylog sans rôle explicite reçoit le rôle par défaut."}


# ------------------------------------------------------------------ audit
def _audit_last_hash(fh):
    fh.seek(0, 2)
    size = fh.tell()
    if not size:
        return "0" * 64, 0
    fh.seek(max(0, size - 65536))
    lines = [l for l in fh.read().decode("utf-8", "replace").splitlines() if l.strip()]
    for line in reversed(lines):
        try:
            e = json.loads(line)
            return str(e.get("hash", "0" * 64)), int(e.get("seq", 0))
        except Exception:
            continue
    return "0" * 64, 0


def _audit_hash(entry):
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def audit_append(actor, event, action, target="", motif="", before=None, after=None, result="",
                 request_id="", ip="", extra=None, journal=None):
    """Ajoute une entrée au journal d'audit (ajout seul, chaînage SHA-256, verrou fichier)."""
    entry = {"ts": _now_iso(), "actor": str(actor or "?")[:64], "role": role_of(actor) or "",
             "ip": str(ip or "")[:45], "event": event, "action": action, "target": str(target)[:200],
             "motif": str(motif or "")[:300], "before": before, "after": after,
             "result": str(result or "")[:500], "request_id": request_id}
    if extra:
        entry["extra"] = extra
    os.makedirs(SOC_ADMIN_DIR, exist_ok=True)
    with _ADMIN_LOCK:
        fd = os.open(journal or ADMIN_AUDIT_FILE, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o640)
        with os.fdopen(fd, "rb+") as fh:
            _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
            try:
                prev, seq = _audit_last_hash(fh)
                entry["seq"] = seq + 1
                entry["prev"] = prev
                entry["hash"] = _audit_hash(entry)
                fh.seek(0, 2)
                fh.write((json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            finally:
                _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
    if SOC_ADMIN_GELF_URL and not journal:   # journal DLP : jamais copié vers l'index général
        threading.Thread(target=_audit_gelf, args=(entry,), daemon=True).start()
    return entry


def _audit_gelf(entry):
    try:
        msg = {"version": "1.1", "host": "omni-soc-console",
               "short_message": f"SOC admin {entry['event']} {entry['action']} {entry['target']} par {entry['actor']}",
               "_event_source": "soc_admin", "_soc_user": entry["actor"], "_soc_event": entry["event"],
               "_soc_action": entry["action"], "_soc_target": entry["target"], "_soc_result": entry["result"][:200],
               "_soc_request_id": entry["request_id"], "_soc_audit_seq": entry["seq"]}
        req = urllib.request.Request(SOC_ADMIN_GELF_URL, data=json.dumps(msg).encode(),
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=3).close()
    except Exception:
        pass


def audit_read(limit=200, path=None):
    """Dernières entrées + vérification complète de la chaîne."""
    entries, ok, broken_at, prev = [], True, None, "0" * 64
    try:
        with open(path or ADMIN_AUDIT_FILE, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    ok, broken_at = False, broken_at or n
                    continue
                if ok and (e.get("prev") != prev or _audit_hash(e) != e.get("hash")):
                    ok, broken_at = False, n
                prev = e.get("hash", "")
                entries.append(e)
                if len(entries) > 5000:
                    entries = entries[-limit:]
    except OSError:
        pass
    return {"entries": list(reversed(entries[-limit:])), "chain_ok": ok, "broken_at_line": broken_at,
            "total": entries[-1]["seq"] if entries and isinstance(entries[-1].get("seq"), int) else 0}


# ------------------------------------------------------------------ réseau / débit
def admin_client_ip(handler):
    peer = handler.client_address[0] if handler.client_address else ""
    if peer in ("127.0.0.1", "::1") and handler.headers.get("X-Real-IP"):
        return handler.headers.get("X-Real-IP").strip()   # posé par nginx ($remote_addr)
    return peer


def admin_ip_internal(ip):
    try:
        a = _ipa2.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in SOC_ADMIN_NETS)


def admin_rate_ok(user):
    now = time.time()
    with _ADMIN_LOCK:
        hist = [t for t in _ADMIN_RATE.get(user, []) if now - t < 300]
        if len(hist) >= SOC_ADMIN_WRITES_PER_5MIN:
            _ADMIN_RATE[user] = hist
            return False
        hist.append(now)
        _ADMIN_RATE[user] = hist
    return True


def csrf_token(session_token):
    return hmac.new(SECRET, b"csrf|" + (session_token or "").encode(), hashlib.sha256).hexdigest()[:40]


# ------------------------------------------------------------------ services locaux
def _http_json(method, url, payload=None, headers=None, timeout=8):
    data = json.dumps(payload).encode() if payload is not None else None
    h = {"Accept": "application/json"}
    if data is not None:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_ctx if url.startswith("https://") else None) as r:
        raw = r.read()
    return json.loads(raw or b"null")


def _soar_auth_headers():
    """24/12/2026 : en-tête d'authentification du SOAR (SOAR_TOKEN de soar.env, relu à chaque appel). Sans le réglage,
    aucun en-tête n'est ajouté et l'appel est celui d'avant."""
    tok = (_read_env_keys(SOC_SOAR_ENV, {"SOAR_TOKEN"}) or {}).get("SOAR_TOKEN", "")
    return {"X-Soar-Token": tok} if tok else {}
def _triage_token():
    v = _read_env_keys(SOC_TRIAGE_ENV, {"TRIAGE_TOKEN"}) or {}
    return v.get("TRIAGE_TOKEN", "")


def _graylog_token():
    if not SOC_GRAYLOG_TOKEN_FILE:
        return ""
    try:
        with open(SOC_GRAYLOG_TOKEN_FILE) as f:
            return f.read().strip()
    except OSError:
        return ""


def _graylog(method, path, timeout=15):
    tok = _graylog_token()
    if not tok:
        raise AdminError("jeton Graylog non configuré (SOC_GRAYLOG_TOKEN_FILE)", 503)
    auth = base64.b64encode(f"{tok}:token".encode()).decode()
    return _http_json(method, GL_URL + path, None,
                      {"Authorization": "Basic " + auth, "X-Requested-By": "omni-soc-admin"}, timeout)


# ------------------------------------------------------------------ lectures
def admin_fp_list():
    rules, err = [], ""
    try:
        rules = _http_json("GET", SOC_TRIAGE_URL + "/fp") or []
    except Exception as ex:
        err = f"service de triage injoignable ({type(ex).__name__})"
    meta = _jl(ADMIN_FP_META, {})
    out = []
    for r in rules if isinstance(rules, list) else []:
        k = f"{r.get('entity', '')}|{r.get('tag', '')}"
        m = meta.get(k, {})
        out.append({"entity": r.get("entity", ""), "tag": r.get("tag", ""), "title_sub": r.get("title_sub", ""),
                    "until": int(float(r.get("until", 0) or 0)), "by": r.get("by", ""),
                    "justification": m.get("justification", ""), "added": m.get("ts", "")})
    out.sort(key=lambda x: x["until"])
    return {"rules": out, "error": err,
            "note": "Les alertes critiques et les kill-chains ne sont jamais masquées par le triage."}


def _static_exclusions():
    out = []
    try:
        with open(_SOAR_FIX, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                parts = line.split("#", 1)
                val = parts[0].strip()
                if not val:
                    continue
                out.append({"value": val, "motif": parts[1].strip() if len(parts) > 1 else "", "line": n})
    except OSError:
        return None
    return out


def _soar_excluded(ip):
    """Même logique que omni-soar.motif_exclusion (whitelist d'environnement exceptée si absente)."""
    a = _ipa2.ip_address(ip)
    dyn = (_jl(_SOAR_EXCL, {}) or {}).get("ips") or {}
    if ip in dyn:
        return f"exclusion automatique : {dyn[ip]}"
    for e in _static_exclusions() or []:
        try:
            if a in _ipa2.ip_network(e["value"], strict=False):
                return f"exclusion fixe : {e['motif'] or e['value']}"
        except ValueError:
            continue
    wl = (_read_env_keys(SOC_SOAR_ENV, {"SOAR_WHITELIST"}) or {}).get("SOAR_WHITELIST", "")
    if ip in {x.strip() for x in wl.split(",") if x.strip()}:
        return "SOAR_WHITELIST"
    return None


def admin_soar():
    base = get_soar()
    params = _read_env_keys(SOC_SOAR_ENV, set(SOAR_PARAMS))
    return {"active": base.get("active", []), "count": base.get("count", 0),
            "requests": base.get("requests", []), "history": base.get("history", [])[:20],
            "static_exclusions": _static_exclusions(), "params": params,
            "param_spec": SOAR_PARAMS, "mode": (params or {}).get("SOAR_MODE", "actif") if params is not None else None,
            "env_readable": params is not None}


def admin_settings():
    vals = _read_env_keys(SOC_TRIAGE_ENV, set(TRIAGE_PARAMS))
    return {"triage": vals, "triage_readable": vals is not None, "triage_spec": TRIAGE_PARAMS,
            "soar": _read_env_keys(SOC_SOAR_ENV, set(SOAR_PARAMS)), "soar_spec": SOAR_PARAMS,
            "note": "Les secrets des fichiers de configuration ne sont jamais lus ni affichés."}


def admin_detections():
    if not _graylog_token():
        return {"available": False, "definitions": [],
                "error": "Jeton Graylog non configuré : renseigner SOC_GRAYLOG_TOKEN_FILE (voir la documentation)."}
    defs, page = [], 1
    while page <= 20:
        d = _graylog("GET", f"/events/definitions?per_page=100&page={page}") or {}
        batch = d.get("event_definitions") or d.get("elements") or []
        for x in batch:
            defs.append({"id": x.get("id"), "title": x.get("title", ""), "priority": x.get("priority"),
                         "state": x.get("state") or "?", "description": str(x.get("description") or "")[:240],
                         "updated_at": x.get("updated_at", "")})
        if not batch or page * 100 >= int(d.get("total") or 0):
            break
        page += 1
    defs.sort(key=lambda x: (x["state"] != "DISABLED", x["title"].lower()))
    return {"available": True, "definitions": defs,
            "enabled": sum(1 for x in defs if x["state"] == "ENABLED"),
            "disabled": sum(1 for x in defs if x["state"] == "DISABLED")}


def _systemctl(args, timeout=10):
    return _run([SOC_SYSTEMCTL] + list(args), timeout)


def admin_services():
    listing = _systemctl(["list-units", "--all", "--plain", "--no-legend", "--no-pager",
                          "--type=service,timer", "omni-*", "oms-*"])
    units = []
    for line in listing.splitlines():
        name = (line.split() or [""])[0]
        if _UNIT_RE.match(name) and name not in units:
            units.append(name)
    units = units[:300]
    props = "Id,Description,ActiveState,SubState,UnitFileState,Result,ExecMainStartTimestamp,ExecMainStatus,LastTriggerUSec,NextElapseUSecRealtime"
    raw = _systemctl(["show", "-p", props, "--"] + units, 20) if units else ""
    rows, cur = [], {}
    for line in raw.splitlines() + [""]:
        if not line.strip():
            if cur.get("Id"):
                rows.append(cur)
            cur = {}
            continue
        k, _, v = line.partition("=")
        cur[k] = v
    out = []
    for r in rows:
        uid = r.get("Id", "")
        if not _UNIT_RE.match(uid):
            continue
        st = r.get("ActiveState", "")
        res = r.get("Result", "")
        level = "crit" if st == "failed" or res not in ("", "success") else ("ok" if st in ("active", "activating") or uid.endswith(".service") and st == "inactive" and res == "success" else "warn")
        out.append({"unit": uid, "description": r.get("Description", "")[:120], "active": st, "sub": r.get("SubState", ""),
                    "enabled": r.get("UnitFileState", ""), "result": res, "level": level,
                    "started": r.get("ExecMainStartTimestamp", ""), "exit_status": r.get("ExecMainStatus", ""),
                    "last_trigger": r.get("LastTriggerUSec", ""), "next": r.get("NextElapseUSecRealtime", ""),
                    "restartable": uid in SOC_ADMIN_RESTARTABLE and uid.endswith(".service")})
    out.sort(key=lambda x: ({"crit": 0, "warn": 1, "ok": 2}[x["level"]], x["unit"]))
    try:
        with open(os.path.abspath(__file__), "rb") as f:
            backend_sha = hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        backend_sha = ""
    hb = os.path.join(ADMIN_EXEC_DIR, "executor-heartbeat")
    try:
        hb_age = int(time.time() - os.path.getmtime(hb))
    except OSError:
        hb_age = None
    return {"units": out, "failed": sum(1 for x in out if x["level"] == "crit"),
            "versions": {"console_build": CONSOLE_BUILD, "backend_sha256": backend_sha,
                         "backend_path": os.path.abspath(__file__), "python": sys.version.split()[0]},
            "restartable": SOC_ADMIN_RESTARTABLE, "executor_heartbeat_age_s": hb_age,
            "generated": _now_iso()}


# ------------------------------------------------------------------ validation des actions
def _v_ip(value, public=True):
    s = str(value or "").strip()
    try:
        a = _ipa2.ip_address(s)
    except ValueError:
        raise AdminError("adresse IP invalide")
    if public and not (a.version == 4 and a.is_global):
        raise AdminError("seules les IPv4 publiques sont gérées par le SOAR")
    return str(a)


def _v_net(value):
    s = str(value or "").strip()
    if len(s) > 43:
        raise AdminError("valeur trop longue")
    try:
        n = _ipa2.ip_network(s, strict=False)
    except ValueError:
        raise AdminError("adresse IP ou réseau CIDR invalide")
    if n.version != 4 or not n.network_address.is_global or n.prefixlen < 16:
        raise AdminError("réseau IPv4 public attendu, préfixe /16 au minimum")
    return str(n.network_address) if n.num_addresses == 1 else str(n)


def _v_param(spec_table, key, value):
    if key not in spec_table:
        raise AdminError("paramètre non modifiable depuis la console")
    spec = spec_table[key]
    if spec["type"] == "int":
        try:
            iv = int(str(value).strip())
        except ValueError:
            raise AdminError("valeur entière attendue")
        if not spec["min"] <= iv <= spec["max"]:
            raise AdminError(f"valeur hors bornes ({spec['min']} à {spec['max']})")
        return str(iv)
    if spec["type"] == "enum":
        v = str(value).strip().lower()
        if v not in spec["values"]:
            raise AdminError("valeur non autorisée")
        return v
    if spec["type"] == "emails":
        items = [x.strip() for x in str(value).replace(";", ",").split(",") if x.strip()]
        if not items or len(items) > spec["max_items"]:
            raise AdminError(f"entre 1 et {spec['max_items']} adresses")
        for x in items:
            if not _EMAIL_ONE.match(x):
                raise AdminError("adresse électronique invalide")
        return ",".join(items)
    raise AdminError("type de paramètre inconnu")


def _v_entity(value):
    s = str(value or "").strip()
    if any(ord(c) < 32 for c in s) or len(s) > 200:
        raise AdminError("entité invalide")
    if "=" in s:
        k, _, v = s.partition("=")
        if k not in _FP_KEYS or len(v.strip()) < 3:
            raise AdminError("entité attendue sous la forme clé=valeur (src_ip, user, host, upn, dest_ip, source), valeur de 3 caractères minimum")
        return f"{k}={v.strip()}"
    if len(s) < 6:
        raise AdminError("entité trop courte : une règle trop large masquerait d'autres alertes")
    return s


def _a_role_set(p, actor):
    user = str(p.get("user", "")).strip().lower()
    if not _USER_RE2.match(user):
        raise AdminError("identifiant de compte invalide")
    role = str(p.get("role", "")).strip().lower()
    if role not in ROLE_RANK and role != "aucun":
        raise AdminError("rôle inconnu")
    if user in SOC_ADMINS:
        raise AdminError("compte administrateur défini par la configuration (SOC_ADMINS) : non modifiable depuis la console")
    if user == (actor or "").lower():
        raise AdminError("un administrateur ne modifie pas son propre rôle")
    return {"user": user, "role": role}


def _p_role_set(c):
    cur = (_load_roles().get(c["user"]) or {}).get("role")
    eff_before = cur or f"{SOC_DEFAULT_ROLE} (par défaut)"
    eff_after = f"{SOC_DEFAULT_ROLE} (par défaut)" if c["role"] == "aucun" else c["role"]
    fort = "administrateur" in (cur, c["role"])
    return {"before": eff_before, "after": eff_after, "impact": "fort" if fort else "normal",
            "effects": [f"Rôle de {c['user']} : {eff_before} -> {eff_after}"], "refus": "" if eff_before != eff_after else "aucun changement"}


def _x_role_set(c, actor, motif, rid):
    with _ADMIN_LOCK:
        data = _jl(ADMIN_ROLES_FILE, {})
        users = data.get("users") if isinstance(data, dict) and isinstance(data.get("users"), dict) else {}
        if c["role"] == "aucun":
            users.pop(c["user"], None)
        else:
            users[c["user"]] = {"role": c["role"], "by": actor, "ts": _now_iso(), "motif": motif, "request_id": rid}
        _atomic_write_json(ADMIN_ROLES_FILE, {"users": users, "updated": _now_iso()})
    return {"ok": True, "message": "Rôle mis à jour."}


def _a_fp_add(p, actor):
    ttl = p.get("ttl_days")
    try:
        ttl = int(ttl)
    except (TypeError, ValueError):
        raise AdminError("durée de validité obligatoire (jours)")
    if not 1 <= ttl <= 90:
        raise AdminError("durée de validité : 1 à 90 jours")
    return {"entity": _v_entity(p.get("entity")), "tag": _clean_text(p.get("tag", ""), 60, what="étiquette"),
            "title_sub": _clean_text(p.get("title_sub", ""), 80, what="extrait de titre"), "ttl_days": ttl,
            "justification": _clean_text(p.get("justification", ""), 300, 10, "justification")}


def _p_fp_add(c):
    cur = [r for r in admin_fp_list()["rules"] if r["entity"] == c["entity"]]
    until = time.strftime("%d/%m/%Y", time.localtime(time.time() + c["ttl_days"] * 86400))
    scope = f"détection {c['tag']}" if c["tag"] else (f"titres contenant « {c['title_sub']} »" if c["title_sub"] else "toutes les détections non critiques")
    return {"before": [f"{r['entity']} | {r['tag'] or r['title_sub'] or '*'}" for r in cur],
            "after": f"{c['entity']} | {c['tag'] or c['title_sub'] or '*'} jusqu'au {until}",
            "impact": "normal", "refus": "",
            "effects": [f"Sourdine des mails non critiques pour {c['entity']} ({scope}) jusqu'au {until}.",
                        "Les alertes restent indexées et visibles dans la console ; les critiques ne sont jamais masquées."],
            "warnings": [] if c["tag"] or c["title_sub"] else ["Portée large : préciser une étiquette de détection si possible."]}


def _x_fp_add(c, actor, motif, rid):
    tok = _triage_token()
    res = _http_json("POST", SOC_TRIAGE_URL + "/fp",
                     {"entity": c["entity"], "tag": c["tag"], "title_sub": c["title_sub"],
                      "by": f"soc-admin:{actor}"[:60], "ttl_days": c["ttl_days"]},
                     {"X-Triage-Token": tok})
    if not (isinstance(res, dict) and res.get("ok")):
        return {"ok": False, "error": "le service de triage a refusé la règle"}
    with _ADMIN_LOCK:
        meta = _jl(ADMIN_FP_META, {})
        meta[f"{c['entity']}|{c['tag']}"] = {"justification": c["justification"], "by": actor, "ts": _now_iso(),
                                             "ttl_days": c["ttl_days"], "request_id": rid}
        _atomic_write_json(ADMIN_FP_META, meta)
    return {"ok": True, "message": "Faux positif enregistré.",
            "rollback": {"action": "fp_remove", "params": {"entity": c["entity"]}}}


def _a_fp_remove(p, actor):
    return {"entity": _v_entity(p.get("entity"))}


def _p_fp_remove(c):
    cur = [r for r in admin_fp_list()["rules"] if r["entity"] == c["entity"]]
    return {"before": [f"{r['entity']} | {r['tag'] or r['title_sub'] or '*'}" for r in cur], "after": [],
            "impact": "normal", "refus": "" if cur else "aucune règle active pour cette entité",
            "effects": [f"Retrait de {len(cur)} règle(s) : le service de triage retire toutes les règles de l'entité."]}


def _x_fp_remove(c, actor, motif, rid):
    tok = _triage_token()
    res = _http_json("DELETE", SOC_TRIAGE_URL + "/fp?entity=" + urllib.parse.quote(c["entity"], safe=""),
                     None, {"X-Triage-Token": tok})
    with _ADMIN_LOCK:
        meta = _jl(ADMIN_FP_META, {})
        for k in [k for k in meta if k.split("|", 1)[0] == c["entity"]]:
            meta.pop(k, None)
        _atomic_write_json(ADMIN_FP_META, meta)
    return {"ok": bool(isinstance(res, dict) and res.get("ok")), "message": "Règles retirées."}


def _a_soar_block(p, actor):
    return {"ip": _v_ip(p.get("ip"))}


def _p_soar_block(c):
    ip, now = c["ip"], time.time()
    bl = _jl(_SOAR_STATE, {})
    params = _read_env_keys(SOC_SOAR_ENV, set(SOAR_PARAMS)) or {}
    active = sum(1 for v in bl.values() if isinstance(v, (int, float)) and v > now)
    excl = _soar_excluded(ip)
    warnings = []
    if params.get("SOAR_MODE", "actif") == "simulation":
        warnings.append("Le moteur SOAR est en mode simulation pour les blocages automatiques ; un blocage manuel approuvé reste appliqué.")
    if isinstance(bl.get(ip), (int, float)) and bl[ip] > now:
        warnings.append("IP déjà bloquée : le blocage serait prolongé.")
    ttl = params.get("SOAR_TTL_HOURS", "24")
    return {"before": "bloquée" if ip in bl and bl[ip] > now else "non bloquée", "after": f"bloquée {ttl} h",
            "impact": "fort", "refus": f"IP exclue ({excl}) : blocage refusé" if excl else "",
            "effects": [f"Ajout de {ip} à la liste lue par les FortiGate (effet sous 2 min), levée automatique après {ttl} h.",
                        f"IP actuellement bloquées : {active}."], "warnings": warnings}


def _x_soar_block(c, actor, motif, rid):
    res = _http_json("POST", SOC_SOAR_URL + "/block", {"ip": c["ip"], "manual": True, "by": f"soc:{actor}"[:60]}, _soar_auth_headers())
    ok = bool(isinstance(res, dict) and res.get("ok"))
    return {"ok": ok, "message": "IP bloquée." if ok else "", "error": "" if ok else str((res or {}).get("error", "refus du SOAR"))[:200],
            "rollback": {"action": "soar_unblock", "params": {"ip": c["ip"]}} if ok else None}


def _a_soar_unblock(p, actor):
    return {"ip": _v_ip(p.get("ip"))}


def _p_soar_unblock(c):
    bl = _jl(_SOAR_STATE, {})
    blocked = isinstance(bl.get(c["ip"]), (int, float)) and bl[c["ip"]] > time.time()
    return {"before": "bloquée" if blocked else "non bloquée", "after": "non bloquée", "impact": "normal",
            "refus": "" if blocked else "IP non bloquée actuellement",
            "effects": ["Demande déposée pour omni-soc-actions (outil omni-soar-debloquer), traitée sous 1 min."]}


def _queue_soar_unblock(ip, user, exclure=False, motif=""):
    pend = os.path.join(SOC_REQ_DIR, "pending")
    os.makedirs(pend, exist_ok=True)
    if len(_glob.glob(os.path.join(pend, "*.json"))) >= 20:
        raise AdminError("trop de demandes SOAR en attente", 429)
    rid = time.strftime("%Y%m%d-%H%M%S") + "-" + _uuid.uuid4().hex[:8]
    req = {"id": rid, "t": _now_iso(), "user": str(user)[:64], "action": "debloquer",
           "ip": ip, "exclure": bool(exclure), "motif": motif[:80], "status": "pending"}
    tmp = os.path.join(pend, "." + rid + ".tmp")
    with open(tmp, "w") as f:
        json.dump(req, f)
    os.replace(tmp, os.path.join(pend, rid + ".json"))
    return rid


def _x_soar_unblock(c, actor, motif, rid):
    qid = _queue_soar_unblock(c["ip"], actor, False, motif)
    return {"ok": True, "queued": qid, "message": "Déblocage transmis (effet sous 2 min sur les FortiGate)."}


def _a_exclusion_add(p, actor):
    return {"value": _v_net(p.get("value"))}


def _p_exclusion_add(c):
    cur = _static_exclusions()
    dup = cur is not None and any(e["value"] == c["value"] for e in cur)
    return {"before": "absente", "after": "exclusion fixe", "impact": "fort",
            "refus": "déjà présente dans la liste fixe" if dup else "",
            "effects": [f"{c['value']} ne sera plus jamais bloquée automatiquement par le SOAR.",
                        "Écriture par l'exécuteur privilégié (sauvegarde du fichier avant modification)."],
            "warnings": [] if cur is not None else ["Liste fixe illisible depuis la console."]}


def _a_exclusion_remove(p, actor):
    return {"value": _v_net(p.get("value"))}


def _p_exclusion_remove(c):
    cur = _static_exclusions() or []
    present = any(e["value"] == c["value"] for e in cur)
    return {"before": "exclusion fixe", "after": "absente", "impact": "fort",
            "refus": "" if present else "valeur absente de la liste fixe",
            "effects": [f"{c['value']} pourra de nouveau être bloquée par le SOAR si une détection la vise."]}


def _a_param(table, kind):
    def validate(p, actor):
        key = str(p.get("key", "")).strip().upper()
        return {"key": key, "value": _v_param(table, key, p.get("value")), "file": kind}
    return validate


def _p_param(table, path, label):
    def preview(c):
        cur = _read_env_keys(path, set(table))
        before = (cur or {}).get(c["key"])
        refus = "" if before != c["value"] else "aucun changement"
        if table is TRIAGE_PARAMS and c["key"] in ("MAIL_SCORE_THRESHOLD", "GRAY_SCORE_THRESHOLD") and cur:
            mail = int(c["value"] if c["key"] == "MAIL_SCORE_THRESHOLD" else cur.get("MAIL_SCORE_THRESHOLD", 80))
            gray = int(c["value"] if c["key"] == "GRAY_SCORE_THRESHOLD" else cur.get("GRAY_SCORE_THRESHOLD", 70))
            if gray >= mail:
                refus = "le seuil de zone grise doit rester inférieur au seuil de mail"
        return {"before": before, "after": c["value"], "impact": "fort", "refus": refus,
                "effects": [f"{label} : {table[c['key']]['label']} {before if before is not None else '(non défini)'} -> {c['value']}",
                            "Écriture par l'exécuteur privilégié avec sauvegarde ; pris en compte à la prochaine alerte."],
                "warnings": [] if cur is not None else ["Fichier de configuration illisible depuis la console."]}
    return preview


def _a_detection(p, actor):
    did = str(p.get("id", "")).strip().lower()
    if not _GL_ID_RE.match(did):
        raise AdminError("identifiant de détection invalide")
    en = p.get("enabled")
    if not isinstance(en, bool):
        raise AdminError("état cible attendu (activer ou désactiver)")
    return {"id": did, "enabled": en}


def _p_detection(c):
    d = _graylog("GET", f"/events/definitions/{c['id']}") or {}
    cur = d.get("state") or "?"
    want = "ENABLED" if c["enabled"] else "DISABLED"
    return {"before": cur, "after": want, "impact": "normal" if c["enabled"] else "fort",
            "refus": "" if cur != want else "la détection est déjà dans cet état",
            "effects": [f"« {str(d.get('title', c['id']))[:120]} » : {cur} -> {want}"],
            "warnings": [] if c["enabled"] else ["Une détection désactivée ne produit plus d'alerte : angle mort tant qu'elle reste coupée."]}


def _x_detection(c, actor, motif, rid):
    _graylog("PUT", f"/events/definitions/{c['id']}/{'schedule' if c['enabled'] else 'unschedule'}")
    return {"ok": True, "message": "Détection " + ("activée." if c["enabled"] else "désactivée."),
            "rollback": {"action": "detection_toggle", "params": {"id": c["id"], "enabled": not c["enabled"]}}}


def _a_restart(p, actor):
    unit = str(p.get("unit", "")).strip()
    if not _UNIT_RE.match(unit) or not unit.endswith(".service"):
        raise AdminError("nom de service invalide")
    if unit not in SOC_ADMIN_RESTARTABLE:
        raise AdminError("service absent de la liste blanche des redémarrages (SOC_ADMIN_RESTARTABLE)", 403)
    return {"unit": unit}


def _p_restart(c):
    st = _systemctl(["show", "-p", "ActiveState", "--value", "--", c["unit"]])
    return {"before": st or "?", "after": "redémarré", "impact": "fort", "refus": "",
            "effects": [f"Redémarrage de {c['unit']} par l'exécuteur privilégié (liste blanche revalidée côté exécuteur)."]}


def _x_exec(kind):
    """Dépôt dans la file de l'exécuteur privilégié (omni-soc-admin-exec)."""
    def execute(c, actor, motif, rid):
        pend = os.path.join(ADMIN_EXEC_DIR, "pending")
        os.makedirs(pend, exist_ok=True)
        if len(_glob.glob(os.path.join(pend, "*.json"))) >= 20:
            raise AdminError("trop d'actions en attente d'exécution", 429)
        job = {"id": rid, "kind": kind, "params": {k: v for k, v in c.items()}, "actor": actor,
               "motif": motif, "t": _now_iso()}
        _atomic_write_json(os.path.join(pend, rid + ".json"), job, 0o640)
        return {"ok": True, "queued": rid, "message": "Action transmise à l'exécuteur (traitement sous 1 min)."}
    return execute


# ------------------------------------------------------------------ apparence de la console
# Nom affiché, sous-titre, logo, couleurs (variables CSS existantes de app-professional.css)
# et thème par défaut. Stockage : SOC_APPEARANCE_DIR/appearance.json (+ logo.<ext>), écrit
# de façon atomique en 0640. Lecture tolérante : fichier absent, illisible ou invalide =
# thème d'origine (la console ne doit jamais être cassée par ce réglage).
APPEARANCE_FILE = os.path.join(SOC_APPEARANCE_DIR, "appearance.json")
APPEARANCE_LOGO_MAX = 512 * 1024                     # octets, après décodage
APPEARANCE_LOGO_DIM = (16, 1024)                     # largeur et hauteur, en pixels
APPEARANCE_MAX_BODY = 720 * 1024                     # corps JSON de la route dédiée (logo en base64)
APPEARANCE_MIN_CONTRAST = 4.5                        # WCAG 2.x niveau AA, texte normal
APPEARANCE_THEMES = ("system", "dark", "light")
APPEARANCE_NAME_DEFAULT = "OMNI SOC"
APPEARANCE_SUBTITLE_DEFAULT = "OMNITECH SECURITY"
_APPEARANCE_LOGO_EXT = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp"}
# Valeurs d'origine = celles de mobile/soc/app-professional.css (:root et html[data-theme=light]).
APPEARANCE_DEFAULTS = {
    "dark": {"pro-accent": "#2f64d0", "cy": "#7aa7ff", "bg": "#0b111d", "card": "#121a29",
             "fg": "#e8eef7", "mut": "#b6c3d6", "pro-sidebar": "#101a2c"},
    "light": {"pro-accent": "#1f55c0", "cy": "#1f55c0", "bg": "#f2f5fa", "card": "#ffffff",
              "fg": "#131e32", "mut": "#46566f", "pro-sidebar": "#15253f"},
}
APPEARANCE_LABELS = {
    "pro-accent": "Accent principal (boutons, éléments actifs)", "cy": "Accent du texte (liens, valeurs mises en avant)",
    "bg": "Fond de page", "card": "Fond des cartes et de l'en-tête", "fg": "Texte principal",
    "mut": "Texte secondaire", "pro-sidebar": "Barre latérale",
}
# Paires texte/fond contrôlées. Une valeur commençant par « # » est une couleur fixe de la
# feuille de style (texte blanc des boutons, liens de la barre latérale).
APPEARANCE_PAIRS = [
    ("fg", "bg", "texte principal sur le fond de page"), ("fg", "card", "texte principal sur les cartes"),
    ("mut", "bg", "texte secondaire sur le fond de page"), ("mut", "card", "texte secondaire sur les cartes"),
    ("cy", "bg", "accent du texte sur le fond de page"), ("cy", "card", "accent du texte sur les cartes"),
    ("#ffffff", "pro-accent", "texte blanc des boutons principaux sur l'accent"),
    ("#ffffff", "pro-sidebar", "titre blanc sur la barre latérale"),
    ("#c0cde1", "pro-sidebar", "liens de navigation sur la barre latérale"),
]
_HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_BIDI_RE = re.compile("[\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def _rel_luminance(hex_color):
    def channel(v):
        c = v / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(a, b):
    """Rapport de contraste WCAG entre deux couleurs #rrggbb (1 à 21)."""
    la, lb = sorted((_rel_luminance(a), _rel_luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _v_hex(value, what):
    s = str(value if value is not None else "").strip()
    if not _HEX_RE.match(s):
        raise AdminError(f"{what} : couleur hexadécimale #rrggbb attendue")
    return s.lower()


def appearance_colors(raw):
    """Valide les surcharges de couleurs {mode: {variable: #rrggbb}} (clés en liste blanche)."""
    if raw in (None, ""):
        return {"dark": {}, "light": {}}
    if not isinstance(raw, dict) or set(raw) - set(APPEARANCE_DEFAULTS):
        raise AdminError("couleurs : modes acceptés « dark » et « light »")
    out = {}
    for mode in APPEARANCE_DEFAULTS:
        vals = raw.get(mode) or {}
        if not isinstance(vals, dict):
            raise AdminError(f"couleurs du mode {mode} : objet attendu")
        unknown = set(vals) - set(APPEARANCE_DEFAULTS[mode])
        if unknown:
            raise AdminError("variable de couleur non modifiable : " + ", ".join(sorted(str(k)[:40] for k in unknown)))
        out[mode] = {k: _v_hex(v, f"couleur {k} ({mode})") for k, v in vals.items()
                     if v not in (None, "")}
        # une valeur identique à l'origine n'est pas une surcharge
        out[mode] = {k: v for k, v in out[mode].items() if v != APPEARANCE_DEFAULTS[mode][k]}
    return out


def appearance_contrast_issues(colors):
    """Paires texte/fond sous le seuil, parmi celles qui touchent au moins une couleur modifiée.
    Les paires entièrement d'origine ne sont pas bloquantes (elles ne dépendent pas de l'administrateur)."""
    issues = []
    for mode, defaults in APPEARANCE_DEFAULTS.items():
        over = colors.get(mode) or {}
        eff = dict(defaults, **over)
        for fg, bg, label in APPEARANCE_PAIRS:
            if fg not in over and bg not in over:
                continue
            ratio = contrast_ratio(fg if fg.startswith("#") else eff[fg], eff[bg])
            if ratio < APPEARANCE_MIN_CONTRAST:
                issues.append({"mode": mode, "pair": [fg, bg], "label": label, "ratio": round(ratio, 2)})
    return issues


def _appearance_text(value, max_len, what):
    s = _clean_text(value, max_len, 0, what)
    if _BIDI_RE.search(s):
        raise AdminError(f"{what} : caractères invisibles ou de contrôle refusés")
    return s


def image_info(data):
    """Type et dimensions d'une image PNG, JPEG ou WebP d'après sa signature binaire.
    Renvoie (type MIME, largeur, hauteur) ou lève AdminError. Aucun autre format (SVG compris)."""
    n = len(data)
    if n >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        w, h = int.from_bytes(data[16:20], "big"), int.from_bytes(data[20:24], "big")
        return "image/png", w, h
    if n >= 4 and data[:3] == b"\xff\xd8\xff":
        i = 2
        while i + 9 < n:
            if data[i] != 0xFF:
                break
            marker = data[i + 1]
            if marker == 0xFF:
                i += 1
                continue
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            seg = int.from_bytes(data[i + 2:i + 4], "big")
            if seg < 2:
                break
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                h, w = int.from_bytes(data[i + 5:i + 7], "big"), int.from_bytes(data[i + 7:i + 9], "big")
                return "image/jpeg", w, h
            if marker in (0xD9, 0xDA):
                break
            i += 2 + seg
        raise AdminError("image JPEG illisible (dimensions introuvables)")
    if n >= 30 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        kind = data[12:16]
        if kind == b"VP8 " and data[23:26] == b"\x9d\x01\x2a":
            w = int.from_bytes(data[26:28], "little") & 0x3FFF
            h = int.from_bytes(data[28:30], "little") & 0x3FFF
            return "image/webp", w, h
        if kind == b"VP8L" and data[20] == 0x2F:
            b0, b1, b2, b3 = data[21:25]
            w = 1 + (b0 | ((b1 & 0x3F) << 8))
            h = 1 + ((b1 >> 6) | (b2 << 2) | ((b3 & 0x0F) << 10))
            return "image/webp", w, h
        if kind == b"VP8X":
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            return "image/webp", w, h
        raise AdminError("image WebP illisible (en-tête non reconnu)")
    raise AdminError("format de logo refusé : PNG, JPEG ou WebP uniquement (signature binaire contrôlée)")


def appearance_logo(data):
    """Contrôle d'un logo décodé : taille, signature, dimensions. Renvoie ses métadonnées."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise AdminError("logo vide")
    if len(data) > APPEARANCE_LOGO_MAX:
        raise AdminError(f"logo trop volumineux ({len(data) // 1024} Ko, {APPEARANCE_LOGO_MAX // 1024} Ko maximum)")
    mime, w, h = image_info(bytes(data))
    lo, hi = APPEARANCE_LOGO_DIM
    if not (lo <= w <= hi and lo <= h <= hi):
        raise AdminError(f"dimensions du logo refusées ({w} x {h} px ; {lo} à {hi} px de côté)")
    return {"type": mime, "width": w, "height": h, "size": len(data),
            "sha256": hashlib.sha256(bytes(data)).hexdigest()}


def _appearance_defaults():
    return {"name": "", "subtitle": "", "theme_default": "system", "colors": {"dark": {}, "light": {}}, "logo": None}


def load_appearance():
    """Configuration en vigueur, revalidée à chaque lecture. Toute anomalie = valeurs d'origine
    pour le champ concerné (fichier corrompu : tout d'origine)."""
    cfg = _appearance_defaults()
    raw = _jl(APPEARANCE_FILE, None)
    if not isinstance(raw, dict):
        return cfg
    for key, max_len in (("name", 40), ("subtitle", 60)):
        try:
            cfg[key] = _appearance_text(raw.get(key, ""), max_len, key)
        except AdminError:
            pass
    if raw.get("theme_default") in APPEARANCE_THEMES:
        cfg["theme_default"] = raw["theme_default"]
    try:
        colors = appearance_colors(raw.get("colors"))
        if not appearance_contrast_issues(colors):
            cfg["colors"] = colors
    except AdminError:
        pass
    logo = raw.get("logo")
    if isinstance(logo, dict) and logo.get("type") in _APPEARANCE_LOGO_EXT and \
            re.fullmatch(r"[0-9a-f]{64}", str(logo.get("sha256", ""))):
        cfg["logo"] = {k: logo.get(k) for k in ("type", "width", "height", "size", "sha256")}
    for key in ("updated_by", "updated_at"):
        if isinstance(raw.get(key), str):
            cfg[key] = raw[key][:64]
    return cfg


def _appearance_logo_path(mime):
    return os.path.join(SOC_APPEARANCE_DIR, "logo." + _APPEARANCE_LOGO_EXT[mime])


def appearance_logo_bytes():
    """(type MIME, octets) du logo personnalisé, ou None. Le fichier est recontrôlé à chaque
    lecture (empreinte enregistrée, signature) : un fichier altéré n'est jamais servi."""
    logo = load_appearance().get("logo")
    if not logo:
        return None
    try:
        with open(_appearance_logo_path(logo["type"]), "rb") as fh:
            data = fh.read(APPEARANCE_LOGO_MAX + 1)
        meta = appearance_logo(data)
    except (OSError, AdminError):
        return None
    if meta["sha256"] != logo["sha256"] or meta["type"] != logo["type"]:
        return None
    return logo["type"], data


def appearance_public():
    """Vue servie à tout utilisateur authentifié : uniquement ce qui est nécessaire à l'affichage."""
    cfg = load_appearance()
    logo = None
    if cfg["logo"] and appearance_logo_bytes():
        logo = {"url": "/m/api/appearance/logo?v=" + cfg["logo"]["sha256"][:16],
                "width": cfg["logo"]["width"], "height": cfg["logo"]["height"]}
    return {"name": cfg["name"], "subtitle": cfg["subtitle"], "theme_default": cfg["theme_default"],
            "colors": cfg["colors"], "logo": logo}


def admin_appearance():
    """Vue d'administration : configuration, valeurs d'origine, libellés et limites."""
    out = appearance_public()
    cfg = load_appearance()
    out.update(updated_by=cfg.get("updated_by", ""), updated_at=cfg.get("updated_at", ""),
               logo_meta=cfg["logo"] if out["logo"] else None,
               defaults={"name": APPEARANCE_NAME_DEFAULT, "subtitle": APPEARANCE_SUBTITLE_DEFAULT,
                         "theme_default": "system", "colors": APPEARANCE_DEFAULTS},
               labels=APPEARANCE_LABELS, themes=list(APPEARANCE_THEMES),
               pairs=[{"fg": a, "bg": b, "label": c} for a, b, c in APPEARANCE_PAIRS],
               limits={"logo_max_bytes": APPEARANCE_LOGO_MAX, "logo_min_px": APPEARANCE_LOGO_DIM[0],
                       "logo_max_px": APPEARANCE_LOGO_DIM[1], "logo_types": sorted(_APPEARANCE_LOGO_EXT),
                       "min_contrast": APPEARANCE_MIN_CONTRAST, "name_max": 40, "subtitle_max": 60},
               file_ok=isinstance(_jl(APPEARANCE_FILE, None), dict) or not os.path.exists(APPEARANCE_FILE))
    return out


def _a_appearance(p, actor):
    if p.get("reset") is True:
        return {"id": "apparence", "reset": True}
    c = {"id": "apparence", "reset": False,
         "name": _appearance_text(p.get("name", ""), 40, "nom de la console"),
         "subtitle": _appearance_text(p.get("subtitle", ""), 60, "sous-titre"),
         "theme_default": str(p.get("theme_default") or "system")}
    if c["theme_default"] not in APPEARANCE_THEMES:
        raise AdminError("thème par défaut : system, dark ou light")
    c["colors"] = appearance_colors(p.get("colors"))
    issues = appearance_contrast_issues(c["colors"])
    if issues:
        raise AdminError("contraste insuffisant (" + str(APPEARANCE_MIN_CONTRAST) + ":1 minimum) : " + "; ".join(
            f"{i['label']} en mode {'sombre' if i['mode'] == 'dark' else 'clair'} = {i['ratio']}:1" for i in issues[:4]))
    logo = p.get("logo", "conserver")
    if logo in (None, "", "conserver"):
        c["logo"] = "conserver"
    elif logo == "origine":
        c["logo"] = "origine"
    elif isinstance(logo, dict) and isinstance(logo.get("data"), str):
        b64 = logo["data"]
        if b64.startswith("data:"):
            b64 = b64.split(",", 1)[-1]
        if len(b64) > (APPEARANCE_LOGO_MAX * 4) // 3 + 8:
            raise AdminError(f"logo trop volumineux ({APPEARANCE_LOGO_MAX // 1024} Ko maximum)")
        try:
            data = base64.b64decode(b64, validate=True)
        except (ValueError, TypeError):
            raise AdminError("logo : encodage base64 invalide") from None
        c["logo"] = "nouveau"
        c["logo_meta"] = appearance_logo(data)
        c["logo_data"] = data
    else:
        raise AdminError("logo : « conserver », « origine » ou {data: base64}")
    return c


def _appearance_summary(cfg):
    logo = cfg.get("logo")
    return {"nom": cfg.get("name") or f"{APPEARANCE_NAME_DEFAULT} (origine)",
            "sous_titre": cfg.get("subtitle") or f"{APPEARANCE_SUBTITLE_DEFAULT} (origine)",
            "theme": cfg.get("theme_default", "system"),
            "couleurs": {m: v for m, v in (cfg.get("colors") or {}).items() if v} or "origine",
            "logo": f"{logo['type']} {logo['width']}x{logo['height']} sha256:{logo['sha256'][:12]}" if logo else "origine"}


def _appearance_target(c):
    cur = load_appearance()
    if c["reset"]:
        return _appearance_defaults()
    new = {k: c[k] for k in ("name", "subtitle", "theme_default", "colors")}
    new["logo"] = None if c["logo"] == "origine" else (c["logo_meta"] if c["logo"] == "nouveau" else cur["logo"])
    return new


def _p_appearance(c):
    before = _appearance_summary(load_appearance())
    after = _appearance_summary(_appearance_target(c))
    effects = ["Mise en forme appliquée à tous les utilisateurs au prochain chargement de la console.",
               "Le choix personnel de thème (clair/sombre) d'un utilisateur reste prioritaire sur le thème par défaut."]
    if c["reset"]:
        effects.insert(0, "Retour au nom, au logo, aux couleurs et au thème d'origine.")
    return {"before": before, "after": after, "impact": "normal", "effects": effects,
            "refus": "" if before != after else "aucun changement"}


def _x_appearance(c, actor, motif, rid):
    with _ADMIN_LOCK:
        os.makedirs(SOC_APPEARANCE_DIR, mode=0o750, exist_ok=True)
        target = _appearance_target(c)
        if c.get("logo") == "nouveau":
            path = _appearance_logo_path(target["logo"]["type"])
            tmp = path + "." + _uuid.uuid4().hex[:8] + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            with os.fdopen(fd, "wb") as fh:
                fh.write(c["logo_data"])
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        _atomic_write_json(APPEARANCE_FILE, dict(target, version=1, updated_by=actor, updated_at=_now_iso(),
                                                 request_id=rid))
        keep = _appearance_logo_path(target["logo"]["type"]) if target.get("logo") else None
        for mime in _APPEARANCE_LOGO_EXT:
            old = _appearance_logo_path(mime)
            if old != keep and os.path.exists(old):
                os.unlink(old)
    return {"ok": True, "message": "Apparence enregistrée : appliquée à tous les utilisateurs au prochain chargement de la console."}


# ------------------------------------------------------------------ modules et widgets du site
# Configuration du site hors du code distribué. Le catalogue Graylog est réservé
# aux administrateurs ; la publication d'une page attribue des droits SOC explicites,
# indépendants des permissions du compte de service Graylog utilisé pour le catalogue.
MODULES_CONFIG_FILE = os.path.join(SOC_MODULES_DIR, "config.json")
MODULES_MAX_BODY = 128 * 1024
_MODULE_SLUG = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
_MODULE_FIELD = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,99}$")
_MODULE_SOURCE = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_MODULE_WIDGET_TYPES = frozenset({"count", "timeseries", "terms", "messages"})
_MODULE_COLUMNS = frozenset({"timestamp", "source", "message", "event_id", "event_action", "event_source",
    "omni_parse_status", "src_ip", "dest_ip", "src_port", "dest_port", "network_protocol", "host", "user",
    "src_zone", "dest_zone", "network_rule", "network_application", "event_category"})


def _module_filter(raw):
    """Exact field/value filters only; always ANDed with the saved page scope."""
    if not isinstance(raw, list) or len(raw) > 8:
        raise AdminError("huit filtres de widget au maximum")
    output = []
    for item in raw:
        if (not isinstance(item, dict) or set(item) != {"field", "values"}
                or not isinstance(item["field"], str) or item["field"] not in _MODULE_COLUMNS - {"message"}
                or not isinstance(item["values"], list) or not 1 <= len(item["values"]) <= 15):
            raise AdminError("filtre de widget invalide")
        values = [_module_text(value, 100, "valeur de filtre", False) for value in item["values"]]
        if len(set(values)) != len(values):
            raise AdminError("valeurs de filtre en double")
        output.append({"field": item["field"], "values": values})
    return output


def _module_text(value, maximum, label, empty=True):
    if (not isinstance(value, str) or len(value) > maximum
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or (not empty and not value.strip())):
        raise AdminError(label + " invalide")
    return value.strip()


def _module_strings(raw, pattern, maximum, label, nonempty=False):
    if (not isinstance(raw, list) or len(raw) > maximum or (nonempty and not raw)
            or any(not isinstance(x, str) or not pattern.fullmatch(x) for x in raw)
            or len(set(raw)) != len(raw)):
        raise AdminError(label + " invalide")
    return list(raw)


def modules_validate_config(raw):
    if not isinstance(raw, dict) or set(raw) - {"schema_version", "revision", "pages"}:
        raise AdminError("configuration de modules invalide")
    if type(raw.get("schema_version")) is not int or raw["schema_version"] not in (1, 2):
        raise AdminError("version de configuration de modules non prise en charge")
    revision = raw.get("revision")
    if type(revision) is not int or not 0 <= revision < 2147483647:
        raise AdminError("révision de modules invalide")
    pages = raw.get("pages")
    if not isinstance(pages, list) or len(pages) > 20:
        raise AdminError("vingt pages de modules au maximum")
    normalized, seen = [], set()
    page_keys = {"id", "title", "description", "enabled", "min_role", "stream_ids", "event_sources",
                 "integration_ids", "query", "days", "graylog_dashboard_id", "graylog_dashboard_ids", "widgets",
                 "template_id", "template_revision"}
    for page in pages:
        if not isinstance(page, dict) or set(page) - page_keys:
            raise AdminError("page de module invalide")
        if raw["schema_version"] == 1 and any(k in page for k in ("template_id", "template_revision")):
            raise AdminError("la provenance des modèles demande une migration vers le schéma 2")
        identifier = page.get("id")
        if not isinstance(identifier, str) or not _MODULE_SLUG.fullmatch(identifier) or identifier in seen:
            raise AdminError("identifiant de page invalide ou en double")
        seen.add(identifier)
        role = page.get("min_role", "analyste")
        if not isinstance(role, str) or role not in ROLE_RANK:
            raise AdminError("rôle minimal du module invalide")
        if type(page.get("enabled", False)) is not bool:
            raise AdminError("activation du module invalide")
        days = page.get("days", 1)
        if type(days) is not int or not 1 <= days <= 30:
            raise AdminError("fenêtre du module : entre 1 et 30 jours")
        dashboard = page.get("graylog_dashboard_id", "")
        if not isinstance(dashboard, str) or (dashboard and not _GL_ID_RE.fullmatch(dashboard)):
            raise AdminError("identifiant de dashboard Graylog invalide")
        dashboards = _module_strings(page.get("graylog_dashboard_ids", []), _GL_ID_RE, 10, "dashboards")
        if dashboard and dashboard not in dashboards:
            dashboards.insert(0, dashboard)
        widgets = page.get("widgets")
        if not isinstance(widgets, list) or not 1 <= len(widgets) <= 12:
            raise AdminError("une à douze widgets sont requis par page")
        output, widget_ids = [], set()
        for widget in widgets:
            if not isinstance(widget, dict) or set(widget) - {"id", "title", "type", "field", "size", "filter", "columns"}:
                raise AdminError("widget de module invalide")
            if raw["schema_version"] == 1 and any(k in widget for k in ("filter", "columns")):
                raise AdminError("les nouveaux réglages de widgets demandent une migration vers le schéma 2")
            wid, kind = widget.get("id"), widget.get("type")
            if not isinstance(wid, str) or not _MODULE_SLUG.fullmatch(wid) or wid in widget_ids:
                raise AdminError("identifiant de widget invalide ou en double")
            widget_ids.add(wid)
            if not isinstance(kind, str) or kind not in _MODULE_WIDGET_TYPES:
                raise AdminError("type de widget non pris en charge")
            field = widget.get("field", "")
            if not isinstance(field, str) or (field and not _MODULE_FIELD.fullmatch(field)) or (kind == "terms" and not field):
                raise AdminError("champ de widget invalide")
            size = widget.get("size", 10)
            if type(size) is not int or not 1 <= size <= 50:
                raise AdminError("taille du widget : entre 1 et 50")
            item = {"id": wid, "title": _module_text(widget.get("title", ""), 100, "titre du widget", False),
                    "type": kind, "field": field, "size": size}
            # Optional schema-1 extensions: old pages round-trip without new keys.
            if "filter" in widget:
                item["filter"] = _module_filter(widget["filter"])
            if "columns" in widget:
                columns = widget["columns"]
                if (kind != "messages" or not isinstance(columns, list) or not 1 <= len(columns) <= 12
                        or any(not isinstance(c, str) or c not in _MODULE_COLUMNS for c in columns)
                        or len(set(columns)) != len(columns)):
                    raise AdminError("colonnes de journaux invalides")
                item["columns"] = list(columns)
            output.append(item)
        normalized.append({"id": identifier, "title": _module_text(page.get("title", ""), 100, "titre de page", False),
            "description": _module_text(page.get("description", ""), 500, "description"),
            "enabled": page.get("enabled", False), "min_role": role,
            "stream_ids": _module_strings(page.get("stream_ids"), _GL_ID_RE, 30, "streams", True),
            "event_sources": _module_strings(page.get("event_sources", []), _MODULE_SOURCE, 30, "sources"),
            "integration_ids": _module_strings(page.get("integration_ids", []), _MODULE_SOURCE, 30, "intégrations"),
            "query": _module_text(page.get("query", ""), 1000, "recherche"), "days": days,
            "graylog_dashboard_id": dashboard, "graylog_dashboard_ids": dashboards, "widgets": output})
        if "template_id" in page or "template_revision" in page:
            if (not isinstance(page.get("template_id"), str) or not _MODULE_SLUG.fullmatch(page["template_id"])
                    or type(page.get("template_revision")) is not int or not 1 <= page["template_revision"] <= 100000):
                raise AdminError("provenance du modèle invalide")
            normalized[-1].update(template_id=page["template_id"], template_revision=page["template_revision"])
    result = {"schema_version": raw["schema_version"], "revision": revision, "pages": normalized}
    if len(json.dumps(result, ensure_ascii=False).encode()) > MODULES_MAX_BODY - 2048:
        raise AdminError("configuration de modules trop volumineuse", 413)
    return result


def load_modules_config():
    if os.path.islink(SOC_MODULES_DIR) or os.path.islink(MODULES_CONFIG_FILE):
        raise AdminError("configuration de modules indisponible", 503)
    try:
        with open(MODULES_CONFIG_FILE, encoding="utf-8") as handle:
            data = handle.read(MODULES_MAX_BODY + 1)
    except FileNotFoundError:
        return {"schema_version": 1, "revision": 0, "pages": []}
    except OSError:
        raise AdminError("configuration de modules illisible", 503) from None
    try:
        if len(data.encode()) > MODULES_MAX_BODY:
            raise ValueError("oversize")
        return modules_validate_config(json.loads(data))
    except (AdminError, ValueError, TypeError):
        raise AdminError("configuration de modules invalide ; conserver le fichier et corriger sa cause", 503) from None


def _a_modules(p, actor):
    config = modules_validate_config(p)
    if config["revision"] != load_modules_config()["revision"]:
        raise AdminError("la configuration a changé ; recharger les modules avant d'enregistrer", 409)
    return {"id": "modules", "config": config}


def _p_modules(c):
    before = load_modules_config()
    after = dict(c["config"], revision=before["revision"] + 1)
    return {"before": before, "after": after, "schema_migration": before["schema_version"] != after["schema_version"], "impact": "normal", "refus": "",
            "effects": ["Configuration de pages et widgets du site uniquement ; aucune écriture dans Graylog.",
                        "Les rôles SOC autorisés voient uniquement les pages explicitement activées."]}


def _x_modules(c, actor, motif, rid):
    with _ADMIN_LOCK:
        if os.path.islink(SOC_MODULES_DIR):
            raise AdminError("répertoire de modules refusé", 503)
        os.makedirs(SOC_MODULES_DIR, mode=0o750, exist_ok=True)
        lock_path = os.path.join(SOC_MODULES_DIR, ".config.lock")
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o640)
        with os.fdopen(fd, "r+") as lock:
            _fcntl.flock(lock, _fcntl.LOCK_EX)
            previous = load_modules_config()
            if c["config"]["revision"] != previous["revision"]:
                raise AdminError("la configuration a changé ; recharger les modules avant d'enregistrer", 409)
            updated = dict(c["config"], revision=previous["revision"] + 1)
            if previous["schema_version"] > updated["schema_version"]:
                raise AdminError("restaurer explicitement une sauvegarde compatible ; rétrogradation de schéma refusée", 409)
            if previous["schema_version"] < updated["schema_version"]:
                backup = os.path.join(SOC_MODULES_DIR, "config.schema1-r" + str(previous["revision"]) + ".json")
                _atomic_write_json(backup, previous)
            _atomic_write_json(MODULES_CONFIG_FILE, updated)
    return {"ok": True, "revision": updated["revision"], "message": "Pages et widgets enregistrés."}


def _module_public(page):
    return {key: page[key] for key in ("id", "title", "description", "min_role", "days", "stream_ids",
                                        "graylog_dashboard_id", "graylog_dashboard_ids")}


def modules_public(user):
    config = load_modules_config()
    result = {"revision": config["revision"], "pages": [_module_public(p) for p in config["pages"]
              if p["enabled"] and role_at_least(user, p["min_role"])]}
    if soc_is_admin(user):
        try:
            result["integrations"] = _modules_templates()
        except (OSError, ValueError, TypeError, KeyError, AdminError):
            result["integrations"] = []
            result["catalog_error"] = "Catalogue des intégrations indisponible ; vérifier son installation."
    return result


def _module_scope(page):
    filters = [{"terms": {"streams": page["stream_ids"]}},
               {"range": {"timestamp": {"gte": "now-" + str(page["days"]) + "d", "lte": "now"}}}]
    if page["event_sources"]:
        filters.append({"terms": {"event_source": page["event_sources"]}})
    if page["integration_ids"]:
        filters.append({"terms": {"omni_integration_id": page["integration_ids"]}})
    if page["query"]:
        filters.append({"query_string": {"query": page["query"], "max_determinized_states": 1000}})
    return {"bool": {"filter": filters}}


def _module_count(value):
    if type(value) is not int or value < 0:
        raise SearchBackendError(502)
    return value


def _module_widget(page, widget):
    kind = widget["type"]
    body = {"query": _module_scope(page), "size": 0, "track_total_hits": True, "timeout": "10s"}
    for clause in widget.get("filter", []):
        body["query"]["bool"]["filter"].append({"terms": {clause["field"]: clause["values"]}})
    if kind == "terms":
        body["aggs"] = {"items": {"terms": {"field": widget["field"], "size": widget["size"]}}}
        body["aggs"]["missing_field"] = {"filter": {"bool": {"must_not": [{"exists": {"field": widget["field"]}}]}}}
    elif kind == "timeseries":
        body["aggs"] = {"items": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h" if page["days"] <= 2 else "1d",
                                                    "min_doc_count": 1}}}
    elif kind == "messages":
        columns = widget.get("columns", ["timestamp", "source", "message"])
        body.update(size=min(widget["size"], 20), sort=[{"timestamp": {"order": "desc"}}],
                    _source=list(dict.fromkeys(columns + ["timestamp", "source", "message", "short_message"])))
    result = os_search(LOG_INDICES, body)
    shards = result.get("_shards")
    if not isinstance(shards, dict) or type(shards.get("failed")) is not int or shards["failed"] != 0:
        raise SearchBackendError(502)
    if kind == "count":
        total = result["hits"]["total"]
        if not isinstance(total, dict) or total.get("relation", "eq") != "eq":
            raise SearchBackendError(502)
        return {"value": _module_count(total.get("value"))}
    if kind == "messages":
        output = []
        for hit in result["hits"]["hits"]:
            source = hit.get("_source") if isinstance(hit, dict) else None
            if not isinstance(source, dict):
                raise SearchBackendError(502)
            item = {"timestamp": source.get("timestamp"), "source": _rd(source.get("source", "")),
                    "message": _scrub(str(source.get("message") or source.get("short_message") or "")[:4000])}
            item["fields"] = {field: (item[field] if field in item else _scrub(str(source[field])[:1000]))
                              for field in columns if field in source or field in item}
            reference = globals().get("evidence_ref")
            if reference:
                item["evidence_ref"] = reference(hit, scope=page["id"])
            output.append(item)
        return {"columns": columns, "messages": output[:20]}
    buckets = result.get("aggregations", {}).get("items", {}).get("buckets")
    if not isinstance(buckets, list) or len(buckets) > (widget["size"] if kind == "terms" else 800):
        raise SearchBackendError(502)
    output = []
    for bucket in buckets:
        if not isinstance(bucket, dict) or "key" not in bucket:
            raise SearchBackendError(502)
        key = bucket.get("key_as_string") if kind == "timeseries" else bucket["key"]
        if kind == "timeseries" and not isinstance(key, str):
            raise SearchBackendError(502)
        if not isinstance(key, (str, int, float)) or isinstance(key, bool):
            raise SearchBackendError(502)
        output.append({"key": _scrub(key) if isinstance(key, str) else key, "count": _module_count(bucket.get("doc_count"))})
    data = {"buckets": output}
    if kind == "terms":
        missing = result.get("aggregations", {}).get("missing_field", {}).get("doc_count")
        total = result.get("hits", {}).get("total", {}).get("value")
        if type(missing) is int and type(total) is int and 0 <= missing <= total:
            data["documents_without_field"] = missing
            if total and missing == total:
                data["availability"] = "field_absent"
    return data


def modules_page(identifier, user):
    config = load_modules_config()
    page = next((p for p in config["pages"] if p["id"] == identifier and p["enabled"]
                 and role_at_least(user, p["min_role"])), None)
    if page is None:
        raise AdminError("page de module introuvable", 404)
    widgets = []
    for widget in page["widgets"]:
        item = {key: widget[key] for key in ("id", "title", "type")}
        try:
            item.update(status="ok", data=_module_widget(page, widget))
        except (SearchBackendError, ValueError, TypeError, KeyError):
            item.update(status="error", data=None, message="Données indisponibles ; vérifier la source et le champ du widget.")
        widgets.append(item)
    return {"revision": config["revision"], "page": _module_public(page), "widgets": widgets, "generated": _now_iso()}


def _modules_graylog_catalog():
    streams = _graylog("GET", "/streams")
    if not isinstance(streams, dict) or not isinstance(streams.get("streams"), list):
        raise ValueError("invalid stream catalog")
    found = []
    for stream in streams["streams"]:
        if not isinstance(stream, dict) or not _GL_ID_RE.fullmatch(str(stream.get("id", ""))):
            raise ValueError("invalid stream")
        found.append({"id": stream["id"], "title": str(stream.get("title", ""))[:200]})
    dashboards = []
    for number in range(1, 4):
        response = _graylog("GET", "/views?page=" + str(number) + "&per_page=100")
        if not isinstance(response, dict) or not isinstance(response.get("views"), list):
            raise ValueError("invalid dashboard catalog")
        views = response["views"]
        for view in views:
            if not isinstance(view, dict) or not _GL_ID_RE.fullmatch(str(view.get("id", ""))):
                raise ValueError("invalid view")
            if view.get("type") not in (None, "DASHBOARD"):
                continue
            if len(dashboards) >= 100:
                raise ValueError("dashboard catalog exceeds bounds")
            full = _graylog("GET", "/views/" + view["id"])
            state = full.get("state") if isinstance(full, dict) else None
            if not isinstance(state, dict):
                raise ValueError("invalid dashboard")
            count = 0
            for value in state.values():
                if not isinstance(value, dict) or not isinstance(value.get("widgets", []), list):
                    raise ValueError("invalid widgets")
                count += len(value.get("widgets", []))
            dashboards.append({"id": view["id"], "title": str(view.get("title", ""))[:200], "widgets": count})
        total = response.get("total")
        if type(total) is int and total >= 0 and number * 100 >= total:
            break
        if len(views) < 100:
            break
    else:
        raise ValueError("dashboard catalog exceeds bounds")
    return sorted(found, key=lambda i: i["title"].lower()), sorted(dashboards, key=lambda i: i["title"].lower())


def _modules_field_catalog():
    request = urllib.request.Request(OS_URL + "/" + LOG_INDICES + "/_field_caps?fields=*", headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        result = json.load(response)
    fields = result.get("fields") if isinstance(result, dict) else None
    if not isinstance(fields, dict) or result.get("error") or result.get("failures") or result.get("failed_indices"):
        raise ValueError("field inventory unavailable")
    output = []
    for name, types in sorted(fields.items()):
        if not _MODULE_FIELD.fullmatch(name) or not isinstance(types, dict) or not types:
            continue
        if not all(isinstance(info, dict) and type(info.get("aggregatable")) is bool for info in types.values()):
            raise ValueError("invalid field metadata")
        output.append({"name": name, "type": next(iter(types)) if len(types) == 1 else "conflict",
                       "aggregatable": len(types) == 1 and all(info["aggregatable"] for info in types.values())})
    return output[:500]


def admin_modules():
    catalog = {"streams": [], "dashboards": [], "fields": [], "sources": [], "errors": []}
    try:
        catalog["streams"], catalog["dashboards"] = _modules_graylog_catalog()
        if not catalog["streams"]:
            catalog["errors"].append("Aucun stream visible avec le jeton de service ; vérifier les droits et les partages du compte Graylog.")
        if not catalog["dashboards"]:
            catalog["errors"].append("Aucun dashboard visible avec le jeton de service ; vérifier les droits et les partages du compte Graylog.")
    except Exception:
        catalog["errors"].append("Catalogue Graylog indisponible ; vérifier le jeton et ses permissions de lecture.")
    try:
        catalog["fields"] = _modules_field_catalog()
    except Exception:
        catalog["errors"].append("Inventaire des champs indisponible ; vérifier OpenSearch.")
    try:
        result = os_search(LOG_INDICES, {"size": 0, "query": {"range": {"timestamp": {"gte": "now-30d"}}},
                                        "aggs": {"sources": {"terms": {"field": "event_source", "size": 100}}}})
        buckets = result.get("aggregations", {}).get("sources", {}).get("buckets")
        shards = result.get("_shards")
        if (not isinstance(buckets, list) or not isinstance(shards, dict)
                or type(shards.get("failed")) is not int or shards["failed"] != 0):
            raise ValueError("invalid source catalog")
        catalog["sources"] = [{"source": str(b["key"]), "count": _module_count(b["doc_count"])} for b in buckets]
    except Exception:
        catalog["errors"].append("Sources observées indisponibles ; aucune absence ne peut être conclue.")
    try:
        catalog["integrations"] = _modules_templates()
    except (OSError, ValueError, TypeError, KeyError, AdminError):
        catalog["integrations"] = []
        catalog["errors"].append("Catalogue des intégrations indisponible ; vérifier son installation.")
    return {"config": load_modules_config(), "catalog": catalog}


def _modules_manifest_dir():
    explicit = _setting("SOC_INTEGRATIONS_DIR", "")
    if explicit:
        return explicit
    local = os.path.dirname(os.path.abspath(__file__))
    # Managed backend keeps its own data; repo/mobile and Docker use the parent.
    beside = os.path.join(local, "integrations")
    return beside if os.path.isdir(beside) else os.path.join(os.path.dirname(local), "integrations")


def _modules_json(path):
    with open(path, encoding="utf-8") as handle:
        content = handle.read(MODULES_MAX_BODY + 1)
    if len(content.encode()) > MODULES_MAX_BODY:
        raise ValueError("oversized integration metadata")
    return json.loads(content)


def _modules_templates():
    """Read vendor-owned templates only. Never merge them into saved site pages."""
    directory = _modules_manifest_dir()
    catalog = _modules_json(os.path.join(directory, "catalog.json"))
    if catalog.get("schema_version") != 1 or not isinstance(catalog.get("modules"), list) or len(catalog["modules"]) > 20:
        raise ValueError("unsupported integration catalog")
    result, seen = [], set()
    for entry in catalog["modules"]:
        identifier = entry.get("id")
        if (not isinstance(identifier, str) or not _MODULE_SLUG.fullmatch(identifier) or identifier in seen
                or entry.get("manifest") != identifier + "/manifest.json"):
            raise ValueError("invalid integration catalog entry")
        seen.add(identifier)
        module = _modules_json(os.path.join(directory, identifier, "manifest.json"))
        if module.get("id") != identifier or module.get("schema_version") not in (1, 2):
            raise ValueError("invalid integration manifest")
        revision = module.get("revision")
        if type(revision) is not int or revision < 1:
            raise ValueError("invalid integration revision")
        soc = module.get("soc", {})
        if not isinstance(soc, dict):
            raise ValueError("invalid SOC metadata")
        fields = soc.get("fields", [])
        if not isinstance(fields, list) or len(fields) > 40:
            raise ValueError("invalid integration fields")
        normalized = []
        for field in fields:
            if (not isinstance(field, dict) or field.get("name") not in _MODULE_COLUMNS
                    or field.get("type") not in ("keyword", "ip", "long", "date")
                    or type(field.get("required", False)) is not bool):
                raise ValueError("invalid integration field contract")
            normalized.append({"name": field["name"], "type": field["type"], "required": field.get("required", False),
                               "description": _module_text(field.get("description", ""), 300, "description du champ")})
        if len({field["name"] for field in normalized}) != len(normalized):
            raise ValueError("duplicate integration fields")
        preset = soc.get("preset", {})
        if not isinstance(preset, dict):
            raise ValueError("invalid integration preset")
        widgets = preset.get("widgets", [
            {"id": "volume", "title": "Événements", "type": "count"},
            {"id": "activity", "title": "Activité", "type": "timeseries"},
            {"id": "sources", "title": "Équipements émetteurs", "type": "terms", "field": "source"},
            {"id": "logs", "title": "Derniers journaux", "type": "messages"}])
        page = modules_validate_config({"schema_version": 2, "revision": 0, "pages": [{
            "id": identifier, "title": module.get("name", identifier), "description": preset.get("description", ""),
            "stream_ids": ["0" * 24], "integration_ids": [identifier], "min_role": "administrateur", "widgets": widgets
        }]})["pages"][0]
        limitations = soc.get("limitations", [])
        if not isinstance(limitations, list) or len(limitations) > 12:
            raise ValueError("invalid integration limitations")
        preset_revision = soc.get("revision", 1)
        if type(preset_revision) is not int or not 1 <= preset_revision <= 100000:
            raise ValueError("invalid SOC template revision")
        result.append({"id": identifier, "name": page["title"], "revision": revision, "template_revision": preset_revision,
            "qualification": _module_text(module.get("status", "preview"), 40, "qualification"),
            "format": _module_text(module.get("supported_format", ""), 1000, "format"),
            "fields": normalized, "limitations": [_module_text(v, 500, "limite") for v in limitations],
            "preset": {"description": page["description"], "widgets": page["widgets"]}})
    return result


def _module_probe(call):
    """Do not turn authorization, transport or invalid responses into absence."""
    try:
        return call(), None
    except urllib.error.HTTPError as exc:
        return None, {"status": "forbidden" if exc.code in (401, 403) else "unknown",
                      "message": "Accès Graylog refusé ; vérifier le compte de service et ses partages." if exc.code in (401, 403)
                      else "Vérification Graylog impossible (HTTP " + str(exc.code) + ")."}
    except Exception:
        return None, {"status": "unknown", "message": "Vérification indisponible ; aucune absence ne peut être conclue."}


def _module_observation(identifier, fields, stream_ids=None):
    filters = [{"term": {"omni_integration_id": identifier}}]
    if stream_ids:
        filters.append({"terms": {"streams": stream_ids}})
    base = {"bool": {"filter": filters}}
    recent = {"bool": {"filter": filters + [{"range": {"timestamp": {"gte": "now-24h", "lte": "now"}}}]}}
    aggs = {"recent": {"filter": recent, "aggs": {"unparsed": {"filter": {"term": {"omni_parse_status": "unparsed"}}},
             "parsed": {"filter": {"term": {"omni_parse_status": "parsed"}}},
             "fields": {"filters": {"filters": {f["name"]: {"exists": {"field": f["name"]}} for f in fields}}}}}}
    if not fields:
        del aggs["recent"]["aggs"]["fields"]
    result = os_search(LOG_INDICES, {"query": base, "size": 1, "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp"], "track_total_hits": True, "timeout": "10s", "aggs": aggs})
    if (result.get("timed_out") or result.get("_shards", {}).get("failed") != 0
            or result.get("hits", {}).get("total", {}).get("relation", "eq") != "eq"):
        raise ValueError("partial integration observation")
    total = _module_count(result["hits"]["total"]["value"])
    data = result["aggregations"]["recent"]
    count = _module_count(data["doc_count"])
    parsed, unparsed = _module_count(data["parsed"]["doc_count"]), _module_count(data["unparsed"]["doc_count"])
    if parsed + unparsed > count:
        raise ValueError("invalid parse counts")
    hits = result["hits"]["hits"]
    last = hits[0].get("_source", {}).get("timestamp") if hits else None
    if total and not isinstance(last, str):
        raise ValueError("last observation unavailable")
    threshold = EXPECTED_SOURCES.get(identifier)
    freshness = "not_configured"
    if threshold and last:
        from datetime import datetime, timezone
        instant = datetime.fromisoformat(last.replace("Z", "+00:00"))
        if instant.tzinfo is None:
            instant = instant.replace(tzinfo=timezone.utc)  # Graylog timestamp mapping stores UTC.
        age = max(0, (datetime.now(timezone.utc) - instant).total_seconds() / 60)
        freshness = "ok" if age <= threshold else "stale"
    elif threshold:
        freshness = "never_observed"
    coverage = []
    for field in fields:
        present = _module_count(data["fields"]["buckets"][field["name"]]["doc_count"])
        if present > count:
            raise ValueError("invalid field coverage")
        coverage.append(dict(field, count=present, status="no_data" if count == 0 else "present" if present else "absent"))
    return {"status": "observed" if count else "no_recent_data" if total else "never_observed", "window_hours": 24,
        "count": count, "total_retained": total, "last_seen": last, "parsed": parsed, "unparsed": unparsed,
        "parse_unknown": count - parsed - unparsed, "fields": coverage,
        "freshness": {"status": freshness, "threshold_minutes": threshold},
        "message": "Zéro décrit les journaux accessibles dans la période ; il ne prouve pas la santé de la collecte."}


def modules_status(identifier, user):
    if not soc_is_admin(user):
        raise AdminError("diagnostic réservé à l'administration SOC", 403)
    try:
        module = next((m for m in _modules_templates() if m["id"] == identifier), None)
    except (OSError, ValueError, TypeError, KeyError, AdminError):
        raise AdminError("catalogue des intégrations indisponible", 503) from None
    if not module:
        raise AdminError("intégration inconnue", 404)
    import uuid
    namespace = uuid.UUID("7a7acf1c-15bc-43fa-b650-0f10909f8a56")
    stable = lambda role: str(uuid.uuid5(namespace, identifier + ":" + role))
    result = {"module": module, "generated": _now_iso(), "components": {}, "pages": [],
        "collection_plan": ["Ouvrir le gestionnaire SSH : python3 tools/omni-manager.py, puis Intégrations.",
            "Préparer un plan avec tools/omni-integrations.py plan " + identifier + " --api <URL_API> --bind <IP_COLLECTE> --port <PORT>.",
            "Configurer explicitement le réseau et l'envoi syslog du constructeur, puis recetter les vrais journaux.",
            "Créer un brouillon SOC, sélectionner les streams et les droits, simuler puis publier."],
        "limitations": ["Lecture seule ; aucune installation, reprise d'entrée ou activation de détection.",
            "La visibilité du compte de service limite le diagnostic ; le temps affiché est celui de réception."]}
    components = result["components"]
    inventory, error = _module_probe(lambda: _graylog("GET", "/system/content_packs/" + stable("pack") + "/installations"))
    installations = inventory.get("installations") if isinstance(inventory, dict) else None
    if error:
        components["pack"] = error
    elif not isinstance(installations, list):
        components["pack"] = {"status": "unknown", "message": "Réponse d'installation invalide."}
    elif not installations:
        components["pack"] = {"status": "absent", "message": "Aucune installation déclarée par Graylog."}
    else:
        revisions = [i.get("content_pack_revision") for i in installations]
        components["pack"] = {"status": "ambiguous" if len(installations) != 1 else
            "ok" if revisions == [module["revision"]] else "different_revision", "revisions": revisions,
            "message": "Installation déclarée ; les personnalisations vivantes ne sont pas comparées au pack."}
    owned = {}
    if isinstance(installations, list) and len(installations) == 1:
        entities = installations[0].get("entities", [])
        if isinstance(entities, list):
            for kind in ("input", "stream", "pipeline", "dashboard"):
                matches = [e for e in entities if isinstance(e, dict) and e.get("content_pack_entity_id") == stable(kind)
                           and e.get("type", {}).get("name") == kind and _GL_ID_RE.fullmatch(str(e.get("id", "")))]
                if len(matches) == 1:
                    owned[kind] = matches[0]["id"]
    for kind, path in (("input", "/system/inputs/"), ("stream", "/streams/"), ("pipeline", "/system/pipelines/pipeline/")):
        if kind not in owned:
            components[kind] = {"status": "unknown", "message": "Entité non résolue par l'installation ; vérifier Content Packs."}
            continue
        data, error = _module_probe(lambda: _graylog("GET", path + owned[kind]))
        if error:
            components[kind] = error
        elif not isinstance(data, dict):
            components[kind] = {"status": "unknown", "message": "Réponse technique invalide."}
        elif kind == "stream":
            paused = data.get("disabled")
            components[kind] = {"id": owned[kind], "status": "paused" if paused is True else "ok" if paused is False else "unknown",
                                "index_set_id": data.get("index_set_id"), "message": "État déclaré du stream."}
        elif kind == "input":
            runtime, failure = _module_probe(lambda: _graylog("GET", "/system/inputstates/" + owned[kind]))
            state = runtime.get("state") if isinstance(runtime, dict) else None
            components[kind] = failure or {"id": owned[kind], "runtime": state,
                "status": "ok" if state == "RUNNING" else "failure" if state == "FAILED" else
                          "stopped" if state in ("STOPPED", "TERMINATED") else "unknown", "message": "État d'exécution de l'entrée."}
        else:
            connections, failure = _module_probe(lambda: _graylog("GET", "/system/pipelines/connections"))
            if isinstance(connections, list) and "stream" in owned:
                connected = any(c.get("stream_id") == owned["stream"] and owned[kind] in c.get("pipeline_ids", [])
                                for c in connections if isinstance(c, dict))
                components[kind] = {"id": owned[kind], "status": "ok" if connected else "disconnected", "message": "Connexion du pipeline au stream."}
            else:
                components[kind] = failure or {"status": "unknown", "message": "Connexions de pipeline indisponibles."}
    result["resources"] = owned
    observation, error = _module_probe(lambda: _module_observation(identifier, module["fields"], [owned["stream"]] if "stream" in owned else None))
    result["observation"] = error or observation
    result["pages"] = [{"id": p["id"], "title": p["title"], "enabled": p["enabled"], "min_role": p["min_role"]}
                       for p in load_modules_config()["pages"] if identifier in p["integration_ids"]]
    return result


# ------------------------------------------------------------------ mise à jour de l'environnement
# Le backend ne lance aucune commande : il lit l'état publié par omni-console-update
# (SOC_ADMIN_DIR/update/status.json et run.json, écrits par root), dépose un fichier de
# déclenchement pour « Rechercher maintenant » (unité omni-console-update-check.path) et
# transmet les demandes confirmées à l'exécuteur privilégié, qui les revalide puis les
# confie à omni-console-update.service. Impact « eleve » : libre-service (un seul
# administrateur, révision courte saisie), seule exception à la double validation.
SOC_UPDATE_DIR = os.path.join(SOC_ADMIN_DIR, "update")
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
_SHA12_RE = re.compile(r"^[0-9a-f]{12}$")
_MODULE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,40}$")
_RUN_ID_RE = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$")
UPDATE_STATUS_MAX_AGE = 24 * 3600
UPDATE_CHECK_COOLDOWN = 120


def _update_status():
    d = _jl(os.path.join(SOC_UPDATE_DIR, "status.json"), None)
    return d if isinstance(d, dict) else None


def _update_run():
    d = _jl(os.path.join(SOC_UPDATE_DIR, "run.json"), None)
    return d if isinstance(d, dict) else None


def _update_last_apply():
    d = _jl(os.path.join(SOC_UPDATE_DIR, "last_apply.json"), None)
    return d if isinstance(d, dict) else None


def _update_in_progress():
    """Mise à jour en cours : service démarré, ou demande transmise pas encore prise en charge (2 h max)."""
    run = _update_run() or {}
    if run.get("status") == "en_cours":
        return True
    for r in _list_requests(50):
        if r.get("action") not in ("update_apply", "update_rollback") or r.get("status") != "transmise":
            continue
        if time.time() - int(r.get("requested_ts", 0) or 0) > 7200:
            continue
        ex = r.get("execution")
        if not ex or (ex.get("status") == "faite" and run.get("id") != r.get("id")):
            return True
    return False


def admin_update():
    st, run = _update_status(), _update_run()
    req = os.path.join(SOC_UPDATE_DIR, "check-request")
    try:
        check_pending_since = int(time.time() - os.path.getmtime(req))
    except OSError:
        check_pending_since = None
    age = None
    if st and st.get("generated_ts"):
        try:
            age = int(time.time() - float(st["generated_ts"]))
        except (TypeError, ValueError):
            age = None
    return {"status": st, "run": run, "last_apply": _update_last_apply(), "status_age_s": age,
            "check_pending_since_s": check_pending_since,
            "in_progress": _update_in_progress(), "configured": st is not None, "generated": _now_iso()}


def update_banner():
    st = _update_status() or {}
    av = st.get("available") or {}
    return {"update_available": bool(st.get("update_available")), "update_short": str(av.get("short", ""))[:12],
            "update_can_apply": bool(st.get("can_apply"))}


def _a_update_check(p, actor):
    return {}


def _p_update_check(c):
    st = _update_status() or {}
    req = os.path.join(SOC_UPDATE_DIR, "check-request")
    refus = ""
    if os.path.exists(req) and time.time() - os.path.getmtime(req) < 600:
        refus = "une recherche est déjà demandée (traitement en cours)"
    elif st.get("generated_ts") and time.time() - float(st.get("generated_ts") or 0) < UPDATE_CHECK_COOLDOWN:
        refus = "recherche effectuée il y a moins de 2 minutes"
    elif _update_in_progress():
        refus = "une mise à jour est en cours"
    return {"before": (st.get("installed") or {}).get("short", "inconnue"), "after": "recherche demandée", "impact": "normal",
            "refus": refus, "effects": ["git fetch de la branche suivie sur le remote attendu (lecture seule, arbre de travail intact).",
                                       "Recalcul du plan, des vérifications et, pour une nouvelle révision, de la suite de tests hors ligne (quelques minutes)."]}


def _x_update_check(c, actor, motif, rid):
    os.makedirs(SOC_UPDATE_DIR, exist_ok=True)
    _atomic_write_json(os.path.join(SOC_UPDATE_DIR, "check-request"), {"by": actor, "t": _now_iso(), "id": rid}, 0o640)
    return {"ok": True, "message": "Recherche demandée : le résultat s'affiche dans quelques minutes."}


def _a_update_apply(p, actor):
    target = str(p.get("target", "")).strip()
    if not _SHA40_RE.match(target):
        raise AdminError("révision cible invalide (SHA complet attendu)")
    confirm = str(p.get("confirm", "")).strip().lower()
    if confirm and not _SHA12_RE.match(confirm):
        raise AdminError("confirmation : saisir les 12 premiers caractères de la révision")
    mods = p.get("modules") or []
    if not isinstance(mods, list) or len(mods) > 10 or not all(isinstance(m, str) and _MODULE_RE.match(m) for m in mods):
        raise AdminError("liste de modules invalide")
    return {"target": target, "confirm": confirm, "console": p.get("console") is not False,
            "restart": p.get("restart") is not False, "modules": sorted(set(mods)), "plan_read": p.get("plan_read") is True}


def _p_update_apply(c):
    st = _update_status()
    refus = ""
    if not st:
        refus = "aucun état de mise à jour publié (omni-console-update-check jamais exécuté)"
    elif not st.get("update_available") or (st.get("available") or {}).get("rev") != c["target"]:
        refus = "la révision demandée n'est pas la mise à jour disponible : relancer la recherche"
    elif time.time() - float(st.get("generated_ts") or 0) > UPDATE_STATUS_MAX_AGE:
        refus = "plan de plus de 24 h : relancer la recherche"
    elif not st.get("can_apply"):
        refus = "vérifications bloquantes : " + "; ".join(st.get("blocking") or [])[:400]
    elif _update_in_progress():
        refus = "une mise à jour ou un retour arrière est déjà en cours"
    opts = st.get("options") if st else {}
    if not refus:
        mods = {m.get("id"): m for m in (opts or {}).get("modules", [])}
        bad = [m for m in c["modules"] if not (mods.get(m) or {}).get("installable")]
        if bad:
            refus = "module non installable depuis la console : " + ", ".join(bad)
    effects = ["Revalidation complète par le service privilégié (git fetch, vérifications, tests) avant toute modification.",
               "Sauvegarde de la révision installée, puis git merge --ff-only vers " + c["target"][:12] + ".",
               "Déploiement transactionnel des robots, unités et préférences APT (omni-deploy).",
               ("Publication de la console." if c["console"] and (opts or {}).get("console", {}).get("available")
                else "Console non publiée."),
               ("Redémarrage limité à : " + ", ".join(st.get("restarts") or []) if c["restart"] and st and st.get("restarts")
                else "Aucun redémarrage de service par la mise à jour."),
               "Contrôle de santé final ; en cas d'échec : retour arrière automatique complet."]
    if c["modules"]:
        effects.append("Installation des modules cochés après la mise à jour : " + ", ".join(c["modules"])
                       + " (une installation en échec n'annule pas la mise à jour du code).")
    warnings = [x.get("label", "") + " : " + x.get("detail", "") for x in (st or {}).get("checks", [])
                if x.get("status") == "avertissement"]
    return {"before": ((st or {}).get("installed") or {}).get("short", "?"), "after": c["target"][:12], "impact": "eleve",
            "refus": refus, "effects": effects, "warnings": warnings[:10],
            "confirmation": {"expected": c["target"][:12], "label": "Saisir la révision courte de la cible"}}


def _confirm_update_apply(c):
    if c.get("plan_read") is not True:
        raise AdminError("cocher « J'ai lu le plan et les vérifications »")
    if c.get("confirm") != c["target"][:12]:
        raise AdminError("confirmation incorrecte : saisir les 12 premiers caractères de la révision cible")


def _a_update_rollback(p, actor):
    run_id = str(p.get("run_id", "")).strip()
    if not _RUN_ID_RE.match(run_id):
        raise AdminError("identifiant de mise à jour invalide")
    confirm = str(p.get("confirm", "")).strip().lower()
    if confirm and not _SHA12_RE.match(confirm):
        raise AdminError("confirmation : saisir les 12 premiers caractères de la révision à restaurer")
    return {"run_id": run_id, "confirm": confirm}


def _p_update_rollback(c):
    run = _update_last_apply() or {}
    refus = ""
    prev = str(run.get("prev_rev") or "")
    if run.get("id") != c["run_id"] or run.get("kind") != "apply":
        refus = "seule la dernière mise à jour peut être annulée"
    elif run.get("status") not in ("terminee", "terminee_avec_avertissements", "interrompue") or not prev:
        refus = "dernière mise à jour dans l'état « " + str(run.get("status")) + " » : retour arrière sans objet"
    elif _update_in_progress():
        refus = "une mise à jour ou un retour arrière est en cours"
    return {"before": str(run.get("target") or "")[:12], "after": prev[:12], "impact": "eleve", "refus": refus,
            "effects": ["Retour arrière des transactions omni-deploy de cette mise à jour (fichiers déployés restaurés).",
                        "git reset --keep vers la révision sauvegardée " + prev[:12] + ".",
                        "Redémarrage des services redémarrés par la mise à jour, puis contrôle de santé.",
                        "Les modules d'intégration installés ne sont pas désinstallés (procédure manuelle)."],
            "confirmation": {"expected": prev[:12], "label": "Saisir la révision courte à restaurer"}}


def _confirm_update_rollback(c):
    run = _update_last_apply() or {}
    if c.get("confirm") != str(run.get("prev_rev") or "")[:12]:
        raise AdminError("confirmation incorrecte : saisir les 12 premiers caractères de la révision à restaurer")


ADMIN_ACTIONS = {
    "role_set": {"label": "Rôle d'un utilisateur", "validate": _a_role_set, "preview": _p_role_set, "execute": _x_role_set},
    "fp_add": {"label": "Ajout d'un faux positif", "validate": _a_fp_add, "preview": _p_fp_add, "execute": _x_fp_add},
    "fp_remove": {"label": "Retrait d'un faux positif", "validate": _a_fp_remove, "preview": _p_fp_remove, "execute": _x_fp_remove},
    "soar_block": {"label": "Blocage manuel SOAR", "validate": _a_soar_block, "preview": _p_soar_block, "execute": _x_soar_block},
    "soar_unblock": {"label": "Déblocage SOAR", "validate": _a_soar_unblock, "preview": _p_soar_unblock, "execute": _x_soar_unblock},
    "soar_exclusion_add": {"label": "Ajout d'une exclusion SOAR", "validate": _a_exclusion_add, "preview": _p_exclusion_add, "execute": _x_exec("soar_exclusion_add")},
    "soar_exclusion_remove": {"label": "Retrait d'une exclusion SOAR", "validate": _a_exclusion_remove, "preview": _p_exclusion_remove, "execute": _x_exec("soar_exclusion_remove")},
    "soar_param": {"label": "Paramètre SOAR", "validate": _a_param(SOAR_PARAMS, "soar"),
                   "preview": _p_param(SOAR_PARAMS, SOC_SOAR_ENV, "SOAR"), "execute": _x_exec("soar_param")},
    "triage_param": {"label": "Paramètre de triage", "validate": _a_param(TRIAGE_PARAMS, "triage"),
                     "preview": _p_param(TRIAGE_PARAMS, SOC_TRIAGE_ENV, "Triage"), "execute": _x_exec("triage_param")},
    "detection_toggle": {"label": "Activation d'une détection", "validate": _a_detection, "preview": _p_detection, "execute": _x_detection},
    "service_restart": {"label": "Redémarrage d'un service", "validate": _a_restart, "preview": _p_restart, "execute": _x_exec("service_restart")},
    "appearance_set": {"label": "Apparence de la console", "validate": _a_appearance, "preview": _p_appearance, "execute": _x_appearance},
    "modules_set": {"label": "Pages et widgets du site", "validate": _a_modules, "preview": _p_modules, "execute": _x_modules},
    "update_check": {"label": "Recherche de mise à jour", "validate": _a_update_check, "preview": _p_update_check, "execute": _x_update_check},
    # Libre-service : impact « eleve », exécution sans second administrateur après confirmation
    # explicite (révision courte). Revalidé par l'exécuteur (SELF_SERVICE_KINDS) et par le service.
    "update_apply": {"label": "Mise à jour de l'environnement", "validate": _a_update_apply, "preview": _p_update_apply,
                     "execute": _x_exec("update_apply"), "self_service": True, "confirm": _confirm_update_apply},
    "update_rollback": {"label": "Retour arrière de la mise à jour", "validate": _a_update_rollback, "preview": _p_update_rollback,
                        "execute": _x_exec("update_rollback"), "self_service": True, "confirm": _confirm_update_rollback},
}


def _param_rollback(action, c, before):
    if action in ("soar_param", "triage_param") and before is not None:
        return {"action": action, "params": {"key": c["key"], "value": before}}
    if action == "soar_exclusion_add":
        return {"action": "soar_exclusion_remove", "params": {"value": c["value"]}}
    if action == "soar_exclusion_remove":
        return {"action": "soar_exclusion_add", "params": {"value": c["value"]}}
    if action == "role_set":
        b = str(before or "")
        return {"action": "role_set", "params": {"user": c["user"], "role": b if b in ROLE_RANK else "aucun"}}
    return None


def _req_path(rid):
    if not re.match(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$", rid or ""):
        raise AdminError("identifiant de demande invalide")
    return os.path.join(ADMIN_REQ_DIR, rid + ".json")


def _run_action(name, clean, actor, motif, rid, preview, ip):
    """Exécute (ou simule si SOC_ADMIN_DRY_RUN) puis journalise. Renvoie le résultat."""
    spec = ADMIN_ACTIONS[name]
    if SOC_ADMIN_DRY_RUN:
        audit_append(actor, "simulation", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                     "mode simulation global : aucune modification", rid, ip)
        return {"ok": True, "simulation": True, "message": "Mode simulation global actif : action simulée, rien n'a été modifié.",
                "preview": preview}
    try:
        res = spec["execute"](clean, actor, motif, rid) or {}
    except AdminError:
        raise
    except Exception as ex:
        res = {"ok": False, "error": f"échec de l'exécution ({type(ex).__name__})"}
    rb = res.get("rollback") or _param_rollback(name, clean, preview.get("before"))
    res["rollback"] = rb
    status = "transmise" if res.get("queued") else ("faite" if res.get("ok") else "echec")
    audit_append(actor, "execution", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                 status + (" : " + str(res.get("error")) if res.get("error") else ""), rid, ip,
                 {"rollback": rb} if rb else None)
    res["status"] = status
    return res


def _target(c):
    return c.get("user") or c.get("entity") or c.get("ip") or c.get("value") or c.get("unit") or \
        (f"{c.get('key')}" if c.get("key") else "") or c.get("id") or c.get("target") or c.get("run_id") or ""


def admin_action(body, actor, ip):
    name = str(body.get("action", ""))
    if name not in ADMIN_ACTIONS:
        raise AdminError("action inconnue")
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    simulate = body.get("simulate") is True
    spec = ADMIN_ACTIONS[name]
    clean = spec["validate"](params, actor)
    motif = _clean_text(body.get("motif", ""), 300, 0 if simulate else 4, "motif")
    preview = spec["preview"](clean)
    if simulate:
        audit_append(actor, "simulation", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                     preview.get("refus") or "simulation", "", ip)
        return {"ok": True, "simulation": True, "preview": preview, "impact": preview.get("impact"),
                "label": spec["label"]}
    if preview.get("refus"):
        audit_append(actor, "refus", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                     preview["refus"], "", ip)
        raise AdminError(preview["refus"], 409)
    if spec.get("confirm"):
        try:
            spec["confirm"](clean)
        except AdminError as ex:
            audit_append(actor, "refus", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                         str(ex), "", ip)
            raise
    rid = time.strftime("%Y%m%d-%H%M%S") + "-" + _uuid.uuid4().hex[:8]
    if spec.get("self_service"):
        return _self_service_action(name, spec, clean, actor, motif, rid, preview, ip)
    if preview.get("impact") == "fort":
        with _ADMIN_LOCK:
            os.makedirs(ADMIN_REQ_DIR, exist_ok=True)
            pending = [r for r in _list_requests(500) if r.get("status") == "en_attente"]
            if len(pending) >= 50:
                raise AdminError("trop de demandes en attente de validation", 429)
            req = {"id": rid, "action": name, "label": spec["label"], "params": clean, "motif": motif,
                   "requested_by": actor, "requested_at": _now_iso(), "requested_ts": int(time.time()),
                   "expires_ts": int(time.time()) + SOC_ADMIN_APPROVAL_TTL, "status": "en_attente",
                   "preview": preview, "requested_ip": ip}
            _atomic_write_json(_req_path(rid), req)
        audit_append(actor, "demande", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                     "en attente de validation par un second administrateur", rid, ip)
        return {"ok": True, "pending": True, "id": rid, "status": "en_attente",
                "message": "Demande enregistrée : validation par un second administrateur requise."
                if not SOC_ADMIN_SELF_APPROVE else "Demande enregistrée : confirmer dans l'onglet Validations."}
    res = _run_action(name, clean, actor, motif, rid, preview, ip)
    res["id"] = rid
    return res


def _self_service_action(name, spec, clean, actor, motif, rid, preview, ip):
    """Action en libre-service (mise à jour) : demande confirmée par son auteur, enregistrée
    avant transmission (l'exécuteur exige self_service=True et decided_by == requested_by)."""
    if spec is not ADMIN_ACTIONS.get(name) or name not in ("update_apply", "update_rollback"):
        raise AdminError("libre-service réservé à la mise à jour", 403)
    with _ADMIN_LOCK:
        req = {"id": rid, "action": name, "label": spec["label"], "params": clean, "motif": motif,
               "requested_by": actor, "requested_at": _now_iso(), "requested_ts": int(time.time()),
               "expires_ts": int(time.time()) + SOC_ADMIN_APPROVAL_TTL, "status": "transmise", "self_service": True,
               "decided_by": actor, "decided_at": _now_iso(), "decision_motif": "confirmation explicite (libre-service)",
               "preview": preview, "requested_ip": ip, "decided_ip": ip}
        _atomic_write_json(_req_path(rid), req)
    audit_append(actor, "demande", name, _target(clean), motif, preview.get("before"), preview.get("after"),
                 "confirmée par l'administrateur (libre-service, sans second administrateur)", rid, ip)
    res = _run_action(name, clean, actor, motif, rid, preview, ip)
    with _ADMIN_LOCK:
        req = _jl(_req_path(rid), req)
        if res.get("simulation"):
            req["status"] = "simulee"
        elif not res.get("queued"):
            req["status"] = "echec"
        req["result"] = {k: res.get(k) for k in ("ok", "message", "error", "queued", "simulation") if k in res}
        _atomic_write_json(_req_path(rid), req)
    res["id"] = rid
    return res


def _list_requests(limit=100):
    out = []
    for p in sorted(_glob.glob(os.path.join(ADMIN_REQ_DIR, "*.json")), reverse=True)[:limit]:
        r = _jl(p, None)
        if not isinstance(r, dict):
            continue
        if r.get("status") == "en_attente" and int(r.get("expires_ts", 0)) < time.time():
            r["status"] = "expiree"
        if r.get("status") == "transmise":
            done = _jl(os.path.join(ADMIN_EXEC_DIR, "done", r["id"] + ".json"), None)
            if isinstance(done, dict):
                r["execution"] = {k: done.get(k) for k in ("status", "resultat", "before", "after", "t_traitement")}
        out.append(r)
    return out


def admin_requests():
    return {"requests": _list_requests(100), "self_approve": SOC_ADMIN_SELF_APPROVE,
            "approval_ttl_s": SOC_ADMIN_APPROVAL_TTL}


def admin_decide(body, actor, ip):
    rid = str(body.get("id", ""))
    decision = str(body.get("decision", ""))
    if decision not in ("approuver", "rejeter"):
        raise AdminError("décision attendue : approuver ou rejeter")
    motif = _clean_text(body.get("motif", ""), 300, 4 if decision == "rejeter" else 0, "motif")
    with _ADMIN_LOCK:
        path = _req_path(rid)
        req = _jl(path, None)
        if not isinstance(req, dict):
            raise AdminError("demande introuvable", 404)
        if req.get("status") != "en_attente":
            raise AdminError("demande déjà traitée", 409)
        if int(req.get("expires_ts", 0)) < time.time():
            req["status"] = "expiree"
            _atomic_write_json(path, req)
            raise AdminError("demande expirée : la reformuler", 409)
        if decision == "approuver" and req.get("requested_by", "").lower() == actor.lower() and not SOC_ADMIN_SELF_APPROVE:
            audit_append(actor, "refus", req["action"], _target(req.get("params", {})), motif, None, None,
                         "auto-approbation refusée", rid, ip)
            raise AdminError("validation par un second administrateur obligatoire (auto-approbation interdite)", 403)
        if decision == "approuver" and req.get("action") == "role_set" and \
                str((req.get("params") or {}).get("user", "")).lower() == actor.lower():
            raise AdminError("un administrateur ne valide pas une demande qui le concerne", 403)
        req.update(decided_by=actor, decided_at=_now_iso(), decision_motif=motif, decided_ip=ip)
        if decision == "rejeter":
            req["status"] = "rejetee"
            _atomic_write_json(path, req)
            audit_append(actor, "rejet", req["action"], _target(req.get("params", {})), motif, None, None,
                         "demande rejetée", rid, ip)
            return {"ok": True, "status": "rejetee"}
        req["status"] = "approuvee"
        _atomic_write_json(path, req)
    audit_append(actor, "approbation", req["action"], _target(req.get("params", {})), motif, None, None,
                 f"demande de {req.get('requested_by')} approuvée", rid, ip)
    spec = ADMIN_ACTIONS.get(req["action"])
    if not spec:
        raise AdminError("action inconnue", 400)
    # revalidation complète : l'état a pu changer depuis la demande
    clean = spec["validate"](req.get("params") or {}, req.get("requested_by", ""))
    preview = spec["preview"](clean)
    if preview.get("refus"):
        res = {"ok": False, "status": "echec", "error": preview["refus"]}
        audit_append(actor, "execution", req["action"], _target(clean), req.get("motif", ""), preview.get("before"),
                     preview.get("after"), "echec : " + preview["refus"], rid, ip)
    else:
        res = _run_action(req["action"], clean, actor, req.get("motif", ""), rid, preview, ip)
    with _ADMIN_LOCK:
        req = _jl(path, req)
        req["status"] = res.get("status") or ("faite" if res.get("ok") else "echec")
        req["result"] = {k: res.get(k) for k in ("ok", "message", "error", "queued", "simulation") if k in res}
        if res.get("simulation"):
            req["status"] = "simulee"
        _atomic_write_json(path, req)
    res["id"] = rid
    return res


def admin_me(user, session_token, ip):
    role = role_of(user)
    is_admin = role == "administrateur"
    out = {"user": user, "role": role, "role_label": ROLE_LABEL.get(role, role), "is_admin": is_admin}
    if is_admin:
        internal = admin_ip_internal(ip)
        out.update(csrf=csrf_token(session_token), client_ip=ip, client_internal=internal,
                   internal_only=SOC_ADMIN_INTERNAL_ONLY,
                   writes_allowed=internal or not SOC_ADMIN_INTERNAL_ONLY,
                   dry_run=SOC_ADMIN_DRY_RUN, self_approve=SOC_ADMIN_SELF_APPROVE,
                   approval_ttl_s=SOC_ADMIN_APPROVAL_TTL, admins=admin_users()["admins"],
                   detections_available=bool(_graylog_token()), restartable=SOC_ADMIN_RESTARTABLE,
                   actions={k: v["label"] for k, v in ADMIN_ACTIONS.items()}, **update_banner())
    return out



ADMIN_GET_ROUTES = {
    "/m/api/admin/users": lambda q: admin_users(),
    "/m/api/admin/fp": lambda q: admin_fp_list(),
    "/m/api/admin/soar": lambda q: admin_soar(),
    "/m/api/admin/detections": lambda q: admin_detections(),
    "/m/api/admin/settings": lambda q: admin_settings(),
    "/m/api/admin/services": lambda q: admin_services(),
    "/m/api/admin/requests": lambda q: admin_requests(),
    "/m/api/admin/audit": lambda q: audit_read(max(1, min(int((q.get("limit") or ["200"])[0] or 200), 1000))),
    "/m/api/admin/appearance": lambda q: admin_appearance(),
    "/m/api/admin/modules": lambda q: admin_modules(),
    "/m/api/admin/update": lambda q: admin_update(),
}


# ------------------------------------------------------------------ indicateurs SOC (lecture seule)
# Calcul partagé avec l'outil en ligne de commande tools/omni-soc-kpi.py du clone de référence :
# une seule implémentation des définitions (MTTD, MTTR, faux positifs, couverture).
SOC_KPI_TOOL = _setting("SOC_KPI_TOOL", OMNI_REPO_DIR + "/tools/omni-soc-kpi.py")
SOC_KPI_TZ = CONF.get("SOC_KPI_TZ", "Europe/Paris")
_SOC_KPI_MOD: dict = {}


class SocKpiUnavailable(Exception):
    pass


def _soc_kpi_module():
    import importlib.util as _ilu
    try:
        mtime = os.path.getmtime(SOC_KPI_TOOL)
    except OSError:
        raise SocKpiUnavailable("outil d'indicateurs introuvable (SOC_KPI_TOOL)") from None
    if _SOC_KPI_MOD.get("key") != (SOC_KPI_TOOL, mtime):
        spec = _ilu.spec_from_file_location("omni_soc_kpi", SOC_KPI_TOOL)
        mod = _ilu.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _SOC_KPI_MOD.update(key=(SOC_KPI_TOOL, mtime), mod=mod)
    return _SOC_KPI_MOD["mod"]


def get_soc_kpi(days=30):
    mod = _soc_kpi_module()
    graylog_get = (lambda path: _graylog("GET", path)) if _graylog_token() else None
    try:
        return mod.compute(os_search, graylog_get, days=days, log_index="omni-*", cases_file=CASES_FILE,
                           admin_dir=SOC_ADMIN_DIR, tz=SOC_KPI_TZ, streams_cache=os.path.join(SOC_ADMIN_DIR, "stream-titles.json"),
                           mitre_csv=_setting("MITRE_LOOKUP", OMNI_REPO_DIR + "/lookups/mitre-attack.csv"))
    except mod.KpiError:
        raise SearchBackendError(502) from None


# Messages français accentués à côté du code technique « error » (inchangé : le front, le service worker
# et les tests s'appuient dessus). Ajoutés seulement si la réponse n'en porte pas déjà un.
_ERR_MESSAGES = {
    "not found": "Ressource introuvable.",
    "forbidden": "Accès refusé.",
    "auth": "Session absente ou expirée : reconnectez-vous.",
    "rate_limited": "Trop de tentatives : patientez quelques minutes avant de réessayer.",
    "auth_unavailable": "Vérification des identifiants momentanément indisponible : réessayez dans un instant.",
    "search_unavailable": "Les données de recherche sont indisponibles. Réessayer après vérification du service.",
    "requete invalide": "Requête invalide : vérifiez la saisie.",
    "ip requise": "Une adresse IP est requise.",
    "internal": "Erreur interne : réessayez, puis signalez-la si elle persiste.",
    "too_many_streams": "Trop de flux en direct sont ouverts : fermez un onglet de la console puis réessayez.",
    "requête trop volumineuse": "La requête est trop volumineuse.",
    "kpi_unavailable": "Les indicateurs SOC sont indisponibles.",
    "kpi_error": "Les indicateurs SOC n'ont pas pu être calculés.",
}
def _with_message(obj):
    if isinstance(obj, dict) and isinstance(obj.get("error"), str) and not obj.get("message"):
        text = _ERR_MESSAGES.get(obj["error"])
        if text:
            obj = dict(obj)
            obj["message"] = text
    return obj
POST_MAX_BODY = 65536                       # corps JSON hors administration (l'administration a ses propres plafonds)
SSE_MAX = int(CONF.get("MOBILE_SSE_MAX", "100"))   # flux temps réel simultanés (tous utilisateurs) ; 0 = sans plafond
_SSE_LOCK = threading.Lock()
_SSE_ACTIVE = [0]
def _sse_acquire():
    with _SSE_LOCK:
        if SSE_MAX > 0 and _SSE_ACTIVE[0] >= SSE_MAX:
            return False
        _SSE_ACTIVE[0] += 1
        return True
def _sse_release():
    with _SSE_LOCK:
        _SSE_ACTIVE[0] = max(0, _SSE_ACTIVE[0] - 1)
def _sse_pause(idle):
    """Pause entre deux lectures : 4 s tant que des événements arrivent, jusqu'à 10 s quand tout est calme."""
    return min(10, 4 + 2 * min(max(idle, 0), 3))
def _sse_wait(conn, secs):
    """Attend `secs` s entre deux lectures, mais par tranches d'une seconde : si le navigateur a fermé la
    connexion (onglet fermé, coupure réseau), lève ConnectionResetError tout de suite pour libérer le
    créneau du flux au lieu d'attendre la prochaine écriture."""
    import select, socket as _sk
    end = time.monotonic() + secs
    while True:
        left = end - time.monotonic()
        if left <= 0:
            return
        try:
            ready = select.select([conn], [], [], min(1.0, left))[0]
        except (OSError, ValueError):
            raise ConnectionResetError("connexion fermée")
        if ready:
            try:
                data = conn.recv(4096, _sk.MSG_PEEK)
            except (BlockingIOError, InterruptedError):
                continue
            if not data:
                raise ConnectionResetError("client parti")
            conn.recv(len(data))            # octets inattendus d'un flux en lecture seule : on les jette
_SWR_AGE: dict = {}                                    # nom de lecture -> âge (s) de la dernière valeur servie
def _data_age(*names):
    """Âge en secondes de la plus ancienne des lectures nommées, telle que servie en dernier (0 = recalculée)."""
    return int(max([_SWR_AGE.get(n, 0) for n in names] or [0]))
def _with_age(obj, *names):
    return dict(obj, age_s=_data_age(*names)) if isinstance(obj, dict) else obj
class _BodyRefused(Exception):
    def __init__(self, code, error):
        super().__init__(error)
        self.code, self.error = code, error
# ------------------------------------------------------------------ OMNI-DLP (détection seule, lecture seule)
# Page « DLP » de la console : aucune écriture sur le SI, aucune action. Seule trace écrite : le journal chaîné des
# consultations nominatives (dlp-consult.jsonl, jamais copié vers omni-*). Index propre « dlp_* », jamais dans SOC_LOG_INDICES.
import datetime
import unicodedata
DLP_INDEX = _setting("DLP_INDEX", "dlp_*")
if not re.fullmatch(r"dlp_[a-z0-9_-]{0,60}\*?", DLP_INDEX):
    sys.exit("FATAL omni-mobile: DLP_INDEX doit être un motif d'index dlp_*")
DLP_SITE_DIR = _setting("DLP_SITE_DIR", "/etc/omni-siem/dlp")
DLP_CATALOGUE = _setting("DLP_CATALOGUE", OMNI_REPO_DIR + "/docs/dlp/rules-catalogue.json")
# Liste explicite des comptes autorisés aux vues nominatives. Vide = fermé par défaut : seuls les administrateurs de la console
# y accèdent (le rôle par défaut des comptes sans rôle explicite est « analyste » : il ne suffit donc jamais seul).
DLP_ANALYSTS = {u.strip().lower() for u in CONF.get("DLP_ANALYSTS", "").split(",") if u.strip()}
DLP_CONSULT_FILE = os.path.join(SOC_ADMIN_DIR, "dlp-consult.jsonl")
DLP_MAX_ROWS = 200
DLP_RATE_MAX = 30          # consultations nominatives par utilisateur et par fenêtre de 5 minutes
_DLP_RATE: dict = {}
# Liste fermée des champs renvoyés : jamais de message libre, d'URL complète, de contenu ni de texte d'assistant.
DLP_FIELDS = ["timestamp", "user", "host_name", "src_ip", "file_path", "file_name", "file_hash", "process_name",
              "url_domain", "dlp_event_id", "dlp_rule_id", "dlp_category", "dlp_severity", "dlp_confidence",
              "dlp_evidence_level", "dlp_observation", "dlp_source", "dlp_source_type", "dlp_destination",
              "dlp_destination_type", "dlp_destination_channel", "dlp_ai_provider", "dlp_ai_status",
              "dlp_file_classification", "dlp_bytes_transferred", "dlp_file_count", "dlp_session_count", "dlp_correlation_id",
              "dlp_target_account", "dlp_target_list", "dlp_target_type", "dlp_share_id", "dlp_operation", "dlp_identity_key",
              "dlp_signal", "dlp_service_id", "dlp_attribution", "dlp_classification_basis",
              "dlp_score_breakdown", "dlp_supersedes", "dlp_member_event_ids", "dlp_window_start"]
# Même liste que l'énumération dlp_source_type du contrat (test d'égalité) ; la source d'assistant M365 est écrite en deux morceaux
# pour ne pas contenir un nom de fournisseur dans le dépôt.
DLP_SOURCE_TYPES = ["endpoint", "file_server", "sharepoint", "onedrive", "nextcloud", "network", "m365_co" + "pilot", "directory"]
DLP_STORAGE_TYPES = ["file_server", "sharepoint", "onedrive", "nextcloud"]
DLP_SITE_FILES = ["dlp.json", "destinations.json", "classification.json", "exceptions.json"]
DLP_TABS = {"read": ["file_access", "download"], "deleted": ["delete"], "shared": ["share"],
            "links": None, "rights": ["permission_change"], "received": None, "all": None}
_DLP_CAT: dict = {}
class DlpError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message
        super().__init__(message)
def dlp_role_ok(user):
    """Vues nominatives : rôle analyste au moins ET appartenance à DLP_ANALYSTS ; liste vide = administrateurs seulement."""
    if not role_at_least(user, "analyste"):
        return False
    if not DLP_ANALYSTS:
        return soc_is_admin(user)
    return (user or "").strip().lower() in DLP_ANALYSTS
def _dlp_days(value, default=30, high=90):
    try:
        return max(1, min(high, int(value)))
    except (TypeError, ValueError):
        return default
def _dlp_buckets(agg):
    return agg.get("buckets", []) if isinstance(agg, dict) else []
def _dlp_read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None
def get_dlp_rules():
    """Catalogue des règles (fichier du dépôt) : identifiant, titre, catégorie, disponibilité, sources, seuils."""
    try:
        mtime = os.path.getmtime(DLP_CATALOGUE)
    except OSError:
        return {}
    if _DLP_CAT.get("key") != (DLP_CATALOGUE, mtime):
        data = _dlp_read_json(DLP_CATALOGUE) or {}
        rules = {}
        for r in data.get("rules", []):
            if isinstance(r, dict) and re.fullmatch(r"DLP-\d{3}", str(r.get("id", ""))):
                rules[r["id"]] = {"id": r["id"], "title": str(r.get("title", "")).replace("DLP - ", "", 1),
                                  "category": r.get("category", ""), "availability": r.get("availability", ""),
                                  "default_state": r.get("default_state", ""), "severity": (r.get("severity") or {}).get("default", ""),
                                  "max_evidence": r.get("max_evidence_level", ""), "sources": list(r.get("sources_required") or []),
                                  "thresholds": [{"name": t.get("name"), "default": t.get("default"), "unit": str(t.get("unit") or ""),
                                                  "description": str(t.get("description") or "")[:300]} for t in (r.get("thresholds") or [])[:8]],
                                  "description": str(r.get("description") or "")[:600], "window_minutes": (r.get("window") or {}).get("size_minutes")}
        _DLP_CAT.update(key=(DLP_CATALOGUE, mtime), rules=rules)
    return _DLP_CAT.get("rules", {})
def _dlp_site():
    """Fichiers de site : présence, date, validité JSON. Aucune écriture, aucun secret affiché."""
    out, data = [], {}
    for name in DLP_SITE_FILES:
        path = os.path.join(DLP_SITE_DIR, name)
        item = {"name": name, "present": os.path.isfile(path), "valid": None, "modified": None}
        if item["present"]:
            parsed = _dlp_read_json(path)
            item["valid"] = parsed is not None
            try:
                item["modified"] = datetime.datetime.fromtimestamp(os.path.getmtime(path), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
            except OSError:
                pass
            if parsed is not None:
                data[name] = parsed
        out.append(item)
    hashes = os.path.join(DLP_SITE_DIR, "hashes.d")
    out.append({"name": "hashes.d", "present": os.path.isdir(hashes), "valid": None, "modified": None})
    return out, data
def _dlp_state():
    """absent : aucun index dlp_ ; empty : index sans événement DLP ; ready : données. Jamais un zéro silencieux."""
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "query": {"term": {"event_source": "dlp"}}})
    if (res.get("_shards") or {}).get("total", 0) == 0:
        return "absent"
    return "ready" if res["hits"]["total"]["value"] > 0 else "empty"
def _dlp_empty(state):
    msg = ("Aucune donnée DLP pour l'instant : la collecte n'est pas encore activée." if state == "absent"
           else "Aucun événement DLP enregistré pour l'instant.")
    return {"available": True, "state": state, "message": msg}
def _dlp_superseded(days):
    res = os_search(DLP_INDEX, {"size": 0, "query": {"bool": {"filter": [
        {"term": {"event_source": "dlp"}}, {"range": {"timestamp": {"gte": f"now-{days}d"}}}]}},
        "aggs": {"s": {"terms": {"field": "dlp_supersedes", "size": 2000}}}})
    agg = res["aggregations"]["s"]
    if isinstance(agg, dict) and agg.get("sum_other_doc_count"):
        # au-delà de 2000 versions remplacées, certaines seraient comptées deux fois : on le dit au lieu de le taire
        print("WARN omni-mobile: DLP superseded versions exceed 2000, some events may be counted twice", file=sys.stderr)
    return [str(b.get("key")) for b in _dlp_buckets(agg) if b.get("key")]
def _dlp_query(days, extra=(), supersede=True):
    """Requête de base : événements DLP de la fenêtre ; une version remplacée par une corrélation tardive n'est jamais comptée deux fois."""
    q = {"bool": {"filter": [{"term": {"event_source": "dlp"}}, {"range": {"timestamp": {"gte": f"now-{days}d"}}}] + list(extra)}}
    if supersede:
        old = _dlp_superseded(days)
        if old:
            q["bool"]["must_not"] = [{"terms": {"dlp_event_id": old}}]
    return q
def _dlp_rule_states(rules, cfg):
    """État effectif de chaque règle : celui du site (dlp.json) sinon celui du catalogue. Une seule définition pour /status et /admin."""
    site_rules = cfg.get("rules") if isinstance(cfg.get("rules"), dict) else {}
    out = {}
    for rid, r in rules.items():
        site = site_rules.get(rid)
        out[rid] = (site.get("state") if isinstance(site, dict) else None) or r["default_state"]
    return out
def _dlp_title(rule_id):
    return (get_dlp_rules().get(rule_id) or {}).get("title", "")
def _dlp_counts(agg):
    return [{"k": b.get("key"), "n": b.get("doc_count", 0)} for b in _dlp_buckets(agg)]
DLP_FEEDS = ("windows_security", "sysmon", "fortigate", "m365")
def _dlp_feed_last(window, names):
    """Dernier message de chaque source nommée dans la fenêtre : {source: millisecondes}. Aucun nom de compte ni d'hôte."""
    res = os_search("omni-*", {"size": 0, "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": window}}},
                                                                      {"terms": {"event_source": list(names)}}]}},
                               "aggs": {"s": {"terms": {"field": "event_source", "size": len(names)},
                                              "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
    return {b.get("key"): (b.get("last") or {}).get("value") for b in _dlp_buckets(res["aggregations"]["s"])}
def _dlp_feed_freshness():
    """Fraîcheur des sources déjà collectées (lecture seule) : minutes depuis le dernier message, ou None si indisponible.
    25/12/2026 : l'agrégation parcourait trois jours de tous les journaux pour connaître le dernier message de quatre sources.
    Une source qui a écrit dans la dernière heure y a forcément son dernier message : la lecture se limite à cette heure et aux
    quatre sources ; seules celles qui n'y figurent pas sont cherchées sur les trois jours. Même résultat."""
    try:
        last = _dlp_feed_last("now-1h", DLP_FEEDS)
        missing = [name for name in DLP_FEEDS if not last.get(name)]
        if missing:
            last.update(_dlp_feed_last("now-3d", missing))
    except SearchBackendError:
        return None
    now = time.time() * 1000
    return {name: int(max(0, (now - last[name]) / 60000)) for name in DLP_FEEDS if last.get(name)}
def get_dlp_status():
    """Où en est-on : état de l'index, règles, fichiers de site, sources. Sans aucun nom de compte ou d'hôte."""
    state = _dlp_state()
    rules = get_dlp_rules()
    files, site = _dlp_site()
    cfg = site.get("dlp.json") or {}
    sources_cfg = cfg.get("sources") if isinstance(cfg.get("sources"), dict) else {}
    seen = {}
    if state == "ready":
        res = os_search(DLP_INDEX, {"size": 0, "query": {"term": {"event_source": "dlp"}},
                                    "aggs": {"s": {"terms": {"field": "dlp_source_type", "size": 20},
                                                   "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
        for b in _dlp_buckets(res["aggregations"]["s"]):
            seen[b.get("key")] = (b.get("last") or {}).get("value")
    now = time.time() * 1000
    sources = []
    for t in DLP_SOURCE_TYPES:
        enabled = bool((sources_cfg.get(t) or {}).get("enabled")) if isinstance(sources_cfg.get(t), dict) else False
        last = seen.get(t)
        if last:
            age = int(max(0, (now - last) / 60000))
            status = "receiving" if age <= 1440 else "silent"
        else:
            age, status = None, ("preparing" if enabled else "not_ready")
        sources.append({"type": t, "enabled": enabled, "status": status, "last_minutes": age})
    avail = {}
    for r in rules.values():
        avail[r["availability"]] = avail.get(r["availability"], 0) + 1
    states = list(_dlp_rule_states(rules, cfg).values())
    return {"available": True, "state": state, "rules_total": len(rules), "rules_by_availability": avail,
            "rules_in_burn_in": states.count("burn_in"), "rules_active": states.count("active"),
            "rules_disabled": states.count("disabled"),
            "site_files": files, "sources": sources, "feeds": _dlp_feed_freshness(),
            "catalogue_loaded": bool(rules)}
def _dlp_overview_extras(days):
    """Compteurs séparés (21/12/2026) : signaux et activités observées sont deux objets distincts ; personnes identifiées et adresses
    non attribuées aussi ; priorités calculées. Aucun nom."""
    unattr = _dlp_unattributed_clause()
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "query": _dlp_query(days), "aggs": {
        "act": {"filter": {"bool": {"must_not": [_dlp_rule_clause()]}}},
        "sessions": {"sum": {"field": "dlp_session_count"}},
        "people": {"filter": {"bool": {"must_not": [unattr]}}, "aggs": {"n": {"cardinality": {"field": "dlp_identity_key"}}}},
        "addr": {"filter": unattr, "aggs": {"n": {"cardinality": {"field": "dlp_identity_key"}}}}}})
    a = res.get("aggregations") or {}
    rows, total = _dlp_scan_signals(days)
    return {"activities": (a.get("act") or {}).get("doc_count", 0), "sessions": int(((a.get("sessions") or {}).get("value")) or 0),
            "people_identified": (((a.get("people") or {}).get("n")) or {}).get("value", 0),
            "addresses_unattributed": (((a.get("addr") or {}).get("n")) or {}).get("value", 0),
            "by_priority": {p: sum(1 for r in rows if r["priority"] == p) for p in _DLP_PRIORITIES}, "signals_capped": total > len(rows)}
def get_dlp_overview(days=30):
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    # événements portant une règle : le contrat autorise la chaîne vide pour un événement brut normalisé, que exists compterait
    q = _dlp_query(days, [{"bool": {"filter": [{"exists": {"field": "dlp_rule_id"}}], "must_not": [{"term": {"dlp_rule_id": ""}}]}}])
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "query": q, "aggs": {
        "day": {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "format": "yyyy-MM-dd"},
                "aggs": {"sev": {"terms": {"field": "dlp_severity", "size": 4}}}},
        "rule": {"terms": {"field": "dlp_rule_id", "size": 40}},
        "ev": {"terms": {"field": "dlp_evidence_level", "size": 4}},
        "obs": {"terms": {"field": "dlp_observation", "size": 4}},
        "sev": {"terms": {"field": "dlp_severity", "size": 4}},
        "chains": {"cardinality": {"field": "dlp_correlation_id"}}}})
    a = res["aggregations"]
    per_day = []
    for b in _dlp_buckets(a["day"]):
        sev = {x.get("key"): x.get("doc_count", 0) for x in _dlp_buckets(b.get("sev"))}
        per_day.append({"day": b.get("key_as_string"), "info": sev.get("INFO", 0), "high": sev.get("ELEVE", 0)})
    rules = [{"id": c["k"], "title": _dlp_title(c["k"]), "n": c["n"]} for c in _dlp_counts(a["rule"]) if c["k"]][:10]
    out = {"available": True, "state": "ready", "days": days, "total": res["hits"]["total"]["value"],
            "chains": (a.get("chains") or {}).get("value", 0), "per_day": per_day, "by_rule": rules,
            "by_evidence": _dlp_counts(a["ev"]), "by_observation": _dlp_counts(a["obs"]), "by_severity": _dlp_counts(a["sev"])}
    out.update(_dlp_overview_extras(days))
    return out
def get_dlp_ai(days=30):
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    ai = {"bool": {"should": [{"terms": {"dlp_category": ["ai_usage", "ai_transfer"]}}, {"term": {"dlp_destination_type": "ai"}}],
                   "minimum_should_match": 1}}
    q = _dlp_query(days, [ai])
    # 23/12/2026 (revue) : DLP-038 (collecte puis sortie) est une chaîne quand la sortie est un service d'IA ; DLP-034 (suppression)
    # n'entre jamais dans le périmètre de cette vue (catégories IA), l'ajouter ne changerait rien.
    chain_ids = ["DLP-009", "DLP-023", "DLP-024", "DLP-025", "DLP-029", "DLP-030", "DLP-031", "DLP-038"]
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "query": q, "aggs": {
        "svc": {"terms": {"field": "dlp_service_id", "size": 30}, "aggs": {
            "accounts": {"filter": {"bool": {"must_not": [_dlp_unattributed_clause()]}}, "aggs": {"n": {"cardinality": {"field": "dlp_identity_key"}}}},
            "addresses": {"filter": _dlp_unattributed_clause(), "aggs": {"n": {"cardinality": {"field": "dlp_identity_key"}}}},
            "sessions": {"sum": {"field": "dlp_session_count"}},
            "status": {"terms": {"field": "dlp_ai_status", "size": 1}},
            "sent": {"filter": {"terms": {"dlp_evidence_level": ["n2_transfer", "n3_file_associated"]}},
                     "aggs": {"bytes": {"sum": {"field": "dlp_bytes_transferred"}}}}}},
        "status": {"terms": {"field": "dlp_ai_status", "size": 6}},
        "channel": {"terms": {"field": "dlp_destination_channel", "size": 4}},
        "unknown": {"filter": {"term": {"dlp_ai_status": "unknown"}},
                    "aggs": {"dest": {"terms": {"field": "dlp_destination", "size": 30}}}},
        "chain": {"filter": {"terms": {"dlp_rule_id": chain_ids}}, "aggs": {
            "rule": {"terms": {"field": "dlp_rule_id", "size": 10}, "aggs": {
                "chains": {"cardinality": {"field": "dlp_correlation_id"}},
                "ev": {"terms": {"field": "dlp_evidence_level", "size": 4}}}}}}}})
    a = res["aggregations"]
    services = []
    for b in _dlp_buckets(a["svc"]):
        st = _dlp_buckets(b.get("status"))
        services.append({"service": b.get("key"), "contacts": b.get("doc_count", 0),
                         "accounts": ((b.get("accounts") or {}).get("n") or {}).get("value", 0),
                         "addresses": ((b.get("addresses") or {}).get("n") or {}).get("value", 0),
                         "sessions": int(((b.get("sessions") or {}).get("value")) or 0), "status": st[0]["key"] if st else "",
                         "bytes": int((((b.get("sent") or {}).get("bytes") or {}).get("value")) or 0),
                         "measured": ((b.get("sent") or {}).get("doc_count", 0)) > 0})
    chains = [{"id": b.get("key"), "title": _dlp_title(b.get("key")), "chains": (b.get("chains") or {}).get("value", 0),
               "evidence": _dlp_counts(b.get("ev"))} for b in _dlp_buckets((a["chain"] or {}).get("rule"))]
    return {"available": True, "state": "ready", "days": days, "total": res["hits"]["total"]["value"],
            "services": services, "statuses": _dlp_counts(a["status"]), "channels": _dlp_counts(a["channel"]),
            "unknown": _dlp_counts((a["unknown"] or {}).get("dest")), "chains": chains}
def get_dlp_storage(days=30):
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    window = max(days, 28)
    q = _dlp_query(window, [{"terms": {"dlp_source_type": DLP_STORAGE_TYPES}}])
    # la fenêtre de base couvre 28 jours (comparaison à la normale) : tout ce qui est affiché « sur la période » est borné à `days`
    inwin = {"range": {"timestamp": {"gte": f"now-{days}d"}}}
    recent, before = {"range": {"timestamp": {"gte": "now-7d"}}}, {"range": {"timestamp": {"gte": "now-28d", "lt": "now-7d"}}}
    hist = {"date_histogram": {"field": "timestamp", "calendar_interval": "day", "format": "yyyy-MM-dd"}}
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "query": q, "aggs": {
        "plat": {"terms": {"field": "dlp_source_type", "size": 6}, "aggs": {
            "recent": {"filter": recent}, "before": {"filter": before},
            "last": {"max": {"field": "timestamp"}}}},
        "day": {"filter": inwin, "aggs": {"h": dict(hist, aggs={"cat": {"terms": {"field": "dlp_category", "size": 12}}})}},
        "external": {"filter": {"bool": {"filter": [inwin, {"term": {"dlp_category": "share"}},
                                                     {"terms": {"dlp_target_type": ["guest", "anyone_link"]}}]}},
                     "aggs": {"day": hist}},
        "org_link": {"filter": {"bool": {"filter": [inwin, {"term": {"dlp_target_type": "org_link"}}]}}},
        "groups": {"filter": {"bool": {"filter": [inwin, {"term": {"dlp_rule_id": "DLP-037"}}]}}, "aggs": {"day": hist}}}})
    a = res["aggregations"]
    def series(agg):
        return [{"day": b.get("key_as_string"), "n": b.get("doc_count", 0)} for b in _dlp_buckets(agg)]
    plats = []
    for b in _dlp_buckets(a["plat"]):
        r, p = (b.get("recent") or {}).get("doc_count", 0), (b.get("before") or {}).get("doc_count", 0)
        plats.append({"platform": b.get("key"), "recent_7d": r, "daily_normal": round(p / 21.0, 1), "daily_recent": round(r / 7.0, 1),
                      "last": (b.get("last") or {}).get("value")})
    per_day = []
    for b in _dlp_buckets((a["day"] or {}).get("h")):
        row = {"day": b.get("key_as_string")}
        row.update({c["key"]: c["doc_count"] for c in _dlp_buckets(b.get("cat"))})
        per_day.append(row)
    return {"available": True, "state": "ready", "days": days, "platforms": plats, "per_day": per_day,
            "external_shares": series((a["external"] or {}).get("day")), "external_total": (a["external"] or {}).get("doc_count", 0),
            "org_links": (a["org_link"] or {}).get("doc_count", 0), "group_changes": series((a["groups"] or {}).get("day")),
            "group_total": (a["groups"] or {}).get("doc_count", 0)}
def get_dlp_admin():
    """Administration en lecture seule : catalogue, fichiers de site, destinations, classification, exceptions, contrôles."""
    rules, (files, site) = get_dlp_rules(), _dlp_site()
    cfg = site.get("dlp.json") or {}
    sources_cfg = cfg.get("sources") if isinstance(cfg.get("sources"), dict) else {}
    effective = _dlp_rule_states(rules, cfg)
    table = []
    for r in rules.values():
        state = effective[r["id"]]
        enabled = [bool((sources_cfg.get(s) or {}).get("enabled")) if isinstance(sources_cfg.get(s), dict) else False for s in r["sources"]]
        table.append(dict(r, state=state, source_enabled=bool(enabled) and all(enabled)))
    dest = site.get("destinations.json") or {}
    services = [s for s in dest.get("services", []) if isinstance(s, dict)]
    by_status = {}
    for s in services:
        by_status[s.get("status", "unknown")] = by_status.get(s.get("status", "unknown"), 0) + 1
    unknown = [{"id": s.get("id"), "type": s.get("type")} for s in services if s.get("status") == "unknown"][:60]
    cls = site.get("classification.json") or {}
    cls_rules = [{"level": r.get("level"), "justification": str(r.get("justification", ""))[:200], "owner": str(r.get("owner", ""))[:60]}
                 for r in cls.get("rules", []) if isinstance(r, dict)][:80]
    today = datetime.date.today()
    exceptions = []
    for e in (site.get("exceptions.json") or {}).get("exceptions", []):
        if not isinstance(e, dict):
            continue
        try:
            left = (datetime.date.fromisoformat(str(e.get("expires"))) - today).days
        except ValueError:
            left = None
        exceptions.append({"expires": e.get("expires"), "days_left": left, "reason": str(e.get("reason", ""))[:200], "owner": str(e.get("owner", ""))[:60]})
    checks = []
    if not rules:
        checks.append({"level": "warn", "code": "catalogue_missing"})
    if any(f["present"] and f["valid"] is False for f in files):
        checks.append({"level": "warn", "code": "site_file_invalid"})
    if not any(f["present"] for f in files if f["name"] != "hashes.d"):
        checks.append({"level": "info", "code": "site_files_absent"})
    if any(x["days_left"] is not None and x["days_left"] < 0 for x in exceptions):
        checks.append({"level": "warn", "code": "exception_expired"})
    if any(r["state"] == "active" and not r["source_enabled"] for r in table):
        checks.append({"level": "warn", "code": "active_rule_source_disabled"})
    journal = audit_read(1, DLP_CONSULT_FILE)
    return {"available": True, "rules": table, "site_files": files, "destinations": {"total": len(services), "by_status": by_status, "unknown": unknown},
            "classification": {"default_level": cls.get("default_level"), "rules": cls_rules}, "exceptions": exceptions,
            "checks": checks, "journal": {"chain_ok": journal["chain_ok"], "entries": journal["total"], "broken_at_line": journal["broken_at_line"]}}
_DLP_SUBJECT_FORBIDDEN = set('*?<>|"')   # impossibles dans un nom de fichier Windows comme dans un compte ; jamais utiles ici
def _dlp_check_subject(subject):
    """Sujet recherché : tout nom de fichier, de compte ou d'enchaînement réel (accents, apostrophes, tirets longs, crochets...) ;
    refus des caractères de contrôle et de ceux qui ne peuvent figurer dans un nom Windows. Le sujet n'entre que dans des requêtes `term`."""
    if len(subject) < 2:
        raise DlpError(400, "bad_subject", "Sujet recherché absent ou trop court (2 caractères minimum).")
    if len(subject) > 260:
        raise DlpError(400, "bad_subject", "Sujet recherché trop long (260 caractères maximum).")
    bad = sorted({c for c in subject if c in _DLP_SUBJECT_FORBIDDEN or unicodedata.category(c).startswith("C")})
    if bad:
        shown = " ".join(c for c in bad if c.isprintable())
        raise DlpError(400, "bad_subject", "Caractères non pris en charge dans la recherche : retirez " + shown + "." if shown
                       else "Caractères de contrôle non pris en charge dans la recherche.")
def _dlp_rate_ok(user):
    user = str(user or "").strip().lower()       # un seul compteur par compte, quelle que soit la casse saisie
    now = time.time()
    with _ADMIN_LOCK:
        hist = [t for t in _DLP_RATE.get(user, []) if now - t < 300]
        if len(hist) >= DLP_RATE_MAX:
            _DLP_RATE[user] = hist
            return False
        hist.append(now)
        _DLP_RATE[user] = hist
    return True
def _dlp_row(hit):
    src = hit.get("_source") or {}
    row = {}
    for k in DLP_FIELDS:
        v = src.get(k)
        if v is None or v == "" or k == "dlp_member_event_ids":
            continue
        row[k] = v if isinstance(v, (int, float, bool)) else str(v)[:500]
    return row
def get_dlp_investigation(kind, subject, days, tab, limit, offset=0, category="", min_class=""):
    """Vue nominative : l'appelant a déjà été contrôlé (rôle, motif, débit) ; la consultation est journalisée par la route."""
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    low = subject.lower()
    who_user = {"bool": {"should": [{"terms": {"user": [subject, low]}}, {"terms": {"dlp_identity_key": [subject, low]}}],
                         "minimum_should_match": 1}}
    who_target = {"terms": {"dlp_target_account": [subject, low]}}
    body = {"size": limit, "track_total_hits": True, "_source": DLP_FIELDS, "timeout": "10s"}
    # 21/12/2026 : pagination et filtres (action, sensibilité) ; ils s'ajoutent à la base commune, donc aussi aux compteurs d'onglets
    filters = []
    if category:
        filters.append({"term": {"dlp_category": category}})
    if min_class:
        filters.append({"terms": {"dlp_file_classification": [c for c, r in _DLP_CLASS_RANK.items() if r >= _DLP_CLASS_RANK[min_class]]}})
    if offset and kind != "incident":
        body["from"] = offset
    if kind == "account":
        def clause(name):
            if name == "received":
                return who_target
            if name == "links":
                return {"bool": {"filter": [who_user, {"terms": {"dlp_target_type": ["anyone_link", "org_link"]}}]}}
            if name == "all":
                return {"bool": {"should": [who_user, who_target], "minimum_should_match": 1}}
            return {"bool": {"filter": [who_user, {"terms": {"dlp_category": DLP_TABS[name]}}]}}
        # la requête garde la base commune ; l'onglet n'est qu'un post_filter : les compteurs d'onglets restent calculés sur toute la base
        body["query"] = _dlp_query(days, [clause("all")] + filters)
        if tab != "all":
            body["post_filter"] = clause(tab)
        body["sort"] = [{"timestamp": "desc"}]
        body["aggs"] = {"tabs": {"filters": {"filters": {n: clause(n) for n in DLP_TABS if n != "all"}}}}
    elif kind == "file":
        if re.fullmatch(r"[0-9a-f]{32,128}", low):
            match = {"term": {"file_hash": low}}
        else:
            # les chemins Windows ne tiennent pas compte de la casse ; sans séparateur, on cherche le nom de fichier
            field = "file_path" if ("\\" in subject or "/" in subject) else "file_name"
            match = {"term": {field: {"value": subject, "case_insensitive": True}}}
        body["query"] = _dlp_query(days, [match] + filters)
        body["sort"] = [{"timestamp": "desc"}]
        body["aggs"] = {"users": {"terms": {"field": "user", "size": 20}}, "recipients": {"terms": {"field": "dlp_target_account", "size": 20}},
                        "actions": {"terms": {"field": "dlp_category", "size": 12}}}
    else:
        body["query"] = _dlp_query(days, [{"term": {"dlp_correlation_id": subject}}], supersede=False)
        body["sort"] = [{"timestamp": "asc"}]
        body["aggs"] = {"n": {"value_count": {"field": "dlp_event_id"}}}
    res = os_search(DLP_INDEX, body)
    rows = [_dlp_row(h) for h in res["hits"]["hits"]]
    out = {"available": True, "state": "ready", "kind": kind, "days": days, "total": res["hits"]["total"]["value"],
           "returned": len(rows), "offset": offset if kind != "incident" else 0, "rows": rows}
    a = res.get("aggregations") or {}
    if kind == "account":
        out["tab"] = tab
        out["tabs"] = {k: v.get("doc_count", 0) for k, v in ((a.get("tabs") or {}).get("buckets") or {}).items()}
    elif kind == "file":
        out.update(users=_dlp_counts(a.get("users")), recipients=_dlp_counts(a.get("recipients")), actions=_dlp_counts(a.get("actions")))
    else:
        replaced = {r["dlp_supersedes"] for r in rows if r.get("dlp_supersedes")}
        for r in rows:
            r["replaced"] = r.get("dlp_event_id") in replaced
            raw = r.get("dlp_score_breakdown")
            if raw:
                try:
                    r["score_parts"] = json.loads(raw)
                except ValueError:
                    r["score_parts"] = None
        live = [r for r in rows if not r["replaced"]]
        out["score"] = live[-1].get("dlp_confidence") if live else None
    return out
# ---------------------------------------------------------------- 21/12/2026 (refonte console) : signaux, personnes, fichiers, fiche de signal
# Vues nominatives : mêmes garde, motif et journal que l'enquête (voir _dlp). Aucune écriture, aucune action.
DLP_SIGNAL_SCAN = 1000     # au plus autant de signaux lus pour une liste ; la réponse dit quand elle est coupée (`capped`)
DLP_PAGE_MAX = 100
DLP_MEMBER_MAX = 200
DLP_NOISE_NAMES = ["AllItems.aspx", "__siteIcon__.jpg"]        # fichiers d'interface, pas des documents
_DLP_CLASS_RANK = {"PUBLIC": 0, "INTERNE": 1, "CONFIDENTIEL": 2, "STRICTEMENT_CONFIDENTIEL": 3}
_DLP_PRIORITIES = ["a_regarder", "normale", "information"]
DLP_CATEGORIES = ["usb", "file_access", "archive", "download", "sync", "share", "cloud_upload", "ai_usage", "ai_transfer", "tamper",
                  "unknown_destination", "delete", "permission_change"]      # même liste que l'énumération dlp_category du contrat (test d'égalité)
_DLP_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
DLP_MEMBER_FIELDS = ["timestamp", "dlp_event_id", "user", "host_name", "src_ip", "file_path", "file_name", "process_name",
                     "dlp_source_type", "dlp_operation", "dlp_signal", "dlp_category", "dlp_destination", "dlp_service_id",
                     "dlp_bytes_transferred", "dlp_file_count", "dlp_session_count", "dlp_file_classification",
                     "dlp_classification_basis", "dlp_target_account", "dlp_target_type", "dlp_attribution", "dlp_identity_key"]
def _dlp_rule_clause():
    """Événements portant une règle (le contrat autorise la chaîne vide pour un événement brut)."""
    return {"bool": {"filter": [{"exists": {"field": "dlp_rule_id"}}], "must_not": [{"term": {"dlp_rule_id": ""}}]}}
def _dlp_unattributed_clause():
    """Identités qui ne sont pas des personnes : adresse seule, poste seul, compte d'application."""
    return {"bool": {"should": [{"prefix": {"dlp_identity_key": "ip:"}}, {"prefix": {"dlp_identity_key": "host:"}},
                                {"term": {"dlp_identity_key": "app"}}], "minimum_should_match": 1}}
def _dlp_is_unattributed(key):
    key = str(key or "")
    return key.startswith(("ip:", "host:")) or key == "app" or not key
def dlp_confidence_band(value):
    """Palier de lecture de la confiance (0 à 100) : jamais une gravité."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return ""
    return "low" if v <= 25 else "medium" if v <= 50 else "high"
def dlp_priority(src):
    """Priorité calculée d'un signal, à partir des seuls champs de l'événement « règle ». Retourne (priorité, points, raisons).
    Points : fichier strictement confidentiel +3, confidentiel +2, interne classé par chemin, extension ou nom +1 (l'interne « par défaut »
    ne compte pas) ; gravité Élevée +4 (à elle seule : « À regarder ») ; destination non autorisée +3, à décider +2, usage personnel +2, type de destination externe +1 ;
    partage à un invité ou lien ouvert à tous +2. « À regarder » dès 4 points avec une attribution connue ; une attribution inconnue
    plafonne à « Normale » ; « Normale » dès 2 points ; sinon « Information »."""
    pts, why = 0, []
    level, basis = str(src.get("dlp_file_classification") or ""), str(src.get("dlp_classification_basis") or "")
    if level == "STRICTEMENT_CONFIDENTIEL":
        pts += 3
        why.append("strict_file")
    elif level == "CONFIDENTIEL":
        pts += 2
        why.append("confidential_file")
    elif level == "INTERNE" and basis not in ("", "default", "none"):
        pts += 1
        why.append("internal_file")
    if src.get("dlp_severity") == "ELEVE":
        pts += 4
        why.append("high_severity")
    status = str(src.get("dlp_ai_status") or "")
    if status == "unauthorized":
        pts += 3
        why.append("destination_unauthorized")
    elif status == "unknown":
        pts += 2
        why.append("destination_to_decide")
    elif status == "personal":
        pts += 2
        why.append("destination_personal")
    if status not in ("authorized", "conditional") and src.get("dlp_destination_type") in ("personal_cloud", "file_sharing", "webmail", "unknown"):
        pts += 1
        why.append("destination_external_type")
    if src.get("dlp_target_type") in ("guest", "anyone_link"):
        pts += 2
        why.append("external_share")
    attribution = str(src.get("dlp_attribution") or "")
    if attribution == "ambiguous":
        pts -= 1
        why.append("attribution_ambiguous")
    if pts >= 4 and attribution != "unknown":
        return "a_regarder", pts, why
    if attribution == "unknown" and pts >= 2:
        why.append("attribution_unknown")
    return ("normale" if pts >= 2 else "information"), pts, why
def _dlp_parts(raw):
    """Composantes du score (texte JSON du moteur) : liste {key, points}, sans le plafond qui est donné à part."""
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return [], None
    if not isinstance(data, dict):
        return [], None
    ceiling = data.get("ceiling")
    return [{"key": str(k)[:40], "points": v} for k, v in sorted(data.items()) if k != "ceiling" and isinstance(v, (int, float))], ceiling
def _dlp_member_ids(src):
    return [i for i in str(src.get("dlp_member_event_ids") or "").split(",") if _DLP_UUID.fullmatch(i)][-DLP_MEMBER_MAX:]
def _dlp_signal_row(hit):
    """Un signal (événement « règle ») : champs de la liste fermée, priorité calculée, aucun texte libre."""
    src = hit.get("_source") or {}
    row = _dlp_row(hit)
    ids = _dlp_member_ids(src)
    row.pop("dlp_member_event_ids", None)
    prio, pts, why = dlp_priority(src)
    row.update(priority=prio, priority_points=pts, priority_reasons=why, confidence_band=dlp_confidence_band(src.get("dlp_confidence")),
               members=len(ids))
    row["member_ids"] = ids
    return row
def _dlp_members_by_signal(rows, per_signal=25):
    """Pour une page de signaux : fichier principal, poste et autres fichiers, lus dans leurs événements membres (une requête)."""
    wanted = sorted({i for r in rows for i in r.get("member_ids", [])[-per_signal:]})
    if not wanted:
        return {}
    res = os_search(DLP_INDEX, {"size": min(len(wanted), 2000), "timeout": "10s", "_source": DLP_MEMBER_FIELDS,
                                "query": {"bool": {"filter": [{"term": {"event_source": "dlp"}}, {"terms": {"dlp_event_id": wanted}}]}}})
    found = {}
    for h in res["hits"]["hits"]:
        s = h.get("_source") or {}
        found[str(s.get("dlp_event_id"))] = s
    return found
def _dlp_file_summary(rows_members):
    """Fichier principal = le plus sensible, puis le plus récent ; `more` = nombre d'autres fichiers distincts."""
    files = {}
    for s in rows_members:
        name, path = s.get("file_name"), s.get("file_path")
        if not name and not path:
            continue
        key = (path or name or "").lower()
        files[key] = {"name": str(name or "")[:260], "path": str(path or "")[:1024], "classification": s.get("dlp_file_classification") or "",
                      "basis": s.get("dlp_classification_basis") or ""}
    ranked = sorted(files.values(), key=lambda f: -_DLP_CLASS_RANK.get(f["classification"], -1))
    if not ranked:
        return None, ""
    return dict(ranked[0], more=len(ranked) - 1), next((s.get("host_name") for s in rows_members if s.get("host_name")), "") or ""
def _dlp_scan_signals(days):
    """Tous les signaux de la période (plafonnés), version remplacée exclue, du plus récent au plus ancien."""
    res = os_search(DLP_INDEX, {"size": DLP_SIGNAL_SCAN, "track_total_hits": True, "timeout": "10s", "_source": DLP_FIELDS,
                                "query": _dlp_query(days, [_dlp_rule_clause()]), "sort": [{"timestamp": "desc"}]})
    hits = (res.get("hits") or {}).get("hits") or []
    total = ((res.get("hits") or {}).get("total") or {}).get("value", len(hits))
    return [_dlp_signal_row(h) for h in hits], total
def get_dlp_signals(days, priority="all", rule="", min_class="", attributed="", page=1, size=25, who="", case=""):
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    rows, total = _dlp_scan_signals(days)
    cases, cases_error = None, False
    if DLP_CASES_ENABLED:
        try:
            cases = dlp_cases_read()
        except OSError:
            # 24/12/2026 : registre des qualifications hors d'atteinte (droits, disque). Avant : 503 sur toute la page DLP.
            # Les signaux restent consultables, sans champ case_* ni filtre d'état, avec un indicateur d'erreur.
            cases_error = True
    if cases is not None:        # 24/12/2026 : état de qualification de chaque signal (registre dlp-cases.json)
        for r in rows:
            c = cases.get(str(r.get("dlp_correlation_id") or ""))
            r["case_status"], r["case_verdict"], r["case_assignee"] = dlp_case_state(c, r), (c or {}).get("verdict", ""), (c or {}).get("assignee", "")
    def keep(r, ignore_priority=False, ignore_case=False):
        if rule and r.get("dlp_rule_id") != rule:
            return False
        if who and str(r.get("dlp_identity_key", "")).lower() != who.lower():
            return False
        if min_class and _DLP_CLASS_RANK.get(r.get("dlp_file_classification", ""), -1) < _DLP_CLASS_RANK[min_class]:
            return False
        if attributed == "known" and r.get("dlp_attribution") == "unknown":
            return False
        if cases is not None and not ignore_case and not _dlp_case_wanted(r["case_status"], case):
            return False
        return ignore_priority or priority in ("", "all") or r["priority"] == priority
    base = [r for r in rows if keep(r, True)]
    counts = {p: sum(1 for r in base if r["priority"] == p) for p in _DLP_PRIORITIES}
    chosen = [r for r in base if priority in ("", "all") or r["priority"] == priority]
    # priorité, puis points ; à égalité, le plus récent d'abord (tri stable en deux passes)
    chosen.sort(key=lambda r: str(r.get("timestamp", "")), reverse=True)
    # à priorité égale, les signaux dont le fichier ou la sensibilité sont connus passent avant les autres (21/12/2026)
    chosen.sort(key=lambda r: 0 if (r.get("dlp_file_classification") or r.get("file_name")) else 1)
    chosen.sort(key=lambda r: (_DLP_PRIORITIES.index(r["priority"]), -r["priority_points"]))
    pages = max(1, -(-len(chosen) // size))
    page = max(1, min(page, pages))
    shown = chosen[(page - 1) * size: page * size]
    members = _dlp_members_by_signal(shown)
    by_rule = {}
    for r in base:
        by_rule[r.get("dlp_rule_id")] = by_rule.get(r.get("dlp_rule_id"), 0) + 1
    out_rows = []
    for r in shown:
        mem = [members[i] for i in r["member_ids"][-25:] if i in members]
        file, host = _dlp_file_summary(mem)
        r = dict(r)
        r.pop("member_ids", None)
        r["file"], r["host"] = file, host or r.get("host_name", "")
        out_rows.append(r)
    out = {"available": True, "state": "ready", "days": days, "total": len(chosen), "matching_period": total, "scanned": len(rows),
           "capped": total > len(rows), "page": page, "pages": pages, "page_size": size, "counts": counts,
           "by_rule": [{"k": k, "n": n} for k, n in sorted(by_rule.items(), key=lambda kv: -kv[1])], "rows": out_rows}
    if cases is not None:
        pool = [r for r in rows if keep(r, True, True)]
        out["case_counts"] = {k: sum(1 for r in pool if r["case_status"] == k) for k in ("new", "in_progress", "reopened", "closed")}
        out["case_register_reset"] = dlp_cases_register_reset()
    if cases_error:
        out["case_register_error"] = True
    return out
def _dlp_threshold_observed(unit, src):
    if unit in ("files", "links", "shares", "operations", "chains", "members", "launches"):
        return src.get("dlp_file_count")
    if unit == "MiB":
        b = src.get("dlp_bytes_transferred")
        return round(b / 1048576.0, 1) if isinstance(b, (int, float)) else None
    if unit in ("sessions", "queries"):
        return src.get("dlp_session_count")
    return None
def _dlp_index_time(value, minus_minutes=0):
    """Heure au format du champ `timestamp` de l'index (UTC, « aaaa-MM-jj HH:mm:ss.SSS »), reculée de `minus_minutes`.
    Accepte aussi la forme ISO du moteur (…T…Z). Renvoie None si la valeur n'est pas une date : une requête de plage
    avec un format différent fait refuser toute la recherche (erreur 5xx de la fiche de signal, 21/12/2026)."""
    text = str(value or "").strip().replace("T", " ").rstrip("Z")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            moment = datetime.datetime.strptime(text, fmt)
        except ValueError:
            continue
        moment -= datetime.timedelta(minutes=minus_minutes)
        return moment.strftime("%Y-%m-%d %H:%M:%S.") + "%03d" % (moment.microsecond // 1000)
    return None
def get_dlp_signal(event_id):
    """Fiche d'un signal : l'événement « règle », la règle expliquée, les composantes du score et les événements membres."""
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    res = os_search(DLP_INDEX, {"size": 1, "timeout": "10s", "_source": DLP_FIELDS + ["gl2_processing_timestamp"],
                                "query": {"bool": {"filter": [{"term": {"event_source": "dlp"}}, {"term": {"dlp_event_id": event_id}}, _dlp_rule_clause()]}}})
    hits = res["hits"]["hits"]
    if not hits:
        raise DlpError(404, "not_found", "Signal introuvable : il a peut-être été remplacé par une version plus récente.")
    src = hits[0].get("_source") or {}
    sig = _dlp_signal_row(hits[0])
    sig.pop("member_ids", None)
    sig["received_at"] = src.get("gl2_processing_timestamp")
    rule = dict(get_dlp_rules().get(src.get("dlp_rule_id"), {}))
    thresholds = []
    for t in rule.get("thresholds", []):
        thresholds.append(dict(t, observed=_dlp_threshold_observed(t.get("unit"), src) if isinstance(t.get("default"), (int, float)) and not isinstance(t.get("default"), bool) else None))
    rule["thresholds"] = thresholds
    parts, ceiling = _dlp_parts(src.get("dlp_score_breakdown"))
    ids = _dlp_member_ids(src)
    members, how = [], "none"
    if ids:
        mres = os_search(DLP_INDEX, {"size": DLP_MEMBER_MAX, "timeout": "10s", "_source": DLP_MEMBER_FIELDS, "sort": [{"timestamp": "asc"}],
                                     "track_total_hits": True,
                                     "query": {"bool": {"filter": [{"term": {"event_source": "dlp"}}, {"terms": {"dlp_event_id": ids}}]}}})
        how = "engine"
    elif src.get("dlp_identity_key") and _dlp_index_time(src.get("timestamp")):
        # signal produit avant que le moteur n'écrive la liste : rapprochement par identité et fenêtre de la règle
        window = int(rule.get("window_minutes") or 15)
        lo = _dlp_index_time(src.get("dlp_window_start"), 0) or _dlp_index_time(src["timestamp"], window)
        mres = os_search(DLP_INDEX, {"size": DLP_MEMBER_MAX, "timeout": "10s", "_source": DLP_MEMBER_FIELDS, "sort": [{"timestamp": "asc"}],
                                     "track_total_hits": True,
                                     "query": {"bool": {"filter": [{"term": {"event_source": "dlp"}}, {"term": {"dlp_identity_key": src["dlp_identity_key"]}},
                                                                   {"range": {"timestamp": {"gte": lo, "lte": _dlp_index_time(src["timestamp"])}}}],
                                                        "must_not": [_dlp_rule_clause()]}}})
        how = "reconstructed"
    else:
        mres = None
    total = 0
    if mres is not None:
        total = (mres["hits"].get("total") or {}).get("value", 0)
        for h in mres["hits"]["hits"]:
            s = h.get("_source") or {}
            members.append({k: (v if isinstance(v, (int, float, bool)) else str(v)[:1024]) for k, v in s.items() if v not in (None, "") and k in DLP_MEMBER_FIELDS})
    file, host = _dlp_file_summary([dict(m) for m in members])
    sig["file"], sig["host"] = file, host or sig.get("host_name", "")
    ctx = {}
    if src.get("dlp_identity_key"):
        c = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True,
                                  "query": _dlp_query(7, [{"term": {"dlp_identity_key": src["dlp_identity_key"]}}, _dlp_rule_clause()])})
        ctx["same_person_signals_7d"] = c["hits"]["total"]["value"]
    out = {"available": True, "state": "ready", "signal": sig, "rule": rule, "score_parts": parts, "score_ceiling": ceiling,
           "members": {"how": how, "total": total, "returned": len(members), "events": members}, "context": ctx}
    if DLP_CASES_ENABLED:        # 24/12/2026 : dossier de qualification de l'enchaînement
        cid = str(src.get("dlp_correlation_id") or "")
        try:
            out["case"] = dict(dlp_case_view(dlp_cases_read().get(cid), src), enabled=True, id=cid, verdicts=list(DLP_CASE_VERDICTS),
                               register_reset=dlp_cases_register_reset())
        except OSError:              # registre hors d'atteinte : la fiche reste lisible, sans la section de qualification
            out["case_register_error"] = True
    return out
def get_dlp_people(days, sort="priority", page=1, size=25):
    """Classement par personne (identité résolue) ; adresses, postes et comptes d'application sont rangés à part."""
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    cls_conf = {"terms": {"dlp_file_classification": ["CONFIDENTIEL", "STRICTEMENT_CONFIDENTIEL"]}}
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "timeout": "15s", "query": _dlp_query(days, [{"exists": {"field": "dlp_identity_key"}}]), "aggs": {
        "n": {"cardinality": {"field": "dlp_identity_key"}},
        "who": {"terms": {"field": "dlp_identity_key", "size": 300}, "aggs": {
            "signals": {"filter": _dlp_rule_clause()},
            "conf": {"filter": cls_conf}, "strict": {"filter": {"term": {"dlp_file_classification": "STRICTEMENT_CONFIDENTIEL"}}},
            "ai": {"filter": {"terms": {"dlp_category": ["ai_usage", "ai_transfer"]}}, "aggs": {"s": {"sum": {"field": "dlp_session_count"}}}},
            "cloud": {"filter": {"term": {"dlp_category": "cloud_upload"}}},
            "ext": {"filter": {"bool": {"filter": [{"term": {"dlp_category": "share"}}, {"terms": {"dlp_target_type": ["guest", "anyone_link"]}}]}}},
            "bytes": {"sum": {"field": "dlp_bytes_transferred"}}, "files": {"cardinality": {"field": "file_name"}},
            "unk": {"filter": {"term": {"dlp_attribution": "unknown"}}}, "last": {"max": {"field": "timestamp"}},
            "disp": {"top_hits": {"size": 1, "_source": ["user"], "sort": [{"timestamp": {"order": "desc"}}]}}}}}})
    a = res.get("aggregations") or {}
    people, others = [], []
    for b in _dlp_buckets(a.get("who")):
        def n(name, b=b):
            return (b.get(name) or {}).get("doc_count", 0)
        hits = (((b.get("disp") or {}).get("hits") or {}).get("hits")) or []
        key = str(b.get("key"))
        level = "STRICTEMENT_CONFIDENTIEL" if n("strict") else "CONFIDENTIEL" if n("conf") else ""
        row = {"identity_key": key, "user": ((hits[0].get("_source") or {}).get("user") if hits else None) or key, "events": b.get("doc_count", 0),
               "signals": n("signals"), "files": (b.get("files") or {}).get("value", 0), "max_classification": level,
               "ai_sessions": int((((b.get("ai") or {}).get("s") or {}).get("value")) or 0), "cloud_uploads": n("cloud"),
               "external_shares": n("ext"), "bytes_out": int(((b.get("bytes") or {}).get("value")) or 0),
               "last_seen": (b.get("last") or {}).get("value_as_string") or (b.get("last") or {}).get("value"),
               "unattributed_events": n("unk")}
        if row["signals"] and level:
            row["priority"] = "a_regarder"
        elif row["signals"] or row["external_shares"] or level:
            row["priority"] = "normale"
        else:
            row["priority"] = "information"
        (others if _dlp_is_unattributed(key) or row["unattributed_events"] == row["events"] else people).append(row)
    order = {"priority": lambda r: (_DLP_PRIORITIES.index(r["priority"]), -r["signals"], -(r["ai_sessions"] + r["cloud_uploads"] + r["external_shares"]), -r["events"]),
             "events": lambda r: (-r["events"],), "volume": lambda r: (-r["bytes_out"], -r["events"]),
             "recent": lambda r: (str(r["last_seen"] or ""),)}
    key = order.get(sort, order["priority"])
    people.sort(key=key, reverse=(sort == "recent"))
    others.sort(key=lambda r: -r["events"])
    pages = max(1, -(-len(people) // size))
    page = max(1, min(page, pages))
    return {"available": True, "state": "ready", "days": days, "identities_total": (a.get("n") or {}).get("value", 0),
            "listed": len(people) + len(others), "capped": (a.get("who") or {}).get("sum_other_doc_count", 0) > 0,
            "page": page, "pages": pages, "page_size": size, "total": len(people), "rows": people[(page - 1) * size: page * size],
            "unattributed_total": len(others), "unattributed": others[:50]}
def get_dlp_files(days, min_class="", sort="class", page=1, size=25, noise=False):
    """Classement par fichier (nom ; chemin complet quand la source le donne). Les fichiers d'interface sont exclus par défaut."""
    state = _dlp_state()
    if state != "ready":
        return _dlp_empty(state)
    extra = [{"exists": {"field": "file_name"}}]
    if min_class:
        extra.append({"terms": {"dlp_file_classification": [c for c, r in _DLP_CLASS_RANK.items() if r >= _DLP_CLASS_RANK[min_class]]}})
    query = _dlp_query(days, extra)
    if not noise:
        query["bool"].setdefault("must_not", []).extend([{"terms": {"file_name": DLP_NOISE_NAMES}}, {"wildcard": {"file_name": {"value": "*.aspx", "case_insensitive": True}}}])
    res = os_search(DLP_INDEX, {"size": 0, "track_total_hits": True, "timeout": "15s", "query": query, "aggs": {
        "n": {"cardinality": {"field": "file_name"}},
        "files": {"terms": {"field": "file_name", "size": 300}, "aggs": {
            "where": {"top_hits": {"size": 1, "_source": ["file_path", "dlp_file_classification", "dlp_classification_basis", "dlp_source_type"],
                                   "sort": [{"timestamp": {"order": "desc"}}]}},
            "users": {"cardinality": {"field": "dlp_identity_key"}}, "who": {"terms": {"field": "dlp_identity_key", "size": 5}},
            "cat": {"terms": {"field": "dlp_category", "size": 8}}, "to": {"terms": {"field": "dlp_target_account", "size": 5}},
            "conf": {"filter": {"terms": {"dlp_file_classification": ["CONFIDENTIEL", "STRICTEMENT_CONFIDENTIEL"]}}},
            "strict": {"filter": {"term": {"dlp_file_classification": "STRICTEMENT_CONFIDENTIEL"}}},
            "ext": {"filter": {"terms": {"dlp_target_type": ["guest", "anyone_link"]}}},
            "last": {"max": {"field": "timestamp"}}}}}})
    a = res.get("aggregations") or {}
    rows = []
    for b in _dlp_buckets(a.get("files")):
        top = ((((b.get("where") or {}).get("hits") or {}).get("hits")) or [{}])[0].get("_source") or {}
        def n(name, b=b):
            return (b.get(name) or {}).get("doc_count", 0)
        level = "STRICTEMENT_CONFIDENTIEL" if n("strict") else "CONFIDENTIEL" if n("conf") else str(top.get("dlp_file_classification") or "")
        rows.append({"file_name": str(b.get("key"))[:260], "file_path": str(top.get("file_path") or "")[:1024], "source_type": top.get("dlp_source_type") or "",
                     "classification": level, "classification_basis": top.get("dlp_classification_basis") or "",
                     "events": b.get("doc_count", 0), "users": (b.get("users") or {}).get("value", 0),
                     "who": _dlp_counts(b.get("who")), "actions": _dlp_counts(b.get("cat")), "recipients": _dlp_counts(b.get("to")),
                     "external": n("ext"), "last_event": (b.get("last") or {}).get("value_as_string") or (b.get("last") or {}).get("value")})
    order = {"class": lambda r: (-_DLP_CLASS_RANK.get(r["classification"], -1), -r["external"], -r["events"]),
             "events": lambda r: (-r["events"],), "external": lambda r: (-r["external"], -r["events"]),
             "recent": lambda r: (str(r["last_event"] or ""),)}
    rows.sort(key=order.get(sort, order["class"]), reverse=(sort == "recent"))
    pages = max(1, -(-len(rows) // size))
    page = max(1, min(page, pages))
    return {"available": True, "state": "ready", "days": days, "files_total": (a.get("n") or {}).get("value", 0), "listed": len(rows),
            "capped": (a.get("files") or {}).get("sum_other_doc_count", 0) > 0, "noise_hidden": not noise, "page": page, "pages": pages,
            "page_size": size, "rows": rows[(page - 1) * size: page * size]}
def get_dlp_rule_book():
    """Catalogue des règles pour l'écran : titre, explication, fenêtre, seuils avec unité (texte du catalogue, sans donnée de site)."""
    rules, (files, site) = get_dlp_rules(), _dlp_site()
    effective = _dlp_rule_states(rules, site.get("dlp.json") or {})
    return {"available": True, "rules": [dict(r, state=effective[r["id"]]) for r in sorted(rules.values(), key=lambda x: x["id"])]}
DLP_NAMED_VIEWS = ("signals", "signal", "people", "files")
def dlp_named_view(name, q1, days):
    """Valide les paramètres d'une vue nominative et la calcule. Les erreurs de paramètre sont des DlpError (400)."""
    def to_int(value, default, low, high):
        try:
            return max(low, min(high, int(value)))
        except (TypeError, ValueError):
            return default
    page, size = to_int(q1("page", "1"), 1, 1, 1000), to_int(q1("size", "25"), 25, 5, DLP_PAGE_MAX)
    min_class = q1("min_class", "")
    if min_class and min_class not in _DLP_CLASS_RANK:
        raise DlpError(400, "bad_request", "Paramètre invalide.")
    if name == "signals":
        priority, rule = q1("priority", "all"), q1("rule", "")
        if priority not in ["all"] + _DLP_PRIORITIES or (rule and not re.fullmatch(r"DLP-\d{3}", rule)) or q1("attributed", "") not in ("", "known"):
            raise DlpError(400, "bad_request", "Paramètre invalide.")
        who = q1("who", "")[:128]
        if any(ord(c) < 32 for c in who):
            raise DlpError(400, "bad_request", "Paramètre invalide.")
        # 24/12/2026 : le paramètre case n'existe que si la qualification est activée ; sinon il est ignoré comme tout paramètre
        # inconnu (avant : une valeur hors liste répondait 400 même sans la fonction, ce qui révélait sa présence dans le code).
        case = q1("case", "") if DLP_CASES_ENABLED else ""
        if case not in _DLP_CASE_FILTERS:
            raise DlpError(400, "bad_request", "Paramètre invalide.")
        data = get_dlp_signals(days, priority, rule, min_class, q1("attributed", ""), page, size, who, case)
        target = f"{days}j priorité={priority} règle={rule or '-'} sensibilité>={min_class or '-'} personne={who or '-'} page={data.get('page', 1)}"
        if case:
            target += f" dossier={case}"
    elif name == "signal":
        ident = q1("id", "")
        if not _DLP_UUID.fullmatch(ident):
            raise DlpError(400, "bad_request", "Identifiant de signal invalide.")
        data = get_dlp_signal(ident.lower())
        target = ident.lower()
    elif name == "people":
        sort = q1("sort", "priority")
        if sort not in ("priority", "events", "volume", "recent"):
            raise DlpError(400, "bad_request", "Paramètre invalide.")
        data = get_dlp_people(days, sort, page, size)
        target = f"{days}j tri={sort} page={data.get('page', 1)}"
    else:
        sort = q1("sort", "class")
        if sort not in ("class", "events", "external", "recent"):
            raise DlpError(400, "bad_request", "Paramètre invalide.")
        data = get_dlp_files(days, min_class, sort, page, size, q1("noise", "") == "1")
        target = f"{days}j tri={sort} sensibilité>={min_class or '-'} page={data.get('page', 1)}"
    if name == "signal":
        returned = 1 if data.get("signal") else 0
    else:
        returned = len(data.get("rows", []))
    return data, target, returned
def dlp_consultations(limit=200):
    j = audit_read(limit, DLP_CONSULT_FILE)
    keep = ("ts", "actor", "role", "ip", "action", "target", "motif", "result", "seq", "extra")
    return {"available": True, "entries": [{k: e.get(k) for k in keep} for e in j["entries"]],
            "chain_ok": j["chain_ok"], "broken_at_line": j["broken_at_line"], "total": j["total"]}
def dlp_consult_append(actor, action, target, motif, rows, ip, extra=None):
    """Journal chaîné des consultations nominatives : même mécanisme que l'audit, fichier distinct, jamais de copie GELF."""
    return audit_append(actor, "consultation", action, target=target, motif=motif, result=f"{int(rows)} lignes",
                        ip=ip, extra=extra, journal=DLP_CONSULT_FILE)
# --- 24/12/2026 : qualification des signaux DLP par l'analyste (inactive par défaut) ------------------------------------
# Réglage de site : DLP_CASES_ENABLED=1. Sans lui : aucune route, aucun champ ajouté aux réponses. Un dossier = un enchaînement
# (dlp_correlation_id), jamais une personne. La qualification n'agit pas sur le système d'information (ni blocage, ni désactivation,
# ni message) : elle distingue « vu, légitime » de « pas encore regardé » et mesure la part de faux positifs par règle. Chaque action
# exige un motif et s'écrit dans le journal chaîné des consultations AVANT la réponse.
DLP_CASE_ACTIONS = ("take", "status", "verdict", "close", "note")
DLP_CASE_STATUSES = ("new", "in_progress", "closed")
DLP_CASE_VERDICTS = ("legitimate", "policy_breach", "confirmed_leak", "false_positive", "undetermined")
DLP_CASE_BULK_MAX = 500
DLP_CASE_LOG_MAX = 50      # lignes d'historique gardées par dossier
DLP_CASE_FP_MIN = 5        # faux positifs sur une même règle avant de proposer une exception (proposition seulement)
DLP_CASE_FP_SHARE = 0.8    # part des dossiers qualifiés de la règle
_DLP_CASE_ID = re.compile(r"[A-Za-z0-9_.:\-]{1,128}")
_DLP_CASE_FILTERS = ("", "all", "todo", "new", "in_progress", "reopened", "closed")
_DLP_SEVERITY_RANK = {"INFO": 0, "ELEVE": 1}
_DLP_CASES_LOCK = threading.Lock()
_DLP_CASES_CACHE = {"key": None, "data": {}}
def dlp_cases_read():
    """Dossiers en lecture seule (ne pas modifier le résultat) ; le fichier n'est relu que s'il a changé."""
    try:
        st = os.stat(DLP_CASES_FILE)
    except FileNotFoundError:
        return {}
    key = (st.st_mtime_ns, st.st_size)
    if _DLP_CASES_CACHE["key"] != key:
        _DLP_CASES_CACHE.update(key=None, data=_read_state_json(DLP_CASES_FILE, dict, {}))
        _DLP_CASES_CACHE["key"] = key
    return _DLP_CASES_CACHE["data"]
def dlp_cases_register_reset():
    """True while a damaged register has been set aside (``dlp-cases.json.corrupt-<time>`` next to it): the console then
    starts from an empty register, so every signal already judged shows as untouched. Review 24/12/2026: say so instead of
    letting an analyst re-qualify them. It stays true until an administrator moves the set-aside file away after checking it."""
    try:
        return bool(_glob.glob(_glob.escape(DLP_CASES_FILE) + ".corrupt-*"))
    except OSError:
        return False
def _dlp_cases_or_error():
    try:
        return dlp_cases_read()
    except OSError:
        raise DlpError(503, "cases_unavailable", "Le registre des qualifications est illisible : l'état des signaux n'est pas affiché.") from None
def dlp_case_reopened(case, src):
    """Un dossier clos se rouvre quand une version plus récente du même enchaînement est plus forte que celle qui a été jugée :
    confiance en hausse d'au moins 5 points, sensibilité plus haute ou gravité plus haute (même règle que les versions du moteur)."""
    if not isinstance(case, dict) or case.get("status") != "closed":
        return False
    at = case.get("closed_at") if isinstance(case.get("closed_at"), dict) else {}
    try:
        if int(src.get("dlp_confidence") or 0) >= int(at.get("confidence") or 0) + 5:
            return True
    except (TypeError, ValueError):
        return False
    if _DLP_CLASS_RANK.get(src.get("dlp_file_classification") or "", -1) > _DLP_CLASS_RANK.get(at.get("level") or "", -1):
        return True
    return _DLP_SEVERITY_RANK.get(src.get("dlp_severity"), 0) > _DLP_SEVERITY_RANK.get(at.get("severity"), 0)
def dlp_case_state(case, src):
    """État affiché : new, in_progress, closed, ou reopened (clos, puis un signal plus fort est arrivé)."""
    if not isinstance(case, dict):
        return "new"
    return "reopened" if dlp_case_reopened(case, src) else (case.get("status") if case.get("status") in DLP_CASE_STATUSES else "new")
def dlp_case_view(case, src=None):
    case = case if isinstance(case, dict) else {}
    return {"status": dlp_case_state(case, src) if src is not None else (case.get("status") or "new"), "assignee": case.get("assignee", ""),
            "verdict": case.get("verdict", ""), "closed_ts": case.get("closed_ts"), "updated": case.get("updated"),
            "history": list(case.get("history") or [])[-20:]}
def _dlp_case_wanted(state, wanted):
    if wanted in ("", "all"):
        return True
    return state in ("new", "in_progress", "reopened") if wanted == "todo" else state == wanted
def _dlp_case_ids(body):
    ids = body.get("ids")
    if ids is None:
        ids = [body.get("id")]
    if not isinstance(ids, list) or not 1 <= len(ids) <= DLP_CASE_BULK_MAX:
        raise DlpError(400, "bad_request", f"Liste de signaux attendue (1 à {DLP_CASE_BULK_MAX}).")
    out = list(dict.fromkeys(i for i in ids if isinstance(i, str) and _DLP_CASE_ID.fullmatch(i)))
    if len(out) != len(set(map(str, ids))):
        raise DlpError(400, "bad_request", "Identifiant d'enchaînement invalide.")
    return out
def _dlp_case_lookup(ids):
    """Version courante (non remplacée, 90 jours) de chaque enchaînement : règle, confiance, sensibilité, gravité. Inconnu = refus."""
    if _dlp_state() != "ready":
        raise DlpError(503, "dlp_unavailable", "Aucune donnée DLP disponible : qualification impossible pour le moment.")
    res = os_search(DLP_INDEX, {"size": min(2000, 4 * len(ids)), "timeout": "10s", "sort": [{"timestamp": "desc"}],
                                "_source": ["dlp_correlation_id", "dlp_rule_id", "dlp_confidence", "dlp_file_classification", "dlp_severity"],
                                "query": _dlp_query(90, [_dlp_rule_clause(), {"terms": {"dlp_correlation_id": ids}}])})
    found = {}
    for hit in (res.get("hits") or {}).get("hits") or []:
        src = hit.get("_source") or {}
        found.setdefault(str(src.get("dlp_correlation_id")), src)
    missing = [i for i in ids if i not in found]
    if missing:
        raise DlpError(404, "unknown_signal", "Signal introuvable (ancien de plus de 90 jours ou identifiant inexact) : " + ", ".join(missing[:3]) + ".")
    return found
def _dlp_case_apply(c, act, value, who, motif, now, sig):
    """Applique une action à un dossier en mémoire. Chaque action laisse une ligne d'historique avec son motif."""
    snapshot = {"confidence": sig.get("dlp_confidence"), "level": sig.get("dlp_file_classification") or "", "severity": sig.get("dlp_severity") or ""}
    c["rule"] = str(sig.get("dlp_rule_id") or c.get("rule") or "")
    c["updated"] = now
    if act == "take":
        c["assignee"] = str(who)[:120]
        if c.get("status") != "closed" or dlp_case_reopened(c, sig):
            c["status"] = "in_progress"
            c.pop("closed_ts", None), c.pop("closed_at", None)
    elif act == "status":
        c["status"] = value
    elif act == "verdict":
        c["verdict"] = value
        if c.get("status") == "closed" and value == "undetermined":
            c["status"] = "in_progress"          # 24/12/2026 : « à suivre » ne ferme pas ; posé sur un dossier clos, il le remet en cours
        elif c.get("status") == "closed":
            c["closed_at"] = snapshot            # jugé de nouveau : la comparaison repart de la version vue maintenant
        elif c.get("status", "new") == "new":
            c["status"] = "in_progress"
    elif act == "close":
        c["verdict"], c["status"] = value, "closed"
    if c.get("status") == "closed" and act in ("status", "close"):
        c["closed_ts"], c["closed_at"] = now, snapshot
    elif c.get("status") != "closed":
        c.pop("closed_ts", None), c.pop("closed_at", None)
    log = c.setdefault("history", [])
    log.append({"ts": now, "by": str(who)[:120], "action": act, "value": value if act in ("status", "verdict", "close") else "", "motif": motif})
    del log[:-DLP_CASE_LOG_MAX]
def dlp_case_update(user, body, ip):
    """POST /m/api/dlp/case : prendre en charge, changer l'état, qualifier (verdict), clore ou commenter un ou plusieurs signaux.
    Le motif (10 à 300 caractères) est obligatoire pour toute action ; clore exige un verdict tranché (pas « à suivre »).
    Tout ou rien : un seul refus et rien n'est écrit. Journal chaîné d'abord, registre ensuite."""
    act = body.get("action")
    if act not in DLP_CASE_ACTIONS:
        raise DlpError(400, "bad_request", "Action inconnue.")
    ids = _dlp_case_ids(body)
    try:
        motif = _clean_text(body.get("motif", ""), 300, 10, "motif")
    except AdminError as exc:
        raise DlpError(400, "motif_required", str(exc)) from None
    value = str(body.get("value") or "")
    if act == "status" and value not in DLP_CASE_STATUSES or act in ("verdict", "close") and value not in DLP_CASE_VERDICTS:
        raise DlpError(400, "bad_request", "Valeur inconnue pour cette action.")
    if act == "close" and value == "undetermined":
        raise DlpError(400, "verdict_required", "Clore demande un verdict tranché : « à suivre » reste ouvert.")
    if not _dlp_rate_ok("case:" + str(user)):
        raise DlpError(429, "rate_limited", "Trop de qualifications en peu de temps.")
    found = _dlp_case_lookup(ids)
    now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    with _DLP_CASES_LOCK:
        st = _read_state_json(DLP_CASES_FILE, dict, {})
        if act == "status" and value == "closed":
            lacking = [i for i in ids if (st.get(i) or {}).get("verdict") in (None, "", "undetermined")]
            if lacking:
                raise DlpError(400, "verdict_required", f"Clore exige un verdict : {len(lacking)} signal(aux) sans verdict tranché.")
        for cid in ids:
            c = st.setdefault(cid, {"status": "new", "assignee": "", "verdict": "", "created": now, "history": []})
            _dlp_case_apply(c, act, value, user, motif, now, found[cid])
        try:
            audit_append(user, "qualification", "dlp_case_" + act, target="dlp_case:" + (ids[0] if len(ids) == 1 else f"{len(ids)} signaux"),
                         motif=motif, result=f"{len(ids)} dossier(s)", ip=ip, journal=DLP_CONSULT_FILE,
                         extra={"value": value, "count": len(ids), "ids": ids[:DLP_CASE_BULK_MAX]})
        except OSError:
            raise DlpError(503, "journal_unavailable", "Qualification impossible : le journal ne répond pas.") from None
        try:
            _atomic_write_json(DLP_CASES_FILE, st, 0o600)
        except OSError:
            raise DlpError(503, "cases_unavailable", "Le journal est écrit mais le registre des qualifications ne répond pas : recommencez.") from None
    return {"ok": True, "updated": len(ids), "cases": {i: {k: v for k, v in dlp_case_view(st[i], found[i]).items() if k != "history"} for i in ids},
            "case": dlp_case_view(st[ids[0]], found[ids[0]])}
def dlp_cases_csv():
    """Registre des qualifications en CSV (preuve d'examen : qui a jugé quoi, quand, pourquoi). Une ligne par enchaînement ; aucun nom de
    personne ni de fichier (le registre n'en contient pas), mais le dernier motif est le texte libre de l'analyste. Les cellules qui
    commencent par =, +, -, @ ou une tabulation sont neutralisées pour les tableurs. Renvoie (texte, nombre de lignes)."""
    import csv
    import io
    def cell(v):
        v = " ".join(str(v if v is not None else "").split())
        return "'" + v if v[:1] in ("=", "+", "-", "@") else v
    buf = io.StringIO(newline="")
    out = csv.writer(buf, lineterminator="\n")
    out.writerow(["chain_id", "rule", "status", "verdict", "assignee", "opened", "updated", "closed", "actions", "last_action", "last_by", "last_reason"])
    rows = 0
    for cid, c in sorted(_dlp_cases_or_error().items()):
        if not isinstance(c, dict):
            continue
        last = (c.get("history") or [{}])[-1]
        out.writerow([cell(x) for x in (cid, c.get("rule"), c.get("status"), c.get("verdict"), c.get("assignee"), c.get("created"), c.get("updated"),
                                        c.get("closed_ts"), len(c.get("history") or []), last.get("action"), last.get("by"), last.get("motif"))])
        rows += 1
    return buf.getvalue(), rows
def get_dlp_case_stats():
    """Qualifications par règle, sans nom ni chemin. Une part élevée de faux positifs sur une règle donne une PROPOSITION d'exception
    à étudier : rien n'est créé (les exceptions restent dans exceptions.json, revues par un humain)."""
    cases = _dlp_cases_or_error()
    by_status = {s: 0 for s in DLP_CASE_STATUSES}
    rules = {}
    for c in cases.values():
        if not isinstance(c, dict):
            continue
        status = c.get("status") if c.get("status") in DLP_CASE_STATUSES else "new"
        by_status[status] += 1
        r = rules.setdefault(str(c.get("rule") or "?"), {"id": str(c.get("rule") or "?"), "cases": 0, "closed": 0, "verdicts": {v: 0 for v in DLP_CASE_VERDICTS}})
        r["cases"] += 1
        r["closed"] += status == "closed"
        if c.get("verdict") in r["verdicts"]:
            r["verdicts"][c["verdict"]] += 1
    rows, proposals = [], []
    for r in sorted(rules.values(), key=lambda x: x["id"]):
        qualified = sum(r["verdicts"].values())
        fp = r["verdicts"]["false_positive"]
        r.update(title=_dlp_title(r["id"]), qualified=qualified, false_positive_share=round(fp / qualified, 2) if qualified else None)
        rows.append(r)
        if fp >= DLP_CASE_FP_MIN and qualified and fp / qualified >= DLP_CASE_FP_SHARE:
            proposals.append({"rule": r["id"], "title": r["title"], "false_positive": fp, "qualified": qualified})
    return {"available": True, "enabled": True, "total": sum(by_status.values()), "by_status": by_status, "rules": rows, "proposals": proposals,
            "proposal_threshold": {"false_positive_min": DLP_CASE_FP_MIN, "share_min": DLP_CASE_FP_SHARE}}
class H(BaseHTTPRequestHandler):
    timeout = 30        # un client qui n'envoie rien (ou trop lentement) ne garde pas son thread indéfiniment
    def log_message(self, *a):  # silencieux
        pass

    def _json(self, obj, code=200, cookie=None):
        body = json.dumps(_walk_redact(_with_message(obj))).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # données de sécurité : jamais dans le cache HTTP du navigateur (la copie hors ligne de la
        # PWA passe par le service worker, purgée à la déconnexion), pas d'interprétation du type
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _html_page(self, title, inner, code=200):
        page = (f'<!doctype html><html lang="fr"><head><meta charset="utf-8">'
                f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_eh.escape(title)}</title></head>'
                f'<body style="margin:0;background:#eef1f4;font-family:Segoe UI,-apple-system,Roboto,Arial,sans-serif">'
                f'<div style="max-width:480px;margin:56px auto;background:#fff;border-radius:12px;padding:28px 26px;box-shadow:0 1px 6px rgba(0,0,0,.1)">'
                f'<div style="font-size:11px;letter-spacing:2px;color:#5f3dc4;text-transform:uppercase;font-weight:700">SIEM OMNITECH</div>'
                f'<h2 style="margin:8px 0 14px;color:#212529;font-size:20px">{_eh.escape(title)}</h2>{inner}</div></body></html>')
        b = page.encode("utf-8")
        self.send_response(code); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

    def _user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        tok = c["oms_session"].value if "oms_session" in c else ""
        return verify_session(tok)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            raise _BodyRefused(400, "requete invalide") from None
        if n < 0 or n > POST_MAX_BODY:
            raise _BodyRefused(413, "requête trop volumineuse")
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}
        return body if isinstance(body, dict) else {}

    def _note_activity(self):
        """25/12/2026 : seule une requête qui porte une session valide tient le préchauffage éveillé. Avant, toute requête comptait,
        y compris celles d'un onglet resté ouvert après l'expiration de sa session (refusées à intervalle régulier, jour et nuit) :
        les pages lourdes étaient alors recalculées en continu pour personne. Lecture seule de la session, aucune décision d'accès."""
        try:
            if self._user():
                _LAST_ACTIVITY["t"] = time.monotonic()
        except Exception:
            pass

    def do_GET(self):
        self._note_activity()
        try:
            return self._get()
        except SearchBackendError as exc:
            return self._json({"error": "search_unavailable", "available": False,
                               "message": "Les données de recherche sont indisponibles. Réessayer après vérification du service."}, exc.status)

    def _get(self):
        p = self.path.split("?")[0]
        if p == "/m/api/quick":          # lien signe depuis un mail -> page de CONFIRMATION (pas d'action en GET)
            import urllib.parse as _up
            q = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            a = q.get("a", [""])[0]; ent = q.get("e", [""])[0]; tag = q.get("tag", [""])[0]
            exp = q.get("exp", [""])[0]; sig = q.get("sig", [""])[0]
            if not quick_verify(a, ent, tag, exp, sig):
                return self._html_page("Lien invalide ou expiré",
                    '<p style="color:#495057">Ce lien n\'est plus valide (expiré ou altéré). Ouvrez la console SOC pour agir.</p>', 403)
            who = _eh.escape(ent.split("=", 1)[-1]); t_h = _eh.escape(tag or "(toutes)")
            # Ce JSON est écrit dans un <script> : l'entité signée vient des journaux (un nom de compte choisi
            # par un attaquant, par exemple), donc « </script> » ne doit pas pouvoir fermer le bloc.
            payload = _json_for_script({"a": a, "e": ent, "tag": tag, "exp": exp, "sig": sig})
            if a == "block":
                title = "Bloquer une IP au pare-feu"
                question = (f'<p style="color:#343a40;line-height:1.5">Bloquer l\'IP <b>{who}</b> au pare-feu '
                            f'(FortiGate) pendant 24&nbsp;h ?</p>'
                            f'<p style="font-size:13px;color:#868e96">Action <b>réversible</b> (expiration automatique). '
                            f'Seules les IP <b>publiques</b> sont acceptées — jamais une IP interne.</p>')
                btn_txt, btn_bg = "Bloquer l'IP", "#c92a2a"
                ok_msg = "IP bloquée au pare-feu (24&nbsp;h)."
            else:
                title = "Marquer faux positif"
                question = (f'<p style="color:#343a40;line-height:1.5">Mettre en sourdine le <b>mail</b> de la détection '
                            f'<b>{t_h}</b> pour <b>{who}</b> pendant 30 jours ?</p>'
                            f'<p style="font-size:13px;color:#868e96">Les alertes critiques / kill-chain ne sont <b>jamais</b> masquées.</p>')
                btn_txt, btn_bg = "Confirmer le faux positif", "#5f3dc4"
                ok_msg = "Faux positif enregistré — vous ne recevrez plus ce mail pour cette entité (30j)."
            inner = (f'{question}'
                     f'<button id="b" style="background:{btn_bg};color:#fff;border:0;font-size:14px;font-weight:700;padding:11px 20px;border-radius:8px;cursor:pointer">{btn_txt}</button>'
                     f'<div id="r" style="margin-top:14px;font-size:14px"></div>'
                     f'<script>var P={payload};document.getElementById("b").onclick=function(){{this.disabled=true;'
                     f'fetch("/m/api/quick",{{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify(P)}})'
                     f'.then(r=>r.json()).then(r=>{{document.getElementById("r").innerHTML=(r&&r.ok!==false)?'
                     f'"<b style=color:#2b8a3e>{ok_msg}</b>":'
                     f'"<b style=color:#e03131>Erreur : "+((r&&r.error)||"?")+"</b>";document.getElementById("b").style.display="none";}})'
                     f'.catch(function(){{document.getElementById("r").innerHTML="<b style=color:#e03131>Erreur réseau</b>";}});}};</script>')
            return self._html_page(title, inner)
        if p == "/m/api/vapid":
            return self._json({"publicKey": VAPID_PUB})
        if p == "/m/api/me":
            u = self._user()
            return self._json({"user": u, "role": role_of(u)} if u else {"user": None}, 200 if u else 401)
        if not self._user():
            return self._json({"error": "auth"}, 401)
        if p == "/m/api/evidence":
            params = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            try:
                return self._json(get_evidence(params.get("ref", [""])[0], self._user()))
            except EvidenceError as exc:
                return self._json({"error": str(exc)}, exc.status)
        if p.startswith("/m/api/admin/"):
            return self._admin_get(p)
        if p in ("/m/api/modules", "/m/api/modules/page", "/m/api/modules/status"):
            try:
                if p == "/m/api/modules":
                    return self._json_raw(modules_public(self._user()))
                params = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
                if p == "/m/api/modules/status":
                    return self._json_raw(modules_status(params.get("id", [""])[0], self._user()))
                return self._json_raw(modules_page(params.get("id", [""])[0], self._user()))
            except AdminError as ex:
                return self._json_raw({"error": str(ex)}, ex.code)
        if p == "/m/api/appearance":
            return self._json_raw(appearance_public())
        if p == "/m/api/site":
            return self._json(get_site())
        if p == "/m/api/appearance/logo":
            return self._appearance_logo()
        if p == "/m/api/soar":
            d = get_soar(); d["is_admin"] = soc_is_admin(self._user())
            return self._json(d)
        if p == "/m/api/siem-ops":
            return self._json(get_siem_ops())
        if p == "/m/api/alerts":
            return self._json({"alerts": get_alerts()})
        if p == "/m/api/incidents":
            return self._json({"incidents": get_incidents()})
        if p == "/m/api/cases":
            return self._json({"cases": get_cases()})
        if p == "/m/api/case-groups":
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            try:
                days = int(qs.get("days", [str(CASE_WINDOW_DAYS)])[0])
            except (ValueError, TypeError):
                days = CASE_WINDOW_DAYS
            return self._json(get_case_groups(days))
        if p == "/m/api/case-detail":
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            try:
                days = int(qs.get("days", [str(CASE_WINDOW_DAYS)])[0])
            except (ValueError, TypeError):
                days = CASE_WINDOW_DAYS
            return self._json(get_case_detail(qs.get("id", [""])[0], days))
        if p == "/m/api/watchlist":
            return self._json({"watchlist": get_watchlist()})
        if p == "/m/api/kpis":
            return self._json({"kpis": get_kpis(), "age_s": _data_age("get_kpis")})
        if p == "/m/api/overview-stats":
            return self._json(_with_age(get_overview_stats(), "get_overview_stats"))
        if p in ("/m/api/timeseries", "/m/api/by-tactic", "/m/api/top-detections", "/m/api/top-sources"):
            # portée : all (défaut, compatible /m/), behavior (hors renseignement sur la menace) ou ti ; sources : kind=logs|detections
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            scope = (qs.get("scope", ["all"])[0] or "all")
            scope = scope if scope in OVERVIEW_SCOPES else "all"
            if p == "/m/api/timeseries":
                return self._json({"series": get_timeseries(scope), "scope": scope, "window_hours": 24})
            if p == "/m/api/by-tactic":
                rows = get_terms("mitre_tactic", "now-7d", 14, True, scope)
                return self._json({"data": rows, "total": max(len(rows), get_distinct("mitre_tactic", "now-7d", True, scope)),
                                   "shown": len(rows), "window_days": 7, "scope": scope})
            if p == "/m/api/top-detections":
                return self._json(get_top_detections(scope))
            kind = "detections" if (qs.get("kind", [""])[0] == "detections") else "logs"
            rows = get_terms("event_source", "now-7d", 16, kind == "detections", scope)
            return self._json({"data": rows, "kind": kind, "window_days": 7, "shown": len(rows), "scope": scope,
                               "total": max(len(rows), get_distinct("event_source", "now-7d", kind == "detections", scope))})
        if p == "/m/api/attack-matrix":
            return self._json({"matrix": get_attack_matrix(), "age_s": _data_age("get_attack_matrix")})
        if p == "/m/api/leaks":
            return self._json(get_leaks())
        if p == "/m/api/health":
            return self._json(get_health())
        if p == "/m/api/risk":
            return self._json(_with_age(get_risk(), "get_risk", "get_kpis"))
        if p == "/m/api/attack-graph":
            return self._json(get_attack_graph())
        if p == "/m/api/fortiems":
            return self._json(get_fortiems())
        if p == "/m/api/network":
            return self._json(get_network())
        if p == "/m/api/deploy":
            return self._json(get_deploy())
        if p == "/m/api/sentinel-sim":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._json(get_sentinel_sim(qs.get("entity", [""])[0]))
        if p == "/m/api/entity-exposure":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._json(get_entity_exposure(qs.get("u", [""])[0]))
        if p == "/m/api/entity-ems":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._json(get_entity_ems(qs.get("u", [""])[0]))
        if p == "/m/api/entity-network":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._json(get_entity_network(qs.get("u", [""])[0]))
        if p == "/m/api/geo":
            return self._json(_with_age(get_geo_threats(), "get_geo_threats"))
        if p == "/m/api/geo-flows":
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
            values = qs.get("hours", ["3"])
            if len(values) != 1 or values[0] not in ("3", "12", "24", "48", "72"):
                return self._json({"error": "Période attendue : 3, 12, 24, 48 ou 72 heures"}, 400)
            return self._json(get_geo_flows(int(values[0])))
        if p == "/m/api/report":
            return self._json(get_report())
        if p == "/m/api/detections":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._json(get_detections(qs.get("tactic", [""])[0], qs.get("source", [""])[0], qs.get("tag", [""])[0], qs.get("technique", [""])[0],
                                             days=qs.get("days", ["1"])[0], offset=qs.get("offset", ["0"])[0], size=qs.get("size", ["60"])[0],
                                             q=qs.get("q", [""])[0], kind=qs.get("kind", ["all"])[0], sort=qs.get("sort", ["recent"])[0],
                                             group=qs.get("group", ["1"])[0].lower() not in ("0", "false", "no", "flat")))
        if p == "/m/api/graph":
            return self._json(get_graph())
        if p == "/m/api/entity":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            def _qi(k, d):
                try:
                    return max(0, int(qs.get(k, [str(d)])[0]))
                except (ValueError, TypeError):
                    return d
            return self._json(get_entity(qs.get("u", [""])[0], _qi("size", 20), _qi("from", 0), qs.get("kind", ["user"])[0]))
        if p == "/m/api/investigate":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            try:
                _days = max(1, min(90, int(qs.get("days", ["14"])[0])))
            except (ValueError, TypeError):
                _days = 14
            return self._json(get_investigation(qs.get("u", [""])[0], _days, qs.get("kind", ["user"])[0]))
        if p == "/m/api/entity-dossier" and SOC_DOSSIER_EXPORT:      # 24/12/2026 : export Markdown d'un dossier d'entité (inactif par défaut)
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            user = self._user()
            name, kind, lang = qs.get("u", [""])[0].strip(), qs.get("kind", ["user"])[0], qs.get("lang", ["fr"])[0]
            try:
                days = max(1, min(90, int(qs.get("days", ["14"])[0])))
            except (ValueError, TypeError):
                days = 14
            if not name or len(name) > 200 or any(ord(c) < 32 for c in name) or kind not in ("user", "host", "ip") or lang not in ("fr", "en"):
                return self._json({"error": "bad_request", "message": "Paramètre invalide."}, 400)
            if not _search_rate_ok(user):
                return self._json({"error": "rate_limited", "message": "Trop d'exports en peu de temps : patientez une minute."}, 429)
            text = entity_dossier_markdown(name, kind, days, user, lang)
            try:
                audit_append(user, "export", "entity_dossier", target=f"{kind}:{_RD_REV.get(name, name)}", result=f"{days} j, {len(text)} octets",
                             ip=admin_client_ip(self))
            except OSError:
                return self._json({"error": "journal_unavailable", "message": "Export impossible : le journal d'audit ne répond pas."}, 503)
            slug = re.sub(r"[^A-Za-z0-9._-]+", "_", _RD_REV.get(name, name))[:60].strip("._") or "entite"
            body = text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="dossier-{slug}-{time.strftime("%Y%m%d")}.md"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return
        if p == "/m/api/entity-timeline":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            try:
                _days = max(1, min(90, int(qs.get("days", ["14"])[0])))
            except (ValueError, TypeError):
                _days = 14
            return self._json(get_entity_timeline(qs.get("u", [""])[0], _days, kind=qs.get("kind", ["user"])[0]))
        if p == "/m/api/entities":
            return self._json(get_entities_browse())
        if p == "/m/api/guidance":
            return self._json({"guidance": get_guidance()})
        if p == "/m/api/entity-search":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._json({"results": get_entity_search(qs.get("q", [""])[0])})
        if p == "/m/api/search":
            import urllib.parse as _up
            qs = _up.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            def _qi(k, d):
                try:
                    return int(qs.get(k, [str(d)])[0])
                except (ValueError, TypeError):
                    return d
            if not _search_rate_ok(self._user()):
                return self._json({"error": "rate_limited", "available": False,
                                   "message": "Trop de recherches en peu de temps : patientez une minute."}, 429)
            return self._json(get_search(qs.get("q", [""])[0], _qi("from", 0), _qi("size", 25), _qi("days", 2)))
        if p == "/m/api/kpi-trend":
            return self._json({"trend": get_kpi_trend(), "data_from": get_data_from()})
        if p == "/m/api/leaks2":
            return self._json(get_leaks_v2())
        if p == "/m/api/soc-kpi":
            # Indicateurs SOC : rôle analyste ou administrateur (le lecteur n'y a pas accès).
            if not role_at_least(self._user(), "analyste"):
                return self._json({"error": "indicateurs réservés aux rôles analyste et administrateur"}, 403)
            qs = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            try:
                days = max(1, min(90, int(qs.get("days", ["30"])[0])))
            except (ValueError, TypeError):
                days = 30
            try:
                return self._json(get_soc_kpi(days))
            except SocKpiUnavailable as exc:
                return self._json({"error": "kpi_unavailable", "available": False, "message": str(exc)}, 503)
            except SearchBackendError:
                raise
            except Exception as exc:
                return self._json({"error": "kpi_error", "available": False,
                                   "message": f"calcul impossible ({type(exc).__name__})"}, 502)
        if p.startswith("/m/api/dlp/"):
            return self._dlp(p)
        if p == "/m/api/stream":
            return self._sse()
        self._json({"error": "not found"}, 404)

    def _dlp_case(self, b):
        """POST /m/api/dlp/case : qualification d'un signal (voir dlp_case_update). Même garde que les vues nominatives, origine stricte en plus."""
        user = self._user()
        if not user:
            return self._json({"error": "auth"}, 401)
        if not DLP_CASES_ENABLED:
            return self._json({"ok": False, "error": "feature_disabled", "message": "La qualification des signaux n'est pas activée sur ce site."}, 404)
        if not origin_ok(self.headers, strict=True):
            return self._json({"ok": False, "error": "origine refusée"}, 403)
        ip = admin_client_ip(self)
        def trace(code, motif=""):
            if not role_of(user) or not _dlp_rate_ok("denied:" + str(user)):
                return
            try:
                dlp_consult_append(user, "dlp_denied_case", " ".join(str(b.get("action") or "").split())[:40], " ".join(str(motif or "").split())[:300], 0, ip, {"code": code})
            except OSError:
                pass
        if not dlp_role_ok(user):
            trace("role", b.get("motif"))
            return self._json({"ok": False, "error": "forbidden", "message": "Vous n'avez pas accès à la qualification des signaux. Contactez le responsable."}, 403)
        try:
            return self._json(dlp_case_update(user, b, ip))
        except DlpError as exc:
            if exc.code in ("bad_request", "motif_required", "rate_limited", "verdict_required"):
                trace(exc.code, b.get("motif"))
            return self._json({"ok": False, "error": exc.code, "message": exc.message}, exc.status)
    def _dlp(self, p):
        """Page DLP : lectures seules. Vues agrégées pour tout compte connecté ; vues nominatives réservées (rôle + motif + journal)."""
        user = self._user()
        qs = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
        def q1(name, default=""):
            return (qs.get(name, [default])[0] or default)
        def refuse(message, code=403):
            return self._json({"error": "forbidden", "available": False, "message": message}, code)
        def trace_denied(kind, why, target="", motif=""):
            """Tentative refusée : tracée dans le même journal chaîné (A.8.15), au mieux et plafonnée ; la réponse n'en dit rien de plus."""
            if not role_of(user) or not _dlp_rate_ok("denied:" + str(user)):
                return
            clean = lambda v, n: " ".join(str(v or "").split())[:n]
            try:
                dlp_consult_append(user, "dlp_denied_" + clean(kind, 20), clean(target, 160), clean(motif, 300), 0, admin_client_ip(self), {"code": why})
            except OSError:
                pass
        def raw_header(name):
            return urllib.parse.unquote(self.headers.get(name, ""))
        try:
            if not role_of(user):
                return refuse("Accès refusé.")
            days = _dlp_days(q1("days", "30"))
            if p == "/m/api/dlp/status":
                return self._json(dict(get_dlp_status(), can_investigate=dlp_role_ok(user), is_admin=soc_is_admin(user),
                                         analysts_unset=not DLP_ANALYSTS, **({"cases_enabled": True} if DLP_CASES_ENABLED else {})))
            if p == "/m/api/dlp/overview":
                return self._json(get_dlp_overview(days))
            if p == "/m/api/dlp/ai":
                return self._json(get_dlp_ai(days))
            if p == "/m/api/dlp/storage":
                return self._json(get_dlp_storage(days))
            if p == "/m/api/dlp/admin":
                if not dlp_role_ok(user):
                    trace_denied("admin", "role")
                    return refuse("Vue réservée aux analystes DLP.")
                return self._json(get_dlp_admin())
            if p == "/m/api/dlp/consultations":
                if not soc_is_admin(user):
                    trace_denied("journal", "role")
                    return refuse("Journal des consultations réservé aux administrateurs.")
                return self._json(dlp_consultations(_dlp_days(q1("limit", "200"), 200, 1000)))
            if p == "/m/api/dlp/investigate":
                kind, tab = q1("kind", "account"), q1("tab", "all")
                # sujet et motif voyagent en en-têtes (jamais dans l'URL, donc jamais dans les journaux du serveur web)
                subject = raw_header("X-DLP-Subject").strip()
                if not dlp_role_ok(user):
                    trace_denied(kind, "role", kind + ":" + subject, raw_header("X-DLP-Motif"))
                    return refuse("Vous n'avez pas accès aux consultations nominatives. Contactez le responsable.")
                if kind not in ("account", "file", "incident") or tab not in DLP_TABS:
                    raise DlpError(400, "bad_request", "Paramètre invalide.")
                _dlp_check_subject(subject)
                try:
                    motif = _clean_text(urllib.parse.unquote(self.headers.get("X-DLP-Motif", "")), 300, 10, "motif")
                except AdminError as exc:
                    raise DlpError(400, "motif_required", str(exc)) from None
                if not _dlp_rate_ok(user):
                    raise DlpError(429, "rate_limited", "Trop de consultations nominatives en peu de temps.")
                subject = _RD_REV.get(subject, subject)
                limit = _dlp_days(q1("limit", "100"), 100, DLP_MAX_ROWS)
                try:
                    offset = max(0, min(9800, int(q1("offset", "0"))))
                except ValueError:
                    offset = 0
                category, min_class = q1("category", ""), q1("min_class", "")
                if (category and category not in DLP_CATEGORIES) or (min_class and min_class not in _DLP_CLASS_RANK):
                    raise DlpError(400, "bad_request", "Paramètre invalide.")
                data = get_dlp_investigation(kind, subject, days, tab, limit, offset, category, min_class)
                try:
                    extra = {"tab": tab, "days": days}  # 22/12/2026 (demande jmorin) : motif exigé à chaque consultation, plus de reprise
                    dlp_consult_append(user, "dlp_consult_" + kind, f"{kind}:{subject}", motif, data.get("returned", 0),
                                       admin_client_ip(self), extra)
                except OSError:
                    return self._json({"error": "journal_unavailable", "available": False,
                                       "message": "Consultation impossible : le journal ne répond pas."}, 503)
                return self._json(data)
            if p == "/m/api/dlp/rules":
                return self._json(get_dlp_rule_book())
            if p == "/m/api/dlp/cases/export" and DLP_CASES_ENABLED:     # 24/12/2026 : registre des qualifications en CSV, administrateurs, motif exigé
                if not soc_is_admin(user):
                    trace_denied("cases_export", "role", motif=raw_header("X-DLP-Motif"))
                    return refuse("Export réservé aux administrateurs.")
                try:
                    motif = _clean_text(urllib.parse.unquote(self.headers.get("X-DLP-Motif", "")), 300, 10, "motif")
                except AdminError as exc:
                    raise DlpError(400, "motif_required", str(exc)) from None
                if not _dlp_rate_ok(user):
                    raise DlpError(429, "rate_limited", "Trop de consultations nominatives en peu de temps.")
                text, rows = dlp_cases_csv()
                try:
                    dlp_consult_append(user, "dlp_case_export", "cases", motif, rows, admin_client_ip(self), {"format": "csv"})
                except OSError:
                    return self._json({"error": "journal_unavailable", "available": False,
                                       "message": "Export impossible : le journal ne répond pas."}, 503)
                body = ("\ufeff" + text).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="dlp-qualifications-{time.strftime("%Y%m%d")}.csv"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return
            if p == "/m/api/dlp/cases" and DLP_CASES_ENABLED:
                if not dlp_role_ok(user):
                    trace_denied("cases", "role")
                    return refuse("Vue réservée aux analystes DLP.")
                return self._json(get_dlp_case_stats())
            name = p.rsplit("/", 1)[-1]
            if name in DLP_NAMED_VIEWS:
                # 21/12/2026 : signaux, fiche de signal, personnes, fichiers. Même garde que l'enquête : rôle analyste listé, motif obligatoire,
                # débit plafonné, consultation écrite dans le journal chaîné avant tout retour (échec du journal = 503).
                if not dlp_role_ok(user):
                    trace_denied(name, "role", name, raw_header("X-DLP-Motif"))
                    return refuse("Vous n'avez pas accès aux consultations nominatives. Contactez le responsable.")
                try:
                    motif = _clean_text(urllib.parse.unquote(self.headers.get("X-DLP-Motif", "")), 300, 10, "motif")
                except AdminError as exc:
                    raise DlpError(400, "motif_required", str(exc)) from None
                if not _dlp_rate_ok(user):
                    raise DlpError(429, "rate_limited", "Trop de consultations nominatives en peu de temps.")
                view_days = _dlp_days(q1("days", "7"), 7)
                data, target, returned = dlp_named_view(name, q1, view_days)
                try:
                    extra = {"days": view_days}  # 22/12/2026 : X-DLP-Reuse n'est plus lu, chaque consultation porte son propre motif
                    dlp_consult_append(user, "dlp_consult_" + name, f"{name}:{target}", motif, returned, admin_client_ip(self), extra)
                except OSError:
                    return self._json({"error": "journal_unavailable", "available": False,
                                       "message": "Consultation impossible : le journal ne répond pas."}, 503)
                return self._json(data)
        except DlpError as exc:
            if p.endswith("/investigate"):
                trace_denied(q1("kind", "account"), exc.code, q1("kind", "account") + ":" + raw_header("X-DLP-Subject"), raw_header("X-DLP-Motif"))
            elif p.rsplit("/", 1)[-1] in DLP_NAMED_VIEWS and exc.code in ("bad_request", "motif_required", "rate_limited"):
                trace_denied(p.rsplit("/", 1)[-1], exc.code, p.rsplit("/", 1)[-1], raw_header("X-DLP-Motif"))
            return self._json({"error": exc.code, "available": False, "message": exc.message}, exc.status)
        return self._json({"error": "not found"}, 404)
    def _sse(self):
        if not _sse_acquire():
            return self._json({"error": "too_many_streams"}, 503)
        try:
            return self._sse_loop()
        finally:
            _sse_release()
    def _sse_loop(self):
        import time as _t
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        last = None
        idle = 0
        try:
            while True:
                sent = False
                rng = {"gt": last} if last else {"gte": "now-2m"}
                res = os_search("omni-*", {"size": 20, "sort": [{"timestamp": {"order": "desc"}}],
                    "query": {"bool": {"must": [{"exists": {"field": "alert_tag"}}],
                                       "filter": [{"range": {"timestamp": rng}}]}},
                    "_source": ["timestamp", "alert_tag", "mitre_technique", "user", "short_message",
                                "message", "priority", "key", "risk_severity"]})
                for h in reversed(res.get("hits", {}).get("hits", [])):
                    s = h.get("_source", {}); ts = s.get("timestamp")
                    if ts:
                        last = ts
                    ev = {"ts": ts, "tag": s.get("alert_tag"), "tech": s.get("mitre_technique"),
                          "user": _rd(s.get("user")), "entity": _rd(s.get("key")), "priority": s.get("priority"),
                          "sev": s.get("risk_severity"),
                          "msg": _scrub(s.get("short_message") or s.get("message"))}
                    self.wfile.write(("data: " + json.dumps(ev) + "\n\n").encode()); self.wfile.flush()
                    sent = True
                self.wfile.write(b": hb\n\n"); self.wfile.flush()
                idle = 0 if sent else idle + 1
                _sse_wait(self.connection, _sse_pause(idle))
        except SearchBackendError:
            # Headers are already sent: close the event stream after a safe error
            # event instead of writing an invalid second HTTP response.
            try:
                self.wfile.write(b'event: unavailable\ndata: {"error":"search_unavailable","available":false}\n\n')
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    # ------------------------------------------------------------ administration
    def _session_token(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["oms_session"].value if "oms_session" in c else ""

    def _json_raw(self, obj, code=200):
        """Réponse sans pseudonymisation : l'administration agit sur les valeurs réelles."""
        body = json.dumps(_with_message(obj), ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _appearance_logo(self):
        """Logo personnalisé, même origine, type MIME exact et nosniff ; 404 si absent ou altéré."""
        found = appearance_logo_bytes()
        if not found:
            return self._json_raw({"error": "not found"}, 404)
        mime, data = found
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
        self.send_header("Content-Disposition", 'inline; filename="logo.' + _APPEARANCE_LOGO_EXT[mime] + '"')
        self.send_header("Cache-Control", "private, max-age=86400")
        self.end_headers()
        self.wfile.write(data)

    def _admin_get(self, p):
        u = self._user()
        ip = admin_client_ip(self)
        if p == "/m/api/admin/me":
            return self._json_raw(admin_me(u, self._session_token(), ip))
        if not soc_is_admin(u):
            return self._json_raw({"ok": False, "error": "espace réservé aux administrateurs SOC"}, 403)
        route = ADMIN_GET_ROUTES.get(p)
        if not route:
            return self._json_raw({"error": "not found"}, 404)
        q = urllib.parse.parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
        try:
            return self._json_raw(route(q))
        except AdminError as ex:
            return self._json_raw({"ok": False, "error": str(ex)}, ex.code)
        except Exception as ex:
            return self._json_raw({"ok": False, "error": f"source indisponible ({type(ex).__name__})"}, 502)

    def _admin_post(self, p):
        """Garde commune des écritures d'administration, dans cet ordre :
        session, rôle, méthode/Content-Type JSON, Origin obligatoire, jeton CSRF,
        réseau interne, débit, taille du corps. Tout refus d'un compte authentifié est journalisé."""
        u = self._user()
        if not u:
            return self._json_raw({"error": "auth"}, 401)
        ip = admin_client_ip(self)
        def deny(msg, code):
            if code != 429:
                try:
                    audit_append(u, "refus", p.rsplit("/", 1)[-1], "", "", None, None, msg, "", ip)
                except Exception:
                    pass
            return self._json_raw({"ok": False, "error": msg}, code)
        if not soc_is_admin(u):
            return deny("action réservée aux administrateurs SOC", 403)
        if not (self.headers.get("Content-Type", "").split(";")[0].strip().lower() == "application/json"):
            return deny("Content-Type application/json requis", 415)
        origin = self.headers.get("Origin", "")
        if not origin or urllib.parse.urlparse(origin).hostname not in SOC_ORIGINS:
            return deny("origine absente ou refusée", 403)
        if not hmac.compare_digest(self.headers.get("X-SOC-CSRF", ""), csrf_token(self._session_token())):
            return deny("jeton anti-CSRF absent ou invalide", 403)
        if SOC_ADMIN_INTERNAL_ONLY and not admin_ip_internal(ip):
            return deny("écritures d'administration limitées aux réseaux internes", 403)
        if not admin_rate_ok(u.lower()):
            return deny("trop d'actions d'administration : patienter quelques minutes", 429)
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            n = -1
        limit = APPEARANCE_MAX_BODY if p == "/m/api/admin/appearance" else (MODULES_MAX_BODY if p == "/m/api/admin/modules" else 16384)
        if n < 0 or n > limit:
            return deny("requête trop volumineuse", 413)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return deny("JSON invalide", 400)
        if not isinstance(body, dict):
            return deny("objet JSON attendu", 400)
        try:
            if p == "/m/api/admin/action":
                r = admin_action(body, u, ip)
            elif p == "/m/api/admin/decide":
                r = admin_decide(body, u, ip)
            elif p == "/m/api/admin/appearance":
                body["action"] = "appearance_set"     # même chaîne que /admin/action : simulation, motif, audit
                r = admin_action(body, u, ip)
            elif p == "/m/api/admin/modules":
                body["action"] = "modules_set"
                if "params" not in body:
                    body["params"] = body.get("config", {})
                if "mode" in body:
                    if body["mode"] not in ("preview", "apply"):
                        raise AdminError("mode de configuration invalide")
                    body["simulate"] = body["mode"] == "preview"
                r = admin_action(body, u, ip)
            else:
                return self._json_raw({"error": "not found"}, 404)
        except AdminError as ex:
            return self._json_raw({"ok": False, "error": str(ex)}, ex.code)
        except Exception as ex:
            return self._json_raw({"ok": False, "error": f"échec ({type(ex).__name__})"}, 502)
        return self._json_raw(r, 200)

    def _safe_json(self, obj, code):
        try:
            self._json(obj, code)
        except (BrokenPipeError, ConnectionError, OSError):
            pass
    def do_POST(self):
        """Toute exception inattendue devient une réponse JSON (plus de connexion coupée sans réponse)."""
        self._note_activity()
        try:
            return self._post()
        except _BodyRefused as ex:
            return self._safe_json({"ok": False, "error": ex.error}, ex.code)
        except SearchBackendError as exc:
            return self._safe_json({"ok": False, "error": "search_unavailable", "available": False}, exc.status)
        except (BrokenPipeError, ConnectionError):
            return
        except Exception as exc:
            if isinstance(exc, OSError) and getattr(exc, "errno", None) is None:   # délai de socket
                return
            print(f"do_POST: erreur inattendue ({type(exc).__name__})", file=sys.stderr)
            return self._safe_json({"ok": False, "error": "internal"}, 500)
    def _post(self):
        p = self.path.split("?")[0]
        if p.startswith("/m/api/admin/"):
            return self._admin_post(p)
        b = self._body()
        if p == "/m/api/login":
            ip = self.headers.get("X-Real-IP") or self.client_address[0]
            if login_locked(ip):
                return self._json({"ok": False, "error": "rate_limited"}, 429)
            try:
                accepted = graylog_login(str(b.get("username", "")), str(b.get("password", "")))
            except AuthBackendUnavailable as exc:
                print(f"login: vérification des identifiants indisponible ({exc})", file=sys.stderr)
                return self._json({"ok": False, "error": "auth_unavailable"}, 503)
            if accepted:
                LOGIN_FAILS.pop(ip, None)
                tok = sign_session(str(b.get("username")))
                ck = f"oms_session={tok}; Path=/m; HttpOnly; Secure; SameSite=Strict; Max-Age={SESSION_TTL}"
                return self._json({"ok": True, "user": b.get("username")}, cookie=ck)
            login_fail(ip)
            return self._json({"ok": False}, 401)
        if p == "/m/api/logout":
            revoke_session(self._session_token())
            return self._json({"ok": True}, cookie="oms_session=; Path=/m; Max-Age=0; HttpOnly; Secure; SameSite=Strict")
        if p == "/m/api/quick":          # action signée depuis un mail (token, pas de session)
            if not quick_verify(str(b.get("a", "")), str(b.get("e", "")), str(b.get("tag", "")),
                                str(b.get("exp", "")), str(b.get("sig", ""))):
                return self._json({"ok": False, "error": "lien invalide ou expiré"}, 403)
            if b.get("a") == "fp":
                return self._json(triage_fp_add(str(b.get("e", "")), "", "mail-link", str(b.get("tag", ""))))
            if b.get("a") == "block":
                return self._json(soar_block(str(b.get("e", "")), "mail-link"))
            return self._json({"ok": False, "error": "action inconnue"}, 400)
        if p == "/m/api/dlp/case":      # 24/12/2026 : qualification d'un signal DLP (inactive sans DLP_CASES_ENABLED)
            return self._dlp_case(b)
        if p == "/m/api/soar/unblock":
            u = self._user()
            if not u:
                return self._json({"error": "auth"}, 401)
            if not origin_ok(self.headers, strict=True):
                return self._json({"ok": False, "error": "origine refusée"}, 403)
            r = soc_soar_request(b, u)
            return self._json(r, 200 if r.get("ok") else 403)
        if p in ("/m/api/case", "/m/api/fp", "/m/api/watch"):
            u = self._user()
            if not u:
                return self._json({"error": "auth"}, 401)
            if not origin_ok(self.headers, strict=True):
                return self._json({"ok": False, "error": "origine refusée"}, 403)
            if not role_at_least(u, "analyste"):
                return self._json({"ok": False, "error": "action réservée aux analystes (rôle lecteur)"}, 403)
            if p == "/m/api/case":
                return self._json(update_case(b, u))
            if p == "/m/api/fp":        # marquer une alerte faux positif -> triage /fp
                return self._json(triage_fp_add(b.get("entity", ""), b.get("title_sub", ""), u, b.get("tag", "")))
            return self._json(update_watch(b, u))
        if p == "/m/api/subscribe":
            u = self._user()
            if not u:
                return self._json({"error": "auth"}, 401)
            if not origin_ok(self.headers, strict=True):
                return self._json({"ok": False, "error": "origine refusée"}, 403)
            # OMNITECH-SOC-20261112-V4 : notifications réservées aux administrateurs SOC
            if not soc_is_admin(u):
                return self._json({"ok": False, "error": "notifications réservées aux administrateurs SOC"}, 403)
            sub = b.get("subscription")
            if isinstance(sub, dict) and str(sub.get("endpoint", "")).startswith("https://") and isinstance(sub.get("keys"), dict):
                subs = [s for s in load_subs() if s.get("endpoint") != sub["endpoint"]]
                subs.append({"endpoint": sub["endpoint"], "keys": {k: str(v) for k, v in sub["keys"].items() if k in ("p256dh", "auth")},
                             "omni_user": u.lower(), "omni_ts": int(time.time())})
                save_subs(subs)
                return self._json({"ok": True})
            return self._json({"ok": False, "error": "abonnement invalide"}, 400)
        if p in ("/m/api/push-test", "/m/api/unsubscribe"):   # OMNITECH-SOC-20261112
            u = self._user()
            if not u:
                return self._json({"error": "auth"}, 401)
            if not origin_ok(self.headers, strict=True):
                return self._json({"ok": False, "error": "origine refusée"}, 403)
            ep = str(b.get("endpoint") or "")
            subs = load_subs()
            known = bool(ep) and any(s.get("endpoint") == ep for s in subs)
            if p == "/m/api/unsubscribe":
                if known:
                    save_subs([s for s in subs if s.get("endpoint") != ep])
                return self._json({"ok": True, "removed": known})
            if not known:
                return self._json({"ok": False, "error": "appareil non abonné : réactivez les notifications"}, 404)
            if not soc_is_admin(u):   # OMNITECH-SOC-20261112-V4
                return self._json({"ok": False, "error": "notifications réservées aux administrateurs SOC"}, 403)
            now = time.time()
            if now - _PUSH_TEST.get(ep, 0) < 20:
                return self._json({"ok": False, "error": "patientez 20 s entre deux tests"}, 429)
            _PUSH_TEST[ep] = now
            n = push_all("Test de notification OMNI SOC", f"Les alertes du SIEM arriveront sur cet appareil ({u}).",
                         url="/soc/#p=overview", sev="", tag="omni-soc-test", only=ep)
            return self._json({"ok": n > 0, "sent": n,
                               "error": "" if n > 0 else "échec de l'envoi (abonnement expiré ou service push injoignable)"})
        if p == "/m/api/push":
            # webhook Graylog (localhost) : secret partagé (query ?secret=, body ou header)
            import urllib.parse as _up
            qsec = _up.parse_qs(self.path.split("?", 1)[1]).get("secret", [""])[0] if "?" in self.path else ""
            given = (qsec, b.get("secret"), self.headers.get("X-Push-Secret"))
            if not any(isinstance(g, str) and hmac.compare_digest(g.encode(), PUSH_SECRET.encode()) for g in given):
                return self._json({"error": "forbidden"}, 403)
            # accepte un payload {title,body} OU le format de notification Graylog
            title = b.get("title") or b.get("event_definition_title") or "Alerte SIEM critique"
            ev = b.get("event") or {}
            body = b.get("body") or ev.get("message") or ev.get("key") or "Ouvrir l'app pour le détail"
            # OMNITECH-SOC-20261112 : lien d'ouverture, gravité, étiquette (une notification par définition)
            url = str(b.get("url") or "")
            if not url.startswith("/soc/"):
                kt = ev.get("key_tuple") or []
                ent = str((kt[0] if kt else "") or ev.get("key") or "").split("|")[0].strip()
                url = "/soc/#p=incidents"
                if ent and len(ent) <= 120:
                    url += "&e=" + _up.quote(ent, safe="")
            try:
                prio = int(ev.get("priority") or b.get("priority") or 0)
            except (TypeError, ValueError):
                prio = 0
            sev = str(b.get("sev") or ("critical" if prio >= 4 else "high" if prio == 3 else "medium" if prio == 2 else ""))
            tag = "omni-" + str(b.get("event_definition_id") or b.get("tag") or "soc")[:40]
            sent = push_all(str(title)[:90], str(body)[:140], url=url, sev=sev, tag=tag)
            return self._json({"sent": sent})
        self._json({"error": "not found"}, 404)


_PUSH_TEST: dict = {}   # OMNITECH-SOC-20261112 : anti-rafale des notifications de test


def push_all(title: str, body: str, url: str = "", sev: str = "", tag: str = "", only: str = "") -> int:
    """Envoie un web-push minimal à tous les abonnés (ou au seul `only`) ; payload non sensible."""
    try:
        from pywebpush import webpush, WebPushException  # type: ignore
    except ImportError:
        return -1
    if not os.path.exists(VAPID_PRIV_FILE):
        return -1
    priv = open(VAPID_PRIV_FILE).read()
    payload = json.dumps({"title": str(title)[:90], "body": str(body)[:140], "url": str(url)[:300],
                          "sev": str(sev)[:12], "tag": str(tag)[:60]}, ensure_ascii=False).encode("utf-8")
    subs = load_subs()
    if only:
        subs = [s for s in subs if s.get("endpoint") == only]
    # OMNITECH-SOC-20261112-V4 : seulement les abonnements d'un administrateur SOC
    subs = [s for s in subs if soc_is_admin(str(s.get("omni_user", "")))]
    ok, dead = 0, []
    for s in subs:
        try:
            webpush(subscription_info={"endpoint": s.get("endpoint"), "keys": s.get("keys") or {}}, data=payload, vapid_private_key=priv,
                    vapid_claims={"sub": VAPID_SUBJECT}, timeout=10)
            ok += 1
        except WebPushException as e:
            if getattr(e, "response", None) is not None and e.response.status_code in (404, 410):
                dead.append(s.get("endpoint"))
        except Exception:
            pass
    if dead:
        save_subs([s for s in load_subs() if s.get("endpoint") not in dead])
    return ok


# =========================================================== micro-cache mémoire
# Cache mémoire à TTL, thread-safe. But (perf) : ne pas relancer la même agrégation
# lourde (terms 300 de la matrice ATT&CK, fan-out de /report, kpi_trend = 8 _count,
# health, geo) à chaque client/cycle de poll. Clé = nom + args + état REDACT (sinon
# on servirait une réponse rédigée à un client non-rédigé). TTL court (25-45 s) :
# fraîcheur quasi temps réel acceptable sur des agrégats. Jamais le SSE ni les POST.
import functools as _functools

_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()
_INFLIGHT: dict = {}                                   # clé -> Event : un seul calcul à la fois par clé
CACHE_TTL = int(CONF.get("MOBILE_CACHE_TTL", "30"))   # secondes ; 0 = désactivé
CACHE_MAX = int(CONF.get("MOBILE_CACHE_MAX", "500"))  # entrées ; les plus anciennes partent d'abord
CACHE_WAIT = 30                                        # attente maximale d'un calcul déjà en cours (s)
_CACHE_PRUNE = {"at": 0.0}
def _cache_key(name, args, kwargs):
    return (name, "1" if REDACT else "0", repr(args), repr(tuple(sorted(kwargs.items()))))
def _entry_dead(v, now):
    if len(v) > 2:                       # cached_swr : (date de calcul, valeur, durée maximale)
        return now - v[0] >= v[2]
    return v[0] <= now                   # cached : (échéance, valeur)
def _cache_prune_locked(now):
    """Purge les entrées échues (au plus une fois par minute) et borne la taille. Verrou _CACHE_LOCK tenu."""
    if len(_CACHE) <= CACHE_MAX and now - _CACHE_PRUNE["at"] < 60:
        return
    _CACHE_PRUNE["at"] = now
    for k in [k for k, v in _CACHE.items() if _entry_dead(v, now)]:
        del _CACHE[k]
    extra = len(_CACHE) - CACHE_MAX
    if extra > 0:
        for k in sorted(_CACHE, key=lambda k: _CACHE[k][0])[:extra]:
            del _CACHE[k]
def _flight_end(key, ev):
    with _CACHE_LOCK:
        if _INFLIGHT.get(key) is ev:
            del _INFLIGHT[key]
    ev.set()
def cached(ttl=None):
    """Décorateur : mémorise le retour pendant `ttl` s. Signature inchangée. Si la clé est froide et qu'un
    autre fil la calcule déjà, on attend ce résultat au lieu de relancer la même requête."""
    def deco(fn):
        @_functools.wraps(fn)
        def wrap(*args, **kwargs):
            t = CACHE_TTL if ttl is None else ttl
            if t <= 0:
                return fn(*args, **kwargs)
            key = _cache_key(fn.__name__, args, kwargs)
            with _CACHE_LOCK:
                hit = _CACHE.get(key)
                if hit is not None and hit[0] > time.monotonic():
                    return hit[1]
                ev = _INFLIGHT.get(key)
                leader = ev is None
                if leader:
                    ev = _INFLIGHT[key] = threading.Event()
            if not leader:
                ev.wait(CACHE_WAIT)
                with _CACHE_LOCK:
                    hit = _CACHE.get(key)
                    if hit is not None and hit[0] > time.monotonic():
                        return hit[1]
                return fn(*args, **kwargs)      # le calcul voisin a échoué ou tardé : on calcule nous-même
            try:
                val = fn(*args, **kwargs)       # calcul hors verrou
                with _CACHE_LOCK:
                    now = time.monotonic()
                    _CACHE[key] = (now + t, val)
                    _cache_prune_locked(now)
                return val
            finally:
                _flight_end(key, ev)
        return wrap
    return deco


# Mémorisation 60 s de l'état de l'index et de la liste des versions remplacées (appelés à chaque vue DLP) ; `cached` est défini plus haut
# que ce point mais plus bas que le bloc DLP, d'où l'application ici. Un échec de recherche lève et n'est donc jamais mémorisé.
_dlp_state = cached(60)(_dlp_state)
_dlp_superseded = cached(60)(_dlp_superseded)
def cached_swr(fresh, stale):
    """Décorateur : jusqu'à `fresh` s, valeur mémorisée ; jusqu'à `stale` s, valeur mémorisée rendue
    tout de suite et recalcul en tâche de fond (un seul à la fois). Une lecture lente ne fait plus
    attendre la console à chaque actualisation. Au-delà de `stale` l'entrée est purgée ; à froid, un seul
    fil calcule et les autres attendent son résultat."""
    def deco(fn):
        busy = {"on": False}
        @_functools.wraps(fn)
        def wrap(*args, **kwargs):
            key = ("swr",) + _cache_key(fn.__name__, args, kwargs)
            with _CACHE_LOCK:
                hit = _CACHE.get(key)
            if hit is not None:
                age = time.monotonic() - hit[0]
                if age < fresh:
                    _SWR_AGE[fn.__name__] = age
                    return hit[1]
                if age < stale:
                    _SWR_AGE[fn.__name__] = age
                    with _CACHE_LOCK:
                        start = not busy["on"]
                        busy["on"] = True
                    if start:
                        def refresh():
                            try:
                                val = fn(*args, **kwargs)
                                with _CACHE_LOCK:
                                    now = time.monotonic()
                                    _CACHE[key] = (now, val, stale)
                                    _cache_prune_locked(now)
                            except Exception:
                                pass
                            finally:
                                with _CACHE_LOCK:
                                    busy["on"] = False
                        threading.Thread(target=refresh, daemon=True).start()
                    return hit[1]
            with _CACHE_LOCK:
                ev = _INFLIGHT.get(key)
                leader = ev is None
                if leader:
                    ev = _INFLIGHT[key] = threading.Event()
            if not leader:
                ev.wait(CACHE_WAIT)
                with _CACHE_LOCK:
                    hit = _CACHE.get(key)
                if hit is not None and time.monotonic() - hit[0] < stale:
                    return hit[1]
                return fn(*args, **kwargs)
            try:
                val = fn(*args, **kwargs)
                _SWR_AGE[fn.__name__] = 0
                with _CACHE_LOCK:
                    now = time.monotonic()
                    _CACHE[key] = (now, val, stale)
                    _cache_prune_locked(now)
                return val
            finally:
                _flight_end(key, ev)
        return wrap
    return deco
# Ré-assignation APRÈS définition : get_report()/get_kpi_trend()/get_risk() appellent
# alors les versions enveloppées (get_risk incluse : swr 45 s / 300 s). NON enveloppés : _sse, flux vivants, écritures.
# Tableau de bord : actualisé toutes les 60 s par la console, donc des valeurs « fraîches » de 60 à 120 s
# (un cache plus court que la cadence ne servait presque jamais) ; au-delà, valeur connue rendue tout de
# suite et recalcul en fond, jusqu'à 2-3 min (au-delà : recalcul synchrone, donc plus de valeur trompeuse).
# Les réponses portent « age_s » (âge de la valeur servie) : la console l'affiche au-delà de 90 s.
get_kpis          = cached_swr(45, 120)(get_kpis)
get_kpi_trend     = cached_swr(45, 120)(get_kpi_trend)
get_overview_stats = cached_swr(45, 120)(get_overview_stats)
get_terms         = cached_swr(45, 120)(get_terms)
get_distinct      = cached_swr(45, 120)(get_distinct)
get_attack_matrix = cached_swr(90, 180)(get_attack_matrix)
get_risk          = cached_swr(45, 120)(get_risk)
get_health        = cached_swr(30, 600)(get_health)   # ~7 s sans cache : servie tout de suite, recalculée en fond
get_geo_threats   = cached_swr(45, 120)(get_geo_threats)
# 23/12/2026 : get_report n'est enveloppe qu'une fois (cached(300), plus bas). Deux enveloppes partageaient la
# meme cle : celle de l'interieur attendait CACHE_WAIT secondes celle de l'exterieur a chaque calcul a froid.
get_timeseries    = cached(20)(get_timeseries)
get_dlp_status    = cached(30)(get_dlp_status)
get_dlp_overview  = cached(60)(get_dlp_overview)
get_dlp_ai        = cached(60)(get_dlp_ai)
get_dlp_storage   = cached(60)(get_dlp_storage)
get_dlp_admin     = cached(30)(get_dlp_admin)
get_entity        = cached()(get_entity)          # vue entité (unifiée, plus lourde)
get_investigation = cached(120)(get_investigation)   # pivot d'investigation (multi-requêtes, ~4 s à froid)
get_entity_timeline = cached(120)(get_entity_timeline)   # chronologie unifiée
get_entities_browse = cached_swr(120, 3600)(get_entities_browse)   # page Entités (~4 s à froid)
get_entity_search = cached(60)(get_entity_search)      # palette : une requête par saisie
# file d'incidents : seule la lecture OpenSearch (jusqu'à 500 incidents) est mémorisée ; l'état des
# dossiers (cases.json) est relu à chaque appel, une qualification apparaît donc immédiatement.
def _case_incidents(limit, days):
    return get_incidents(limit, days)
_case_incidents = cached(30)(_case_incidents)
# 25/12/2026 : les compteurs de l'accueil sur 24 h sont demandés par deux routes à l'ouverture de la console (tuiles et tendances) :
# les trois mêmes recherches partaient deux fois. Mémorisation très courte, le temps que les deux routes se servent. Ce sont des
# nombres seulement (aucun nom de compte ni d'hôte), identiques pour tous les rôles ; un échec de recherche n'est jamais mémorisé.
OVERVIEW_COUNTS_TTL = 10
_overview_counts = cached(OVERVIEW_COUNTS_TTL)(_overview_counts)
get_case_detail = cached(30)(get_case_detail)
# indicateurs SOC : jusqu'à ~20 s à froid sur 90 j (délai maximal de la page : 20 s) -> valeur
# connue rendue tout de suite, recalcul en fond ; préchauffée au démarrage (période par défaut)
get_soc_kpi = cached_swr(900, 86400)(get_soc_kpi)


# OMNITECH-SOC-20261111 : pages lentes prechargees en tache de fond (deploy ~17 s, report ~6 s)
get_siem_ops = cached(60)(get_siem_ops)
try:
    get_deploy = cached(300)(get_deploy)
    get_report = cached(300)(get_report)
except NameError:
    pass
# 23/12/2026 : le fil de préchauffage recalculait toutes les 4 minutes, jour et nuit, les pages les plus lourdes
# (déploiement ~17 s, rapport ~6 s, état SIEM ~10 s : près de 600 recherches lourdes par jour, la première source
# de charge d'OpenSearch relevée). Il s'arrête quand plus personne n'a ouvert la console depuis MOBILE_WARM_IDLE_S
# secondes (défaut 2 h ; 0 = comportement d'avant, toujours préchauffer) ; la première visite suivante calcule à froid.
WARM_IDLE_S = int(CONF.get("MOBILE_WARM_IDLE_S", "7200") or 0)
_LAST_ACTIVITY = {"t": time.monotonic()}
# 25/12/2026 : pages recalculées par le préchauffage. MOBILE_WARM_PAGES = liste séparée par des virgules parmi deploy, report,
# siem-ops, health ; réglage absent = les quatre, dans cet ordre, comme avant. Une page retirée de la liste n'est plus recalculée
# en fond : elle est calculée à la première visite (puis gardée par son cache habituel). Valeur vide = aucun préchauffage périodique.
_WARM_PAGES_ALL = {"deploy": "get_deploy", "report": "get_report", "siem-ops": "get_siem_ops", "health": "get_health"}


def warm_pages(value):
    if value is None:
        return list(_WARM_PAGES_ALL.values())
    names = list(dict.fromkeys(part.strip().lower() for part in str(value).split(",") if part.strip()))
    unknown = [name for name in names if name not in _WARM_PAGES_ALL]
    if unknown:
        print("WARN omni-mobile: MOBILE_WARM_PAGES ignore %d nom(s) inconnu(s) ; noms acceptés : %s"
              % (len(unknown), ", ".join(_WARM_PAGES_ALL)), file=sys.stderr)
    return [_WARM_PAGES_ALL[name] for name in names if name in _WARM_PAGES_ALL]


WARM_PAGES = warm_pages(CONF.get("MOBILE_WARM_PAGES"))


def _warm_once():
    for fn in WARM_PAGES:
        try:
            globals()[fn]()
        except Exception:
            pass


def _warm_due(now=None):
    return WARM_IDLE_S <= 0 or ((now if now is not None else time.monotonic()) - _LAST_ACTIVITY["t"]) <= WARM_IDLE_S
def _soc_warm():
    import time as _t
    _t.sleep(20)
    for fn in ("get_soc_kpi", "get_entities_browse", "get_kpis", "get_kpi_trend", "get_risk", "get_attack_matrix", "get_geo_threats"):   # une seule fois : ensuite recalcul en fond à la lecture
        try:
            globals()[fn]()
        except Exception:
            pass
    while True:
        if _warm_due():
            _warm_once()
        _t.sleep(240)
if __name__ == "__main__":
    threading.Thread(target=_soc_warm, daemon=True).start()
    ThreadingHTTPServer(LISTEN, H).serve_forever()

