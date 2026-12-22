#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
omni-v5-reponse : réponse graduée et interactions SOC avec VALIDATION HUMAINE, en SIMULATION.

Fonctions (aucune n'agit sur le SI : ce service ne contient AUCUN client ESET, AD, Graph,
FortiGate ni SMTP ; le mode réel n'existe pas dans ce code) :
  - demandes de réponse (action unique ou niveau d'un playbook gradué), validation par un
    administrateur SOC (lien à usage unique de 15 min ou console en 1 clic), séparation des rôles ;
  - actions temporaires avec échéance : retour arrière automatique (« annuler ») ou relance du
    SOC (« rappeler »), levée et prolongation manuelles ;
  - confirmation utilisateur « Est-ce bien vous ? » : message rendu (non envoyé), réponse oui/non
    par lien à usage unique, qualification automatique, escalade sur « non » ;
  - signalement par les utilisateurs (mail suspect, poste étrange…) ; brouillons de communication
    de crise ; retour d'information à l'équipe infrastructure (lecture seule) ;
  - notifications SIMULÉES (boîte d'envoi locale), journal d'audit chaîné SHA-256 + GELF.

Authentification : cookie de session de la console /soc/ (oms_session, Path=/m) vérifié auprès
de omni-mobile-api (GET /m/api/me). Validateurs : SOC_ADMINS (extraits au démarrage de
/etc/default/omni-mobile, seule cette clé est lue) ET rôle « administrateur ».

Cibles protégées propres au site : /etc/omni-v5-reponse/cibles-protegees (REPONSE_CIBLES),
obligatoire ; les garde-fous génériques (motifs AD/DC, adm-*, svc*, comptes machine, MAB,
break-glass, IP non publiques) restent dans le code et ne sont jamais désactivables.

Écoute 127.0.0.1 uniquement ; exposé par nginx sous /m/reponse/. Bibliothèque standard seule.
"""
import hashlib, hmac, html, ipaddress, json, os, re, secrets, sys, threading, time
import urllib.error, urllib.parse, urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # -I retire le dossier du script
import reponse_catalogue as CAT          # noqa: E402
import reponse_contexte as CTX           # noqa: E402

VERSION = "2.0.0-20261206"


# --------------------------------------------------------------------- configuration
def _conf(path):
    c = {}
    try:
        for l in open(path, encoding="utf-8"):
            l = l.strip()
            if l and not l.startswith("#") and "=" in l:
                k, v = l.split("=", 1)
                c[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return c


CONF = _conf(os.environ.get("REPONSE_CONF", "/etc/omni-v5-reponse/reponse.env"))


def C(k, d=""):
    return os.environ.get(k, CONF.get(k, d))


def _arret(msg):
    sys.stderr.write(f"omni-v5-reponse : {msg} : démarrage refusé\n")
    sys.exit(78)


MODE = C("REPONSE_MODE", "simulation")
if MODE != "simulation":
    _arret("seul REPONSE_MODE=simulation est accepté (mode réel non implémenté)")
# Interrupteurs : toute valeur inconnue ou « reel » arrête le service (fail-closed).
NOTIFICATIONS = C("REPONSE_NOTIFICATIONS", "simulation")
CONFIRMATIONS = C("REPONSE_CONFIRMATIONS", "simulation")
SIGNALEMENT = C("REPONSE_SIGNALEMENT", "soc")
for _k, _v, _ok in (("REPONSE_NOTIFICATIONS", NOTIFICATIONS, ("simulation",)),
                    ("REPONSE_CONFIRMATIONS", CONFIRMATIONS, ("off", "simulation")),
                    ("REPONSE_SIGNALEMENT", SIGNALEMENT, ("off", "soc", "ouvert"))):
    if _v not in _ok:
        _arret(f"{_k}={_v} non accepté (valeurs : {', '.join(_ok)} ; envoi réel non implémenté)")
CONFIRMATION_AUTO = C("REPONSE_CONFIRMATION_AUTO", "0") == "1"
EXPIRATION_AUTO = C("REPONSE_EXPIRATION_AUTO", "1") != "0"
PORT = int(C("REPONSE_PORT", "8091"))
BIND = "127.0.0.1"                                   # en dur : jamais d'écoute externe
TTL = 15 * 60                                        # en dur : jeton de validation valable 15 min
PREFIXE = "/m/reponse"
ME_URL = C("REPONSE_ME_URL", "http://127.0.0.1:8090/m/api/me")
GELF_URL = C("REPONSE_GELF_URL", "http://127.0.0.1:12201/gelf")
OS_URL = C("REPONSE_OS_URL", "http://127.0.0.1:9200")
GRAPHE = C("REPONSE_GRAPHE", "/var/lib/omni-mobile/attack-graph.json")
SOAR_ETAT = C("REPONSE_SOAR_ETAT", "/var/lib/omni-soar")
ETAT = C("REPONSE_ETAT", os.environ.get("STATE_DIRECTORY", "/var/lib/omni-v5-reponse"))
SOC_ADMINS_FILE = C("REPONSE_SOC_ADMINS_FILE", "/run/omni-v5-reponse/soc_admins")
HOTES = {h.strip().lower() for h in C("REPONSE_HOTES", "localhost").split(",") if h.strip()}
BASE_URL = C("REPONSE_BASE_URL", "https://localhost")
RESEAUX = [ipaddress.ip_network(n.strip()) for n in C("REPONSE_RESEAUX", "10.0.0.0/8,127.0.0.1/32").split(",") if n.strip()]
DOMAINES_UPN = {d.strip().lower() for d in C("REPONSE_DOMAINES_UPN", "example.com").split(",") if d.strip()}
DOMAINE_MAIL = C("REPONSE_DOMAINE_MAIL", "")
ADM_VERS_PERSONNE = C("REPONSE_ADM_VERS_PERSONNE", "1") == "1"
ORGANISATION = C("REPONSE_ORGANISATION", "votre organisation")
CONTACT = C("REPONSE_CONTACT_SUPPORT", "le service informatique")
SEPARATION = C("REPONSE_SEPARATION", "1") != "0"
DEMANDES_MAX_5MIN = int(C("REPONSE_DEMANDES_MAX_5MIN", "10"))
CONFIRMATIONS_MAX_HEURE = int(C("REPONSE_CONFIRMATIONS_MAX_HEURE", "20"))
SIGNALEMENTS_MAX_HEURE_IP = int(C("REPONSE_SIGNALEMENTS_MAX_HEURE_IP", "5"))
DESACTIVATIONS_MAX_HEURE = int(C("REPONSE_DESACTIVATIONS_MAX_HEURE", "3"))
ACTIVES_MAX = int(C("REPONSE_ACTIONS_ACTIVES_MAX", "20"))

if CAT.verifier_catalogue():
    _arret("catalogue incohérent : " + "; ".join(CAT.verifier_catalogue()))

_LOCK = threading.RLock()
_RATE = {}
DIRS = {n: os.path.join(ETAT, n) for n in ("demandes", "actions", "confirmations", "signalements", "boite-envoi", "infra")}
for _d in DIRS.values():
    os.makedirs(_d, exist_ok=True)
AUDIT = os.path.join(ETAT, "audit.jsonl")
CSRF_KEY_FILE = os.path.join(ETAT, "csrf.key")


def _csrf_key():
    try:
        with open(CSRF_KEY_FILE, "rb") as f:
            k = f.read()
            if len(k) >= 32:
                return k
    except OSError:
        pass
    k = secrets.token_bytes(32)
    fd = os.open(CSRF_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


CSRF_KEY = _csrf_key()


def soc_admins():
    try:
        return {u.strip().lower() for u in open(SOC_ADMINS_FILE, encoding="utf-8").read().replace("\n", ",").split(",") if u.strip()}
    except OSError:
        return set()


ACTIONS = CAT.ACTIONS

# --------------------------------------------------------------------- GARDE-FOUS
_DC_RX = re.compile(r"(^|[-_])(AD|DC)[-_]?\d{0,2}([-_]|$)|^DC\d|-DC\d", re.I)
_HOTES_INTERDITS_RX = [(re.compile(r"GRAYLOG|SIEM", re.I), "serveur SIEM (isoler le SIEM l'aveuglerait)")]
_COMPTES_INTEGRES = {"krbtgt", "administrateur", "administrator", "invité", "invite", "guest",
                     "defaultaccount", "wdagutilityaccount"}
_COMPTES_RX = [
    (re.compile(r"^adm[-_.]", re.I), "compte d'administration adm-*"),
    (re.compile(r"^(svc|srv[-_]|sa[-_]|gmsa|msol_|aad_|adsync|sync_|healthmailbox|sm_|on-premises|mab[-_])", re.I), "compte de service ou de synchronisation"),
    (re.compile(r"(svc|service|backup|sync|ldap|api|scan|robot|bot)$", re.I), "nom de compte technique"),
    (re.compile(r"\$$"), "compte machine ou gMSA"),
    (re.compile(r"^[0-9a-f]{12}$", re.I), "compte MAB du NAC (adresse MAC) : le désactiver coupe le réseau de l'équipement"),
    (re.compile(r"break.?glass|urgence|emergency", re.I), "compte d'accès d'urgence (break-glass)"),
]
CIBLES = C("REPONSE_CIBLES", "/etc/omni-v5-reponse/cibles-protegees")


def _charger_cibles(path):
    """« type valeur [=> motif] » par ligne. Types : dc, ip (DC), ip-publique (IP publique à ne jamais
    bloquer), hote-rx, compte, leurre. Erreur = arrêt."""
    dc, ip, ippub, hrx, comptes, leurres = set(), set(), set(), [], set(), set()
    with open(path, encoding="utf-8") as f:
        for n, ligne in enumerate(f, 1):
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            corps, _, motif = ligne.partition("=>")
            parts = corps.split(None, 1)
            if len(parts) != 2:
                raise ValueError(f"{path}:{n} : « type valeur [=> motif] » attendu")
            t, v = parts[0].lower(), parts[1].strip()
            if t == "dc":
                dc.add(v.upper())
            elif t == "ip":
                ip.add(str(ipaddress.ip_address(v)))
            elif t == "ip-publique":
                ippub.add(ipaddress.ip_network(v, strict=False))
            elif t == "hote-rx":
                hrx.append((re.compile(v, re.I), motif.strip() or "hôte protégé (liste du site)"))
            elif t == "compte":
                comptes.add(v.lower())
            elif t == "leurre":
                leurres.add(v.lower())
            else:
                raise ValueError(f"{path}:{n} : type inconnu {t!r}")
    if not (dc or ip or hrx or comptes or leurres):
        raise ValueError(f"{path} : aucune cible protégée")
    return dc, ip, ippub, hrx, comptes, leurres


try:
    _DC, _IP_DC, _IP_PUB, _HOTES_SITE_RX, _COMPTES_SITE, _LEURRES = _charger_cibles(CIBLES)
except (OSError, ValueError, re.error) as _ex:
    _arret(f"cibles protégées illisibles ({_ex})")
_HOTES_INTERDITS_RX += _HOTES_SITE_RX
_COMPTES_INTERDITS = _COMPTES_INTEGRES | _COMPTES_SITE | _LEURRES


def _norm_hote(c):
    c = c.strip().strip("\\").upper()
    if "\\" in c:
        c = c.split("\\")[-1]
    return c.split(".")[0].rstrip("$")


def _norm_compte(c):
    c = c.strip()
    if "\\" in c:
        c = c.split("\\")[-1]
    if "@" in c:
        c = c.split("@")[0]
    return c.lower()


def _gf_hote(c):
    try:
        ipaddress.ip_address(c)
        return False, ("IP d'un contrôleur de domaine" if c in _IP_DC else "cible attendue : nom d'ordinateur (pas d'adresse IP)")
    except ValueError:
        pass
    h = _norm_hote(c)
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{0,62}", h):
        return False, "nom d'ordinateur invalide"
    if h in _DC or _DC_RX.search(h):
        return False, "contrôleur de domaine (ou nom de type AD/DC) : jamais d'action automatisée"
    for rx, motif in _HOTES_INTERDITS_RX:
        if rx.search(h):
            return False, motif
    return True, h


def _gf_ip(c):
    try:
        a = ipaddress.ip_address(c)
    except ValueError:
        return False, "adresse IP invalide"
    if not a.is_global:
        return False, "seules les IP publiques peuvent être bloquées (jamais une IP interne)"
    if any(a in n for n in _IP_PUB):
        return False, "IP publique protégée (site, partenaire, prestataire : liste du site)"
    return True, str(a)


def _gf_compte(c, t):
    if t == "upn":
        if not re.fullmatch(r"[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{3,190}", c):
            return False, "UPN attendu (prenom.nom@domaine)"
        dom = c.split("@", 1)[1].lower()
        if dom not in DOMAINES_UPN:
            return False, f"domaine {dom} non géré (invités, partenaires : action manuelle)"
        if "#ext#" in c.lower():
            return False, "compte invité"
        if re.match(r"^sync_", c, re.I) or "onmicrosoft.com" in dom:
            return False, "compte de synchronisation ou compte cloud technique"
    else:
        if "@" in c or not re.fullmatch(r"[A-Za-z0-9._\\$-]{1,64}", c):
            return False, "sAMAccountName attendu (sans domaine)"
    s = _norm_compte(c)
    if s in _COMPTES_INTERDITS:
        return False, ("compte leurre : NE JAMAIS TOUCHER" if s in _LEURRES
                       else "compte de service, intégré ou protégé (code ou liste du site)")
    for rx, motif in _COMPTES_RX:
        if rx.search(s):
            return False, motif
    return True, (c.lower() if t == "upn" else s)


def garde_fou(action, cible):
    """Retourne (True, cible_normalisée) ou (False, motif). Réévalué à la validation."""
    a = ACTIONS.get(action)
    if not a:
        return False, "action inconnue"
    c = (cible or "").strip()
    if not c or len(c) > 120 or re.search(r"[\s\"'<>;|&`*?()\[\]{}]", c):
        return False, "cible vide, trop longue ou contenant des caractères interdits"
    t = a["type_cible"]
    if t == "hote":
        return _gf_hote(c)
    if t == "ip":
        return _gf_ip(c)
    if t == "entite":   # surveillance : compte ou hôte ; sans « @ », les deux familles de refus s'appliquent
        if "@" in c:
            return _gf_compte(c, "upn")
        ok, res = _gf_compte(c, "compte")
        if not ok:
            return ok, res
        ok, res = _gf_hote(c)
        return (True, c.lower()) if ok else (False, res)
    return _gf_compte(c, t)


def garde_fou_destinataire(compte):
    """Destinataire d'une confirmation : une personne. Jamais un leurre, un compte de service ou technique.
    Un compte adm-x est rapproché de la personne x si REPONSE_ADM_VERS_PERSONNE=1."""
    c = (compte or "").strip()
    if not c or len(c) > 120 or re.search(r"[\s\"'<>;|&`*?()\[\]{}]", c):
        return False, "compte vide ou invalide"
    s = _norm_compte(c)
    if s in _LEURRES:
        return False, "compte leurre : ne jamais le contacter"
    if re.match(r"^adm[-_.]", s):
        if not ADM_VERS_PERSONNE:
            return False, "compte d'administration : contacter la personne directement"
        s = s[4:]
    if "@" in c and c.split("@", 1)[1].lower() not in DOMAINES_UPN:
        return False, "domaine non géré (invité, partenaire)"
    ok, res = _gf_compte(s, "compte")
    if not ok:
        return False, res
    adresse = c.lower() if ("@" in c and not re.match(r"^adm[-_.]", _norm_compte(c))) else (
        f"{s}@{DOMAINE_MAIL}" if DOMAINE_MAIL else f"{s}@<domaine non configuré>")
    return True, {"compte": s, "adresse": adresse}


# --------------------------------------------------------------------- journalisation
def gelf(etape, d, extra=None):
    if not GELF_URL:
        return False
    msg = {"version": "1.1", "host": "omni-v5-reponse",
           "short_message": f"[REPONSE {MODE.upper()}] {etape} {d.get('action', '?')} -> {d.get('cible', '?')}"
                            f" (demandeur {d.get('demandeur', '?')}, valideur {d.get('valideur', '-')})",
           "_event_source": "reponse", "_mode": MODE, "_reponse_etape": etape,
           "_action": d.get("action", ""), "_cible": d.get("cible", ""),
           "_demandeur": d.get("demandeur", ""), "_valideur": d.get("valideur", ""),
           "_reponse_id": d.get("id", ""), "_alerte": str(d.get("alerte", ""))[:200],
           "_motif": str(d.get("motif", ""))[:300], "_reponse_version": VERSION}
    for k, v in (extra or {}).items():
        msg["_" + k] = v if isinstance(v, (int, float)) else str(v)[:500]
    try:
        r = urllib.request.Request(GELF_URL, data=json.dumps(msg).encode(), headers={"Content-Type": "application/json"})
        urllib.request.urlopen(r, timeout=3).close()
        return True
    except Exception as ex:
        sys.stderr.write(f"gelf: echec {type(ex).__name__}\n")
        return False


def _hash_entree(e):
    return hashlib.sha256(json.dumps({k: v for k, v in e.items() if k != "hash"}, sort_keys=True,
                                     ensure_ascii=False).encode()).hexdigest()


def audit(etape, d, extra=None):
    e = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "etape": etape, "mode": MODE,
         **{k: d.get(k, "") for k in ("id", "action", "cible", "demandeur", "valideur", "alerte", "motif")}}
    if extra:
        e.update(extra)
    with _LOCK:
        prev, seq = "0" * 64, 0
        try:
            with open(AUDIT, "rb") as f:
                f.seek(0, 2); n = f.tell(); f.seek(max(0, n - 65536))
                for l in reversed(f.read().decode("utf-8", "replace").splitlines()):
                    if l.strip():
                        j = json.loads(l); prev, seq = j["hash"], j["seq"]; break
        except (OSError, ValueError, KeyError):
            pass
        e["seq"], e["prev"] = seq + 1, prev
        e["hash"] = _hash_entree(e)
        with open(AUDIT, "a", encoding="utf-8") as f:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
            f.flush(); os.fsync(f.fileno())
    gelf(etape, d, extra)
    return e


def verifier_audit(limite=200):
    """Vérifie toute la chaîne ; renvoie les dernières entrées."""
    ok, rupture, prev, entrees, total = True, None, "0" * 64, [], 0
    try:
        with open(AUDIT, encoding="utf-8", errors="replace") as f:
            for n, l in enumerate(f, 1):
                if not l.strip():
                    continue
                try:
                    e = json.loads(l)
                except ValueError:
                    ok, rupture = False, rupture or n
                    continue
                if ok and (e.get("prev") != prev or _hash_entree(e) != e.get("hash")):
                    ok, rupture = False, n
                prev = e.get("hash", "")
                total = e.get("seq", total)
                entrees.append(e)
                del entrees[:-limite]
    except OSError:
        pass
    return {"chaine_ok": ok, "rupture_ligne": rupture, "total": total, "entrees": list(reversed(entrees))}


# --------------------------------------------------------------------- stockage
def _chemin(type_, oid):
    if not re.fullmatch(r"[0-9a-f]{16}(-[0-9]{1,2})?", oid or ""):
        return None
    return os.path.join(DIRS[type_], oid + ".json")


def lire(type_, oid):
    p = _chemin(type_, oid)
    if not p:
        return None
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def ecrire(type_, obj):
    p = _chemin(type_, obj["id"])
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, p)


def lister(type_, limite=200):
    out = []
    try:
        noms = sorted((n for n in os.listdir(DIRS[type_]) if n.endswith(".json")),
                      key=lambda n: os.path.getmtime(os.path.join(DIRS[type_], n)), reverse=True)
    except OSError:
        return out
    for n in noms[:limite]:
        o = lire(type_, n[:-5])
        if isinstance(o, dict):
            out.append(o)
    return out


def _h(tok):
    return hashlib.sha256(("v5-reponse|" + tok).encode()).hexdigest()


def _maintenant():
    return time.strftime("%d/%m/%Y %H:%M:%S")


def _sans_secret(o):
    return {k: v for k, v in o.items() if k != "jeton_sha256"}


class Refus(Exception):
    def __init__(self, message, code=403):
        super().__init__(message)
        self.code = code


def _debit(cle, maxi, fenetre):
    now = time.time()
    with _LOCK:
        h = [t for t in _RATE.get(cle, []) if now - t < fenetre]
        if len(h) >= maxi:
            _RATE[cle] = h
            return False
        h.append(now); _RATE[cle] = h
    return True


# --------------------------------------------------------------------- notifications (SIMULÉES)
def notifier(canal, destinataires, sujet, texte, lien="", ref=""):
    """Rien n'est envoyé : le message est déposé dans la boîte d'envoi locale et journalisé."""
    n = {"id": secrets.token_hex(8), "ts": time.time(), "cree_le": _maintenant(), "canal": canal,
         "destinataires": list(destinataires), "sujet": sujet[:200], "texte": texte[:6000], "lien": lien,
         "ref": ref, "mode": NOTIFICATIONS, "envoye": False}
    ecrire("boite-envoi", n)
    audit("notification_simulee", {"id": ref, "cible": ", ".join(destinataires)[:200]},
          {"canal": canal, "sujet": sujet[:200], "execute": "non"})
    return n


def _valideurs():
    return sorted(soc_admins()) or ["<aucun valideur SOC_ADMINS>"]


# --------------------------------------------------------------------- demandes et actions
def _etapes(etapes_brutes):
    """[(action, cible)] -> étapes contrôlées par les garde-fous (refus conservés, jamais exécutés)."""
    out = []
    for n, (action, cible) in enumerate(etapes_brutes, 1):
        ok, res = garde_fou(action, cible)
        spec = ACTIONS.get(action, {})
        e = {"n": n, "action": action, "libelle": spec.get("libelle", action), "cible": res if ok else str(cible)[:120],
             "statut": "proposee" if ok else "refusee_garde_fou", "garde_fou": "" if ok else res}
        if ok and spec.get("echeances"):
            e.update(duree_h=spec["duree_h"], a_echeance=spec["echeances"][0])
        out.append(e)
    return out


def plan_playbook(pid, niveau, cibles):
    """Étapes d'un niveau de playbook, avec les cibles disponibles (compte, upn, hote, ip)."""
    pb = CAT.PLAYBOOKS.get(pid)
    if not pb or niveau not in pb["niveaux"]:
        raise Refus("playbook ou niveau inconnu", 400)
    niv = pb["niveaux"][niveau]
    brutes, manquantes = [], []
    for action, champ in niv["etapes"]:
        v = (cibles.get(champ) or (cibles.get("compte") or cibles.get("hote") if champ == "entite" else "") or "").strip()
        if v:
            brutes.append((action, v))
        else:
            manquantes.append(f"{ACTIONS[action]['libelle']} (cible « {champ} » non fournie)")
    return brutes, manquantes, niv.get("manuelles", [])


def creer_demande(demandeur, motif, etapes_brutes=None, playbook="", niveau=0, cibles=None,
                  alerte="", incident="", source="console"):
    motif = " ".join(str(motif or "").split())[:300]
    if len(motif) < 4:
        raise Refus("motif obligatoire (4 caractères au moins)", 400)
    if not _debit("dem|" + demandeur, DEMANDES_MAX_5MIN, 300):
        raise Refus(f"maximum {DEMANDES_MAX_5MIN} demandes / 5 min", 429)
    manquantes, manuelles = [], []
    if playbook:
        etapes_brutes, manquantes, manuelles = plan_playbook(playbook, int(niveau or 0), cibles or {})
    etapes = _etapes(etapes_brutes or [])
    base = {"id": "", "action": (etapes[0]["action"] if etapes else ""), "cible": (etapes[0]["cible"] if etapes else ""),
            "demandeur": demandeur, "alerte": " ".join(str(alerte).split())[:200], "motif": motif}
    for e in etapes:
        if e["statut"] == "refusee_garde_fou":
            audit("rejet_garde_fou", dict(base, action=e["action"], cible=e["cible"]), {"garde_fou": e["garde_fou"]})
    valides = [e for e in etapes if e["statut"] == "proposee"]
    if not valides:
        raise Refus("aucune étape acceptée par les garde-fous : " + "; ".join(
            f"{e['cible']} : {e['garde_fou']}" for e in etapes) if etapes else "aucune étape automatisable (cibles manquantes)")
    tok = secrets.token_urlsafe(32)
    now = time.time()
    d = dict(base, v=2, id=secrets.token_hex(8), action=valides[0]["action"], cible=valides[0]["cible"],
             etapes=etapes, playbook=playbook, niveau=int(niveau or 0), incident=str(incident)[:80],
             manquantes=manquantes, manuelles=manuelles, source=source, jeton_sha256=_h(tok),
             cree_le=_maintenant(), cree_ts=now, expire=now + TTL, utilise=False, statut="en_attente", mode=MODE,
             contexte=CTX.contexte_cible(OS_URL, valides[0]["action"], ACTIONS[valides[0]["action"]]["type_cible"],
                                         valides[0]["cible"], GRAPHE, SOAR_ETAT))
    ecrire("demandes", d)
    audit("demande", d, {"etapes": len(valides), "playbook": playbook, "niveau": d["niveau"], "source": source})
    lien = f"{BASE_URL}{PREFIXE}/confirmer?id={d['id']}&t={tok}"
    resume = "\n".join(f"- {e['libelle']} : {e['cible']}" for e in valides)
    notifier("mail+push", _valideurs(), f"[SOC] Réponse à valider : {playbook or valides[0]['libelle']}",
             f"Demande {d['id']} de {demandeur} (motif : {motif}).\n{resume}\nValider ou refuser (lien à usage unique, "
             f"15 min) : {lien}\nOu depuis la console : /soc/#p=interactions", lien=lien, ref=d["id"])
    return d, lien


def _actives():
    return [a for a in lister("actions", 500) if a.get("statut") in ("active_simulee", "echeance_atteinte")]


def decider(rid, valideur, role, decision, duree_h=None, a_echeance=None, jeton=None, motif=""):
    """Validation ou refus par un administrateur SOC. En simulation : rien n'est exécuté."""
    if valideur not in soc_admins() or role != "administrateur":
        audit("refus_valideur", {"id": rid, "valideur": valideur}, {"raison": "validation réservée aux comptes SOC_ADMINS"})
        raise Refus("validation réservée aux comptes SOC_ADMINS")
    with _LOCK:
        d = lire("demandes", rid)
        if not d:
            raise Refus("demande introuvable", 404)
        if jeton is not None and not hmac.compare_digest(d.get("jeton_sha256", ""), _h(jeton)):
            audit("jeton_invalide", dict(d, valideur=valideur), {"raison": "jeton invalide"})
            raise Refus("jeton invalide")
        if d.get("utilise") or d.get("statut", "en_attente") != "en_attente":
            audit("jeton_invalide", dict(d, valideur=valideur), {"raison": "déjà traitée"})
            raise Refus("demande déjà traitée (usage unique)", 409)
        if time.time() > d.get("expire", 0):
            raise Refus("demande expirée (15 min) : la reformuler", 409)
        if decision == "valider" and SEPARATION and valideur == d["demandeur"]:
            audit("refus_valideur", dict(d, valideur=valideur), {"raison": "valideur = demandeur"})
            raise Refus("le valideur doit être différent du demandeur (REPONSE_SEPARATION=1)")
        d.update(utilise=True, utilise_le=_maintenant(), valideur=valideur, decision_motif=str(motif)[:300])
        if decision != "valider":
            d["statut"] = "refusee"
            ecrire("demandes", d)
            audit("refus_valideur", d, {"raison": "refus explicite du valideur"})
            return {"ok": True, "statut": "refusee", "demande": _sans_secret(d)}
        actives = _actives()
        resultats = []
        for e in d.get("etapes") or [{"n": 1, "action": d["action"], "cible": d["cible"], "statut": "proposee"}]:
            if e.get("statut") != "proposee":
                continue
            ok, res = garde_fou(e["action"], e["cible"])          # réévaluation : l'état a pu changer
            if not ok:
                e.update(statut="refusee_garde_fou", garde_fou=res)
                audit("rejet_garde_fou", dict(d, action=e["action"], cible=e["cible"]), {"garde_fou": res, "au_moment": "validation"})
                continue
            spec = ACTIONS[e["action"]]
            if e["action"] == "desactiver_compte_ad" and not _debit("desact", DESACTIVATIONS_MAX_HEURE, 3600):
                e.update(statut="refusee_plafond", garde_fou=f"plafond de {DESACTIVATIONS_MAX_HEURE} désactivations par heure")
                continue
            if spec.get("echeances") and len(actives) >= ACTIVES_MAX:
                e.update(statut="refusee_plafond", garde_fou=f"plafond de {ACTIVES_MAX} actions actives")
                continue
            aurait = spec["aurait_fait"].format(cible=e["cible"])
            e.update(statut="validee_simulee", aurait_fait=aurait)
            audit("validation_simulee", dict(d, action=e["action"], cible=e["cible"]),
                  {"aurait_fait": aurait, "execute": "non", "etape": e["n"]})
            if spec.get("echeances"):
                h = float(duree_h or e.get("duree_h") or spec["duree_h"])
                h = max(0.25, min(h, spec["duree_max_h"]))
                mode = a_echeance if a_echeance in spec["echeances"] else e.get("a_echeance", spec["echeances"][0])
                a = {"id": f"{d['id']}-{e['n']}", "demande": d["id"], "action": e["action"], "cible": e["cible"],
                     "libelle": spec["libelle"], "debut_ts": time.time(), "echeance_ts": time.time() + h * 3600,
                     "duree_h": h, "a_echeance": mode, "statut": "active_simulee", "valideur": valideur,
                     "demandeur": d["demandeur"], "prolongations": 0, "mode": MODE}
                ecrire("actions", a)
                actives.append(a)
                e["action_id"] = a["id"]
            elif e["action"] == "confirmer_utilisateur" and CONFIRMATIONS != "off":
                try:
                    c, _ = creer_confirmation(valideur, CAT.PLAYBOOKS.get(d.get("playbook"), {}).get("confirmation")
                                              or "connexion_inhabituelle", e["cible"], {}, incident=d.get("incident", ""),
                                              source="playbook")
                    e["confirmation_id"] = c["id"]
                except Refus as ex:
                    e["note"] = str(ex)
            resultats.append(e)
        d["statut"] = "validee_simulee"
        ecrire("demandes", d)
    return {"ok": True, "statut": d["statut"], "simulation": True, "demande": _sans_secret(d), "etapes": resultats}


def operer_action(aid, user, role, operation, duree_h=0, motif=""):
    """Levée ou prolongation d'une action temporaire (administrateur SOC)."""
    if user not in soc_admins() or role != "administrateur":
        raise Refus("opération réservée aux comptes SOC_ADMINS")
    with _LOCK:
        a = lire("actions", aid)
        if not a or a.get("statut") not in ("active_simulee", "echeance_atteinte"):
            raise Refus("action introuvable ou déjà terminée", 404)
        spec = ACTIONS[a["action"]]
        ctx = {"id": a["demande"], "action": a["action"], "cible": a["cible"], "valideur": user, "motif": motif}
        if operation == "lever":
            a.update(statut="levee_simulee", fin_ts=time.time(), par=user)
            ecrire("actions", a)
            audit("levee_simulee", ctx, {"aurait_fait": spec["annulation"].format(cible=a["cible"]), "execute": "non"})
        elif operation == "prolonger":
            total = (a["echeance_ts"] - a["debut_ts"]) / 3600 + float(duree_h or 0)
            if float(duree_h or 0) <= 0 or total > spec["duree_max_h"]:
                raise Refus(f"prolongation refusée : durée totale maximale {spec['duree_max_h']} h", 400)
            a.update(echeance_ts=a["echeance_ts"] + float(duree_h) * 3600, statut="active_simulee",
                     prolongations=a.get("prolongations", 0) + 1)
            ecrire("actions", a)
            audit("prolongation", ctx, {"heures": float(duree_h)})
        else:
            raise Refus("opération inconnue", 400)
    return {"ok": True, "action": a}


# --------------------------------------------------------------------- confirmations utilisateur
def _details_txt(det):
    lieu = " depuis " + ", ".join(x for x in (det.get("ville"), det.get("pays")) if x) if (det.get("ville") or det.get("pays")) else ""
    if det.get("ip"):
        lieu += f" (adresse {det['ip']})"
    app = f" avec {det['appareil']}" if det.get("appareil") else ""
    detail = f" ({det['detail']})" if det.get("detail") else ""
    return {"date": det.get("date") or time.strftime("%d/%m/%Y"), "heure": det.get("heure") or time.strftime("%H:%M"),
            "lieu": lieu, "appareil": app, "detail": detail}


def message_confirmation(type_, det, lien):
    t = CAT.CONFIRMATIONS[type_]
    q = t["question"].format(**_details_txt(det))
    texte = (f"Bonjour,\n\nLe service de sécurité de {ORGANISATION} vérifie une activité inhabituelle.\n\n{q}\n\n"
             f"Répondez en un clic (aucun mot de passe ne vous sera demandé) :\n{lien}\n\n"
             f"Si ce n'était pas vous, choisissez « Non » : le service informatique vous contactera.\n"
             f"Nous ne vous demanderons JAMAIS votre mot de passe. En cas de doute : {CONTACT}.\n")
    return t["sujet"], q, texte


def creer_confirmation(demandeur, type_, compte, details, incident="", gravite="", source="console"):
    if CONFIRMATIONS == "off":
        raise Refus("confirmations utilisateur désactivées (REPONSE_CONFIRMATIONS=off)", 403)
    if type_ not in CAT.CONFIRMATIONS:
        raise Refus("type de confirmation inconnu", 400)
    ok, dest = garde_fou_destinataire(compte)
    if not ok:
        audit("rejet_garde_fou", {"id": "", "action": "confirmer_utilisateur", "cible": str(compte)[:120],
                                  "demandeur": demandeur}, {"garde_fou": dest})
        raise Refus(f"destinataire refusé : {dest}")
    det = {k: " ".join(str((details or {}).get(k, "")).split())[:120] for k in ("date", "heure", "pays", "ville", "ip", "appareil", "detail")}
    with _LOCK:
        for c in lister("confirmations", 300):     # déduplication : même compte et même type sur 24 h
            if c.get("compte") == dest["compte"] and c.get("type") == type_ and time.time() - c.get("cree_ts", 0) < 86400:
                return c, ""
        if not _debit("conf", CONFIRMATIONS_MAX_HEURE, 3600):
            raise Refus(f"plafond de {CONFIRMATIONS_MAX_HEURE} confirmations par heure atteint", 429)
        spec = CAT.CONFIRMATIONS[type_]
        tok = secrets.token_urlsafe(32)
        cid = secrets.token_hex(8)
        lien = f"{BASE_URL}{PREFIXE}/c/{cid}?t={tok}"
        sujet, question, texte = message_confirmation(type_, det, lien)
        c = {"id": cid, "type": type_, "libelle": spec["libelle"], "canal": spec["canal"], "compte": dest["compte"],
             "adresse": dest["adresse"], "details": det, "question": question, "incident": str(incident)[:80],
             "gravite": str(gravite)[:12], "demandeur": demandeur, "source": source, "cree_le": _maintenant(),
             "cree_ts": time.time(), "expire_ts": time.time() + spec["ttl_h"] * 3600, "jeton_sha256": _h(tok),
             "statut": "en_attente", "mode": CONFIRMATIONS}
        ecrire("confirmations", c)
    audit("confirmation_creee", {"id": cid, "action": "confirmer_utilisateur", "cible": dest["compte"], "demandeur": demandeur},
          {"type": type_, "canal": spec["canal"], "execute": "non"})
    if spec["canal"] == "mail":
        notifier("mail", [dest["adresse"]], sujet, texte, lien=lien, ref=cid)
    else:
        notifier("fiche-appel", _valideurs(), f"[SOC] Appeler {dest['compte']} : {spec['libelle']}",
                 f"La boîte aux lettres peut être compromise : appeler l'utilisateur.\nQuestion : {question}\n"
                 f"Saisir la réponse dans la console (ou ouvrir le lien) : {lien}", lien=lien, ref=cid)
    return c, lien


def repondre_confirmation(cid, jeton, reponse, ip="", commentaire="", par="utilisateur"):
    if reponse not in ("oui", "non"):
        raise Refus("réponse attendue : oui ou non", 400)
    with _LOCK:
        c = lire("confirmations", cid)
        if not c or not jeton or not hmac.compare_digest(c.get("jeton_sha256", ""), _h(jeton)):
            raise Refus("lien invalide")
        if c.get("statut") != "en_attente":
            raise Refus("vous avez déjà répondu : merci", 409)
        if time.time() > c.get("expire_ts", 0):
            raise Refus("lien expiré : contactez le service informatique", 409)
        spec = CAT.CONFIRMATIONS[c["type"]]
        c.update(reponse=reponse, repondu_le=_maintenant(), reponse_ip=str(ip)[:45],
                 commentaire=" ".join(str(commentaire).split())[:500], repondu_par=par)
        if reponse == "oui":
            fiable = spec["oui_fiable"] and c.get("gravite") not in ("high", "critical", "élevée", "critique")
            c.update(statut="confirmee_legitime",
                     qualification="bénin (confirmé par l'utilisateur)" if fiable else "à vérifier par le SOC (un « oui » ne suffit pas ici)")
        else:
            c.update(statut="refutee", qualification="compromission probable (l'utilisateur ne reconnaît pas l'activité)")
        ecrire("confirmations", c)
    ctx = {"id": cid, "action": "confirmer_utilisateur", "cible": c["compte"], "demandeur": c.get("demandeur", "")}
    audit("confirmation_" + reponse, ctx, {"type": c["type"], "qualification": c["qualification"],
                                           "incident": c.get("incident", ""), "confirmation_reponse": reponse})
    if reponse == "non":
        # Escalade : proposition du niveau 2 du playbook associé (validation humaine obligatoire).
        try:
            d, _ = creer_demande(f"confirmation:{c['compte']}", f"Réponse « non » à la confirmation {cid}",
                                 playbook=spec["playbook"], niveau=2,
                                 cibles={"compte": c["compte"], "upn": c["adresse"] if "<" not in c["adresse"] else "",
                                         "ip": c["details"].get("ip", "")},
                                 incident=c.get("incident", ""), source="confirmation")
            c["escalade"] = d["id"]
            ecrire("confirmations", c)
        except Refus as ex:
            c["escalade_note"] = str(ex)
            ecrire("confirmations", c)
            notifier("mail+push", _valideurs(), f"[SOC] {c['compte']} ne reconnaît pas l'activité",
                     f"Confirmation {cid} : réponse « non ». Aucun playbook automatisable ({ex}). Traiter manuellement.", ref=cid)
    return c


# --------------------------------------------------------------------- signalements
def priorite_signalement(type_, signaux):
    s = set(signaux or [])
    if type_ in ("mot_de_passe_saisi", "perte_vol") or s & {"mdp", "fichiers", "rancon"}:
        return "P1"
    if type_ in ("lien_clique", "poste_etrange") or "clic" in s:
        return "P2"
    return "P3"


def creer_signalement(form, ip, auteur_session=""):
    type_ = form.get("type", "")
    if type_ not in CAT.SIGNALEMENTS:
        raise Refus("type de signalement inconnu", 400)
    if form.get("site_web"):                       # champ piège invisible : robot
        raise Refus("signalement refusé", 400)
    if not _debit("sig|" + str(ip), SIGNALEMENTS_MAX_HEURE_IP, 3600):
        raise Refus("trop de signalements depuis ce poste : appelez le service informatique", 429)
    signaux = [k for k in CAT.SIGNAUX if form.get("signal_" + k)]
    s = {"id": secrets.token_hex(8), "type": type_, "libelle": CAT.SIGNALEMENTS[type_],
         "declarant": " ".join(str(form.get("declarant", "")).split())[:120] or auteur_session,
         "poste": " ".join(str(form.get("poste", "")).split())[:64],
         "description": str(form.get("description", ""))[:2000], "signaux": signaux,
         "priorite": priorite_signalement(type_, signaux), "ip": str(ip)[:45], "cree_le": _maintenant(),
         "cree_ts": time.time(), "statut": "nouveau", "notes": []}
    s["reference"] = "SIG-" + time.strftime("%Y%m%d") + "-" + s["id"][:4].upper()
    ecrire("signalements", s)
    audit("signalement", {"id": s["id"], "action": "signalement", "cible": s["poste"] or s["declarant"],
                          "demandeur": s["declarant"]}, {"type": type_, "priorite": s["priorite"]})
    notifier("mail+push" if s["priorite"] == "P1" else "mail", _valideurs(),
             f"[SOC][{s['priorite']}] Signalement {s['reference']} : {s['libelle']}",
             f"Déclarant : {s['declarant'] or '-'} ; poste : {s['poste'] or '-'} ; indicateurs : {', '.join(signaux) or '-'}\n"
             f"{s['description'][:800]}", ref=s["id"])
    if s["declarant"]:
        notifier("mail", [s["declarant"]], f"Accusé de réception {s['reference']}",
                 f"Votre signalement « {s['libelle']} » est bien reçu (référence {s['reference']}).\n"
                 f"{CAT.CONSEILS[type_]}\nContact : {CONTACT}.", ref=s["id"])
    return s


def suivre_signalement(sid, user, statut="", note=""):
    with _LOCK:
        s = lire("signalements", sid)
        if not s:
            raise Refus("signalement introuvable", 404)
        if statut:
            if statut not in ("nouveau", "en_cours", "clos"):
                raise Refus("statut invalide", 400)
            s["statut"] = statut
        if note.strip():
            s["notes"].append({"par": user, "le": _maintenant(), "texte": note.strip()[:1000]})
        ecrire("signalements", s)
    audit("signalement_suivi", {"id": sid, "action": "signalement", "cible": s.get("reference", ""), "valideur": user},
          {"statut": s["statut"]})
    return s


# --------------------------------------------------------------------- crise
def brouillon_crise(scenario, variables, user):
    sc = CAT.CRISE.get(scenario)
    if not sc:
        raise Refus("scénario inconnu", 400)
    v = {"organisation": ORGANISATION, "date": time.strftime("%d/%m/%Y"), "heure": time.strftime("%H:%M"),
         "contact": CONTACT, "consignes": "", "services": "à préciser"}
    v.update({k: " ".join(str(x).split())[:300] for k, x in (variables or {}).items() if k in v})
    msgs = {k: t.format(**v) for k, t in sc["messages"].items()}
    audit("crise_brouillon", {"id": "", "action": "crise", "cible": scenario, "demandeur": user}, {"execute": "non"})
    return {"scenario": scenario, "libelle": sc["libelle"], "messages": msgs, "liste": sc["liste"], "envoi": "désactivé (brouillon)"}


# --------------------------------------------------------------------- échéances (tâche de fond)
def traiter_echeances(now=None):
    """Échéances des actions (retour arrière simulé ou relance), demandes et confirmations expirées."""
    now = now or time.time()
    n = 0
    with _LOCK:
        for a in lister("actions", 1000):
            if a.get("statut") != "active_simulee" or now < a.get("echeance_ts", now + 1):
                continue
            spec = ACTIONS[a["action"]]
            ctx = {"id": a["demande"], "action": a["action"], "cible": a["cible"], "valideur": "automatique"}
            if a["a_echeance"] == "annuler":
                a.update(statut="annulee_auto", fin_ts=now)
                audit("annulation_simulee", ctx, {"aurait_fait": spec["annulation"].format(cible=a["cible"]), "execute": "non"})
            else:
                a.update(statut="echeance_atteinte", relance_ts=now)
                audit("echeance_rappel", ctx, {})
                notifier("mail+push", _valideurs(), f"[SOC] Échéance : {a['libelle']} sur {a['cible']}",
                         "L'action reste en place. Lever ou prolonger depuis la console (/soc/#p=interactions).", ref=a["id"])
            ecrire("actions", a)
            n += 1
        for d in lister("demandes", 300):
            if d.get("statut", "en_attente") == "en_attente" and not d.get("utilise") and now > d.get("expire", now + 1):
                d["statut"] = "expiree"
                ecrire("demandes", d)
                audit("demande_expiree", d, {})
                n += 1
        for c in lister("confirmations", 300):
            if c.get("statut") == "en_attente" and now > c.get("expire_ts", now + 1):
                c["statut"] = "sans_reponse"
                ecrire("confirmations", c)
                audit("confirmation_sans_reponse", {"id": c["id"], "action": "confirmer_utilisateur", "cible": c["compte"]},
                      {"type": c["type"]})
                notifier("mail", _valideurs(), f"[SOC] Pas de réponse de {c['compte']} ({c['libelle']})",
                         "Appeler l'utilisateur ; sans réponse, envisager le niveau 2 du playbook.", ref=c["id"])
                n += 1
    return n


def _boucle_echeances():
    while True:
        try:
            traiter_echeances()
        except Exception as ex:          # la tâche de fond ne doit jamais s'arrêter
            sys.stderr.write(f"echeances: {type(ex).__name__}: {ex}\n")
        time.sleep(30)


# --------------------------------------------------------------------- pages HTML
CSS = ("body{margin:0;background:#eef1f4;font-family:Segoe UI,-apple-system,Roboto,Arial,sans-serif;color:#212529}"
       ".c{max-width:640px;margin:32px auto;background:#fff;border-radius:12px;padding:24px 22px;box-shadow:0 1px 6px rgba(0,0,0,.1)}"
       ".k{font-size:11px;letter-spacing:2px;color:#5f3dc4;text-transform:uppercase;font-weight:700}"
       ".sim{background:#fff3bf;border:1px solid #fab005;color:#5c3c00;padding:8px 12px;border-radius:8px;font-size:13px;margin:10px 0}"
       ".err{background:#ffe3e3;border:1px solid #fa5252;color:#7a1010;padding:8px 12px;border-radius:8px}"
       ".ok{background:#ebfbee;border:1px solid #40c057;color:#0b4d1c;padding:8px 12px;border-radius:8px}"
       "table{border-collapse:collapse;width:100%;font-size:14px}td{padding:6px 4px;border-bottom:1px solid #e9ecef;vertical-align:top}"
       "td.l{color:#868e96;width:34%}input,select,textarea{width:100%;box-sizing:border-box;padding:8px;font-size:14px;border:1px solid #ced4da;border-radius:6px}"
       "button{border:0;font-size:14px;font-weight:700;padding:10px 18px;border-radius:8px;cursor:pointer;margin:12px 8px 0 0}"
       ".b1{background:#c92a2a;color:#fff}.b2{background:#495057;color:#fff}.b3{background:#5f3dc4;color:#fff}.b4{background:#2b8a3e;color:#fff}"
       ".hp{position:absolute;left:-9999px}code{background:#f1f3f5;padding:1px 4px;border-radius:4px;word-break:break-all}a{color:#5f3dc4}")


def E(x):
    return html.escape(str(x if x is not None else ""), quote=True)


def page(titre, corps, entete="Réponse à incident", bandeau=True):
    sim = ('<div class="sim"><b>MODE SIMULATION</b> : aucune action n\'est exécutée et aucun message n\'est envoyé ; '
           'tout est journalisé.</div>') if bandeau else ""
    return (f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex"><title>{E(titre)}</title><style>{CSS}</style></head>'
            f'<body><div class="c"><div class="k">{E(ORGANISATION)} · {E(entete)}</div><h2 style="margin:8px 0 6px">{E(titre)}</h2>'
            f'{sim}{corps}</div></body></html>')


# --------------------------------------------------------------------- HTTP
class H(BaseHTTPRequestHandler):
    server_version = "omni-v5-reponse"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(b)

    def _json(self, code, obj):
        return self._send(code, json.dumps(obj, ensure_ascii=False, default=str), "application/json; charset=utf-8")

    def _ip(self):
        peer = self.client_address[0] if self.client_address else ""
        if peer in ("127.0.0.1", "::1") and self.headers.get("X-Real-IP"):
            return self.headers.get("X-Real-IP").strip()
        return peer

    def _ip_ok(self):
        try:
            a = ipaddress.ip_address(self._ip())
        except ValueError:
            return False
        return any(a in n for n in RESEAUX)

    def _direct_local(self):
        """Appel local direct (Graylog -> 127.0.0.1:8091) : nginx pose toujours X-Real-IP."""
        return (self.client_address or ("",))[0] in ("127.0.0.1", "::1") and not self.headers.get("X-Real-IP")

    def _session(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["oms_session"].value if "oms_session" in c else ""

    def _ident(self):
        """(utilisateur, rôle) via omni-mobile-api ; None si non authentifié."""
        tok = self._session()
        if not tok or len(tok) > 1024:
            return None
        r = urllib.request.Request(ME_URL, headers={"Cookie": "oms_session=" + tok, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=5) as f:
                j = json.load(f)
            u = (j.get("user") or "").strip().lower()
            return (u, j.get("role") or "") if u else None
        except Exception:
            return None

    def _csrf(self, but):
        return hmac.new(CSRF_KEY, (self._session() + "|" + but).encode(), hashlib.sha256).hexdigest()[:40]

    def _origin_ok(self):
        o = self.headers.get("Origin") or self.headers.get("Referer") or ""
        return bool(o) and (urllib.parse.urlparse(o).hostname or "").lower() in HOTES

    def _corps(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n > 16384:
            return None
        return self.rfile.read(n).decode("utf-8", "replace")

    def _form(self, raw):
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw or "", keep_blank_values=True).items()}

    def _q(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).items()}

    def _non_connecte(self):
        return self._send(401, page("Connexion requise", '<p>Ouvrez d\'abord la <a href="/soc/">console SOC</a> '
                                    'et connectez-vous, puis rouvrez ce lien.</p>'))

    # ------------------------------------------------------------- routage
    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        if not self._ip_ok():
            return self._send(403, page("Accès refusé", '<p class="err">Réseau source non autorisé.</p>'))
        if p == PREFIXE + "/sante":
            return self._json(200, {"ok": True, "mode": MODE, "version": VERSION, "ttl_s": TTL, "validateurs": len(soc_admins())})
        if p.startswith(PREFIXE + "/api/"):
            return self._api("GET", p[len(PREFIXE) + 5:], None)
        if p in (PREFIXE, PREFIXE + "/", PREFIXE + "/proposer"):
            return self._get_proposer()
        if p == PREFIXE + "/confirmer":
            return self._get_confirmer()
        m = re.fullmatch(PREFIXE + r"/c/([0-9a-f]{16})", p)
        if m:
            return self._get_confirmation_utilisateur(m.group(1))
        if p == PREFIXE + "/signaler":
            return self._get_signaler()
        return self._send(404, page("Page inconnue", '<p><a href="/soc/">Console SOC</a></p>'))

    def do_POST(self):
        p = urllib.parse.urlsplit(self.path).path
        raw = self._corps()
        if raw is None:
            return self._send(413, page("Requête trop grande", ""))
        if p == PREFIXE + "/webhook/graylog":
            return self._webhook(raw)
        if not self._ip_ok():
            return self._send(403, page("Accès refusé", '<p class="err">Réseau source non autorisé.</p>'))
        if not self._origin_ok():
            return self._send(403, page("Origine refusée", '<p class="err">En-tête Origin/Referer absent ou étranger.</p>'))
        if p.startswith(PREFIXE + "/api/"):
            try:
                body = json.loads(raw or "{}")
            except ValueError:
                return self._json(400, {"ok": False, "error": "JSON invalide"})
            return self._api("POST", p[len(PREFIXE) + 5:], body if isinstance(body, dict) else {})
        f = self._form(raw)
        if p == PREFIXE + "/demande":
            return self._post_demande(f)
        if p == PREFIXE + "/confirmer":
            return self._post_confirmer(f)
        m = re.fullmatch(PREFIXE + r"/c/([0-9a-f]{16})", p)
        if m:
            return self._post_confirmation_utilisateur(m.group(1), f)
        if p == PREFIXE + "/signaler":
            return self._post_signaler(f)
        return self._send(404, page("Page inconnue", ""))

    # ------------------------------------------------------------- API JSON (console)
    def _api(self, meth, route, body):
        who = self._ident()
        if not who:
            return self._json(401, {"ok": False, "error": "auth"})
        user, role = who
        admin = user in soc_admins() and role == "administrateur"
        if meth == "POST":
            if not hmac.compare_digest(self.headers.get("X-Omni-CSRF", ""), self._csrf("api")):
                return self._json(403, {"ok": False, "error": "jeton anti-CSRF invalide (recharger la page)"})
            if role not in ("administrateur", "analyste"):
                return self._json(403, {"ok": False, "error": "action réservée aux analystes"})
        try:
            r = self._route(meth, route, body or {}, user, role, admin)
        except Refus as ex:
            return self._json(ex.code, {"ok": False, "error": str(ex)})
        except (ValueError, TypeError) as ex:
            return self._json(400, {"ok": False, "error": f"paramètre invalide ({ex})"})
        if r is None:
            return self._json(404, {"ok": False, "error": "route inconnue"})
        return self._json(200, r)

    def _route(self, meth, route, b, user, role, admin):
        q = self._q()
        if meth == "GET":
            if route == "etat":
                return {"ok": True, "version": VERSION, "mode": MODE, "user": user, "role": role, "administrateur": admin,
                        "csrf": self._csrf("api"), "separation": SEPARATION, "validateurs": len(soc_admins()),
                        "interrupteurs": {"REPONSE_MODE": MODE, "REPONSE_NOTIFICATIONS": NOTIFICATIONS,
                                          "REPONSE_CONFIRMATIONS": CONFIRMATIONS, "REPONSE_CONFIRMATION_AUTO": int(CONFIRMATION_AUTO),
                                          "REPONSE_SIGNALEMENT": SIGNALEMENT, "REPONSE_EXPIRATION_AUTO": int(EXPIRATION_AUTO)},
                        "compteurs": {"en_attente": sum(1 for d in lister("demandes") if d.get("statut", "en_attente") == "en_attente"
                                                        and time.time() < d.get("expire", 0)),
                                      "actions_actives": len(_actives()),
                                      "confirmations_ouvertes": sum(1 for c in lister("confirmations") if c.get("statut") == "en_attente"),
                                      "signalements_ouverts": sum(1 for s in lister("signalements") if s.get("statut") != "clos")}}
            if route == "catalogue":
                return {"actions": ACTIONS, "niveaux": CAT.NIVEAUX, "playbooks": CAT.PLAYBOOKS, "confirmations": CAT.CONFIRMATIONS,
                        "signalements": CAT.SIGNALEMENTS, "crise": {k: v["libelle"] for k, v in CAT.CRISE.items()}}
            if route == "demandes":
                return {"demandes": [_sans_secret(d) for d in lister("demandes", 200)]}
            if route == "actions":
                return {"actions": lister("actions", 200)}
            if route == "confirmations":
                return {"confirmations": [_sans_secret(c) for c in lister("confirmations", 200)]}
            if route == "signalements":
                return {"signalements": lister("signalements", 200)}
            if route == "boite-envoi":
                if not admin:
                    raise Refus("boîte d'envoi réservée aux administrateurs SOC")
                return {"messages": lister("boite-envoi", 100), "mode": NOTIFICATIONS}
            if route == "audit":
                return verifier_audit(max(1, min(int(q.get("limite", "200") or 200), 1000)))
            if route == "contexte":
                a = q.get("action", "")
                if a not in ACTIONS:
                    raise Refus("action inconnue", 400)
                ok, c = garde_fou(a, q.get("cible", ""))
                return {"garde_fou": "accepté" if ok else c,
                        "contexte": CTX.contexte_cible(OS_URL, a, ACTIONS[a]["type_cible"], c, GRAPHE, SOAR_ETAT) if ok else ""}
            if route == "retour-infra":
                r = CTX.retour_infra(OS_URL, GRAPHE, SOAR_ETAT, CAT.SUGGESTIONS_REGLES, DIRS["infra"])
                if q.get("format") == "texte":
                    r["texte"] = CTX.texte_retour_infra(r)
                return r
            return None
        m = re.fullmatch(r"demandes/([0-9a-f]{16})/decision", route)
        if route == "demandes":
            d, _ = creer_demande(user, b.get("motif", ""), etapes_brutes=[(b.get("action", ""), b.get("cible", ""))] if b.get("action") else None,
                                 playbook=b.get("playbook", ""), niveau=b.get("niveau", 0), cibles=b.get("cibles") or {},
                                 alerte=b.get("alerte", ""), incident=b.get("incident", ""), source="console")
            return {"ok": True, "demande": _sans_secret(d), "message": "Demande créée : validation par un administrateur SOC"
                    + (" différent du demandeur" if SEPARATION else "") + " sous 15 min."}
        if m:
            return decider(m.group(1), user, role, b.get("decision", ""), b.get("duree_h"), b.get("a_echeance"), motif=b.get("motif", ""))
        m = re.fullmatch(r"actions/([0-9a-f]{16}-[0-9]{1,2})", route)
        if m:
            return operer_action(m.group(1), user, role, b.get("operation", ""), b.get("duree_h", 0), b.get("motif", ""))
        if route == "confirmations":
            c, lien = creer_confirmation(user, b.get("type", ""), b.get("compte", ""), b.get("details") or {},
                                         incident=b.get("incident", ""), gravite=b.get("gravite", ""))
            return {"ok": True, "confirmation": _sans_secret(c), "lien_test": lien if admin else "",
                    "message": "Message rendu (non envoyé, simulation) : voir la boîte d'envoi."}
        m = re.fullmatch(r"confirmations/([0-9a-f]{16})/reponse", route)
        if m:      # réponse recueillie par téléphone (canal « appel »), saisie par un administrateur SOC
            if not admin:
                raise Refus("saisie réservée aux administrateurs SOC")
            c = lire("confirmations", m.group(1))
            if not c or c.get("canal") != "appel":
                raise Refus("saisie possible pour les confirmations par appel seulement", 400)
            return {"ok": True, "confirmation": _sans_secret(self._repondre_appel(c, b, user))}
        m = re.fullmatch(r"signalements/([0-9a-f]{16})", route)
        if m:
            return {"ok": True, "signalement": suivre_signalement(m.group(1), user, b.get("statut", ""), b.get("note", ""))}
        if route == "crise/brouillon":
            return {"ok": True, **brouillon_crise(b.get("scenario", ""), b.get("variables") or {}, user)}
        if route == "retour-infra/suivi":
            return {"ok": True, "suivi": CTX.suivre_infra(DIRS["infra"], b.get("cle", ""), b.get("statut", ""), user, b.get("note", ""))}
        return None

    def _repondre_appel(self, c, b, user):
        with _LOCK:
            c2 = lire("confirmations", c["id"])
            tok = secrets.token_urlsafe(16)
            c2["jeton_sha256"] = _h(tok)          # jeton de saisie interne à usage unique
            ecrire("confirmations", c2)
        return repondre_confirmation(c["id"], tok, b.get("reponse", ""), self._ip(), b.get("commentaire", ""), par=f"appel:{user}")

    # ------------------------------------------------------------- pages SOC (formulaires sans JavaScript)
    def _get_proposer(self):
        who = self._ident()
        if not who:
            return self._non_connecte()
        q = self._q()
        act = q.get("action", "")
        opts = "".join(f'<option value="{E(k)}"{" selected" if k == act else ""}>{E(v["libelle"])}</option>'
                       for k, v in ACTIONS.items() if k != "confirmer_utilisateur")
        corps = (f'<p>Connecté : <b>{E(who[0])}</b> ({E(who[1])}). Validation par un membre de <b>SOC_ADMINS</b>'
                 f'{" différent du demandeur" if SEPARATION else ""} dans les 15 minutes.</p>'
                 f'<form method="post" action="{PREFIXE}/demande"><input type="hidden" name="csrf" value="{E(self._csrf("demande"))}">'
                 f'<p><label>Action<br><select name="action">{opts}</select></label></p>'
                 f'<p><label>Cible (ordinateur, sAMAccountName, UPN ou IP publique selon l\'action)<br>'
                 f'<input name="cible" maxlength="120" required value="{E(q.get("cible", ""))}"></label></p>'
                 f'<p><label>Alerte d\'origine<br><input name="alerte" maxlength="200" value="{E(q.get("alerte", ""))}"></label></p>'
                 f'<p><label>Motif (obligatoire)<br><textarea name="motif" rows="3" maxlength="300" required>{E(q.get("motif", ""))}</textarea></label></p>'
                 f'<button class="b3" type="submit">Créer la demande</button></form>'
                 f'<p style="font-size:12px;color:#868e96">Garde-fous : jamais un contrôleur de domaine, un compte adm-*, un compte de '
                 f'service, une IP interne, le compte leurre ni les serveurs et comptes protégés du site. Playbooks gradués : console, '
                 f'page « Réponse et interactions ».</p>')
        return self._send(200, page("Proposer une réponse", corps))

    def _post_demande(self, f):
        who = self._ident()
        if not who:
            return self._non_connecte()
        if not hmac.compare_digest(f.get("csrf", ""), self._csrf("demande")):
            return self._send(403, page("Jeton de formulaire invalide", '<p class="err">Rechargez la page de demande.</p>'))
        if f.get("action", "") not in ACTIONS:
            return self._send(400, page("Action inconnue", ""))
        try:
            d, lien = creer_demande(who[0], f.get("motif", ""), etapes_brutes=[(f.get("action", ""), f.get("cible", "")[:120])],
                                    alerte=f.get("alerte", ""), source="formulaire")
        except Refus as ex:
            titre = "Demande refusée par un garde-fou" if ex.code == 403 else "Demande refusée"
            return self._send(ex.code, page(titre, f'<p class="err">{E(ex)}.</p><p>Rien n\'a été créé ; le refus est journalisé.</p>'))
        corps = (f'<p class="ok">Demande <b>{E(d["id"])}</b> créée : {E(d["etapes"][0]["libelle"])} sur <b>{E(d["cible"])}</b>.</p>'
                 f'<p>Les valideurs SOC_ADMINS sont prévenus (notification simulée). Lien de confirmation (usage unique, expire à '
                 f'<b>{time.strftime("%H:%M", time.localtime(d["expire"]))}</b>) :</p><p><code>{E(lien)}</code></p>')
        return self._send(201, page("Demande enregistrée", corps))

    def _get_confirmer(self):
        who = self._ident()
        if not who:
            return self._non_connecte()
        q = self._q()
        rid = q.get("id", "")[:16]
        if who[0] not in soc_admins() or who[1] != "administrateur":
            audit("refus_valideur", {"id": rid, "valideur": who[0]}, {"raison": "validation réservée aux comptes SOC_ADMINS"})
            return self._send(403, page("Validation refusée", '<p class="err">validation réservée aux comptes SOC_ADMINS.</p>'))
        d = lire("demandes", rid)
        why = ("jeton invalide" if not d or not q.get("t") or not hmac.compare_digest(d.get("jeton_sha256", ""), _h(q.get("t", "")))
               else "jeton déjà utilisé (usage unique)" if d.get("utilise") or d.get("statut", "en_attente") != "en_attente"
               else "jeton expiré (15 min)" if time.time() > d.get("expire", 0) else "")
        if why:
            audit("jeton_invalide", {"id": rid, "valideur": who[0]}, {"raison": why})
            return self._send(403, page("Lien invalide", f'<p class="err">{E(why)}.</p>'))
        reste = int(d["expire"] - time.time())
        lignes = [("Demandeur", d["demandeur"]), ("Demandé le", d["cree_le"]), ("Playbook", d.get("playbook") or "-"),
                  ("Alerte / incident", d.get("alerte") or d.get("incident") or "-"), ("Motif", d["motif"]),
                  ("Contexte SIEM", d.get("contexte", "-")), ("Jeton", f"usage unique, expire dans {reste // 60} min {reste % 60:02d} s")]
        tab = "".join(f'<tr><td class="l">{E(k)}</td><td>{E(v)}</td></tr>' for k, v in lignes)
        et = "".join(f'<tr><td class="l">{E(e["libelle"])}</td><td><b>{E(e["cible"])}</b> — '
                     f'{E("refusée : " + e["garde_fou"]) if e["statut"] != "proposee" else E(ACTIONS[e["action"]]["aurait_fait"].format(cible=e["cible"]))}'
                     f'{E(" (durée " + str(e["duree_h"]) + " h, à échéance : " + e["a_echeance"] + ")") if e.get("duree_h") else ""}</td></tr>'
                     for e in d.get("etapes") or [])
        if SEPARATION and who[0] == d["demandeur"]:
            bloc = '<p class="err">Le valideur doit être différent du demandeur (REPONSE_SEPARATION=1).</p>'
        else:
            bloc = (f'<form method="post" action="{PREFIXE}/confirmer"><input type="hidden" name="id" value="{E(d["id"])}">'
                    f'<input type="hidden" name="t" value="{E(q.get("t", ""))}"><input type="hidden" name="csrf" value="{E(self._csrf("confirmer|" + d["id"]))}">'
                    f'<button class="b1" name="decision" value="valider" type="submit">Valider (simulation)</button>'
                    f'<button class="b2" name="decision" value="refuser" type="submit">Refuser</button></form>')
        corps = (f'<p>Valideur : <b>{E(who[0])}</b></p><table>{tab}</table><p style="margin-top:14px"><b>Étapes (ce qui serait fait en mode '
                 f'réel)</b></p><table>{et}</table>{bloc}')
        return self._send(200, page("Confirmer une réponse", corps))

    def _post_confirmer(self, f):
        who = self._ident()
        if not who:
            return self._non_connecte()
        rid = f.get("id", "")[:16]
        if not hmac.compare_digest(f.get("csrf", ""), self._csrf("confirmer|" + rid)):
            return self._send(403, page("Jeton de formulaire invalide", '<p class="err">Rouvrez le lien de confirmation.</p>'))
        try:
            r = decider(rid, who[0], who[1], "valider" if f.get("decision") == "valider" else "refuser", jeton=f.get("t", ""))
        except Refus as ex:
            return self._send(ex.code if ex.code != 409 else 403, page("Validation refusée", f'<p class="err">{E(ex)}.</p>'))
        if r["statut"] == "refusee":
            return self._send(200, page("Demande refusée", '<p class="ok">Refus enregistré. Aucune action.</p>'))
        li = "".join(f'<li>{E(e["libelle"])} : <b>{E(e["cible"])}</b> — {E(e.get("aurait_fait") or e.get("garde_fou", ""))}</li>'
                     for e in r["demande"]["etapes"])
        corps = (f'<p class="ok"><b>Simulation enregistrée</b> : rien n\'a été exécuté.</p><ul>{li}</ul>'
                 f'<p>Trace Graylog : <code>event_source:reponse AND reponse_id:{E(rid)}</code></p>')
        return self._send(200, page("Validation enregistrée (simulation)", corps))

    # ------------------------------------------------------------- pages utilisateur
    def _get_confirmation_utilisateur(self, cid):
        c = lire("confirmations", cid)
        t = self._q().get("t", "")
        if not c or not t or not hmac.compare_digest(c.get("jeton_sha256", ""), _h(t)):
            return self._send(403, page("Lien invalide", f'<p class="err">Ce lien n\'est pas valide. En cas de doute : {E(CONTACT)}.</p>',
                                        "Vérification de sécurité"))
        if c.get("statut") != "en_attente":
            return self._send(200, page("Merci", '<p class="ok">Votre réponse a déjà été enregistrée.</p>', "Vérification de sécurité"))
        # GET n'enregistre rien : les analyseurs de liens des messageries ouvrent les liens automatiquement.
        corps = (f'<p>{E(c["question"])}</p><form method="post" action="{PREFIXE}/c/{E(cid)}"><input type="hidden" name="t" value="{E(t)}">'
                 f'<p><label>Commentaire (facultatif)<br><input name="commentaire" maxlength="300"></label></p>'
                 f'<button class="b4" name="reponse" value="oui" type="submit">Oui, c\'était moi</button>'
                 f'<button class="b1" name="reponse" value="non" type="submit">Non, ce n\'était pas moi</button></form>'
                 f'<p style="font-size:12px;color:#868e96">Aucun mot de passe ne vous sera demandé. En cas de doute : {E(CONTACT)}.</p>')
        return self._send(200, page("Était-ce vous ?", corps, "Vérification de sécurité"))

    def _post_confirmation_utilisateur(self, cid, f):
        if not _debit("rep|" + self._ip(), 20, 600):
            return self._send(429, page("Trop de tentatives", "", "Vérification de sécurité"))
        try:
            c = repondre_confirmation(cid, f.get("t", ""), f.get("reponse", ""), self._ip(), f.get("commentaire", ""))
        except Refus as ex:
            return self._send(ex.code if ex.code != 409 else 200, page("Réponse non enregistrée", f'<p class="err">{E(ex)}.</p>',
                                                                       "Vérification de sécurité"))
        if c["reponse"] == "oui":
            corps = '<p class="ok">Merci, votre réponse est enregistrée. Aucune autre action n\'est nécessaire.</p>'
        else:
            corps = (f'<p class="ok">Merci. Le service informatique est prévenu et va vous contacter.</p>'
                     f'<p>En attendant, changez votre mot de passe depuis un poste de l\'entreprise. Contact : {E(CONTACT)}.</p>')
        return self._send(200, page("Réponse enregistrée", corps, "Vérification de sécurité"))

    def _signalement_ouvert(self):
        if SIGNALEMENT == "ouvert":
            return True, None
        if SIGNALEMENT == "soc":
            who = self._ident()
            return (bool(who), who[0] if who else None)
        return False, None

    def _get_signaler(self):
        ok, auteur = self._signalement_ouvert()
        if not ok:
            return self._send(404, page("Service non ouvert", f'<p>Pour signaler un problème de sécurité : {E(CONTACT)}.</p>',
                                        "Signaler un problème"))
        types = "".join(f'<p><label><input type="radio" name="type" value="{E(k)}" required style="width:auto"> {E(v)}</label></p>'
                        for k, v in CAT.SIGNALEMENTS.items())
        sig = "".join(f'<label style="display:block"><input type="checkbox" name="signal_{E(k)}" value="1" style="width:auto"> {E(v)}</label>'
                      for k, v in CAT.SIGNAUX.items())
        corps = (f'<form method="post" action="{PREFIXE}/signaler">{types}<p><b>Cochez ce qui s\'applique :</b><br>{sig}</p>'
                 f'<p><label>Votre nom ou adresse<br><input name="declarant" maxlength="120" value="{E(auteur or "")}"></label></p>'
                 f'<p><label>Nom du poste (facultatif)<br><input name="poste" maxlength="64"></label></p>'
                 f'<p><label>Que s\'est-il passé ?<br><textarea name="description" rows="4" maxlength="2000"></textarea></label></p>'
                 f'<input class="hp" name="site_web" tabindex="-1" autocomplete="off" aria-hidden="true">'
                 f'<button class="b3" type="submit">Envoyer au service sécurité</button></form>')
        return self._send(200, page("Signaler un problème de sécurité", corps, "Signaler un problème"))

    def _post_signaler(self, f):
        ok, auteur = self._signalement_ouvert()
        if not ok:
            return self._send(404, page("Service non ouvert", "", "Signaler un problème"))
        try:
            s = creer_signalement(f, self._ip(), auteur or "")
        except Refus as ex:
            return self._send(ex.code, page("Signalement non enregistré", f'<p class="err">{E(ex)}.</p>', "Signaler un problème"))
        corps = (f'<p class="ok">Merci. Signalement enregistré sous la référence <b>{E(s["reference"])}</b>.</p>'
                 f'<p>{E(CAT.CONSEILS[s["type"]])}</p><p>Contact : {E(CONTACT)}.</p>')
        return self._send(201, page("Signalement reçu", corps, "Signaler un problème"))

    # ------------------------------------------------------------- notification Graylog (désactivée par défaut)
    def _webhook(self, raw):
        if not self._direct_local():
            return self._json(403, {"ok": False, "error": "appel local direct uniquement"})
        if not CONFIRMATION_AUTO or CONFIRMATIONS == "off":
            return self._json(403, {"ok": False, "error": "création automatique désactivée (REPONSE_CONFIRMATION_AUTO=0)"})
        try:
            b = json.loads(raw or "{}")
        except ValueError:
            return self._json(400, {"ok": False})
        titre = str(b.get("event_definition_title") or "")
        type_ = CAT.titre_vers_confirmation(titre)
        ev = b.get("event") or {}
        f = ev.get("fields") or {}
        compte = str(f.get("upn") or f.get("user") or (ev.get("key_tuple") or [""])[0] or "")
        if not type_ or not compte:
            return self._json(200, {"ok": True, "ignore": "définition non associée ou entité absente"})
        prio = int(ev.get("priority") or 0)
        try:
            c, _ = creer_confirmation("graylog", type_, compte, {"pays": f.get("src_country", ""), "ip": f.get("src_ip", ""),
                                                                 "detail": titre[:100]},
                                      incident=str(ev.get("id", ""))[:80], gravite="high" if prio >= 3 else "", source="webhook")
        except Refus as ex:
            return self._json(200, {"ok": False, "error": str(ex)})
        return self._json(200, {"ok": True, "confirmation": c["id"]})


def main():
    if not soc_admins():
        sys.stderr.write("avertissement : liste SOC_ADMINS vide, aucune validation possible\n")
    if EXPIRATION_AUTO:
        threading.Thread(target=_boucle_echeances, daemon=True).start()
    srv = ThreadingHTTPServer((BIND, PORT), H)
    srv.daemon_threads = True
    sys.stdout.write(f"omni-v5-reponse {VERSION} mode={MODE} écoute {BIND}:{PORT} validateurs={len(soc_admins())} "
                     f"confirmations={CONFIRMATIONS} signalement={SIGNALEMENT}\n")
    sys.stdout.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
