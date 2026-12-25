#!/usr/bin/env bash
# =============================================================================
# 36-soar.sh - Active le SOAR-light : service + notification Graylog + alerte
# -----------------------------------------------------------------------------
# 1. demarre omni-soar.service (recoit les webhooks) + omni-soar-expire.timer
# 2. cree la notification HTTP "OMNI - SOAR auto-block" -> 127.0.0.1:8088/block
# 3. l'attache aux alertes VPN / spraying (force brute portail, password spraying)
# 4. cree l'alerte de tracabilite "OMNI - SOAR : IP bloquee automatiquement"
# Cote FortiGate : appliquer fortigate/06-soar-threatfeed.conf.
# Idempotent.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
. ./00-vars.env
. ./lib-graylog.sh
require_api

echo "==> [1/4] Service SOAR + timer d'expiration"
# --- binaires + units omni-soar / omni-soar-expire (versionnes AS-IS, cloture AC-2026-06-22-05) ---
install -d /usr/local/sbin
cat > /usr/local/sbin/omni-soar <<'OMNISBIN'
#!/usr/bin/env python3
# =============================================================================
# omni-soar - Service SOAR-light OMNITECH (v2, 11/11/2026, go jmorin)
#   Graylog (notification HTTP "OMNI - SOAR auto-block") -> POST 127.0.0.1:8088/block
#   -> garde-fous -> /var/lib/omni-soar/blocklist.json {ip: expiration}
#   -> /var/www/siem-kit/soar/blocklist.txt (lu par les pare-feu du site,
#      connecteur "OMNI_SOAR_Blocklist", refus en local-in et en entree WAN)
#
# Garde-fous v2 (cause : des IP fixes de domicile de collaborateurs se faisaient bloquer) :
#   - jamais d'IP non publique ;
#   - jamais une IP de la liste d'exclusion : authentification reussie < 90 j (VPN IPsec/SSL,
#     activite M365), sites, partenaires IPsec, Microsoft EOP, liste fixe
#     (/etc/omni-soar/exclusions-statiques.txt, CIDR acceptes) ; voir omni-soar-exclusions ;
#   - seuil d'occurrences : SOAR_MIN_HITS (5), SOAR_MIN_HITS_PAYS_NORMAL (10) pour une IP d'un
#     pays habituel (FR et voisins) : jamais de blocage sur un echec isole ;
#   - duree limitee (SOAR_TTL_HOURS, 24 h) + plafond (SOAR_MAX) ; expiration : omni-soar-expire ;
#   - chaque decision est journalisee (GELF event_source=siem_soar + /var/log/omni-soar/decisions.log) ;
#   - detection en observation : SOAR_DETECTIONS_SIMULATION (soar.env) -> "simulation", aucun blocage.
# Deblocage : omni-soar-debloquer <ip> [--exclure "motif"]
# =============================================================================
import hmac, ipaddress, json, os, re, socket, time, urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer

ENVFILE  = "/opt/omni-siem/repository/00-vars.env"
SOARENV  = "/etc/omni-soar/soar.env"
STATE    = "/var/lib/omni-soar/blocklist.json"
META     = "/var/lib/omni-soar/blocklist-meta.json"
EXCL_DYN = "/var/lib/omni-soar/exclusions.json"
EXCL_FIX = "/etc/omni-soar/exclusions-statiques.txt"
FEED     = "/var/www/siem-kit/soar/blocklist.txt"
DECISIONS = "/var/log/omni-soar/decisions.log"
GELF_URL = "http://127.0.0.1:12201/gelf"
LISTEN   = ("127.0.0.1", 8088)
PAYS_NORMAUX_DEFAUT = "FR,BE,CH,LU,MC,ES,PT,IT,DE,GB,NL,IE,AT"
# --- BEGIN hote-siem (23/12/2026, revue M1 : meme bloc dans omni-soar, omni-soar-expire et omni-soar-debloquer) ---
# Champ GELF "host" : SIEM_HOSTNAME de la configuration du site, a defaut le nom court de la machine (aucun nom en dur).
def hote_siem():
    chemin = os.environ.get("OMNI_SITE_VARS") or "/opt/omni-siem/repository/00-vars.env"
    try:
        for ligne in open(chemin, encoding="utf-8", errors="replace"):
            m = re.match(r"\s*(?:export\s+)?SIEM_HOSTNAME=(.*)", ligne)
            if m:
                v = m.group(1).split("#", 1)[0].strip().strip("'").strip('"')
                if v and "$" not in v: return v
    except OSError: pass
    return socket.gethostname().split(".")[0]
# --- END hote-siem ---

# --- BEGIN lecture-site (25/12/2026 : meme bloc dans chaque robot qui lit un fichier CLE=valeur) ---
# La valeur est lue par la bibliotheque commune (omni_site.plain_value) : sans ses guillemets ni le commentaire qui la suit
# (CLE='24'   # heures donnait 24'   # heures). Sans commentaire en fin de ligne, la valeur lue est celle d'avant.
import os, sys
_SITE_LIB = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib", "omni-siem")
sys.path[:0] = [p for p in (os.environ.get("OMNI_MAIL_LIB", "/usr/local/lib/omni-siem"), _SITE_LIB) if p not in sys.path]
import omni_site  # noqa: E402
# --- END lecture-site ---
def env():
    e = {}
    for f in (ENVFILE, SOARENV):
        omni_site.read_plain_env(f, into=e)
    return e

# 24/12/2026 (durcissement, inactif par defaut) : authentification de POST /block. Reglages de soar.env, relus a chaque appel :
#   SOAR_AUTH absent ou "off"  : comportement historique, tout appel local est accepte ;
#   SOAR_AUTH=observe          : tout est accepte, les appels sans jeton valide sont journalises (mesure avant activation) ;
#   SOAR_AUTH=token            : l'en-tete X-Soar-Token doit valoir SOAR_TOKEN ; sans SOAR_TOKEN, tout est refuse.
#   Toute autre valeur (faute de frappe) vaut "token" : un reglage de securite mal ecrit ferme, il n'ouvre pas.
#   SOAR_MANUAL_FORCE=0        : un blocage manuel ne passe plus outre une exclusion (force ignore) ; defaut 1 (historique).
NON = ("", "0", "off", "non", "no", "false")
def auth_mode(e):
    m = e.get("SOAR_AUTH", "off").split("#")[0].strip().lower()   # un commentaire en fin de ligne ne doit pas valoir "token"
    return "off" if m in NON else ("observe" if m == "observe" else "token")
def jeton_valide(e, recu):
    attendu = e.get("SOAR_TOKEN", "")
    return bool(attendu) and hmac.compare_digest(attendu.encode(), str(recu or "").encode())
_AUTH_VU = {}
def auth_trace(mode, agent, jeton_recu):
    """Une ligne par appelant (User-Agent) et par 5 minutes : un appelant bavard ne remplit ni le journal ni le SIEM."""
    now = time.time(); cle = (mode, agent)
    if now - _AUTH_VU.get(cle, 0) < 300: return
    if len(_AUTH_VU) > 50: _AUTH_VU.clear()
    _AUTH_VU[cle] = now
    action = "auth_refusee" if mode == "token" else "auth_absente"
    journal(action, "-", agent=agent, jeton_recu=jeton_recu)
    gelf(action, "-", "appel sans jeton valide" + (" refuse" if mode == "token" else " accepte (observation)"), agent=agent)

def gelf(action, ip, msg, **extra):
    try:
        d = {"version": "1.1", "host": hote_siem(), "short_message": f"SOAR {action}: {ip} ({msg})",
             "_event_source": "siem_soar", "_event_action": action, "_soar_ip": ip}
        for k, v in extra.items(): d["_soar_" + k] = v
        urllib.request.urlopen(urllib.request.Request(GELF_URL, data=json.dumps(d).encode(),
            headers={"Content-Type": "application/json"}), timeout=8)
    except Exception: pass

def journal(action, ip, **kw):
    try:
        os.makedirs(os.path.dirname(DECISIONS), exist_ok=True)
        with open(DECISIONS, "a") as f:
            f.write(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "action": action, "ip": ip, **kw}, ensure_ascii=False) + "\n")
    except Exception: pass

def load(p=STATE):
    """Lecture tolerante : exclusions dynamiques seulement (lecture seule, jamais reecrites ici)."""
    try: return json.load(open(p))
    except Exception: return {}
# --- BEGIN blocklist-lock (22/12/2026, revue point 9 : meme bloc dans omni-soar, omni-soar-expire et omni-soar-debloquer ; test_soar_blocklist_lock.py) ---
# Un seul verrou (flock) et une seule ecriture atomique pour tous les ecrivains de la liste de blocage et du fichier publie.
import fcntl, tempfile
LOCK = "/var/lib/omni-soar/blocklist.lock"
class EtatIllisible(Exception): pass
class VerrouIndisponible(Exception): pass
class verrou:
    def __init__(self, delai=30): self.delai = delai; self.fd = None
    def __enter__(self):
        os.makedirs(os.path.dirname(LOCK), exist_ok=True)
        self.fd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o644)
        fin = time.monotonic() + self.delai
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB); return self
            except OSError:
                if time.monotonic() >= fin:
                    os.close(self.fd); self.fd = None; raise VerrouIndisponible(LOCK)
                time.sleep(0.05)
    def __exit__(self, *a):
        try: fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally: os.close(self.fd)
def lire_etat(p):
    """Absent = liste vide (cas normal). Illisible, vide ou pas un objet JSON = EtatIllisible : jamais {} a la place."""
    try:
        with open(p) as f: brut = f.read()
    except FileNotFoundError: return {}
    except OSError as e: raise EtatIllisible(f"{p} : {e}")
    try: d = json.loads(brut)
    except ValueError as e: raise EtatIllisible(f"{p} : {e}")
    if not isinstance(d, dict): raise EtatIllisible(f"{p} : objet JSON attendu")
    return d
def lire_meta(p):
    """Metadonnees (informatives) : un fichier illisible est mis de cote en .corrupt-<heure>, jamais ecrase."""
    try: return lire_etat(p)
    except EtatIllisible:
        try: os.replace(p, p + ".corrupt-" + time.strftime("%Y%m%d-%H%M%S"))
        except OSError: pass
        return {}
def ecrire_atomique(p, texte, mode=0o644):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix="." + os.path.basename(p) + ".")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(texte); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, mode); os.replace(tmp, p)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
# --- END blocklist-lock ---
def save(d, p=STATE):
    ecrire_atomique(p, json.dumps(d))
def render(d):
    now = time.time()
    lines = ["# OMNITECH SIEM SOAR blocklist - auto-genere - ne pas editer"] + [ip for ip, exp in sorted(d.items()) if exp > now]
    ecrire_atomique(FEED, "\n".join(lines) + "\n")
def is_public(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 4 and a.is_global
    except ValueError:
        return False

def exclusions():
    """Renvoie (dict ip->motif, liste (reseau, motif)). Lus a chaque alerte (fichiers petits)."""
    ips, nets = {}, []
    dyn = load(EXCL_DYN)
    for ip, motif in (dyn.get("ips") or {}).items(): ips[ip] = motif
    try:
        for line in open(EXCL_FIX):
            line = line.split("#", 1)
            val = line[0].strip(); motif = (line[1].strip() if len(line) > 1 else "liste fixe")
            if not val: continue
            try:
                n = ipaddress.ip_network(val, strict=False)
                if n.num_addresses == 1: ips[str(n.network_address)] = "fixe : " + motif
                else: nets.append((n, "fixe : " + motif))
            except ValueError: pass
    except OSError: pass
    return ips, nets

def motif_exclusion(ip, ips, nets, wl):
    if ip in wl: return "SOAR_WHITELIST"
    if ip in ips: return ips[ip]
    a = ipaddress.ip_address(ip)
    for n, m in nets:
        if a in n: return m
    return None

AGG = re.compile(r"\b[a-z_]+\([^)]*\)\s*=\s*(\d+(?:\.\d+)?)")

def extract(payload):
    """IP candidates + nombre d'occurrences + pays.
    12/11/2026 : l'occurrence vient de la valeur d'agregation Graylog (message de l'evenement,
    ex. '... : 79.124.58.82 - count()=503.0') quand l'evenement est groupe sur UNE IP. Avant, chaque
    message du backlog etait compte 2 fois (champs + message) + evenement + key_tuple, soit toujours
    22 avec un backlog de 10. Sans agregation : nombre de messages du backlog contenant l'IP (1 par message)."""
    c, pays = Counter(), {}
    def scan(d, vus):
        if not isinstance(d, dict): return
        for key in ("remip", "src_ip", "srcip"):
            v = d.get(key)
            if v not in (None, "", "-"):
                v = str(v)
                if v not in vus: vus.add(v); c[v] += 1
                cc = d.get(key + "_country_code") or d.get("src_country")
                if cc: pays[v] = str(cc).upper()
    for m in (payload.get("backlog") or []):
        if isinstance(m, dict):
            vus = set(); scan(m, vus); scan(m.get("fields"), vus); scan(m.get("message"), vus)
    ev = payload.get("event") or {}
    scan(ev.get("fields"), set(c))                      # pays seulement si l'IP est deja comptee
    cles = [v for v in (ev.get("key_tuple") or []) if isinstance(v, str) and is_public(v)]
    agg = AGG.search(str(ev.get("message") or ""))
    if agg and len(cles) == 1:
        c[cles[0]] = int(float(agg.group(1)))
    else:
        for v in cles: c[v] = max(c[v], 1)
    return c, pays

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, o, code=200):
        self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(o, ensure_ascii=False).encode())
    def do_POST(self):
        e = env()
        mode = auth_mode(e)
        if mode != "off" and not jeton_valide(e, self.headers.get("X-Soar-Token", "")):
            auth_trace(mode, str(self.headers.get("User-Agent", "?"))[:60], bool(self.headers.get("X-Soar-Token")))
            if mode == "token":
                return self.reply({"ok": False, "error": "authentification requise (en-tete X-Soar-Token)"}, 403)
        try:
            n = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self.reply({"error": "json"}, 400)
        ttl = int(e.get("SOAR_TTL_HOURS", "24")) * 3600
        cap = int(e.get("SOAR_MAX", "500"))
        minh = int(e.get("SOAR_MIN_HITS", "5"))
        minh_n = int(e.get("SOAR_MIN_HITS_PAYS_NORMAL", "10"))
        normaux = {x.strip().upper() for x in e.get("SOAR_PAYS_NORMAUX", PAYS_NORMAUX_DEFAUT).split(",") if x.strip()}
        actif = e.get("SOAR_MODE", "actif").lower() != "simulation"
        wl = {x.strip() for x in e.get("SOAR_WHITELIST", "").split(",") if x.strip()}
        ips_ex, nets_ex = exclusions()
        detection = str(payload.get("event_definition_title") or (payload.get("event") or {}).get("message") or "?")[:120]
        # 12/11/2026 : detections en observation (SOAR_DETECTIONS_SIMULATION = extraits de titre, separes par
        # des virgules) : journalisees en "simulation", jamais bloquees, meme si SOAR_MODE=actif.
        simu = [x.strip().lower() for x in e.get("SOAR_DETECTIONS_SIMULATION", "").split(",") if x.strip()]
        if actif and any(x in detection.lower() for x in simu):
            actif = False

        def sous_verrou():
            # --- blocage MANUEL (action analyste) : refuse aussi les IP exclues sauf force ---
            if payload.get("manual") and payload.get("ip"):
                ip = str(payload["ip"]).strip(); by = str(payload.get("by", "manuel"))[:60]
                if not is_public(ip): return self.reply({"ok": False, "error": "IP non publique - refuse"})
                m = motif_exclusion(ip, ips_ex, nets_ex, wl)
                force_permis = e.get("SOAR_MANUAL_FORCE", "1").strip().lower() not in NON
                if m and not (payload.get("force") and force_permis):
                    return self.reply({"ok": False, "error": f"IP exclue ({m}) - refuse" + (" (force=true pour passer outre)" if force_permis else "")})
                d = lire_etat(STATE); now = time.time(); d[ip] = now + ttl
                d = {i: x for i, x in d.items() if x > now}; save(d); render(d)
                meta = lire_meta(META); meta[ip] = {"detection": f"manuel ({by})", "hits": 0, "debut": now}; save(meta, META)
                gelf("ip_bloquee_manuel", ip, f"par {by}, TTL {ttl//3600}h", detection="manuel", par=by)
                journal("ip_bloquee_manuel", ip, par=by, ttl_h=ttl // 3600)
                return self.reply({"ok": True, "blocked": ip, "active": len(d), "ttl_h": ttl // 3600})

            d = lire_etat(STATE); meta = lire_meta(META); now = time.time(); blocked, ignores = [], []
            cand, pays = extract(payload)
            for ip, hits in cand.most_common():
                if not is_public(ip): continue
                cc = pays.get(ip, "")
                m = motif_exclusion(ip, ips_ex, nets_ex, wl)
                if m:
                    ignores.append(ip); gelf("ip_exclue", ip, m, detection=detection, hits=hits, pays=cc, motif=m)
                    journal("ip_exclue", ip, detection=detection, hits=hits, pays=cc, motif=m); continue
                seuil = minh_n if (cc in normaux) else minh
                if hits < seuil:
                    journal("sous_seuil", ip, detection=detection, hits=hits, seuil=seuil, pays=cc); continue
                if ip in d and d[ip] > now:
                    d[ip] = now + ttl; continue                      # prolonge
                if len([1 for x, exp in d.items() if exp > now]) >= cap:
                    gelf("cap_atteint", ip, "blocklist pleine"); journal("cap_atteint", ip); break
                if not actif:
                    gelf("simulation", ip, f"aurait ete bloquee ({hits} hits)", detection=detection, hits=hits, pays=cc)
                    journal("simulation", ip, detection=detection, hits=hits, pays=cc); continue
                d[ip] = now + ttl; blocked.append(ip)
                meta[ip] = {"detection": detection, "hits": hits, "pays": cc, "debut": now}
                gelf("ip_bloquee", ip, f"{hits} hits, TTL {ttl//3600}h, {detection}", detection=detection, hits=hits, pays=cc, ttl_h=ttl // 3600)
                journal("ip_bloquee", ip, detection=detection, hits=hits, pays=cc, ttl_h=ttl // 3600)
            d = {ip: x for ip, x in d.items() if x > now}
            meta = {ip: v for ip, v in meta.items() if ip in d}
            save(d); save(meta, META); render(d)
            return self.reply({"blocked": blocked, "excluded": ignores, "active": len(d), "mode": "actif" if actif else "simulation"})
        try:
            with verrou(20):
                return sous_verrou()
        except VerrouIndisponible:
            return self.reply({"ok": False, "error": "verrou de la liste indisponible - reessayer"}, 503)
        except EtatIllisible as ex:
            journal("etat_illisible", "-", detail=str(ex)[:200]); gelf("etat_illisible", "-", "liste de blocage illisible, aucune ecriture")
            return self.reply({"ok": False, "error": "liste de blocage illisible - aucune ecriture"}, 500)

def publier_au_demarrage():
    """Re-publie le fichier servi a partir de l'etat ; etat illisible ou verrou pris : on ne publie rien (liste servie conservee)."""
    try:
        with verrou(20): render(lire_etat(STATE))
    except (EtatIllisible, VerrouIndisponible, OSError) as ex:
        journal("demarrage_sans_publication", "-", detail=str(ex)[:200])
if __name__ == "__main__":
    os.makedirs("/var/lib/omni-soar", exist_ok=True)
    publier_au_demarrage()
    HTTPServer(LISTEN, Handler).serve_forever()
OMNISBIN
chmod 755 /usr/local/sbin/omni-soar
cat > /usr/local/sbin/omni-soar-expire <<'OMNISBIN'
#!/usr/bin/env python3
# omni-soar-expire - retire les IP expirees de la blocklist SOAR (timer horaire)
# 22/12/2026 (revue point 9) : lecture stricte (un etat illisible ne vide plus la liste publiee), ecriture atomique,
# verrou partage avec omni-soar et omni-soar-debloquer.
import json, os, re, socket, sys, time, urllib.request
STATE="/var/lib/omni-soar/blocklist.json"; FEED="/var/www/siem-kit/soar/blocklist.txt"
# --- BEGIN hote-siem (23/12/2026, revue M1 : meme bloc dans omni-soar, omni-soar-expire et omni-soar-debloquer) ---
# Champ GELF "host" : SIEM_HOSTNAME de la configuration du site, a defaut le nom court de la machine (aucun nom en dur).
def hote_siem():
    chemin = os.environ.get("OMNI_SITE_VARS") or "/opt/omni-siem/repository/00-vars.env"
    try:
        for ligne in open(chemin, encoding="utf-8", errors="replace"):
            m = re.match(r"\s*(?:export\s+)?SIEM_HOSTNAME=(.*)", ligne)
            if m:
                v = m.group(1).split("#", 1)[0].strip().strip("'").strip('"')
                if v and "$" not in v: return v
    except OSError: pass
    return socket.gethostname().split(".")[0]
# --- END hote-siem ---
# --- BEGIN blocklist-lock (22/12/2026, revue point 9 : meme bloc dans omni-soar, omni-soar-expire et omni-soar-debloquer ; test_soar_blocklist_lock.py) ---
# Un seul verrou (flock) et une seule ecriture atomique pour tous les ecrivains de la liste de blocage et du fichier publie.
import fcntl, tempfile
LOCK = "/var/lib/omni-soar/blocklist.lock"
class EtatIllisible(Exception): pass
class VerrouIndisponible(Exception): pass
class verrou:
    def __init__(self, delai=30): self.delai = delai; self.fd = None
    def __enter__(self):
        os.makedirs(os.path.dirname(LOCK), exist_ok=True)
        self.fd = os.open(LOCK, os.O_RDWR | os.O_CREAT, 0o644)
        fin = time.monotonic() + self.delai
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB); return self
            except OSError:
                if time.monotonic() >= fin:
                    os.close(self.fd); self.fd = None; raise VerrouIndisponible(LOCK)
                time.sleep(0.05)
    def __exit__(self, *a):
        try: fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally: os.close(self.fd)
def lire_etat(p):
    """Absent = liste vide (cas normal). Illisible, vide ou pas un objet JSON = EtatIllisible : jamais {} a la place."""
    try:
        with open(p) as f: brut = f.read()
    except FileNotFoundError: return {}
    except OSError as e: raise EtatIllisible(f"{p} : {e}")
    try: d = json.loads(brut)
    except ValueError as e: raise EtatIllisible(f"{p} : {e}")
    if not isinstance(d, dict): raise EtatIllisible(f"{p} : objet JSON attendu")
    return d
def lire_meta(p):
    """Metadonnees (informatives) : un fichier illisible est mis de cote en .corrupt-<heure>, jamais ecrase."""
    try: return lire_etat(p)
    except EtatIllisible:
        try: os.replace(p, p + ".corrupt-" + time.strftime("%Y%m%d-%H%M%S"))
        except OSError: pass
        return {}
def ecrire_atomique(p, texte, mode=0o644):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p), prefix="." + os.path.basename(p) + ".")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(texte); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, mode); os.replace(tmp, p)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
# --- END blocklist-lock ---
try:
    with verrou(120):
        d=lire_etat(STATE)
        now=time.time()
        keep={ip:exp for ip,exp in d.items() if exp>now}
        removed=len(d)-len(keep)
        ecrire_atomique(STATE, json.dumps(keep))
        lines=["# OMNITECH SIEM SOAR blocklist - auto-genere - ne pas editer"]+[ip for ip,exp in sorted(keep.items()) if exp>now]
        ecrire_atomique(FEED, "\n".join(lines)+"\n")
except EtatIllisible as ex:
    sys.exit(f"SOAR expire: etat illisible, rien modifie ({ex})")
except VerrouIndisponible:
    sys.exit("SOAR expire: verrou de la liste indisponible, rien modifie")
if removed:
    try:
        data=json.dumps({"version":"1.1","host":hote_siem(),
            "short_message":f"SOAR expiration: {removed} IP debloquees, {len(keep)} actives",
            "_event_source":"siem_soar","_event_action":"ip_expiree"}).encode()
        urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:12201/gelf",data=data,
            headers={"Content-Type":"application/json"}),timeout=8)
    except Exception: pass
print(f"SOAR expire: {removed} retirees, {len(keep)} actives")
OMNISBIN
chmod 755 /usr/local/sbin/omni-soar-expire
cat > /etc/systemd/system/omni-soar.service <<'OMNIUNIT'
[Unit]
Description=SOAR-light OMNITECH - blocklist d'IP attaquantes (webhook Graylog)
After=network-online.target graylog-server.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/sbin/omni-soar
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
OMNIUNIT
cat > /etc/systemd/system/omni-soar-expire.service <<'OMNIUNIT'
[Unit]
Description=Expiration des IP de la blocklist SOAR

[Service]
Type=oneshot
TimeoutStartSec=30min
ExecStart=/usr/bin/python3 /usr/local/sbin/omni-soar-expire
OMNIUNIT
cat > /etc/systemd/system/omni-soar-expire.timer <<'OMNIUNIT'
[Unit]
Description=Expiration blocklist SOAR (horaire)

[Timer]
OnCalendar=*-*-* *:30:00
Persistent=true

[Install]
WantedBy=timers.target
OMNIUNIT
# Durcissement systemd (audit 02/07/2026) : neutralise le pouvoir de root en cas
# de RCE. User reste root mais SANS capability (CAP_DAC_OVERRIDE retire) ; le
# groupe supplementaire www-data permet d'ecrire le feed dans /var/www via le
# bit group du repertoire, sans rendre a root sa toute-puissance. ProtectHome=
# true car omni-soar ne lit rien dans /root.
install -d /etc/systemd/system/omni-soar.service.d
cat > /etc/systemd/system/omni-soar.service.d/hardening.conf <<'OMNIHARD'
[Service]
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
SupplementaryGroups=www-data
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/omni-soar /var/www/siem-kit/soar
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged
OMNIHARD
# --- BEGIN soar-fresh-install (23/12/2026, revue M1) : ce que les robots attendent sur une installation neuve ---
# Rien de ce bloc n'ecrase un fichier existant ; OMNI_INSTALL_ROOT (vide en production) ne sert qu'aux tests.
OMNI_ROOT="${OMNI_INSTALL_ROOT:-}"
SOAR_SRC="$(pwd)"
# Journal des decisions : ProtectSystem=strict le rend inscriptible seulement par ce drop-in.
install -d "${OMNI_ROOT}/etc/systemd/system/omni-soar.service.d"
cat > "${OMNI_ROOT}/etc/systemd/system/omni-soar.service.d/20-journal-decisions.conf" <<'OMNIJRN'
[Service]
# OMNITECH 11/11/2026 : journal des decisions SOAR v2
ReadWritePaths=/var/log/omni-soar
OMNIJRN
[[ -d "${OMNI_ROOT}/var/log/omni-soar" ]] || install -d -m 0700 "${OMNI_ROOT}/var/log/omni-soar"
[[ -d "${OMNI_ROOT}/etc/omni-soar" ]] || install -d -m 0700 "${OMNI_ROOT}/etc/omni-soar"
if [[ ! -e "${OMNI_ROOT}/etc/omni-soar/soar.env" ]]; then
  {
    echo "# Reglages SOAR de ce site (crees par 36-soar.sh, jamais ecrases). Lus apres 00-vars.env."
    echo "# Cles : SOAR_MODE (actif|simulation), SOAR_TTL_HOURS, SOAR_MAX, SOAR_MIN_HITS, SOAR_MIN_HITS_PAYS_NORMAL,"
    echo "#        SOAR_PAYS_NORMAUX, SOAR_EXCL_JOURS, SOAR_WHITELIST, SOAR_MAIL_TO, SOAR_DETECTIONS_SIMULATION."
    if ! grep -qE '^[[:space:]]*SOAR_MODE=' ./00-vars.env 2>/dev/null; then
      echo "# Installation neuve : les decisions sont journalisees, rien n'est bloque. Passer a SOAR_MODE=actif"
      echo "# apres relecture des exclusions (exclusions-statiques.txt et omni-soar-simulation)."
      echo "SOAR_MODE=simulation"
    fi
  } > "${OMNI_ROOT}/etc/omni-soar/soar.env"
  chmod 600 "${OMNI_ROOT}/etc/omni-soar/soar.env"
fi
if [[ ! -e "${OMNI_ROOT}/etc/omni-soar/exclusions-statiques.txt" ]]; then
  cat > "${OMNI_ROOT}/etc/omni-soar/exclusions-statiques.txt" <<'OMNIEXCL'
# IP ou reseaux (CIDR) que le SOAR ne bloquera jamais : adresses publiques des sites, partenaires, services
# de messagerie, supervision. Une entree par ligne, commentaire apres #. Les adresses privees ne sont jamais bloquees.
# Complete par la liste dynamique (authentifications reussies, omni-soar-exclusions).
OMNIEXCL
  chmod 600 "${OMNI_ROOT}/etc/omni-soar/exclusions-statiques.txt"
fi
# Outils annexes publies dans le depot (identiques a ceux de deploye/) : deblocage, exclusions dynamiques, simulation.
for outil in omni-soar-debloquer omni-soar-exclusions omni-soar-simulation; do
  [[ -f "${SOAR_SRC}/deploye/sbin/${outil}" ]] && install -m 0755 "${SOAR_SRC}/deploye/sbin/${outil}" "${OMNI_ROOT}/usr/local/sbin/${outil}"
done
for unite in omni-soar-exclusions.service omni-soar-exclusions.timer; do
  [[ -f "${SOAR_SRC}/deploye/systemd/${unite}" ]] && install -m 0644 "${SOAR_SRC}/deploye/systemd/${unite}" "${OMNI_ROOT}/etc/systemd/system/${unite}"
done
# --- END soar-fresh-install ---
systemctl daemon-reload
systemctl enable --now omni-soar.service omni-soar-expire.timer
systemctl enable --now omni-soar-exclusions.timer
sleep 2
curl -s -o /dev/null -w "  service omni-soar (127.0.0.1:8088) -> HTTP %{http_code}\n" \
  -X POST http://127.0.0.1:8088/block -d '{}' || warn "service injoignable"

echo "==> [2/4] Notification HTTP vers le service SOAR"
NID="$(api_get "/events/notifications?per_page=100" | jq -r '.notifications[]? | select(.title=="OMNI - SOAR auto-block") | .id')"
if [[ -z "${NID}" || "${NID}" == "null" ]]; then
  NID="$(jq -n '{title:"OMNI - SOAR auto-block",
      description:"Webhook vers omni-soar (blocage auto IP) - provisionne par 36-soar.sh",
      config:{type:"http-notification-v1", url:"http://127.0.0.1:8088/block",
        api_key_as_header:false, api_key:"", api_secret:null, basic_auth:null,
        skip_tls_verification:true}}' \
    | post_entity "/events/notifications" | jqr '.id')"
  [[ -n "${NID}" && "${NID}" != "null" ]] && ok "notification SOAR creee (${NID})" || die "creation notification SOAR REFUSEE"
else skip "notification SOAR existe (${NID})"; fi
# 24/12/2026 : jeton partage du SOAR (SOAR_TOKEN dans soar.env, voir SOAR_AUTH). Absent : rien ne change. Present : la
# notification envoie l'en-tete X-Soar-Token (meme mecanisme que le tri). La valeur passe par l'environnement de jq,
# jamais par ses arguments (visibles dans la liste des processus).
SOAR_TOK="$(grep -E '^SOAR_TOKEN=' "${OMNI_ROOT}/etc/omni-soar/soar.env" 2>/dev/null | cut -d= -f2- | tr -d "'\"" || true)"
if [[ -n "${SOAR_TOK}" && -n "${NID}" && "${NID}" != "null" ]]; then
  api_get "/events/notifications/${NID}" \
    | SOAR_TOK="${SOAR_TOK}" jq -c 'del(._scope) | .config.api_key_as_header=true | .config.api_key="X-Soar-Token" | .config.api_secret={set_value:$ENV.SOAR_TOK} | .config.basic_auth=null' \
    | api_put "/events/notifications/${NID}" >/dev/null 2>&1 && ok "notification SOAR : en-tete X-Soar-Token pose" || warn "notification SOAR : pose de l'en-tete en echec"
fi
unset SOAR_TOK

echo "==> [3/4] Attachement aux alertes VPN / spraying"
attach() {  # attach <titre_definition>
  local T="$1" DEF ID CUR
  ID="$(event_def_id "$T")" || die_defs
  if [[ -z "${ID}" || "${ID}" == "null" ]]; then warn "definition '$T' introuvable"; return; fi
  DEF="$(api_get "/events/definitions/${ID}")"
  if echo "${DEF}" | jq -e --arg n "${NID}" '.notifications[]? | select(.notification_id==$n)' >/dev/null; then
    skip "'$T' deja relie au SOAR"; return
  fi
  echo "${DEF}" | jq --arg n "${NID}" \
    'del(._scope,.matched_at,.updated_at,.scheduler) | .notifications += [{notification_id:$n, notification_parameters:null}] | .notification_settings.backlog_size = (.notification_settings.backlog_size // 10 | if . < 10 then 10 else . end)' \
    | api_put "/events/definitions/${ID}?schedule=true" >/dev/null \
    && ok "'$T' -> SOAR" || warn "'$T' : echec attachement"
}
attach "OMNI - Force brute portail VPN (>=30 échecs / IP / h)"
attach "OMNI - Password spraying (>=8 comptes / IP / 10 min)"

echo "==> [4/4] Alerte de tracabilite (mail)"
ST_INTERNE="$(get_stream_id 'OMNI - Interne SIEM')"
# s'assurer que le stream interne route siem_soar
SID="${ST_INTERNE}"
if [[ -n "${SID}" ]] && ! api_get "/streams/${SID}" | jq -e '.rules[]? | select(.value=="siem_soar")' >/dev/null; then
  echo '{"field":"event_source","type":1,"value":"siem_soar","inverted":false,"description":"evenements SOAR"}' \
    | api_post "/streams/${SID}/rules" >/dev/null && ok "stream interne route desormais siem_soar"
fi
TITLE="OMNI - SOAR : IP bloquee automatiquement"
# PAS de notification mail : ce blocage AUTOMATIQUE est la CONSEQUENCE d'une
# alerte qui a DEJA notifie (pic WAF, threat-intel, scan...). Un 2e mail "IP
# bloquee" pour la meme IP = doublon sans valeur (constat Julien 2026-06-30).
# On conserve l'evenement (alert:true) pour la TRACABILITE : il reste visible
# dans la console SOC, le dashboard Direction et l'audit, mais ne maile pas.
if event_def_exists "${TITLE}"; then
  skip "alerte SOAR existe"
else
  jq -n --arg t "${TITLE}" --arg st "${SID}" '{
    title:$t, description:"P3 SOAR - une IP a ete bloquee automatiquement sur le FortiGate (feed). Tracabilite uniquement (pas de mail : le declencheur a deja notifie). Provisionne par 36-soar.sh",
    priority:3, alert:true,
    config:{type:"aggregation-v1", query:"event_action:ip_bloquee", query_parameters:[],
      streams:[$st], group_by:[], series:[{id:"count()",type:"count"}],
      conditions:{expression:{expr:">=",left:{expr:"number-ref",ref:"count()"},right:{expr:"number",value:1}}},
      search_within_ms:600000, execute_every_ms:300000, use_cron_scheduling:false, event_limit:50},
    field_spec:{}, key_spec:[],
    notification_settings:{grace_period_ms:1800000, backlog_size:10},
    notifications:[]
  }' | post_entity "/events/definitions?schedule=true" >/dev/null && ok "alerte SOAR creee (sans mail)" || warn "alerte SOAR REFUSEE"
fi
echo "=== 36-soar.sh termine. Cote FortiGate : appliquer fortigate/06-soar-threatfeed.conf ==="
