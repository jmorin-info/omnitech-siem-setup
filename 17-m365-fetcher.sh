#!/usr/bin/env bash
# ==============================================================================
# 17-m365-fetcher.sh - Collecteur Microsoft Graph -> GELF (input du script 16)
#   Installe :
#     /etc/default/omni-m365            credentials (600, root)
#     /usr/local/sbin/omni-m365-fetch   collecteur Python (stdlib uniquement)
#     timer systemd omni-m365-fetch     toutes les 5 min
#   Collecte (curseurs persistants /var/lib/omni-m365/state.json) :
#     - auditLogs/signIns          -> m365_type=signin (user, src_ip, pays, app,
#                                     MFA, echec/succes, risk_state)
#     - auditLogs/directoryAudits  -> m365_type=audit  (event_action, cible)
#     - identityProtection/riskDetections -> m365_type=risk (403 tolere tant que
#       IdentityRiskEvent.Read.All n'est pas consenti / licence P2)
# Idempotent. Prerequis : 16 (input GELF 12201) + M365_* dans 00-vars.env.
# ==============================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
[[ $EUID -eq 0 ]] || { echo "ERREUR: a lancer en root."; exit 1; }
[[ -n "${M365_TENANT_ID:-}" && -n "${M365_CLIENT_ID:-}" && -n "${M365_CLIENT_SECRET:-}" ]] \
  || { echo "ERREUR: variables M365_* absentes de 00-vars.env (cf. docs/modules.md)"; exit 1; }

echo "==> [1/3] /etc/default/omni-m365"
cat > /etc/default/omni-m365 <<EOF
M365_TENANT_ID=${M365_TENANT_ID}
M365_CLIENT_ID=${M365_CLIENT_ID}
M365_CLIENT_SECRET=${M365_CLIENT_SECRET}
GELF_URL=http://127.0.0.1:12201/gelf
BACKFILL_HOURS=24
EOF
chmod 600 /etc/default/omni-m365

echo "==> [2/3] /usr/local/sbin/omni-m365-fetch"
cat > /usr/local/sbin/omni-m365-fetch <<'PYEOF'
#!/usr/bin/env python3
"""Collecteur M365 -> GELF (installe par 17-m365-fetcher.sh). Stdlib only."""
import json, os, sys, time, urllib.request, urllib.parse, urllib.error
from datetime import datetime, timedelta, timezone

ENV = {}
with open("/etc/default/omni-m365") as f:
    for line in f:
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1); ENV[k] = v

STATE_DIR = "/var/lib/omni-m365"
STATE_FILE = os.path.join(STATE_DIR, "state.json")
os.makedirs(STATE_DIR, exist_ok=True)
GRAPH = "https://graph.microsoft.com/v1.0"
PHASES = ("signins", "audits", "risks")

import ipaddress
def clean_ip(raw):
    if not raw: return None
    s = str(raw).strip()
    if s.startswith("["):            # [ipv6]:port
        s = s[1:].split("]")[0]
    elif s.count(":") == 1:          # ipv4:port
        s = s.split(":")[0]
    try:
        ipaddress.ip_address(s); return s
    except ValueError:
        return None


def log(msg): print(f"{datetime.now(timezone.utc).isoformat()} {msg}", flush=True)

def load_state():
    # 24/12/2026 : un curseur absent ou illisible ne remet que CE curseur a "il y a BACKFILL_HOURS heures"
    # (avant : tout le fichier, ou une erreur a chaque passage si le contenu n'etait pas un objet).
    start = (datetime.now(timezone.utc) - timedelta(hours=int(ENV.get("BACKFILL_HOURS", "24")))).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        with open(STATE_FILE) as f: saved = json.load(f)
    except FileNotFoundError:
        saved = {}
    except Exception as e:
        log(f"AVERTISSEMENT: etat illisible ({e}), reprise des {ENV.get('BACKFILL_HOURS', '24')} dernieres heures")
        saved = {}
    if not isinstance(saved, dict):
        log("AVERTISSEMENT: etat de forme inattendue, reprise des dernieres heures")
        saved = {}
    st = dict(saved)
    for key in PHASES:
        if not isinstance(st.get(key), str) or not st[key]:
            st[key] = start
    return st

def save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f: json.dump(st, f)
    os.replace(tmp, STATE_FILE)

def token():
    data = urllib.parse.urlencode({
        "client_id": ENV["M365_CLIENT_ID"], "client_secret": ENV["M365_CLIENT_SECRET"],
        "scope": "https://graph.microsoft.com/.default", "grant_type": "client_credentials"}).encode()
    req = urllib.request.Request(f"https://login.microsoftonline.com/{ENV['M365_TENANT_ID']}/oauth2/v2.0/token", data=data)
    return json.load(urllib.request.urlopen(req, timeout=30))["access_token"]

def transitoire(e):
    # Expiration de delai ou coupure reseau : on retente plutot que d'echouer tout le cycle.
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (500, 502, 503, 504)
    return isinstance(e, (TimeoutError, ConnectionError, urllib.error.URLError, OSError))

def attente_429(e):
    # En-tete Retry-After en secondes (une date HTTP est possible : on prend alors 10 s), plafonne a 2 minutes.
    try:
        return max(1, min(int(e.headers.get("Retry-After", "10")), 120))
    except (TypeError, ValueError):
        return 10

def graph_pages(tok, url, max_pages=10, max_429=5):
    pages = 0; essais = 0; limites = 0
    while url and pages < max_pages:
        req = urllib.request.Request(url.replace(" ", "%20"), headers={"Authorization": f"Bearer {tok}"})
        try:
            doc = json.load(urllib.request.urlopen(req, timeout=60))
        except urllib.error.HTTPError as e:
            if e.code == 403: log(f"403 (permission manquante) sur {url.split('?')[0]}"); return
            if e.code == 429:
                # 24/12/2026 : borne (avant : boucle sans fin si Graph repond 429 sans arret).
                limites += 1
                if limites > max_429: raise
                time.sleep(attente_429(e)); continue
            if transitoire(e) and essais < 2: essais += 1; time.sleep(5 * essais); continue
            raise
        except Exception as e:
            if transitoire(e) and essais < 2: essais += 1; time.sleep(5 * essais); continue
            raise
        essais = 0
        yield from doc.get("value", [])
        url = doc.get("@odata.nextLink"); pages += 1

def gelf_send(fields):
    data = json.dumps(fields).encode()
    for essai in range(3):
        req = urllib.request.Request(ENV["GELF_URL"], data=data, headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=30).read(); return
        except Exception as e:
            if essai == 2 or not transitoire(e): raise
            time.sleep(3 * (essai + 1))

def epoch(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def local(u):
    return u.split("@")[0].lower() if u else None

def collecter(tok, st, cle, url, champ_date, construire):
    """Envoie une famille d'evenements, puis garde son curseur.
    24/12/2026 : le curseur est enregistre apres CHAQUE famille, et aussi quand une famille s'interrompt, jusqu'au
    dernier message reellement envoye (avant : ecrit une seule fois a la fin, donc une erreur dans la deuxieme
    famille faisait renvoyer la premiere au passage suivant, et gonflait les compteurs de force brute).
    24/12/2026 (relecture) : le filtre est `ge` et non `gt`, et l'etat garde les identifiants deja envoyes AU
    curseur (cle + "_ids") : une rafale d'evenements de la meme seconde, coupee par une erreur, n'est ni perdue
    (avec `gt`, les suivants de la seconde ne revenaient jamais) ni envoyee deux fois."""
    cle_ids = cle + "_ids"
    cur = st[cle]
    deja = st.get(cle_ids)
    # 24/12/2026 (relecture) : un etat ecrit par l'ancienne version n'a pas cle + "_ids" : pour ce passage, les evenements
    # AU curseur ont deja ete envoyes (ancien filtre `gt`), on les saute au lieu de les renvoyer.
    deja = {i for i in deja if isinstance(i, str)} if isinstance(deja, list) else None
    newest = cur; ids_newest = set(deja or ()); sent = 0
    try:
        for item in graph_pages(tok, url.replace("{cur}", cur)):
            ts = item.get(champ_date, cur)
            ident = item.get("id")
            if ts == cur and (deja is None or (isinstance(ident, str) and ident in deja)):
                continue
            msg = construire(item, ts)
            gelf_send({k: v for k, v in msg.items() if v is not None}); sent += 1
            if ts > newest:
                newest = ts; ids_newest = set()
            if ts == newest and isinstance(ident, str):
                ids_newest.add(ident)
    except Exception as e:
        log(f"INTERROMPU: {cle} apres {sent} message(s) envoye(s), curseur conserve a {newest} ({type(e).__name__}: {e})")
        raise
    finally:
        if newest != st[cle] or sorted(ids_newest) != st.get(cle_ids, []):
            st[cle] = newest; st[cle_ids] = sorted(ids_newest); save_state(st)
    return sent

def signin(s, ts):
    err = (s.get("status") or {}).get("errorCode", 0)
    loc = s.get("location") or {}
    return {
        "version": "1.1", "host": "graph.microsoft.com",
        "short_message": f"M365 signin {s.get('userPrincipalName','?')} {'OK' if err == 0 else 'ECHEC ' + str(err)}",
        "timestamp": epoch(ts),
        "_event_source": "m365", "_m365_type": "signin",
        "_user": local(s.get("userPrincipalName")), "_upn": s.get("userPrincipalName"), "_src_ip": clean_ip(s.get("ipAddress")),
        "_src_country": loc.get("countryOrRegion"), "_src_city": loc.get("city"),
        "_app": s.get("appDisplayName"), "_client_app": s.get("clientAppUsed"),
        "_device_os": (s.get("deviceDetail") or {}).get("operatingSystem"),
        "_mfa": s.get("authenticationRequirement"),
        "_event_action": "connexion_reussie" if err == 0 else "echec_connexion",
        "_status_code": str(err),
        "_failure_reason": (s.get("status") or {}).get("failureReason") if err != 0 else None,
        "_risk_state": s.get("riskState"), "_risk_level": s.get("riskLevelAggregated"),
        "_m365_id": s.get("id"),
    }

def audit(a, ts):
    ini = (a.get("initiatedBy") or {})
    who = (ini.get("user") or {}).get("userPrincipalName") or (ini.get("app") or {}).get("displayName")
    targets = a.get("targetResources") or [{}]
    target = targets[0].get("userPrincipalName") or targets[0].get("displayName")
    return {
        "version": "1.1", "host": "graph.microsoft.com",
        "short_message": f"M365 audit {a.get('activityDisplayName','?')} par {who or '?'}",
        "timestamp": epoch(ts),
        "_event_source": "m365", "_m365_type": "audit",
        "_user": local(who), "_upn": who, "_target": target,
        "_event_action": a.get("activityDisplayName"),
        "_event_category": a.get("category"), "_result": a.get("result"),
        "_m365_id": a.get("id"),
    }

def risk(r, ts):
    return {
        "version": "1.1", "host": "graph.microsoft.com",
        "short_message": f"M365 risque {r.get('riskEventType','?')} {r.get('userPrincipalName','?')}",
        "timestamp": epoch(ts),
        "_event_source": "m365", "_m365_type": "risk",
        "_user": local(r.get("userPrincipalName")), "_upn": r.get("userPrincipalName"), "_src_ip": clean_ip(r.get("ipAddress")),
        "_event_action": r.get("riskEventType"),
        "_risk_state": r.get("riskState"), "_risk_level": r.get("riskLevel"),
        "_m365_id": r.get("id"),
    }

# 1. signIns ; 2. directoryAudits ; 3. riskDetections (403 toleree : licence absente)
FAMILLES = (
    ("signins", f"{GRAPH}/auditLogs/signIns?$filter=createdDateTime ge {{cur}}&$orderby=createdDateTime asc&$top=200",
     "createdDateTime", signin),
    ("audits", f"{GRAPH}/auditLogs/directoryAudits?$filter=activityDateTime ge {{cur}}&$orderby=activityDateTime asc&$top=200",
     "activityDateTime", audit),
    ("risks", f"{GRAPH}/identityProtection/riskDetections?$filter=detectedDateTime ge {{cur}}&$orderby=detectedDateTime asc&$top=200",
     "detectedDateTime", risk),
)

def main():
    """24/12/2026 (deuxieme passe) : une famille que Graph refuse (reponse HTTP d'erreur, par exemple 504 sur les
    connexions pendant 3 h le 17/12) n'empeche plus de collecter les suivantes ; le passage se termine quand meme
    en erreur (code 1), avec la premiere erreur rencontree. Une panne de transport (DNS, reseau, entree GELF
    fermee) touche toutes les familles : on s'arrete tout de suite, comme avant, sans tripler les attentes."""
    st = load_state(); tok = token(); sent = 0; echecs = []
    for cle, url, champ_date, construire in FAMILLES:
        try:
            sent += collecter(tok, st, cle, url, champ_date, construire)
        except urllib.error.HTTPError as e:
            if e.code == 429 or (e.url and e.url.startswith(ENV["GELF_URL"])):
                raise      # limitation de debit (commune a tout le locataire) ou entree GELF qui refuse : inutile d'insister
            echecs.append((cle, e))
    save_state(st)
    curseurs = {cle: st[cle] for cle in PHASES}                        # sans les listes d'identifiants deja envoyes
    if echecs:
        log(f"PARTIEL - {sent} message(s) envoye(s), famille(s) en erreur : {', '.join(cle for cle, _ in echecs)} (curseurs: {curseurs})")
        raise echecs[0][1]
    log(f"OK - {sent} message(s) envoye(s) (curseurs: {curseurs})")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERREUR: {e}"); sys.exit(1)
PYEOF
chmod 700 /usr/local/sbin/omni-m365-fetch

echo "==> [3/3] Timer systemd (5 min)"
cat > /etc/systemd/system/omni-m365-fetch.service <<'EOF'
[Unit]
Description=Collecte Microsoft 365 -> Graylog (GELF)
After=graylog-server.service
[Service]
Type=oneshot
TimeoutStartSec=30min
ExecStart=/usr/local/sbin/omni-m365-fetch
EOF
cat > /etc/systemd/system/omni-m365-fetch.timer <<'EOF'
[Unit]
Description=Declencheur collecte M365 (5 min)
[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
RandomizedDelaySec=30
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now omni-m365-fetch.timer
echo
echo "Premiere collecte : systemctl start omni-m365-fetch.service ; journalctl -u omni-m365-fetch -n 5"
echo "=== 17-m365-fetcher.sh termine. Relancer 14 pour le dashboard M365 ==="
