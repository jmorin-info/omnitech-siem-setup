#!/usr/bin/env bash
# =============================================================================
# 61-supervision-robots.sh - Versionne les robots de supervision (IaC / PRA).
#   omni-self-health    : auto-supervision des robots (le filet "qui surveille
#                         les surveillants") -> GELF event_source=siem_health.
#   omni-collect-health : supervision de la COLLECTE (couverture SLA + go-dark)
#                         -> GELF event_source=collecte_sla.
#   Ces deux binaires etaient deployes a la main et N'ETAIENT versionnes par
#   AUCUN script -> une reconstruction PRA les perdait (39/46 faisaient 'die').
#   Ce script les (re)installe a l'identique. A lancer AVANT 39 et 46.
# Idempotent. Sans prerequis API.
# =============================================================================
set -uo pipefail
# --plan : compare les deux robots embarques plus bas a ceux qui sont installes, sans rien ecrire. Sans argument : inchange.
PLAN=0
case "$#:${1:-}" in
  0:) ;;
  1:--plan) PLAN=1 ;;
  *) echo "usage: $(basename "$0") [--plan]" >&2; exit 2 ;;
esac
if (( PLAN )); then
  SBIN="${OMNI_PLAN_SBIN:-/usr/local/sbin}"   # autre dossier de comparaison : essais seulement
  echo "    [plan] plan mode: nothing is written."
  RC=0
  for ROBOT in omni-self-health omni-collect-health; do
    # Corps du robot = le here-document de ce script, relu tel quel (aucune copie, aucun fichier ecrit).
    BODY="$(awk -v open="cat > /usr/local/sbin/${ROBOT} <<'PYEOF'" '$0 == open { on = 1; next } on && $0 == "PYEOF" { exit } on { print }' "${BASH_SOURCE[0]}")"
    if [[ -z "$BODY" ]]; then echo "    [!] ${ROBOT} : corps introuvable dans ce script"; RC=1; continue; fi
    if ! printf '%s\n' "$BODY" | python3 -c 'import sys; compile(sys.stdin.read(), sys.argv[1], "exec")' "$ROBOT" 2>/dev/null; then
      echo "    [!] ${ROBOT} : le corps embarque ne compile pas"; RC=1
    fi
    if [[ ! -e "${SBIN}/${ROBOT}" ]]; then
      echo "    [plan] would create ${SBIN}/${ROBOT} (755, $(printf '%s\n' "$BODY" | wc -l) lines)"
    elif printf '%s\n' "$BODY" | cmp -s - "${SBIN}/${ROBOT}"; then
      echo "    [plan] would rewrite ${SBIN}/${ROBOT} with the same content (mode set to 755, now $(stat -c '%a' "${SBIN}/${ROBOT}"))"
    else
      echo "    [plan] would replace ${SBIN}/${ROBOT}: $(printf '%s\n' "$BODY" | diff - "${SBIN}/${ROBOT}" | grep -c '^[<>]') line(s) differ ('<' = this installer)"
      printf '%s\n' "$BODY" | diff - "${SBIN}/${ROBOT}" | grep '^[<>]' | head -20 | sed 's/^/        /'
    fi
  done
  echo "    [plan] end of plan: nothing was written."
  exit "$RC"
fi
[[ $EUID -eq 0 ]] || { echo "root requis"; exit 1; }

echo "==> [1/3] omni-self-health"
cat > /usr/local/sbin/omni-self-health <<'PYEOF'
#!/usr/bin/env python3
# =============================================================================
# omni-self-health - Auto-supervision des robots d'analyse du SIEM.
#   Verifie que chaque collecteur (UEBA/NDR/incidents/collecte/vuln/carte) a bien
#   TOURNE et REUSSI recemment (etat systemd). Si un job a echoue ou ne tourne plus
#   (timer mort), la detection s'arrete EN SILENCE -> on emet une alerte. C'est le
#   filet de securite "qui surveille les surveillants".
#   Emet GELF event_source=siem_health : 1 synthese + 1 par job en panne
#   (alert_tag=siem_job_fail).
# Lance par timer (toutes les 30 min). Sans config.
# =============================================================================
import json, os, subprocess, sys, urllib.request
_SITE_LIB = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib", "omni-siem")
sys.path[:0] = [p for p in (os.environ.get("OMNI_MAIL_LIB", "/usr/local/lib/omni-siem"), _SITE_LIB) if p not in sys.path]
import omni_site  # noqa: E402  paramètres du site (00-vars.env, server.conf, fstab)

GELF_URL = "http://127.0.0.1:12201/gelf"
SIEM = omni_site.siem_hostname()  # champ host des GELF : SIEM_HOSTNAME

# unit : age max tolere (s) = ~3x la cadence du timer (rate un cycle = OK, deux = alerte)
JOBS = {
    "omni-collect-health":     7200,
    "omni-vuln-scan":        180000,
    "omni-ueba-volume":        7200,
    "omni-ueba-geo":           4500,
    "omni-ndr-beacon":        43200,
    "omni-ndr-dns":            7200,
    "omni-ueba-score":         4500,
    # omni-incident-correlate RETIRE de la surveillance (02/07/2026) :
    # deprecie volontairement le 28/06 (remplace par oms-xdr, cf 44-incidents.sh).
    # Le garder ici generait un faux [PANNE] permanent dans self-health.
    "omni-ndr-scan":           2400,
    "omni-ndr-exfil":          7200,
    "omni-ueba-geo-newcountry": 14400,
    "omni-ldap-recon":         2400,
    "omni-ndr-lateral":        3600,
    "omni-geo-flux":            300,
    "omni-fortidhcp-fetch":    2700,
    "omni-m365-fetch":         1800,
    "omni-m365-activity":      3600,
    "omni-integrity":        172800,
    # Veille de version (timer quotidien) : 2x la cadence. La veille doit elle-meme
    # etre supervisee, sinon son silence serait pris pour "aucune version en retard"
    # -- exactement le trou qui a laisse Graylog 7.1.4 passer 11 jours inapercu.
    # ORDRE DE DEPLOIEMENT IMPERATIF : DE-COMMENTER cette ligne qu'APRES avoir
    # installe ET lance omni-version-watch.timer. Active avant le timer, elle genere
    # un faux [PANNE] permanent toutes les 30 min (unite absente -> alert_tag=
    # siem_job_fail, qui EST alerte par 13-graylog-alerts.sh) -- meme piege que
    # omni-incident-correlate ci-dessus, donc meme traitement : commentee par defaut.
    "omni-version-watch":    172800,
}

def gelf(fields):
    if os.environ.get("UEBA_DRY"):
        return
    base = {"version": "1.1", "host": SIEM, "short_message": fields.get("short_message", "siem_health")}
    base.update({("_" + k if not k.startswith(("_", "version", "short_message")) else k): v
                 for k, v in fields.items()})
    try:
        urllib.request.urlopen(urllib.request.Request(GELF_URL, data=json.dumps(base).encode(),
            headers={"Content-Type": "application/json"}), timeout=10)
    except Exception as e:
        print("gelf KO:", e, file=sys.stderr)

def uptime():
    return float(open("/proc/uptime").read().split()[0])

def show(unit):
    p = subprocess.run(["systemctl", "show", unit + ".service",
                        "-p", "LoadState", "-p", "Result", "-p", "ExecMainStatus",
                        "-p", "ActiveState",
                        "-p", "ExecMainExitTimestampMonotonic",
                        "-p", "InactiveEnterTimestampMonotonic"],
                       capture_output=True, text=True, timeout=10)
    d = {}
    for line in p.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1); d[k] = v
    return d

def main():
    up = uptime()
    # 24/12/2026 (relecture) : le watchdog de sources sort en code 1 (sans alerte) quand sa recherche est partielle ;
    # sans surveillance, une panne durable d'index laisserait le SIEM sans alerte « source silencieuse ». Surveille
    # seulement s'il est installe (extension 74) : sinon « unite absente » donnerait une fausse panne permanente.
    if show("omni-source-watchdog").get("LoadState") == "loaded":
        JOBS.setdefault("omni-source-watchdog", 2700)   # timer de 15 min : 3 cycles
    ok_n, bad, maint = 0, [], []   # bad = PANNES réelles (robots/infra) ; maint = rappels maintenance (reboot)
    for unit, maxage in JOBS.items():
        d = show(unit)
        load = d.get("LoadState", "")
        result = d.get("Result", "")
        # On prend le PLUS RECENT de 2 horodatages monotones : ExecMainExit (fin du
        # main process) ET InactiveEnter (passage inactif = fin de run). Robuste aux
        # oneshots rapides (geo-flux/30s) captes a chaud et aux daemon-reload qui
        # remettent ExecMainExit a 0 -> evite les FAUX "robot en panne".
        def _us(k):
            try: return int(d.get(k, "0") or 0)
            except ValueError: return 0
        last_us = max(_us("ExecMainExitTimestampMonotonic"), _us("InactiveEnterTimestampMonotonic"))
        active = d.get("ActiveState", "")
        if last_us:
            age = up - last_us / 1e6
        elif active in ("active", "activating", "reloading"):
            age = 0          # en cours d'execution -> sain (pas encore d'horodatage de fin)
        else:
            age = up         # jamais execute depuis le boot -> grace = uptime
        reason = None
        if load != "loaded":
            reason = f"unite absente ({load})"
        elif result not in ("success",):
            reason = f"dernier resultat={result}"
        elif age > maxage:
            reason = f"pas execute depuis {int(age/60)} min (max {int(maxage/60)})"
        if reason:
            bad.append((unit, reason, int(age)))
            gelf({"event_source": "siem_health", "health_type": "job_fail",
                  "alert_tag": "siem_job_fail", "health_job": unit, "health_reason": reason,
                  "health_age_s": int(age),
                  "short_message": f"ROBOT SIEM EN PANNE : {unit} - {reason}"})
            print(f"  [PANNE] {unit}: {reason}")
        else:
            ok_n += 1

    # Infra : volume /data (chiffre LUKS) bien ouvert + monte ? Nouvelle surface
    # depuis le chiffrement au repos -> si le TPM echoue au boot ou si /data est
    # demonte, la collecte s'arrete. Signale via le meme canal que les robots.
    # Volume du site (DATA_MOUNT) : contrôlé seulement s'il est déclaré dans /etc/fstab ;
    # un site sans volume dédié ni chiffrement n'a rien à signaler.
    infra = []
    vol = omni_site.data_volume()
    if vol.expected and vol.state != "mounted":
        infra.append(f"{vol.path} NON monte")
    if vol.mapper and not os.path.exists("/dev/mapper/" + vol.mapper):
        infra.append(f"mapper LUKS '{vol.mapper}' absent (volume non dechiffre)")
    if infra:
        msg = "; ".join(infra)
        bad.append(("stockage-chiffre", msg, 0))
        gelf({"event_source": "siem_health", "health_type": "infra_fail",
              "alert_tag": "siem_job_fail", "health_job": "stockage-chiffre",
              "health_reason": msg,
              "short_message": f"STOCKAGE SIEM DEGRADE : {msg}"})
        print(f"  [INFRA] {msg}")

    # MAJ securite : reboot en attente (noyau/lib patche non encore actif) = vulnerabilite
    # si oublie. Reboot du SIEM = MANUEL en fenetre (/data chiffre LUKS2/TPM2). On signale.
    reboot_req = os.path.exists("/var/run/reboot-required") or os.path.exists("/run/reboot-required")
    if not reboot_req:
        try:
            r = subprocess.run(["needrestart", "-b", "-k"], capture_output=True, text=True, timeout=30)
            for ln in r.stdout.splitlines():
                if ln.startswith("NEEDRESTART-KSTA:") and int(ln.split(":")[1]) >= 3:
                    reboot_req = True
        except Exception:
            pass
    if reboot_req:
        # Reboot = RAPPEL DE MAINTENANCE, PAS une panne de robot (sinon faux "1 en panne").
        maint.append("reboot requis (MAJ securite)")
        gelf({"event_source": "siem_health", "health_type": "reboot_required",
              "alert_tag": "siem_maintenance", "health_job": "maj-securite",
              "health_reason": "reboot requis apres MAJ securite - planifier en fenetre + valider TPM",
              "short_message": "MAJ SECURITE : reboot du SIEM requis (fenetre + valider le TPM)"})
        print("  [PATCH] reboot requis (MAJ securite)")

    # Synthese : on distingue les PANNES (robots/infra = action immediate) des
    # RAPPELS de maintenance (reboot planifie) -> plus de faux "robot en panne".
    note = ""
    if bad:
        note += f", {len(bad)} en panne"
    if maint:
        note += f" · {len(maint)} maintenance (reboot securite)"
    gelf({"event_source": "siem_health", "health_type": "summary",
          "health_ok": ok_n, "health_fail": len(bad), "health_total": len(JOBS),
          "health_maint": len(maint),
          "short_message": f"Auto-supervision SIEM : {ok_n}/{len(JOBS)} robots OK{note}"})
    print(f"[self-health] {ok_n}/{len(JOBS)} robots OK{note}")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("omni-self-health KO:", e, file=sys.stderr); sys.exit(1)
PYEOF
chmod 755 /usr/local/sbin/omni-self-health && echo "    [+] /usr/local/sbin/omni-self-health (755)"

echo "==> [2/3] omni-collect-health"
cat > /usr/local/sbin/omni-collect-health <<'PYEOF'
#!/usr/bin/env python3
# =============================================================================
# omni-collect-health - Supervision de la COLLECTE (couverture SLA + go-dark).
#   Sans CMDB : le parc "gere" est derive du baseline -> tout hote ayant emis
#   recemment (< COLLECT_MANAGED_DAYS) est cense continuer a emettre.
#     - last_seen par hote (max timestamp) sur la fenetre baseline ;
#     - go-dark = hote gere silencieux depuis plus que le seuil de SA CLASSE ;
#     - couverture = hotes actifs 24h / hotes attendus * 100.
#   Resultats en GELF (event_source=collecte_sla) -> page Sante collecte + alerte.
#   Le host cible (reserve GELF) part en champ custom 'dark_host'.
# 23/12/2026 (lot bruit-simulation) :
#   - CLASSES par nom : serveur (-VM/-SV/-AD/-SRV) = seuil historique ; portable (-LT) = 7 jours ;
#     poste fixe (-PC) = 72 h ; nom inconnu = seuil historique (comportement inchange).
#     COLLECT_RE_ALWAYS_ON (vide par defaut) : noms a traiter comme des serveurs (postes allumes en continu).
#     Entre le seuil historique et le seuil de classe, l'hote est "absent" : hors go-dark et hors
#     denominateur de la couverture, compte dans sla_absent (liste dans la synthese).
#   - HOTES RETIRES : liste locale COLLECT_RETIRED_FILE (une ligne par hote, produite depuis l'annuaire en
#     lecture seule) -> ni go-dark ni denominateur ; signales une fois (sla_type=retired, sans alert_tag).
#   - EMISSION AU CHANGEMENT : un go-dark par hote a l'entree dans l'etat, a un changement de palier
#     (72 h, 7 j) et en rappel toutes les COLLECT_REMINDER_HOURS (20 h) ; un evenement go_dark_end a la sortie.
#     COLLECT_EMIT_MODE=hourly rend l'ancien comportement (un go-dark par hote et par heure).
# Lance par omni-collect-health.timer (horaire). Config dans 00-vars.env.
# =============================================================================
import json, os, re, socket, sys, time, urllib.error, urllib.request
from datetime import datetime, timezone
OS_URL   = "http://127.0.0.1:9200"
GELF_URL = "http://127.0.0.1:12201/gelf"
SIEM     = "bx-it-graylog-vm"
# Indices des sources a AGENT (hotes physiques). On EXCLUT M365 (cloud, pas d'hote)
# et l'interne SIEM (auto-genere). FortiGate/vSphere = equipements, mais leur
# "host" = nom d'equipement : legitime a superviser aussi.
IDX = "omni-winsec*,omni-sysmon*,omni-winother*,omni-fortigate*,omni-vsphere*"
# --- BEGIN lecture-site (25/12/2026 : meme bloc dans chaque robot qui lit un fichier CLE=valeur) ---
# La valeur est lue par la bibliotheque commune (omni_site.plain_value) : sans ses guillemets ni le commentaire qui la suit
# (CLE='24'   # heures donnait 24'   # heures). Sans commentaire en fin de ligne, la valeur lue est celle d'avant.
import os, sys
_SITE_LIB = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "lib", "omni-siem")
sys.path[:0] = [p for p in (os.environ.get("OMNI_MAIL_LIB", "/usr/local/lib/omni-siem"), _SITE_LIB) if p not in sys.path]
import omni_site  # noqa: E402
# --- END lecture-site ---
def load_env(path="/opt/omni-siem/repository/00-vars.env"):
    return omni_site.read_plain_env(path)
ENV = load_env()
GO_DARK_HOURS = float(ENV.get("COLLECT_GO_DARK_HOURS", "26"))   # tolere une nuit + marge
MANAGED_DAYS  = int(ENV.get("COLLECT_MANAGED_DAYS", "14"))      # au-dela = decommissionne
BASELINE_DAYS = max(MANAGED_DAYS, 30)
# 23/12/2026 : seuils par classe (heures) ; jamais en dessous du seuil historique.
LAPTOP_HOURS  = float(ENV.get("COLLECT_LAPTOP_HOURS", "168"))
DESKTOP_HOURS = float(ENV.get("COLLECT_DESKTOP_HOURS", "72"))
RE_SERVER  = re.compile(ENV.get("COLLECT_RE_SERVER",  r"(?i)-(VM|SV|AD|SRV)\d*$"))
RE_LAPTOP  = re.compile(ENV.get("COLLECT_RE_LAPTOP",  r"(?i)-LT\d*$"))
RE_DESKTOP = re.compile(ENV.get("COLLECT_RE_DESKTOP", r"(?i)-PC\d*$"))
# 23/12/2026 (demande jmorin) : postes allumes en continu (agents de build, bornes) = seuil serveur, quel que soit leur nom.
# Vide par defaut (aucun nom dans le depot) : expression propre au site dans 00-vars.env.
RE_ALWAYS_ON = re.compile(ENV.get("COLLECT_RE_ALWAYS_ON") or r"(?!)")
RETIRED_FILE = ENV.get("COLLECT_RETIRED_FILE", "/etc/omni-siem/collect-retired.txt")
EMIT_MODE = ENV.get("COLLECT_EMIT_MODE", "change")               # change | hourly
REMINDER_HOURS = float(ENV.get("COLLECT_REMINDER_HOURS", "20"))  # < 24 h : toute fenetre de 24 h contient un go-dark
STATE_FILE = ENV.get("COLLECT_STATE_FILE", "/var/lib/omni-siem/collect-health-state.json")
# 22/12/2026 : la requete sur 30 jours (~3,5 milliards d'evenements) depassait 60 s quand
# OpenSearch faisait une pause memoire ; delai porte a 180 s et une seconde tentative.
ES_TIMEOUT = int(ENV.get("COLLECT_ES_TIMEOUT", "180"))
def es(path, body, attempts=2):
    req = urllib.request.Request(OS_URL + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    for n in range(attempts):
        try:
            with urllib.request.urlopen(req, timeout=ES_TIMEOUT) as r:
                return json.load(r)
        except (socket.timeout, TimeoutError, urllib.error.URLError) as e:
            if n + 1 >= attempts:
                raise
            print("requete OpenSearch lente (%s), nouvelle tentative dans 20 s" % e, file=sys.stderr)
            time.sleep(20)
def window():
    # Borne arrondie au jour : la requete reste identique toute la journee, donc le cache
    # des shards anciens (qui ne changent plus) resert d'un passage horaire a l'autre.
    return {"range": {"timestamp": {"gte": f"now-{BASELINE_DAYS}d/d"}}}
def first_seen(hosts):
    # Premiere apparition, demandee seulement pour les hotes go-dark (peu nombreux).
    if not hosts:
        return {}
    try:
        r = es(f"/{IDX}/_search?request_cache=true", {
            "size": 0, "track_total_hits": False,
            "query": {"bool": {"filter": [window(), {"terms": {"host": list(hosts)}}]}},
            "aggs": {"h": {"terms": {"field": "host", "size": len(hosts)},
                           "aggs": {"first": {"min": {"field": "timestamp"}}}}}})
    except Exception as e:
        print("premiere apparition indisponible:", e, file=sys.stderr)
        return {}
    return {b["key"]: b["first"]["value"] for b in r["aggregations"]["h"]["buckets"]}
def gelf(fields):
    # GELF 'host' reserve = emetteur (-> 'source'). Les champs custom sont prefixes '_'.
    # Renvoie True si le SIEM a accepte l'evenement (l'etat n'avance qu'apres un envoi reussi).
    base = {"version": "1.1", "host": SIEM, "short_message": fields.get("short_message", "collecte_sla")}
    base.update({("_" + k if not k.startswith(("_", "version", "short_message")) else k): v
                 for k, v in fields.items()})
    try:
        urllib.request.urlopen(urllib.request.Request(GELF_URL, data=json.dumps(base).encode(),
            headers={"Content-Type": "application/json"}), timeout=10)
        return True
    except Exception as e:
        print("gelf KO:", e, file=sys.stderr)
        return False
# --- classes, retires, etat (23/12/2026) --------------------------------------------------------------------------
def short_name(host):
    host = str(host)
    return host if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else host.split(".")[0]
def host_class(host):
    n = short_name(host)
    if RE_SERVER.search(n) or RE_ALWAYS_ON.search(n): return "serveur"
    if RE_LAPTOP.search(n): return "portable"
    if RE_DESKTOP.search(n): return "poste"
    return "autre"
def threshold_hours(cls):
    return max(GO_DARK_HOURS, {"portable": LAPTOP_HOURS, "poste": DESKTOP_HOURS}.get(cls, GO_DARK_HOURS))
def tier(hours):
    return 0 if hours < 72 else (1 if hours < 168 else 2)
def load_retired(path=None):
    out = set()
    try:
        for line in open(path or RETIRED_FILE, encoding="utf-8"):
            line = line.split("#", 1)[0].strip()
            if line: out.add(short_name(line).lower())
    except OSError:
        pass
    return out
def load_state(path=None):
    try:
        with open(path or STATE_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        print("etat illisible (%s) : on repart de zero" % e, file=sys.stderr)
        return {}
def save_state(state, path=None):
    path = path or STATE_FILE
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, path)
    except OSError as e:
        print("etat non enregistre (%s) : tout sera re-emis au prochain passage" % e, file=sys.stderr)
def must_emit(state, key, sig, now_s, reminder_s):
    """Vrai si (cle, signature) est nouvelle, a change, ou si le rappel est echu."""
    old = state.get(key)
    return not isinstance(old, dict) or old.get("sig") != sig or now_s - float(old.get("at", 0)) >= reminder_s
def main():
    now = datetime.now(timezone.utc)
    now_s = now.timestamp()
    retired_names = load_retired()
    # last_seen + volume par hote sur la fenetre baseline
    # 22/12/2026 : derniere date seule (la premiere n'est utile qu'aux hotes go-dark)
    agg = es(f"/{IDX}/_search?request_cache=true", {
        "size": 0, "track_total_hits": False,
        "query": window(),
        "aggs": {"h": {"terms": {"field": "host", "size": 5000},
                       "aggs": {"last": {"max": {"field": "timestamp"}}}}}})
    buckets = agg["aggregations"]["h"]["buckets"]
    managed = active24 = active24_all = go_dark = decommissioned = absent = retired = 0
    dark_hosts, absent_hosts, retired_hosts = [], [], []
    for b in buckets:
        host = b["key"]
        last_ms = b["last"]["value"]
        if last_ms is None:
            continue
        last = datetime.fromtimestamp(last_ms / 1000.0, tz=timezone.utc)
        hours_silent = (now - last).total_seconds() / 3600.0
        days_silent = hours_silent / 24.0
        if days_silent > MANAGED_DAYS:
            decommissioned += 1
            continue                          # hors SLA (probablement retire)
        managed += 1
        if hours_silent <= 24:
            active24_all += 1
        if short_name(host).lower() in retired_names:
            retired += 1
            retired_hosts.append(host)
            continue                          # retire de l'annuaire : ni go-dark ni denominateur
        if hours_silent <= 24:
            active24 += 1
        if hours_silent > GO_DARK_HOURS:
            cls = host_class(host)
            if hours_silent > threshold_hours(cls):
                go_dark += 1
                dark_hosts.append((host, last, round(hours_silent, 1), b["doc_count"], None, cls))
            else:
                absent += 1
                absent_hosts.append((host, round(hours_silent, 1)))
    expected = managed - retired - absent      # denominateur : ni retires ni absents attendus
    firsts = first_seen([h for h, _, _, _, _, _ in dark_hosts])
    dark_hosts = [(h, l, hrs, vol, (datetime.fromtimestamp(firsts[h] / 1000.0, tz=timezone.utc)
                                    if firsts.get(h) is not None else None), cls)
                  for h, l, hrs, vol, _, cls in dark_hosts]
    coverage = round(active24 / expected * 100.0, 1) if expected else 0.0
    legacy_coverage = round(active24_all / managed * 100.0, 1) if managed else 0.0   # ancienne definition
    # 1) evenement de synthese (le KPI couverture lit sla_coverage_pct)
    gelf({"event_source": "collecte_sla", "sla_type": "summary",
          "sla_expected": expected, "sla_active_24h": active24,
          "sla_go_dark": go_dark, "sla_decommissioned": decommissioned,
          "sla_absent": absent, "sla_retired": retired,
          "sla_absent_hosts": ", ".join(f"{short_name(h)}({hrs}h)" for h, hrs in sorted(absent_hosts, key=lambda x: -x[1]))[:900],
          "sla_expected_legacy": managed, "sla_coverage_legacy_pct": legacy_coverage,
          "sla_coverage_pct": coverage,
          "short_message": f"Couverture collecte {coverage}% - {active24}/{expected} actifs, {go_dark} go-dark, {absent} absents"})
    # 2) un evenement par hote go-dark (alert_tag pour coloration + alerte)
    hourly = EMIT_MODE == "hourly"
    state = {} if hourly else load_state()
    reminder_s = REMINDER_HOURS * 3600.0
    seen_dark, emitted = set(), 0
    for host, last, hrs, vol, first, cls in sorted(dark_hosts, key=lambda x: -x[2]):
        key = "dark|" + str(host)
        sig = f"{cls}|{tier(hrs)}"
        seen_dark.add(key)
        if not hourly and not must_emit(state, key, sig, now_s, reminder_s):
            continue
        old = state.get(key)
        kind = "new" if not isinstance(old, dict) else ("escalated" if old.get("sig") != sig else "reminder")
        ok = gelf({"event_source": "collecte_sla", "sla_type": "go_dark",
                   "alert_tag": "host_go_dark", "dark_host": host, "dark_class": cls, "dark_event": kind,
                   "last_seen": last.strftime("%Y-%m-%d %H:%M:%S UTC"),
                   "hours_silent": hrs, "host_volume_30d": vol,
                   "first_seen": first.strftime("%Y-%m-%d %H:%M:%S UTC") if first else "",
                   "short_message": f"GO-DARK {host} - muet depuis {hrs}h (dernier log {last.strftime('%d/%m %H:%M')})"})
        if ok:
            emitted += 1
            state[key] = {"sig": sig, "at": now_s}
    # 3) sortie d'etat : un evenement sans alert_tag quand un hote go-dark ne l'est plus
    if not hourly:
        for key in [k for k in state if k.startswith("dark|") and k not in seen_dark]:
            host = key[5:]
            if gelf({"event_source": "collecte_sla", "sla_type": "go_dark_end", "dark_host": host,
                     "short_message": f"FIN GO-DARK {host} - de nouveau actif, absent, retire ou hors parc"}):
                del state[key]
        # 4) hotes retires de l'annuaire : signales une fois
        for host in retired_hosts:
            key = "retired|" + str(host)
            if key not in state and gelf({"event_source": "collecte_sla", "sla_type": "retired", "dark_host": host,
                                          "short_message": f"RETIRE {host} - absent de l'annuaire, a purger du SIEM"}):
                state[key] = {"sig": "retired", "at": now_s}
        for key in [k for k in state if k.startswith("retired|") and k[8:] not in retired_hosts]:
            del state[key]
        save_state(state)
    print(f"[collecte] geres={managed} attendus={expected} actifs24h={active24} go-dark={go_dark} absents={absent} "
          f"retires={retired} decommissionnes={decommissioned} couverture={coverage}% "
          f"(ancienne definition {legacy_coverage}%) go-dark emis={emitted}")
    if dark_hosts:
        print("  go-dark:", ", ".join(f"{h}({hrs}h,{c})" for h, _, hrs, _, _, c in dark_hosts))
if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("omni-collect-health KO:", e, file=sys.stderr)
        sys.exit(1)
PYEOF
chmod 755 /usr/local/sbin/omni-collect-health && echo "    [+] /usr/local/sbin/omni-collect-health (755)"

echo "==> [3/3] Verification syntaxe Python"
python3 -m py_compile /usr/local/sbin/omni-self-health /usr/local/sbin/omni-collect-health \
  && echo "    [+] les 2 robots compilent" || echo "    [!] erreur de compilation"

echo
echo "=== 61 termine. Robots de supervision versionnes (reconstructibles par le PRA)."
echo "    Lancer ensuite 39-collect-health.sh et 46-self-health.sh (timers)."
