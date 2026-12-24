#!/usr/bin/env bash
# =============================================================================
# 66-threatintel.sh - Renseignement sur les menaces (IOC abuse.ch)
#   Complete le Threat Intel natif (Tor/Spamhaus) par des feeds IOC a jour :
#     - Feodo Tracker  : IP de C2 (botnets) -> lookup ti-c2-ip
#     - URLhaus        : domaines de distribution malware -> lookup ti-mal-domain
#                        (API authentifiee, cle abuse.ch ABUSECH_AUTH_KEY)
#   Collecteur /usr/local/sbin/omni-ti-feeds (stdlib) -> CSV /etc/graylog/lookup,
#   timer quotidien. Pipeline "OMNI - Threat Intel IOC" (FortiGate IP + DNS) ->
#   tags c2_ioc / malware_domain + alertes. MITRE T1071 / T1071.004.
#   Idempotent. Prerequis : 11/12 (pipelines) + 37 (MITRE). Egress SIEM -> abuse.ch.
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
[[ $EUID -eq 0 ]] || die "root requis"
require_api
LOOKUP_DIR=/etc/graylog/lookup

echo "==> [1/5] Collecteur de feeds /usr/local/sbin/omni-ti-feeds"
cat > /usr/local/sbin/omni-ti-feeds <<'PYEOF'
#!/usr/bin/env python3
"""Telecharge les feeds IOC abuse.ch -> CSV lookups Graylog. Stdlib only.

Cle abuse.ch (gratuite, compte https://auth.abuse.ch) : ABUSECH_AUTH_KEY, ou a defaut
THREATFOX_AUTH_KEY (meme cle pour ThreatFox et URLhaus). Sans cle : Feodo seul.
Une source en erreur ne remplace jamais le CSV existant (contenu precedent conserve)."""
import csv, io, json, os, sys, urllib.request
from urllib.parse import urlparse
LOOKUP = os.environ.get("OMNI_TI_LOOKUP_DIR", "/etc/graylog/lookup")   # surcharge : tests hors ligne
URLHAUS_RECENT = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"

def abusech_key():
    return (os.environ.get("ABUSECH_AUTH_KEY", "") or os.environ.get("THREATFOX_AUTH_KEY", "")).strip()

def fetch(url, timeout=60, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "omni-siem-ti/1.0", **(headers or {})})
    return urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")

def write_csv(path, header, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="") as f:
        w = csv.writer(f); w.writerow(header)
        for r in rows: w.writerow(r)
    os.replace(tmp, path)
    try: os.chmod(path, 0o644)
    except OSError: pass

def feodo():
    out = {}
    try:
        txt = fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.csv")
    except Exception as e:
        print("feodo KO:", e); return None
    for row in csv.reader(io.StringIO(txt)):
        if not row or row[0].startswith("#") or row[0] == "first_seen_utc":
            continue
        # first_seen,dst_ip,dst_port,c2_status,last_online,malware
        if len(row) >= 6 and row[1]:
            out[row[1].strip()] = row[5].strip() or "C2"
    return out

def threatfox():
    """ThreatFox (abuse.ch) -> IP C2. Bien plus riche que Feodo (reduit). Cle GRATUITE
    requise (compte auth.abuse.ch) dans THREATFOX_AUTH_KEY ; sans cle = ignore proprement."""
    out = {}
    key = abusech_key()
    if not key:
        print("threatfox: pas de cle abuse.ch (ABUSECH_AUTH_KEY) -> ignore (cle gratuite sur auth.abuse.ch)")
        return out
    try:
        req = urllib.request.Request("https://threatfox-api.abuse.ch/api/v1/",
            data=json.dumps({"query": "get_iocs", "days": 1}).encode(),
            headers={"User-Agent": "omni-siem-ti/1.0", "Auth-Key": key,
                     "Content-Type": "application/json"})
        data = json.load(urllib.request.urlopen(req, timeout=60))
    except Exception as e:
        print("threatfox KO:", e); return None
    if data.get("query_status") != "ok":
        print("threatfox:", data.get("query_status"))
        return out if data.get("query_status") == "no_result" else None    # « aucun resultat » n'est pas une panne
    for ioc in (data.get("data") or []):
        if ioc.get("ioc_type") == "ip:port":
            ip = str(ioc.get("ioc", "")).split(":")[0].strip()
            if ip:
                out[ip] = (ioc.get("malware_printable") or ioc.get("malware") or "ThreatFox")
    return out

# Domaines d'INFRA PARTAGEE : le malware y vit a une URL/chemin precis, jamais "tout le
# domaine". Un match DNS sur le domaine NU = 100% FP inexploitable (tout le monde interroge
# github/drive.google/discord...). La detection de ces plateformes appartient a la couche
# URL/proxy (FortiGate web filter / qhash), pas au DNS -> on les EXCLUT du lookup qname.
# (Audit FP : 3460 events/7j = 9 domaines, tous d'infra partagee.)
TI_SHARED_INFRA = {
    "github.com", "raw.githubusercontent.com", "githubusercontent.com", "gist.github.com",
    "objects.githubusercontent.com", "codeload.github.com", "gitlab.com", "bitbucket.org",
    "drive.google.com", "drive.usercontent.google.com", "docs.google.com",
    "storage.googleapis.com", "firebasestorage.googleapis.com",
    # Grands fournisseurs a tres haute reputation : URLhaus les liste pour un ABUS
    # ponctuel (redirection open-redirect google.com/url, page Sites/Firebase piegee).
    # Le domaine NU (www.google.com, login.microsoftonline.com...) = 100% FP DNS. La
    # detection de l'abus appartient a la couche URL/proxy. (FP www.google.com 8108
    # events, constat Julien 06/07/2026.) endswith(".<d>") couvre tous les sous-domaines.
    "google.com", "gstatic.com", "googleusercontent.com", "googleapis.com",
    "youtube.com", "ytimg.com", "googlevideo.com", "google-analytics.com",
    "microsoft.com", "microsoftonline.com", "office.com", "office365.com",
    "live.com", "outlook.com", "windows.net", "windowsupdate.com", "azureedge.net",
    "apple.com", "icloud.com", "cloudflare.com", "cloudflare.net", "cloudflareinsights.com",
    "akamai.net", "akamaized.net", "fastly.net", "fbcdn.net", "facebook.com",
    "cloudfront.net", "gvt1.com", "gvt2.com", "wikipedia.org", "mozilla.org", "mozilla.net",
    "share.google", "g.co", "goo.gl", "google.fr", "bing.com", "linkedin.com", "licdn.com",
    "cdn.discordapp.com", "media.discordapp.net", "discord.com",
    "cdn.jsdelivr.net", "jsdelivr.net", "res.cloudinary.com",
    "dropbox.com", "dl.dropboxusercontent.com", "dropboxusercontent.com",
    "1drv.ms", "onedrive.live.com", "sharepoint.com",
    "amazonaws.com", "blob.core.windows.net",
    "pastebin.com", "paste.ee", "mega.nz", "mediafire.com", "anonfiles.com",
    "t.me", "telegram.org", "bit.ly", "tinyurl.com",
    # hebergeurs d'images / paste (malware a une URL precise -> match domaine = FP)
    "postimg.cc", "i.postimg.cc", "imgur.com", "i.imgur.com", "ibb.co", "imgbb.com",
    "catbox.moe", "files.catbox.moe", "transfer.sh", "filebin.net", "gofile.io",
}

def _shared_infra(h):
    return any(h == d or h.endswith("." + d) for d in TI_SHARED_INFRA)

def urlhaus():
    """URLhaus : les exports publics (downloads/text_recent) repondent HTTP 410 depuis le
    21/10/2026 ; l'API authentifiee (meme cle abuse.ch que ThreatFox) les remplace.
    Sans cle : source ignoree, le CSV existant est conserve (et vieillit, ce que
    omni-update-status.py signale au-dela de 3 jours)."""
    out = {}
    key = abusech_key()
    if not key:
        print("urlhaus: pas de cle abuse.ch (ABUSECH_AUTH_KEY) -> ignore, CSV precedent conserve (cle gratuite sur auth.abuse.ch)")
        return out
    try:
        data = json.loads(fetch(URLHAUS_RECENT, headers={"Auth-Key": key}))
    except Exception as e:
        print("urlhaus KO:", e); return None
    if data.get("query_status") != "ok":
        print("urlhaus:", data.get("query_status"))
        return out if data.get("query_status") in ("no_results", "no_result") else None    # « aucun resultat » n'est pas une panne
    skipped = 0
    for entry in (data.get("urls") or []):
        line = str(entry.get("url") or "").strip()
        if not line:
            continue
        host = urlparse(line).hostname
        if not (host and "." in host and not host.replace(".", "").isdigit()):
            continue
        h = host.lower()
        if _shared_infra(h):       # infra partagee : match DNS inexploitable -> on saute
            skipped += 1
            continue
        out[h] = "urlhaus"
    if skipped:
        print(f"urlhaus: {skipped} domaine(s) d'infra partagee exclus (detection -> couche URL, pas DNS)")
    return out

def read_csv(path):
    """Contenu actuel d'un lookup {cle: valeur} (sans l'en-tete) ; vide s'il n'existe pas encore."""
    try:
        with open(path, newline="") as f:
            return {r[0]: r[1] for r in list(csv.reader(f))[1:] if len(r) >= 2 and r[0]}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, csv.Error) as e:      # illisible, mal encode (UnicodeDecodeError) ou malforme
        print(f"IOC: lookup precedent illisible ({os.path.basename(path)}: {type(e).__name__}) -> aucune entree precedente reprise")
        return {}

def main():
    # 23/12/2026 (audit de code) : le CSV des IP C2 reunit deux sources. Si l'une est en panne (None) et que
    # l'autre repond, il etait reecrit avec la seule source restante : les IOC de l'autre disparaissaient sans
    # trace. Les entrees precedentes sont maintenant gardees tant qu'une source est en panne.
    feo = feodo(); tfox = threatfox()
    c2 = {}
    if feo is None or tfox is None:
        prev = read_csv(f"{LOOKUP}/ti-c2-ip.csv"); c2.update(prev)
        print(f"IOC: source en panne ({'feodo' if feo is None else ''}{' ' if feo is None and tfox is None else ''}"
              f"{'threatfox' if tfox is None else ''}) -> {len(prev)} entree(s) precedente(s) conservee(s)")
    feodo_n = len(feo or {})
    c2.update(feo or {}); c2.update(tfox or {})       # ThreatFox augmente/complete Feodo
    dom = urlhaus()
    pannes = [nom for nom, res in (("feodo", feo), ("threatfox", tfox), ("urlhaus", dom)) if res is None]
    feo = feo or {}; tfox = tfox or {}; dom = dom or {}
    if c2:  write_csv(f"{LOOKUP}/ti-c2-ip.csv", ["ip", "malware"], sorted(c2.items()))
    if dom: write_csv(f"{LOOKUP}/ti-mal-domain.csv", ["domain", "source"], sorted(dom.items()))
    print(f"IOC: {len(c2)} IP C2 (Feodo {feodo_n} + ThreatFox {len(tfox)}), {len(dom)} domaines (URLhaus)")
    return pannes

def echec_si_panne():
    """Reglage OMNI_TI_FAIL_ON_ERROR (inactif par defaut), a poser dans /etc/default/omni-ti-feeds."""
    return os.environ.get("OMNI_TI_FAIL_ON_ERROR", "").strip().lower() in ("1", "oui", "yes", "true")

if __name__ == "__main__":
    # 24/12/2026 (deuxieme passe) : une source en panne laissait le passage « reussi » (code 0) : rien ne le signalait
    # en dehors du journal. Le resume nomme maintenant les sources en panne ; avec OMNI_TI_FAIL_ON_ERROR=1 le passage
    # sort en code 1 (l'unite passe « failed », visible par la supervision). Sans ce reglage : code 0, comme avant.
    en_panne = main()
    if en_panne:
        strict = echec_si_panne()
        print(f"IOC: {len(en_panne)} source(s) en panne ({', '.join(en_panne)}) : lookups precedents conserves -> "
              + ("code de sortie 1 (OMNI_TI_FAIL_ON_ERROR)" if strict else "code de sortie 0 (OMNI_TI_FAIL_ON_ERROR=1 pour sortir en erreur)"))
        if strict:
            sys.exit(1)
PYEOF
chmod 755 /usr/local/sbin/omni-ti-feeds
# seed initial (sinon les lookups pointent vers des CSV absents)
[[ -f ${LOOKUP_DIR}/ti-c2-ip.csv ]]     || printf 'ip,malware\n' > ${LOOKUP_DIR}/ti-c2-ip.csv
[[ -f ${LOOKUP_DIR}/ti-mal-domain.csv ]] || printf 'domain,source\n' > ${LOOKUP_DIR}/ti-mal-domain.csv
chown root:graylog ${LOOKUP_DIR}/ti-*.csv 2>/dev/null || true
/usr/local/sbin/omni-ti-feeds && ok "feeds telecharges" || warn "telechargement feeds KO (egress abuse.ch ?)"

echo "==> [2/5] Timer quotidien (refresh 05:15)"
# Cle GRATUITE abuse.ch (ThreatFox + URLhaus) - vide = ignores ; Feodo marche sans cle.
[[ -f /etc/default/omni-ti-feeds ]] || cat > /etc/default/omni-ti-feeds <<'EOF'
# Cle GRATUITE abuse.ch : compte sur https://auth.abuse.ch puis coller la cle.
# Elle sert a ThreatFox ET a URLhaus (exports publics URLhaus fermes, HTTP 410).
# Vide = ThreatFox et URLhaus ignores proprement (Feodo continue sans cle).
# THREATFOX_AUTH_KEY reste lu si ABUSECH_AUTH_KEY est vide (compatibilite).
ABUSECH_AUTH_KEY=
THREATFOX_AUTH_KEY=
EOF
# 600 : ce fichier recevra une cle API -> root uniquement (aligne sur les autres env).
chmod 600 /etc/default/omni-ti-feeds
cat > /etc/systemd/system/omni-ti-feeds.service <<'EOF'
[Unit]
Description=OMNI - Refresh feeds threat intel (abuse.ch)
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=30min
EnvironmentFile=-/etc/default/omni-ti-feeds
ExecStart=/usr/local/sbin/omni-ti-feeds
EOF
cat > /etc/systemd/system/omni-ti-feeds.timer <<'EOF'
[Unit]
Description=OMNI - Threat intel feeds (quotidien)
[Timer]
OnCalendar=*-*-* 05:15:00
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload; systemctl enable --now omni-ti-feeds.timer >/dev/null 2>&1 && ok "timer actif"

echo "==> [3/5] Tables de lookup"
ensure_lookup() {  # nom titre csv key val
  local NAME="$1" TITLE="$2" CSV="$3" KEY="$4" VAL="$5" AID CID
  AID="$(api_get "/system/lookup/adapters" | jq -r --arg n "omni-${NAME}-adapter" '.data_adapters[]?|select(.name==$n)|.id')"
  if [[ -z "$AID" ]]; then
    AID="$(jq -n --arg n "omni-${NAME}-adapter" --arg t "$TITLE" --arg p "${LOOKUP_DIR}/${CSV}" --arg k "$KEY" --arg v "$VAL" \
      '{name:$n,title:$t,description:"66-threatintel.sh",config:{type:"csvfile",path:$p,separator:",",quotechar:"\"",key_column:$k,value_column:$v,check_interval:600,case_insensitive_lookup:true,cidr_lookup:false}}' \
      | api_post "/system/lookup/adapters" | jqr '.id')"
  fi
  CID="$(api_get "/system/lookup/caches" | jq -r --arg n "omni-${NAME}-cache" '.caches[]?|select(.name==$n)|.id')"
  if [[ -z "$CID" ]]; then
    CID="$(jq -n --arg n "omni-${NAME}-cache" --arg t "$TITLE" '{name:$n,title:$t,description:"66",config:{type:"guava_cache",max_size:100000,expire_after_access:600,expire_after_access_unit:"SECONDS",expire_after_write:600,expire_after_write_unit:"SECONDS",ignore_null:false,ttl_empty:600,ttl_empty_unit:"SECONDS"}}' \
      | api_post "/system/lookup/caches" | jqr '.id')"
  fi
  if [[ -z "$(api_get "/system/lookup/tables" | jq -r --arg n "omni-${NAME}" '.lookup_tables[]?|select(.name==$n)|.id')" ]]; then
    jq -n --arg n "omni-${NAME}" --arg t "$TITLE" --arg a "$AID" --arg c "$CID" \
      '{name:$n,title:$t,description:"66",data_adapter_id:$a,cache_id:$c,default_single_value:"",default_single_value_type:"NULL",default_multi_value:"",default_multi_value_type:"NULL"}' \
      | api_post "/system/lookup/tables" | jqr '.id' >/dev/null && ok "table omni-${NAME}" || warn "table ${NAME} KO"
  else skip "table omni-${NAME} existe"; fi
}
ensure_lookup "ti-c2-ip"     "TI Feodo C2 IP -> malware"   "ti-c2-ip.csv"     "ip"     "malware"
ensure_lookup "ti-mal-domain" "TI URLhaus domaine -> src"  "ti-mal-domain.csv" "domain" "source"

echo "==> [4/5] Regles de detection (IP C2 + domaine malveillant)"
# Graylog pipeline n'accepte AUCUN conditionnel dans le 'then' (ni ternaire, ni
# if/else bloc) -> une regle PAR condition, la logique va dans le 'when'.
ensure_rule "omni-ti-10-c2-dest" <<'EOF'
rule "omni-ti-10-c2-dest"
when
  to_string($message.event_source) == "fortigate"
  AND ! is_null(lookup_value("omni-ti-c2-ip", to_string($message.dest_ip)))
then
  set_field("ti_c2_ip", to_string($message.dest_ip));
  set_field("ti_c2_malware", to_string(lookup_value("omni-ti-c2-ip", to_string($message.dest_ip))));
  set_field("alert_tag", "c2_ioc");
end
EOF
ensure_rule "omni-ti-10-c2-src" <<'EOF'
rule "omni-ti-10-c2-src"
when
  has_field("src_ip")
  AND ! is_null(lookup_value("omni-ti-c2-ip", to_string($message.src_ip)))
then
  set_field("ti_c2_ip", to_string($message.src_ip));
  set_field("ti_c2_malware", to_string(lookup_value("omni-ti-c2-ip", to_string($message.src_ip))));
  set_field("ti_reputation", "c2");
  set_field("alert_tag", "c2_ioc");
end
EOF
ensure_rule "omni-ti-10-mal-dns" <<'EOF'
rule "omni-ti-10-mal-dns"
when
  has_field("dns_query") AND ! is_null(lookup_value("omni-ti-mal-domain", to_string($message.dns_query)))
then
  set_field("ti_mal_domain", to_string($message.dns_query));
  set_field("alert_tag", "malware_domain");
end
EOF
ensure_rule "omni-ti-10-mal-qname" <<'EOF'
rule "omni-ti-10-mal-qname"
when
  has_field("qname") AND ! is_null(lookup_value("omni-ti-mal-domain", to_string($message.qname)))
then
  set_field("ti_mal_domain", to_string($message.qname));
  set_field("alert_tag", "malware_domain");
end
EOF
# Nouvelle source DNS (DC) : champ dns_name confronte aux 2418 domaines malware URLhaus.
ensure_rule "omni-ti-10-mal-dnsname" <<'EOF'
rule "omni-ti-10-mal-dnsname"
when
  has_field("dns_name") AND ! is_null(lookup_value("omni-ti-mal-domain", to_string($message.dns_name)))
then
  set_field("ti_mal_domain", to_string($message.dns_name));
  set_field("ti_reputation", "malware_domain");
  set_field("alert_tag", "malware_domain");
end
EOF
PL="$(ensure_pipeline "OMNI - Threat Intel IOC" <<'PIPE'
pipeline "OMNI - Threat Intel IOC"
stage 18 match either
rule "omni-ti-10-c2-dest"
rule "omni-ti-10-c2-src"
rule "omni-ti-10-mal-dns"
rule "omni-ti-10-mal-qname"
rule "omni-ti-10-mal-dnsname"
end
PIPE
)"
# Elargi aux sources externes (WAF/M365) + DNS, en plus de FortiGate/Sysmon/Windows.
for ST in "OMNI - FortiGate" "OMNI - Sysmon" "OMNI - Windows autres" "OMNI - BunkerWeb" "OMNI - M365"; do
  SID="$(get_stream_id "$ST")"; [[ -n "$SID" ]] && connect_pipeline "$SID" "$PL"
done

echo "==> [5/5] MITRE + alertes"
CSV="lookups/mitre-attack.csv"
grep -q '^c2_ioc,'         "$CSV" || echo 'c2_ioc,T1071,Application Layer Protocol,Command and Control,critique,9' >> "$CSV"
grep -q '^malware_domain,' "$CSV" || echo 'malware_domain,T1071.004,DNS,Command and Control,eleve,8' >> "$CSV"
install -m 644 "$CSV" /etc/graylog/lookup/mitre-attack.csv; chown root:graylog /etc/graylog/lookup/mitre-attack.csv 2>/dev/null || true
ok "MITRE c2_ioc / malware_domain"
NMAIL="$(api_get "/events/notifications?per_page=100" | jq -r '.notifications[]?|select(.title=="OMNI - Mail equipe IT")|.id')"
NTEAMS="$(api_get "/events/notifications?per_page=100" | jq -r '.notifications[]?|select(.title=="OMNI - Teams SOC")|.id')"
# Flux : ceux auxquels le pipeline « OMNI - Threat Intel IOC » est connecte (boucle
# ci-dessus) ; seuls leurs messages peuvent porter c2_ioc / malware_domain. Avant 11/2026
# la definition etait creee SANS flux (recherche sur tous les index).
TI_STREAMS="$(for ST in "OMNI - FortiGate" "OMNI - Sysmon" "OMNI - Windows autres" "OMNI - BunkerWeb" "OMNI - M365"; do
  get_stream_id "$ST"; done | jq -R 'select(length>0)' | jq -sc .)"
mk_ti_alert() {  # titre query
  local T="$1" Q="$2"
  event_def_exists "$T" && { skip "alerte '$T' existe"; return; }
  local NF; NF="$(jq -n --arg m "$NMAIL" --arg tm "$NTEAMS" '[{notification_id:$m,notification_parameters:null}]+(if $tm=="" or $tm=="null" then [] else [{notification_id:$tm,notification_parameters:null}] end)')"
  jq -n --arg t "$T" --arg q "$Q" --argjson n "$NF" --argjson st "$TI_STREAMS" '{title:$t,description:"Threat intel abuse.ch (66-threatintel.sh)",priority:3,alert:true,
    config:{type:"aggregation-v1",query:$q,query_parameters:[],streams:$st,group_by:[],series:[{id:"count()",type:"count"}],
      conditions:{expression:{expr:">=",left:{expr:"number-ref",ref:"count()"},right:{expr:"number",value:1}}},
      search_within_ms:300000,execute_every_ms:300000,use_cron_scheduling:false,event_limit:50},
    field_spec:{},key_spec:[],notification_settings:{grace_period_ms:3600000,backlog_size:10},notifications:$n}' \
    | post_entity "/events/definitions?schedule=true" | jqr '.id' >/dev/null && ok "alerte '$T'" || warn "alerte '$T' KO"
}
mk_ti_alert "OMNI - C2 connu contacte (IP malveillante abuse.ch/Feodo)" "alert_tag:c2_ioc"
mk_ti_alert "OMNI - Domaine malveillant resolu (URLhaus)" "alert_tag:malware_domain"

echo
echo "=== 66-threatintel.sh termine. Feeds rafraichis quotidiennement (05:15)."
echo "    Tags c2_ioc / malware_domain poses des qu'un flux matche un IOC. Relancer 14. ==="
