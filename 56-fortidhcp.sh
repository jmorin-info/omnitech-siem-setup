#!/usr/bin/env bash
# =============================================================================
# 56-fortidhcp.sh - Attribution DHCP FortiGate : IP <-> MAC <-> hostname.
#   Le FortiGate gere le DHCP et l'inter-VLAN ; il connait donc le nom de chaque
#   machine derriere une IP privee. Ce script :
#     1. installe le collecteur /usr/local/sbin/omni-fortidhcp-fetch (API REST
#        FortiGate /api/v2/monitor/system/dhcp, token lecture seule svc-siem-ro) ;
#     2. cree le timer systemd (toutes les 15 min) ;
#     3. cree le lookup Graylog 'omni-dhcp-attribution' (ip -> hostname) que le
#        pipeline FortiGate (regles omni-forti-06-dhcp-src/dest dans 12) utilise
#        pour poser src_hostname/dest_hostname sur TOUT log FortiGate interne.
#   -> en investigation : "qui se cache derriere 10.33.x.x" repondu directement.
# Idempotent. Prerequis : 00-vars.env (FORTI_DHCP_HOST/PORT/TOKEN), 12 (pipeline).
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
source ./lib-modules.sh
[[ $EUID -eq 0 ]] || die "root requis"
require_api
omni_module_enabled fortigate || { skip "module fortigate inactif sur ce site : collecteur DHCP non installe"; exit 0; }

LOOKUP_DIR="/etc/graylog/lookup"
SBIN="/usr/local/sbin/omni-fortidhcp-fetch"

[[ -n "${FORTI_DHCP_HOST:-}" && -n "${FORTI_DHCP_TOKEN:-}" ]] \
  || warn "FORTI_DHCP_HOST/TOKEN non definis dans 00-vars.env -> le collecteur ne ramenera rien tant qu'ils ne sont pas renseignes"

echo "==> [1/4] Collecteur ${SBIN}"
install -d -m 755 "$(dirname "$SBIN")"
cat > "$SBIN" <<'PYEOF'
#!/usr/bin/env python3
# =============================================================================
# omni-fortidhcp-fetch - Attribution IP <-> MAC <-> hostname depuis le FortiGate.
#   Interroge l'API REST FortiGate (/api/v2/monitor/system/dhcp) avec un token
#   lecture seule, emet chaque bail en GELF (event_source=forti_dhcp) et tient a
#   jour un lookup CSV (ip -> hostname/mac) reutilisable pour enrichir n'importe
#   quel src_ip/dest_ip en investigation. Lance par timer (15 min). Config 00-vars.env :
#   FORTI_DHCP_HOST (IP mgmt du FortiGate), FORTI_DHCP_TOKEN (cle API svc-siem-ro).
#   Genere par 56-fortidhcp.sh - ne pas editer a la main.
# =============================================================================
import http.client, ipaddress, json, os, re, socket, ssl, sys, urllib.request

GELF_URL = "http://127.0.0.1:12201/gelf"
SIEM     = "bx-it-graylog-vm"
LOOKUP   = "/etc/graylog/lookup/dhcp-attribution.csv"

def env_value(raw):
    """Valeur d'une ligne CLE=... de 00-vars.env, sans ses guillemets ni le commentaire qui la suit.
    24/12/2026 : pour CLE='0'   # note, le commentaire restait colle a la valeur (0'   # note)."""
    raw = raw.strip()
    m = re.match(r"""^(['"])(.*?)\1\s+#.*$""", raw)
    if m: return m.group(2)
    if raw[:1] not in ("'", '"'): raw = re.split(r"\s+#", raw, maxsplit=1)[0]
    return raw.strip().strip("'").strip('"')
def load_env(path=os.environ.get("OMNI_VARS", "/opt/omni-siem/repository/00-vars.env")):
    env = {}
    try:
        for line in open(path):
            m = re.match(r"\s*([A-Z_]+)=(.*)", line)
            if m: env[m.group(1)] = env_value(m.group(2))
    except OSError: pass
    return env
ENV   = load_env()
HOST  = ENV.get("FORTI_DHCP_HOST", "").strip()
TOKEN = ENV.get("FORTI_DHCP_TOKEN", "").strip()
PORT  = ENV.get("FORTI_DHCP_PORT", "443")
# Site sans FortiGate interrogeable : FORTI_DHCP_ENABLED='0' dans 00-vars.env (le jeton d'exemple vaut aussi « non configuré »)
ENABLED = ENV.get("FORTI_DHCP_ENABLED", "1").strip().lower() not in ("0", "non", "no", "false")

# 24/12/2026 (durcissement, inactif par defaut) : controle du certificat du FortiGate AVANT l'envoi du jeton.
#   FORTI_DHCP_TLS_VERIFY='0' (defaut) : comportement historique, certificat non controle.
#   FORTI_DHCP_TLS_VERIFY='1' : la chaine est controlee avec FORTI_DHCP_CA_FILE (PEM de l'autorite, ou du certificat
#     lui-meme s'il est auto-signe ; vide = magasin du systeme) et le nom avec FORTI_DHCP_TLS_NAME (un nom ou une
#     adresse present dans le certificat ; vide = FORTI_DHCP_HOST). Toute valeur autre que 0 / non / no / false / off
#     active le controle : un reglage de securite mal ecrit ferme, il n'ouvre pas.
def site_value(name, default=""):
    """Valeur d'un reglage, sans ses guillemets ni un commentaire de fin de ligne."""
    v = ENV.get(name, default).strip()
    if v[:1] in ("'", '"') and v.find(v[0], 1) > 0:
        return v[1:v.find(v[0], 1)].strip()
    return v.split(" #", 1)[0].strip().strip("'").strip('"')
TLS_VERIFY = site_value("FORTI_DHCP_TLS_VERIFY", "0").lower() not in ("", "0", "non", "no", "false", "off")
CA_FILE    = site_value("FORTI_DHCP_CA_FILE")
TLS_NAME   = site_value("FORTI_DHCP_TLS_NAME") or HOST

def fetch_verified(path):
    """GET authentifie apres controle du certificat : en cas de refus, aucun octet de la requete (donc pas le jeton) ne part."""
    ctx = ssl.create_default_context(cafile=CA_FILE or None)        # chaine exigee + nom controle
    raw = socket.create_connection((HOST, int(PORT)), timeout=30)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=TLS_NAME)
    except (ssl.SSLError, OSError) as e:
        raw.close()
        raise RuntimeError(f"certificat du FortiGate refuse (FORTI_DHCP_TLS_VERIFY=1, nom attendu {TLS_NAME}, "
                           f"autorite {CA_FILE or 'magasin du systeme'}) : {e} - jeton non envoye") from None
    conn = http.client.HTTPConnection(HOST, int(PORT), timeout=30)
    conn.sock = tls
    try:
        conn.request("GET", path, headers={"Accept": "application/json", "Authorization": f"Bearer {TOKEN}"})
        r = conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise RuntimeError(f"HTTP Error {r.status}: {r.reason}")
        return body
    finally:
        conn.close()

def gelf(fields):
    base = {"version": "1.1", "host": SIEM, "short_message": fields.get("short_message", "forti_dhcp")}
    base.update({("_" + k if not k.startswith(("_", "version", "short_message")) else k): v
                 for k, v in fields.items()})
    try:
        urllib.request.urlopen(urllib.request.Request(GELF_URL, data=json.dumps(base).encode(),
            headers={"Content-Type": "application/json"}), timeout=10)
    except Exception as e:
        print("gelf KO:", e, file=sys.stderr)

# 23/12/2026 (audit de code) : le nom d'hote DHCP est choisi par le poste client. Ecrit tel quel entre
# guillemets, un nom contenant un guillemet et un saut de ligne ajoutait une ligne au lookup (attribution
# d'une autre adresse a un nom au choix). Le CSV ne recoit que des adresses valides et du texte sur une ligne.
def csv_text(value):
    return "".join(c for c in str(value) if c.isprintable() and c not in '",\\')[:253]

def csv_ip(value):
    try: return str(ipaddress.ip_address(str(value).strip()))
    except ValueError: return ""

def main():
    if not ENABLED:
        print("[forti-dhcp] desactive par la configuration du site (FORTI_DHCP_ENABLED=0) -> rien a faire.")
        return
    if not HOST or not TOKEN or TOKEN == "CHANGEME":
        print("[forti-dhcp] FORTI_DHCP_HOST/TOKEN non configures -> rien a faire.")
        return
    if TLS_VERIFY:
        data = json.loads(fetch_verified("/api/v2/monitor/system/dhcp").decode("utf-8", errors="replace"))
    else:
        # cert mgmt FortiGate auto-signe -> contexte non verifie (reseau d'admin interne) ; FORTI_DHCP_TLS_VERIFY='1' le controle
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        url = f"https://{HOST}:{PORT}/api/v2/monitor/system/dhcp"
        # FortiOS recent exige le header Bearer (le ?access_token= renvoie 401)
        req = urllib.request.Request(url, headers={"Accept": "application/json",
                                                   "Authorization": f"Bearer {TOKEN}"})
        with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))  # OMNITECH 2026-11-11 : noms DHCP en Latin-1 (0xe9) faisaient planter le collecteur
    leases = data.get("results", []) or []
    rows, n = {}, 0
    for l in leases:
        ip   = str(l.get("ip", "")).strip()
        mac  = str(l.get("mac", "")).strip()
        host = str(l.get("hostname", "")).strip()
        if not ip:
            continue
        status = str(l.get("status", ""))
        gelf({"event_source": "forti_dhcp", "event_category": "attribution",
              "dhcp_ip": ip, "dhcp_mac": mac, "dhcp_hostname": host,
              "dhcp_interface": str(l.get("interface", "")), "dhcp_status": status,
              "dhcp_reserved": bool(l.get("reserved", False)),
              "dhcp_expire": l.get("expire_time", 0),
              "short_message": f"DHCP {ip} -> {host or '?'} ({mac}) [{status}]"})
        key = csv_ip(ip)
        if key and (host or mac):
            rows[key] = (csv_text(host), csv_text(mac))
        n += 1
    # lookup CSV ip -> hostname,mac (ecrase a chaque run : etat courant des baux)
    try:
        os.makedirs(os.path.dirname(LOOKUP), exist_ok=True)
        tmp = LOOKUP + ".tmp"          # ecriture atomique : Graylog ne relit jamais un fichier a moitie ecrit
        with open(tmp, "w") as f:
            f.write("ip,hostname,mac\n")
            for ip, (h, m) in sorted(rows.items()):
                f.write(f'{ip},"{h}","{m}"\n')
        os.chmod(tmp, 0o644)
        os.replace(tmp, LOOKUP)
    except Exception as e:
        print("lookup KO:", e, file=sys.stderr)
    print(f"[forti-dhcp] baux={n} attribution_csv={len(rows)} ({LOOKUP})")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("omni-fortidhcp-fetch KO:", e, file=sys.stderr); sys.exit(1)
PYEOF
chmod 755 "$SBIN"
ok "collecteur installe"

echo "==> [2/4] Timer systemd (15 min)"
cat > /etc/systemd/system/omni-fortidhcp-fetch.service <<'EOF'
[Unit]
Description=OMNI - FortiGate DHCP -> attribution IP/MAC/hostname (GELF + lookup CSV)
ConditionPathExists=|/etc/omni-siem/modules.d/fortigate.enabled
ConditionPathExists=|!/etc/omni-siem/modules.d
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=30min
ExecStart=/usr/local/sbin/omni-fortidhcp-fetch
Nice=10
EOF
cat > /etc/systemd/system/omni-fortidhcp-fetch.timer <<'EOF'
[Unit]
Description=OMNI - FortiGate DHCP fetch (toutes les 15 min)
[Timer]
OnBootSec=4min
OnUnitActiveSec=15min
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now omni-fortidhcp-fetch.timer >/dev/null 2>&1 && ok "timer actif" || warn "timer KO"

echo "==> [3/4] Premiere collecte (alimente le CSV avant de creer le lookup)"
"$SBIN" || warn "collecte initiale KO (verifier FORTI_DHCP_HOST/TOKEN et la joignabilite ${FORTI_DHCP_HOST:-?}:${FORTI_DHCP_PORT:-443})"
[[ -f "${LOOKUP_DIR}/dhcp-attribution.csv" ]] || printf 'ip,hostname,mac\n' > "${LOOKUP_DIR}/dhcp-attribution.csv"
chown root:graylog "${LOOKUP_DIR}/dhcp-attribution.csv" 2>/dev/null || true
chmod 644 "${LOOKUP_DIR}/dhcp-attribution.csv" 2>/dev/null || true

echo "==> [4/4] Lookup Graylog 'omni-dhcp-attribution' (ip -> hostname)"
# ensure_lookup canonique (cf. piege : non centralise dans lib-graylog.sh).
ensure_lookup() {
  local NAME="$1" TITLE="$2" CSV="$3" KEY="$4" VAL="$5" AID CID
  AID="$(api_get "/system/lookup/adapters" | jq -r --arg n "omni-${NAME}-adapter" '.data_adapters[]? | select(.name==$n) | .id')"
  if [[ -z "${AID}" ]]; then
    AID="$(jq -n --arg n "omni-${NAME}-adapter" --arg t "${TITLE} (adapter)" --arg p "${LOOKUP_DIR}/${CSV}" --arg k "${KEY}" --arg v "${VAL}" '{
            name:$n,title:$t,description:"56-fortidhcp.sh",
            config:{type:"csvfile",path:$p,separator:",",quotechar:"\"",key_column:$k,value_column:$v,check_interval:60,case_insensitive_lookup:false,cidr_lookup:false}}' \
          | api_post "/system/lookup/adapters" | jqr '.id')"
    [[ -n "${AID}" && "${AID}" != "null" ]] || { warn "adapter ${NAME} refuse"; return 1; }
  fi
  CID="$(api_get "/system/lookup/caches" | jq -r --arg n "omni-${NAME}-cache" '.caches[]? | select(.name==$n) | .id')"
  if [[ -z "${CID}" ]]; then
    CID="$(jq -n --arg n "omni-${NAME}-cache" --arg t "${TITLE} (cache)" '{
            name:$n,title:$t,description:"56-fortidhcp.sh",
            config:{type:"guava_cache",max_size:2000,expire_after_access:300,expire_after_access_unit:"SECONDS",expire_after_write:300,expire_after_write_unit:"SECONDS",ignore_null:true,ttl_empty:60,ttl_empty_unit:"SECONDS"}}' \
          | api_post "/system/lookup/caches" | jqr '.id')"
    [[ -n "${CID}" && "${CID}" != "null" ]] || { warn "cache ${NAME} refuse"; return 1; }
  fi
  if [[ -z "$(api_get "/system/lookup/tables" | jq -r --arg n "omni-${NAME}" '.lookup_tables[]? | select(.name==$n) | .id')" ]]; then
    jq -n --arg n "omni-${NAME}" --arg t "${TITLE}" --arg a "${AID}" --arg c "${CID}" '{
            name:$n,title:$t,description:"56-fortidhcp.sh",data_adapter_id:$a,cache_id:$c,
            default_single_value:"",default_single_value_type:"NULL",default_multi_value:"",default_multi_value_type:"NULL"}' \
      | api_post "/system/lookup/tables" | jqr '.id' >/dev/null && ok "table 'omni-${NAME}'" || warn "table ${NAME} refusee"
  else skip "table 'omni-${NAME}' existe"; fi
}
ensure_lookup "dhcp-attribution" "FortiGate DHCP IP->hostname" "dhcp-attribution.csv" "ip" "hostname"

# --- Index set + stream dedies (ajout 02/07/2026) ----------------------------
# Les baux DHCP arrivaient via l'input GELF HTTP dans le stream OMNI - M365
# -> index omni-m365 a retention 365 j. A 65k evts/j c'est une pollution de
# retention (donnee technique conservee 4x trop longtemps). Index dedie 90 j.
echo "==> Index set + stream dedies (omni-fortidhcp, 90 j)"
IS_DHCP="$(api_get "/system/indices/index_sets?limit=200" | jq -r '.index_sets[] | select(.index_prefix=="omni-fortidhcp") | .id')"
if [[ -z "${IS_DHCP}" ]]; then
  IS_DHCP="$(jq -n --arg d "$(date -u +%Y-%m-%dT%H:%M:%S.000Z)" '{
    title:"OMNI - Forti DHCP", description:"Baux DHCP FortiGate (separe de M365 pour retention 90j). Provisionne par 56-fortidhcp.sh",
    index_prefix:"omni-fortidhcp", shards:1, replicas:0,
    rotation_strategy_class:"org.graylog2.indexer.rotation.strategies.TimeBasedRotationStrategy",
    rotation_strategy:{type:"org.graylog2.indexer.rotation.strategies.TimeBasedRotationStrategyConfig", rotation_period:"P1D", rotate_empty_index_set:false},
    retention_strategy_class:"org.graylog2.indexer.retention.strategies.DeletionRetentionStrategy",
    retention_strategy:{type:"org.graylog2.indexer.retention.strategies.DeletionRetentionStrategyConfig", max_number_of_indices:90},
    index_analyzer:"standard", index_optimization_max_num_segments:1, index_optimization_disabled:false,
    field_type_refresh_interval:5000, writable:true, creation_date:$d}' | api_post "/system/indices/index_sets" | jqr '.id')"
  ok "index set omni-fortidhcp (${IS_DHCP})"
else skip "index set omni-fortidhcp existe"; fi
# Profil de champs IP (recherches CIDR, cf 10-graylog-model.sh)
PROF="$(api_get "/system/indices/index_sets/profiles/all" | jq -r 'if type=="array" then . else (.elements//[]) end | .[]? | select(.name=="omni-ip-fields") | .id' | head -1)"
[[ -n "${PROF}" ]] && api_get "/system/indices/index_sets/${IS_DHCP}" | jq --arg p "${PROF}" '.field_type_profile=$p'   | api_put "/system/indices/index_sets/${IS_DHCP}" >/dev/null && ok "profil ip-fields applique"
ST_DHCP="$(get_stream_id 'OMNI - Forti DHCP')"
if [[ -z "${ST_DHCP}" ]]; then
  IN_GELF="$(api_get "/system/inputs" | jq -r '.inputs[] | select(.title|contains("M365")) | .id')"
  ST_DHCP="$(jq -n --arg is "${IS_DHCP}" --arg in "${IN_GELF}" '{
    title:"OMNI - Forti DHCP", description:"Baux DHCP FortiGate. Provisionne par 56-fortidhcp.sh",
    index_set_id:$is, remove_matches_from_default_stream:true, matching_type:"AND",
    rules:[{field:"gl2_source_input",type:1,value:$in,inverted:false,description:"input GELF HTTP"},
           {field:"event_source",type:1,value:"forti_dhcp",inverted:false,description:"baux DHCP"}]}'     | post_entity "/streams" | jqr '.stream_id // .id')"
  "${CURL[@]}" -X POST "${API}/streams/${ST_DHCP}/resume" >/dev/null 2>&1
  ok "stream OMNI - Forti DHCP (${ST_DHCP}, demarre)"
else skip "stream OMNI - Forti DHCP existe"; fi
# Exclusion sur le stream M365 (sinon double-ecriture m365+fortidhcp)
ST_M365="$(get_stream_id 'OMNI - M365')"
if [[ -n "${ST_M365}" ]] && ! api_get "/streams/${ST_M365}" | jq -e '.rules[] | select(.value=="forti_dhcp")' >/dev/null; then
  echo '{"field":"event_source","type":1,"value":"forti_dhcp","inverted":true,"description":"baux DHCP -> stream dedie"}'     | api_post "/streams/${ST_M365}/rules" >/dev/null && ok "exclusion forti_dhcp sur stream M365"
else skip "exclusion M365 deja en place"; fi

echo
echo "=== 56-fortidhcp.sh termine."
echo "    Le pipeline FortiGate (12, regles omni-forti-06-dhcp-src/dest) pose deja"
echo "    src_hostname/dest_hostname sur les IP internes. Verifier le timer :"
echo "      systemctl list-timers omni-fortidhcp-fetch.timer ==="
