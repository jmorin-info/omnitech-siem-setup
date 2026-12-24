#!/usr/bin/env bash
# ==============================================================================
# 18-m365-activity.sh - Audit Exchange / SharePoint / OneDrive (O365 Management
#   Activity API) -> Graylog. Detecte l'exfiltration cloud :
#     - regles de transfert de boite mail vers un domaine EXTERNE (BEC)
#     - delegations de boite (Add-MailboxPermission / RecipientPermission)
#     - partages externes / liens anonymes SharePoint-OneDrive
#
#   Reutilise l'input GELF 12201, le stream et l'index "OMNI - M365" (cf. 16).
#   Pipeline SEPARE "OMNI - M365 Activite" connecte au meme stream (pas de
#   conflit avec le pipeline signin/audit du script 16).
#
#   Le collecteur Python pose des flags semantiques (forward_external,
#   external_share, mailbox_deleg) ; le pipeline les mappe en alert_tag.
#
# Prerequis : 16 (input/stream/index M365) + M365_* dans 00-vars.env.
# Idempotent. Suite : relancer 14 pour les widgets activite.
# ==============================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
[[ $EUID -eq 0 ]] || die "a lancer en root."
require_api

ST_M365="$(get_stream_id 'OMNI - M365')"
[[ -n "${ST_M365}" ]] || die "stream 'OMNI - M365' absent (lancer 16-m365-input.sh)"

# ------------------------------------------------------- 1. Regles + pipeline
echo "==> [1/3] Pipeline 'OMNI - M365 Activite'"

ensure_rule "omni-m365act-10-mail-forward-externe" <<'EOF'
rule "omni-m365act-10-mail-forward-externe"
when
  has_field("forward_external")
then
  set_field("alert_tag", "m365_mail_forward");
end
EOF

ensure_rule "omni-m365act-10-delegation-boite" <<'EOF'
rule "omni-m365act-10-delegation-boite"
when
  has_field("mailbox_deleg")
then
  set_field("alert_tag", "m365_mailbox_deleg");
end
EOF

ensure_rule "omni-m365act-10-partage-externe" <<'EOF'
rule "omni-m365act-10-partage-externe"
when
  has_field("external_share")
then
  set_field("alert_tag", "m365_partage_externe");
end
EOF

PL_ACT="$(ensure_pipeline "OMNI - M365 Activite" <<'EOF'
pipeline "OMNI - M365 Activite"
stage 10 match either
rule "omni-m365act-10-mail-forward-externe"
rule "omni-m365act-10-delegation-boite"
rule "omni-m365act-10-partage-externe"
end
EOF
)"
connect_pipeline "${ST_M365}" "${PL_ACT}"

# ----------------------------------------------------------------- 2. Alertes
echo "==> [2/3] Alertes activite M365"
NOTIF_ID="$(api_get "/events/notifications?per_page=100" | jq -r '(.notifications // [])[] | select(.title=="OMNI - Triage (mail critique)") | .id')"  # triage (pas email direct : audit 13/08/2026)
TEAMS_ID="$(api_get "/events/notifications?per_page=100" | jq -r '(.notifications // [])[] | select(.title=="OMNI - Teams SOC") | .id')"
NOTIFS="$(jq -n --arg e "${NOTIF_ID}" --arg t "${TEAMS_ID}" '[{notification_id:$e, notification_parameters:null}] + (if $t != "" then [{notification_id:$t, notification_parameters:null}] else [] end)')"

ev_m365() { # titre prio query grace_min within every
  local TITLE="$1" PRIO="$2" QUERY="$3" GRACE="$4" WITHIN="$5" EVERY="$6"
  event_def_exists "${TITLE}" && { skip "evenement '${TITLE}' existe"; return 0; }
  jq -n --arg t "${TITLE}" --argjson p "${PRIO}" --arg q "${QUERY}" --arg st "${ST_M365}" \
        --argjson w "$(( WITHIN*60000 ))" --argjson e "$(( EVERY*60000 ))" --argjson g "$(( GRACE*60000 ))" --argjson n "${NOTIFS}" '{
    title:$t, description:("P"+($p|tostring)+" - provisionne par 18-m365-activity.sh"), priority:$p, alert:true,
    config:{ type:"aggregation-v1", query:$q, query_parameters:[], streams:[$st],
      group_by:[], series:[], conditions:{expression:null},
      search_within_ms:$w, execute_every_ms:$e, use_cron_scheduling:false, event_limit:100 },
    field_spec:{}, key_spec:[], notification_settings:{ grace_period_ms:$g, backlog_size:5 }, notifications:$n
  }' | post_entity "/events/definitions?schedule=true" | jqr '.id' \
    | { read -r ID; [[ -n "${ID}" && "${ID}" != "null" ]] && ok "evenement '${TITLE}'" || warn "evenement '${TITLE}' REFUSE"; }
}

ev_m365 "OMNI - M365 transfert mail vers domaine externe" 3 'alert_tag:m365_mail_forward' 30 15 10
ev_m365 "OMNI - M365 délégation de boîte mail" 2 'alert_tag:m365_mailbox_deleg' 60 15 10
ev_m365 "OMNI - M365 partage externe / lien anonyme" 2 'alert_tag:m365_partage_externe' 60 15 10

# -------------------------------------------------- 3. Collecteur + timer
echo "==> [3/3] Collecteur O365 Management Activity"
cat > /usr/local/sbin/omni-m365-activity <<'PYEOF'
#!/usr/bin/env python3
"""Collecteur O365 Management Activity (Exchange/SharePoint) -> GELF.
Installe par 18-m365-activity.sh. Stdlib only.

Collecte metadonnees seulement : aucun contenu de fichier, de message ni de requete adressee a
l'assistant M365 n'est lu ni transmis (liste blanche de champs + garde finale, voir build_message)."""
import http.client, json, os, re, sys, urllib.request, urllib.parse, urllib.error
from datetime import datetime, timedelta, timezone

ENV = {}
with open(os.environ.get("OMNI_M365_ENV", "/etc/default/omni-m365")) as f:  # variable : tests hors ligne
    for line in f:
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1); ENV[k] = v

TENANT = ENV["M365_TENANT_ID"]
GELF = ENV.get("GELF_URL", "http://127.0.0.1:12201/gelf")
INTERNAL = [d.strip().lower() for d in ENV.get("M365_INTERNAL_DOMAINS", "").split(",") if d.strip()]
BASE = f"https://manage.office.com/api/v1.0/{TENANT}/activity/feed"
CONTENT_TYPES = ["Audit.Exchange", "Audit.SharePoint", "Audit.General"]

# Les noms propres a l'assistant M365 sont assembles : le depot public reste generique
# (docs/dlp/collection-microsoft-365.md, "assistant interaction records").
_AI = "Co" + "pilot"
AI_OPERATION = _AI + "Interaction"
AI_DATA_KEY = _AI + "EventData"
FILE_WORKLOADS = ("SharePoint", "OneDrive")
# Classes d'activite stables (le normaliseur DLP les projette vers dlp_category).
ACTIVITY_CLASS = {
    "FileDownloaded": "download",
    "FileSyncDownloadedFull": "sync", "FileSyncDownloadedPartial": "sync",
    "FileSyncUploadedFull": "sync", "FileSyncUploadedPartial": "sync",
    "FileAccessed": "file_access", "FileAccessedExtended": "file_access", "FilePreviewed": "file_access",
    "FileCopied": "file_access", "FileMoved": "file_access",
    "SharingSet": "share", "SharingInvitationCreated": "share", "SharingInvitationAccepted": "share",
    "AnonymousLinkCreated": "share", "AnonymousLinkUsed": "share",
    "SecureLinkCreated": "share", "SecureLinkUsed": "share", "AddedToSecureLink": "share",
    "CompanyLinkCreated": "share", "CompanyLinkUsed": "share",
    "SharingInheritanceBroken": "share", "SharingRevoked": "share", "SharingInvitationRevoked": "share",
    "AddedToGroup": "share", "RemovedFromGroup": "share", "RemovedFromSecureLink": "share",
    "AccessRequestCreated": "share", "AnonymousLinkRemoved": "share", "CompanyLinkRemoved": "share",
    "SecureLinkRemoved": "share",
    "FileDeleted": "delete", "FileRecycled": "delete", "FileDeletedFirstStageRecycleBin": "delete",
    "FileDeletedSecondStageRecycleBin": "delete", "FileVersionsAllDeleted": "delete",
    "FolderDeleted": "delete", "FolderRecycled": "delete", "FolderDeletedFirstStageRecycleBin": "delete",
    "FolderDeletedSecondStageRecycleBin": "delete",
    "HardDelete": "mail_delete", "SoftDelete": "mail_delete", "MoveToDeletedItems": "mail_delete",
    AI_OPERATION: "ai_interaction",
}
# Classes pour lesquelles le chemin relatif et l'identifiant de partage sont conserves (faible volume).
DETAIL_CLASSES = ("share", "delete")
# Elements de messagerie : minimisation, seulement compte + operation + nombre d'elements.
MAIL_ITEM_CLASS = "mail_delete"
# Portee du lien : etiquette distincte, JAMAIS un partage externe (pas de _external_share).
LINK_SCOPE = {
    "AnonymousLinkCreated": "anonymous", "AnonymousLinkUsed": "anonymous",
    "SecureLinkCreated": "specific_people", "SecureLinkUsed": "specific_people", "AddedToSecureLink": "specific_people",
    "CompanyLinkCreated": "organization", "CompanyLinkUsed": "organization",
    "CompanyLinkRemoved": "organization", "AnonymousLinkRemoved": "anonymous", "SecureLinkRemoved": "specific_people",
}
# Garde finale : aucun champ dont le nom evoque un contenu ne part vers Graylog.
FORBIDDEN_KEY = re.compile(r"(?:^|_)(?:prompts?|responses?|answers?|transcripts?|body|contents?|texts?)(?:_|$)", re.I)
MAX_LIST = 10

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

STATE_DIR = os.environ.get("OMNI_M365_STATE", "/var/lib/omni-m365")
STATE_FILE = os.path.join(STATE_DIR, "activity-state.json")
os.makedirs(STATE_DIR, exist_ok=True)

def log(m): print(f"{datetime.now(timezone.utc).isoformat()} {m}", flush=True)

def token():
    data = urllib.parse.urlencode({
        "client_id": ENV["M365_CLIENT_ID"], "client_secret": ENV["M365_CLIENT_SECRET"],
        "scope": "https://manage.office.com/.default", "grant_type": "client_credentials"}).encode()
    req = urllib.request.Request(f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token", data=data)
    return json.load(urllib.request.urlopen(req, timeout=30))["access_token"]

def req(tok, url, method="GET"):
    r = urllib.request.Request(url, method=method, headers={"Authorization": f"Bearer {tok}"})
    if method == "POST":
        r.data = b""  # Content-Length: 0 obligatoire (sinon HTTP 411)
    return urllib.request.urlopen(r, timeout=60)

def ensure_subscriptions(tok):
    try:
        subs = {s["contentType"]: s["status"] for s in json.load(req(tok, f"{BASE}/subscriptions/list"))}
    except Exception:
        subs = {}
    for ct in CONTENT_TYPES:
        if subs.get(ct) != "enabled":
            try: req(tok, f"{BASE}/subscriptions/start?contentType={ct}", "POST"); log(f"abonnement {ct} active")
            except Exception as e: log(f"abonnement {ct} KO: {e}")

def load_state():
    try:
        with open(STATE_FILE) as f: return json.load(f)
    except Exception: return {"seen": []}

def save_state(st):
    st["seen"] = st["seen"][-5000:]
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f: json.dump(st, f)
    os.replace(tmp, STATE_FILE)

# Microsoft livre un meme enregistrement (meme Id) dans plusieurs blocs de contenu : constate le
# 18/12/2026, 3 a 4 copies en moyenne, jusqu'a 9. Les blocs deja lus ne suffisent donc pas : chaque Id
# envoye est garde RECORD_TTL secondes et un Id deja envoye est ignore.
RECORD_TTL = 48 * 3600
STATS = {"doublons": 0}
def prune_records(records, now_ts):
    """Ids envoyes depuis moins de RECORD_TTL secondes (les plus anciens sont oublies)."""
    if not isinstance(records, dict): return {}
    return {k: v for k, v in records.items() if isinstance(v, (int, float)) and now_ts - v < RECORD_TTL}
def epoch(iso):
    """Horodatage UTC. L'API renvoie CreationTime en UTC SANS suffixe : une date naive est donc UTC
    (pas l'heure locale du serveur, sinon 1 a 2 h de decalage)."""
    iso = re.sub(r"\.\d+", "", iso.replace("Z", "+00:00"))  # fractions de seconde variables
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None: dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def local(u): return u.split("@")[0].lower() if u and "@" in u else u
def is_external(addr):
    """Invite (#ext#, y compris avec l'UPN du domaine du tenant) ou domaine hors liste interne."""
    if not addr or "@" not in addr: return False
    low = addr.lower()
    if "#ext#" in low: return True
    low = low.rsplit("|", 1)[-1]  # prefixe de revendication i:0#.f|membership|
    return low.rsplit("@", 1)[1] not in INTERNAL
class GelfDown(Exception):
    """Plusieurs echecs GELF consecutifs : Graylog injoignable, on arrete sans marquer le blob comme vu."""
def gelf(fields):
    """Une connexion HTTP PAR MESSAGE (Connection: close), comme la version d'origine.
    Ne pas reutiliser la connexion : l'input GELF HTTP de Graylog en reception par lots
    (enable_bulk_receiving) accumule les corps successifs d'une meme connexion dans une seule trame ;
    au-dela de max_chunk_size (64 Ko) il coupe la connexion et jette le tout, apres avoir deja repondu 202
    a chaque requete. Constate le 17/12/2026 : 0 message indexe sur 624 envoyes avec le keep-alive."""
    data = json.dumps({k: v for k, v in fields.items() if v is not None}).encode()
    u = urllib.parse.urlparse(GELF)
    cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = cls(u.netloc, timeout=10)
    try:
        conn.request("POST", u.path or "/", body=data,
                     headers={"Content-Type": "application/json", "Connection": "close"})
        r = conn.getresponse(); r.read()
    finally:
        conn.close()
    if r.status >= 300: raise RuntimeError(f"HTTP {r.status}")

def params(ev):
    return {p.get("Name"): p.get("Value") for p in (ev.get("Parameters") or [])}

def clip(v, n=300):
    """Valeur scalaire courte ou None (jamais un objet entier)."""
    if v is None or isinstance(v, (dict, list)): return None
    s = str(v).strip()
    return s[:n] or None

def uniq_join(values, n=200):
    out = []
    for v in values:
        c = clip(v, n)
        if c and c not in out: out.append(c)
        if len(out) >= MAX_LIST: break
    return ", ".join(out) or None

def as_dicts(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []

def client_kind(ev):
    """Famille du client (heuristique sur UserAgent / acteur) pour separer telechargement humain,
    synchronisation, application de bureau et automate. A valider sur un echantillon reel."""
    if (ev.get("UserId") or "").lower() == "app@sharepoint": return "service"
    ua = (ev.get("UserAgent") or "").lower()
    if not ua: return None
    if "skydrivesync" in ua or "onedrive" in ua: return "sync_client"
    if ua.startswith(("microsoft office", "microsoft teams")): return "office_client"
    if ua.startswith("nonisv") or any(k in ua for k in ("python", "curl/", "powershell", "go-http", "okhttp", "java/")): return "api_client"
    if "mozilla/" in ua: return "browser"
    return "other"

def target_external(name):
    """1 / 0 si le destinataire est une adresse hors domaines internes ; None sinon. Descriptif seulement :
    ne pose AUCUN drapeau de detection (voir _external_share pour l'alerte historique)."""
    if not name or "@" not in str(name): return None
    return 1 if is_external(str(name)) else 0

def detail_context(ev):
    """Partages et suppressions (SharePoint / OneDrive) : chemin relatif, identifiant de partage, droit accorde."""
    if ev.get("Workload") not in FILE_WORKLOADS or ACTIVITY_CLASS.get(ev.get("Operation")) not in DETAIL_CLASSES:
        return {}
    perm = None
    for key in ("SharingType", "Permission", "PermissionType", "Role"):
        perm = perm or clip(ev.get(key), 60)
    return {
        "_m365_relative_url": clip(ev.get("SourceRelativeUrl"), 500),
        "_m365_sharing_id": clip(ev.get("UniqueSharingId"), 60),
        "_m365_permission": perm,
    }

def file_context(ev):
    """Contexte SharePoint / OneDrive : champs m365_* non sensibles (metadonnees)."""
    if ev.get("Workload") not in FILE_WORKLOADS: return {}
    name = clip(ev.get("SourceFileName"), 255)
    ext = clip(ev.get("SourceFileExtension"), 20)
    if not ext and name and "." in name: ext = name.rsplit(".", 1)[1][:20]
    managed = ev.get("IsManagedDevice")
    return {
        "_m365_site_url": clip(ev.get("SiteUrl"), 500),
        "_m365_file_name": name,
        "_m365_file_ext": ext.lower() if ext else None,
        "_m365_user_agent": clip(ev.get("UserAgent"), 160),
        "_m365_platform": clip(ev.get("Platform"), 30),
        "_m365_client_kind": client_kind(ev),
        "_m365_app_name": clip(ev.get("ApplicationDisplayName"), 120),
        "_m365_app_id": clip(ev.get("ApplicationId"), 60),
        "_m365_event_source": clip(ev.get("EventSource"), 40),
        "_m365_target_type": clip(ev.get("TargetUserOrGroupType"), 40),
        "_m365_target_name": clip(ev.get("TargetUserOrGroupName"), 200),
        "_m365_target_external": target_external(ev.get("TargetUserOrGroupName")),
        "_m365_managed_device": (1 if managed in (True, "True", "true", 1) else 0) if managed is not None else None,
        "_m365_device_name": clip(ev.get("DeviceDisplayName"), 120),
    }

def assistant_context(ev):
    """Interaction avec l'assistant M365 : contexte seulement (liste blanche), jamais le texte
    des requetes ni des reponses, meme s'il figure dans l'enregistrement."""
    data = ev.get(AI_DATA_KEY)
    if not isinstance(data, dict): data = {}
    contexts = as_dicts(data.get("Contexts"))
    resources = as_dicts(data.get("AccessedResources"))
    messages = as_dicts(data.get("Messages"))
    return {
        "_m365_ai_app_host": clip(data.get("AppHost"), 60),
        "_m365_ai_context_types": uniq_join(c.get("Type") for c in contexts),
        "_m365_ai_context_ids": uniq_join((c.get("Id") for c in contexts), 300),
        "_m365_ai_resource_urls": uniq_join((r.get("SiteUrl") for r in resources), 300),
        "_m365_ai_resource_types": uniq_join(r.get("Type") for r in resources),
        "_m365_ai_resource_count": len(resources),
        "_m365_ai_message_count": len(messages),
        "_m365_ai_flagged_count": sum(1 for m in messages if m.get("JailbreakDetected") in (True, "True", "true")),
        "_m365_ai_thread_id": clip(data.get("ThreadId"), 80),
    }

def build_message(ev):
    """Message GELF d'un enregistrement d'activite (fonction pure, testee hors ligne)."""
    op = ev.get("Operation")
    msg = {
        "version": "1.1", "host": "manage.office.com",
        "short_message": f"M365 {ev.get('Workload','?')} {op or '?'} {local(ev.get('UserId'))}",
        "timestamp": epoch(ev["CreationTime"]),
        "_event_source": "m365", "_m365_type": "activity",
        "_m365_workload": ev.get("Workload"),
        "_event_action": op,
        "_user": local(ev.get("UserId")), "_upn": ev.get("UserId"),
        "_src_ip": clean_ip(ev.get("ClientIP") or ev.get("ClientIPAddress") or ev.get("ActorIpAddress")),
        "_result": ev.get("ResultStatus"),
        "_object": ev.get("ObjectId"),
        "_m365_id": ev.get("Id"),
    }
    cls = ACTIVITY_CLASS.get(op)
    if cls:
        msg["_m365_activity_class"] = cls
    msg.update(file_context(ev))
    msg.update(detail_context(ev))
    if cls == MAIL_ITEM_CLASS:
        # minimisation : ni objet, ni dossier, ni sujet ; compte, operation et nombre d'elements seulement
        msg["_object"] = None
        n = ev.get("AffectedItems")
        msg["_m365_item_count"] = len(n) if isinstance(n, list) and n else None
    if op == AI_OPERATION:
        msg.update(assistant_context(ev))
    msg.update(enrich(ev))
    return {k: v for k, v in msg.items() if not FORBIDDEN_KEY.search(k)}
def enrich(ev):
    """Pose les flags semantiques de detection a partir de l'operation."""
    op = (ev.get("Operation") or "")
    out = {}
    # --- Exchange : regle de transfert / forwarding ---
    if op in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox"):
        pr = params(ev)
        targets = []
        for key in ("ForwardTo", "RedirectTo", "ForwardAsAttachmentTo",
                    "ForwardingSmtpAddress", "ForwardingAddress"):
            if pr.get(key):
                targets.append(str(pr[key]))
        joined = " ".join(targets)
        # adresses SMTP grossierement extraites
        addrs = [t.strip("[]<> ") for chunk in joined.replace(";", " ").split() for t in [chunk] if "@" in t]
        ext = [a for a in addrs if is_external(a)]
        if ext:
            out["_forward_external"] = 1
            out["_fwd_target"] = ", ".join(ext)[:300]
    # --- Exchange : delegation de boite ---
    if op in ("Add-MailboxPermission", "Add-RecipientPermission"):
        out["_mailbox_deleg"] = 1
        pr = params(ev)
        out["_deleg_target"] = str(pr.get("User") or pr.get("Trustee") or "")[:200] or None
    # --- SharePoint / OneDrive : partage externe / lien anonyme ---
    # NB : 'CompanyLinkCreated/Used' = lien a l'echelle de l'ORG (interne par definition)
    # -> JAMAIS un partage externe : pas de _external_share (audit FP : 248/268 FP venaient de la,
    # le domaine du tenant n'etant pas dans M365_INTERNAL_DOMAINS). Depuis la phase 2 DLP il est
    # conserve sous une etiquette distincte (_m365_link_scope=organization), sans alert_tag.
    if op in LINK_SCOPE:
        out['_m365_link_scope'] = LINK_SCOPE[op]
    if op in ("AnonymousLinkCreated", "AnonymousLinkUsed", "SecureLinkCreated",
              "AddedToSecureLink", "SharingInvitationCreated"):
        # externe seulement si invite hors domaine, ou lien anonyme (toujours risque)
        tgt = ev.get("TargetUserOrGroupName") or ev.get("UserId") or ""
        # acteur systeme SharePoint (app@sharepoint) = jamais un partage humain externe
        actor = (ev.get("UserId") or "").lower()
        if (op.startswith("Anonymous") or is_external(tgt)) and actor != "app@sharepoint":
            out["_external_share"] = 1
            out["_share_target"] = str(tgt)[:200] or None
            out["_share_file"] = ev.get("SourceFileName") or ev.get("ObjectId")
    return out

def main():
    tok = token()
    ensure_subscriptions(tok)
    st = load_state(); seen = dict.fromkeys(st.get("seen", [])); sent = 0  # dict : ordre d'insertion conserve
    records = prune_records(st.get("records", {}), datetime.now(timezone.utc).timestamp())
    now = datetime.now(timezone.utc)
    end = now.strftime("%Y-%m-%dT%H:%M:%S")
    try:
        for ct in CONTENT_TYPES:
            # fenetre : depuis le dernier passage -30 min d'overlap, borne a 24h (limite API)
            last = st.get(ct)
            start_dt = (datetime.fromisoformat(last).replace(tzinfo=timezone.utc) - timedelta(minutes=30)) if last else (now - timedelta(hours=24))
            start_dt = max(start_dt, now - timedelta(hours=24))
            start = start_dt.strftime("%Y-%m-%dT%H:%M:%S")
            url = f"{BASE}/subscriptions/content?contentType={ct}&startTime={start}&endTime={end}"
            listed = True
            while url:
                try:
                    resp = req(tok, url)
                except urllib.error.HTTPError as e:
                    # 24/12/2026 : la liste n'a pas pu etre lue jusqu'au bout : le curseur de cette famille n'avance pas
                    # (avant : il avancait quand meme, et une panne de l'API de plus de 30 min faisait perdre les blocs).
                    log(f"{ct} list KO {e.code}, curseur conserve"); listed = False; break
                blobs = json.load(resp)
                nxt = resp.headers.get("NextPageUri")
                for b in as_dicts(blobs):
                    cid = b.get("contentId")
                    if not cid or cid in seen: continue
                    try:
                        events = json.load(req(tok, b["contentUri"]))
                    except Exception as e:
                        log(f"blob KO: {e}"); continue  # pas marque vu : repris au prochain passage (overlap 30 min)
                    if not isinstance(events, list):
                        log("blob KO: contenu inattendu"); continue
                    sent += send_events(events, records)
                    seen[cid] = None  # marque vu seulement apres lecture et envoi
                url = nxt
            if listed: st[ct] = end
    finally:
        st["seen"] = list(seen)
        st["records"] = records
        save_state(st)
    log(f"OK - {sent} evenement(s) d'activite envoye(s), {STATS['doublons']} doublon(s) ignore(s)")
def send_events(events, records=None):
    """Envoie un blob ; un enregistrement mal forme est ignore (type d'erreur et Id journalises),
    3 echecs GELF consecutifs interrompent tout (GelfDown)."""
    sent = fails = 0
    for ev in events:
        if not isinstance(ev, dict) or not ev.get("CreationTime"): continue
        rid = ev.get("Id") if records is not None else None
        if rid and rid in records:
            STATS["doublons"] += 1; continue
        try:
            msg = build_message(ev)
        except Exception as e:
            log(f"event KO {ev.get('Id')}: {type(e).__name__}"); continue
        try:
            gelf(msg); sent += 1; fails = 0
            if rid: records[rid] = datetime.now(timezone.utc).timestamp()  # marque seulement apres envoi
        except Exception as e:
            fails += 1; log(f"gelf KO: {e}")
            if fails >= 3: raise GelfDown("Graylog injoignable (3 echecs consecutifs)")
    return sent
if __name__ == "__main__":
    try: main()
    except Exception as e:
        log(f"ERREUR: {e}"); sys.exit(1)
PYEOF
chmod 700 /usr/local/sbin/omni-m365-activity

cat > /etc/systemd/system/omni-m365-activity.service <<'EOF'
[Unit]
Description=Collecte O365 Management Activity (Exchange/SharePoint) -> Graylog
After=graylog-server.service
[Service]
Type=oneshot
TimeoutStartSec=30min
ExecStart=/usr/local/sbin/omni-m365-activity
EOF
cat > /etc/systemd/system/omni-m365-activity.timer <<'EOF'
[Unit]
Description=Declencheur collecte activite M365 (10 min)
[Timer]
OnBootSec=5min
OnUnitActiveSec=10min
RandomizedDelaySec=60
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now omni-m365-activity.timer >/dev/null 2>&1
echo
echo "Premiere collecte : systemctl start omni-m365-activity.service ; journalctl -u omni-m365-activity -n 5"
echo "=== 18-m365-activity.sh termine. Relancer 14 pour les widgets activite. ==="
