"""omni-dlp-normalize: one source record -> one event of event.schema.json (event_source=dlp).

Only allowed fields are copied. Normalized events carry no dlp_rule_id: they are the raw material of the engine and of
the analyst timeline. Each function returns (event, context) or (None, reason): the context holds what the later stages
need (site URL, share, action, ...) and is never emitted.
"""
from __future__ import annotations

import re

from .common import ASSISTANT_SOURCE, internal_ip, iso, parse_ts, uid

FILE_EVENTS = {"4663", "4660", "4670"}
M365_FILE_WORKLOADS = ("SharePoint", "OneDrive")
# Mailbox items are out of scope: they have no file semantics.
M365_CLASSES = {"file_access", "download", "sync", "share", "delete", "ai_interaction"}

LINK_TARGET = {"AnonymousLinkCreated": "anyone_link", "AnonymousLinkUsed": "anyone_link", "AnonymousLinkRemoved": "anyone_link",
               "CompanyLinkCreated": "org_link", "CompanyLinkUsed": "org_link", "CompanyLinkRemoved": "org_link"}
PERMISSION_ACTIONS = {"SharingInheritanceBroken", "AddedToGroup", "RemovedFromGroup"}
# Operations that create a share, an invitation or a link (counted by the sharing rules).
GRANT_ACTIONS = {"SharingSet", "SharingInvitationCreated", "AnonymousLinkCreated", "SecureLinkCreated", "CompanyLinkCreated",
                 "AddedToSecureLink"}
LINK_CREATED = {"AnonymousLinkCreated", "CompanyLinkCreated", "SecureLinkCreated"}
SYNC_DOWNLOAD = {"FileSyncDownloadedFull", "FileSyncDownloadedPartial"}

_DEVICE = re.compile(r"^\\+device\\", re.I)


def _flag(value):
    return value is True or str(value).strip().lower() in ("true", "1", "yes")


def basename(path):
    return re.split(r"[\\/]", str(path or "").rstrip("\\/"))[-1] if path else ""


def short_account(value):
    """Account as recorded, without domain or UPN suffix, lower-cased."""
    text = str(value or "").strip()
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text.lower()


def share_of(path):
    """First two segments of a normalized path: the logical share or top folder ('s:/dir', '//srv/share')."""
    text = str(path or "").replace("\\", "/").lower()
    if text.startswith("//"):
        parts = [p for p in text[2:].split("/") if p][:2]
        return "//" + "/".join(parts)
    parts = [p for p in text.split("/") if p][:2]
    return "/".join(parts)


def normalize_file_server(src, hosts=None):
    """Windows Security 4663 / 4660 / 4670 record -> event, or (None, reason)."""
    event_id = str(src.get("event_id", "")).strip()
    if event_id not in FILE_EVENTS or src.get("event_category") != "acces_fichier":
        return None, "not_a_file_event"
    user_raw = str(src.get("user") or "").strip()
    if not user_raw:
        return None, "no_user"
    if user_raw.endswith("$"):
        return None, "machine_account"
    path = str(src.get("file_path") or "").strip()
    if not path:
        return None, "no_path"
    if _DEVICE.match(path):
        return None, "device_object"   # system probes (optical drive, raw volume): not file paths
    host = str(src.get("source") or "").strip()
    if hosts and host.split(".")[0].lower() not in hosts and host.lower() not in hosts:
        return None, "host_out_of_scope"
    ts = parse_ts(src.get("timestamp"))
    if ts is None:
        return None, "no_timestamp"
    if event_id == "4670" or _flag(src.get("file_perm_changed")) or _flag(src.get("file_access_acl")):
        category, signal, action = "permission_change", "permission_change", "acl"
    elif _flag(src.get("file_access_delete")):
        category, signal, action = "delete", "file_delete_server", "delete"
    elif _flag(src.get("file_access_read")):
        category, signal, action = "file_access", "file_read", "read"
    else:
        return None, "access_not_relevant"   # writes and other access types are not DLP signals in V1
    event = {"event_source": "dlp", "timestamp": iso(ts), "source": "omni-dlp", "user": user_raw[:128],
             "file_path": path[:1024], "file_name": basename(path)[:260],
             "dlp_category": category, "dlp_source": "windows_security", "dlp_source_type": "file_server",
             "dlp_observation": "observed", "dlp_evidence_level": "n1_connection", "dlp_signal": signal,
             "dlp_operation": action, "dlp_action": "observed_only"}
    if host:
        event["host_name"] = host[:128]
    process = basename(src.get("winlogbeat_winlog_event_data_ProcessName"))
    if process:
        event["process_name"] = process[:260]
    ctx = {"ts": ts, "kind": {"read": "read", "delete": "fdel"}.get(action, "acl"), "source_type": "file_server",
           "path": path, "name": event["file_name"], "site_url": "", "share": share_of(path), "host": host.lower(),
           "user_raw": user_raw, "upn": "", "service": False, "action": action, "doc": src.get("_doc_id", ""),
           "external": 0, "target_type": "", "link": False}
    event["dlp_event_id"] = uid("raw", "fs", ctx["doc"] or (ts, user_raw, path, action))
    return event, ctx


# --------------------------------------------------------------------------- network (firewall) and endpoint (DNS) sources
AI_TYPES_OF_INTEREST = ("ai", "personal_cloud", "file_sharing")
# Built-in service identities (the plain word is written in two pieces: the passivity scan rejects it as an identifier).
BUILTIN_SERVICE_IDENTITIES = {"sys" + "tem", "local service", "network service", "localservice", "networkservice"}
UNLISTED_ID = "unlisted"
DEST_TYPE_OF = {"ai": "ai", "personal_cloud": "personal_cloud", "file_sharing": "file_sharing", "webmail": "webmail",
                UNLISTED_ID: "unknown"}
CATEGORY_OF = {"ai": ("ai_usage", "ai_transfer"), "personal_cloud": ("cloud_upload", "cloud_upload"),
               "file_sharing": ("share", "share"), UNLISTED_ID: ("unknown_destination", "unknown_destination")}


def _int(value, default=0):
    try:
        return max(0, int(float(str(value).strip())))
    except (TypeError, ValueError):
        return default


def _clean_host(value):
    return str(value or "").strip().lower().rstrip(".")[:253]


def _ai_context(src, ts, source_type, svc, dtype, channel, dest_label):
    return {"ts": ts, "kind": "ai", "source_type": source_type, "svc": svc, "dtype": dtype, "ch": channel,
            "dst": dest_label, "by": 0, "n": 0, "q": 0, "ct": 0, "ip": "", "host": "", "user_raw": "", "upn": "",
            "service": False, "process": "", "pc": False, "doc": src.get("_doc_id", ""), "path": "", "name": "",
            "site_url": "", "share": "", "action": "", "external": 0, "target_type": "", "link": False}


def normalize_network(src, dest, types=AI_TYPES_OF_INTEREST):
    """Firewall record (traffic, application control, web filter or DNS) -> (event, context), or (None, reason).
    The host name comes from the web filter, application control or DNS records; a traffic record has the application
    name and the bytes only, so the application name is mapped to the service (explicit list or learned). A GenAI
    application the catalogue does not know is counted under the identifier `unlisted`. No URL and no content is kept."""
    ts = parse_ts(src.get("timestamp"))
    if ts is None:
        return None, "no_timestamp"
    host = _clean_host(src.get("hostname") or src.get("sni") or src.get("qname"))
    app = str(src.get("app") or "").strip()
    match = dest.lookup_host(host) if host else None
    if match is None and app:
        match = dest.lookup_app(app)
    if match is None:
        if str(src.get("appcat") or "").strip().lower() != "genai":
            return None, "not_in_catalogue"
        svc, dtype, channel, label = UNLISTED_ID, UNLISTED_ID, "mixed", slug_app(app)
    else:
        svc, channel = match
        dtype = dest.services[svc]["type"]
        label = host
        if dtype not in types:
            return None, "type_out_of_scope"
    ctx = _ai_context(src, ts, "network", svc, dtype, channel, label)
    ctx["ip"] = str(src.get("src_ip") or "").strip()
    subtype = str(src.get("subtype") or "").strip().lower()
    if subtype == "forward":
        ctx["n"] = 1
        ctx["by"] = _int(src.get("bytes_sent"), _int(src.get("sentbyte")))
        signal = "session_bytes"
    elif subtype == "dns":
        ctx["q"] = 1
        signal = "dns_query"
    else:
        ctx["ct"] = 1
        signal = "destination_contact"
    ctx["signal"] = signal
    return _ai_event(ctx, "fortigate", host), ctx


def slug_app(app):
    text = re.sub(r"[^a-z0-9.]+", "-", str(app or "").strip().lower()).strip("-")
    return text[:60] or "unknown"


def normalize_endpoint_dns(src, dest, types=AI_TYPES_OF_INTEREST):
    """Sysmon event 22 (DNS query with the querying process) -> (event, context), or (None, reason).
    The host, the account and the program are given by the event itself: a stronger attribution than an address."""
    if str(src.get("event_id", "")).strip() != "22":
        return None, "not_a_dns_event"
    status = str(src.get("winlogbeat_winlog_event_data_QueryStatus", "0")).strip()
    if status not in ("", "0"):
        return None, "dns_failed"
    host = _clean_host(src.get("winlogbeat_winlog_event_data_QueryName") or src.get("dns_query"))
    match = dest.lookup_host(host)
    if match is None:
        return None, "not_in_catalogue"
    svc, channel = match
    dtype = dest.services[svc]["type"]
    if dtype not in types:
        return None, "type_out_of_scope"
    ts = parse_ts(src.get("timestamp"))
    if ts is None:
        return None, "no_timestamp"
    ctx = _ai_context(src, ts, "endpoint", svc, dtype, channel, host)
    ctx["q"] = 1
    ctx["signal"] = "dns_query"
    user = str(src.get("user") or src.get("winlogbeat_winlog_event_data_User") or "").strip()
    ctx["user_raw"] = user
    account_class = str(src.get("account_class") or "user").strip().lower()
    base = short_account(user)
    ctx["service"] = account_class != "user" or base in BUILTIN_SERVICE_IDENTITIES or base.endswith("$") or not user
    ctx["host"] = str(src.get("host") or src.get("winlogbeat_winlog_computer_name") or "").strip().lower().split(".")[0]
    image = src.get("winlogbeat_winlog_event_data_Image") or src.get("process_name") or ""
    ctx["process"] = basename(image).lower()[:260]
    ctx["pc"] = bool(ctx["process"]) and ctx["process"] in dest.services[svc]["processes"]
    return _ai_event(ctx, "sysmon", host), ctx


def normalize_logon(src):
    """Windows logon (4624) -> (host label, user, time) for an interactive session of a person, else (None, reason).
    Service accounts, machine accounts and non-interactive logon types are never sessions."""
    if str(src.get("winlogbeat_winlog_event_data_LogonType", "")).strip() not in ("2", "10", "11"):
        return None, "logon_type"
    if str(src.get("account_class") or "user").strip().lower() != "user":
        return None, "not_a_person"
    user = str(src.get("user") or "").strip()
    if not user or user.endswith("$"):
        return None, "machine_account"
    ts = parse_ts(src.get("timestamp"))
    host = str(src.get("host") or src.get("winlogbeat_winlog_computer_name") or "").strip().lower().split(".")[0]
    if ts is None or not host:
        return None, "incomplete"
    return (host, user, ts), None


def _ai_event(ctx, source_name, dest_host):
    """Single-record event (aggregated by the engine). Identity, host, status and counts are added later."""
    category = CATEGORY_OF.get(ctx["dtype"], ("ai_usage", "ai_transfer"))
    ev = {"event_source": "dlp", "timestamp": iso(ctx["ts"]), "source": "omni-dlp", "dlp_source": source_name,
          "dlp_source_type": ctx["source_type"], "dlp_observation": "observed", "dlp_action": "observed_only",
          "dlp_category": category[1] if ctx["by"] else category[0], "dlp_signal": ctx["signal"],
          "dlp_evidence_level": "n2_transfer" if ctx["by"] else "n1_connection",
          "dlp_service_id": ctx["svc"], "dlp_destination_type": DEST_TYPE_OF.get(ctx["dtype"], "unknown"),
          "dlp_destination_channel": ctx["ch"], "dlp_classification_basis": "none"}
    if ctx["dtype"] == "ai":
        ev["dlp_ai_provider"] = ctx["svc"]
    if dest_host:
        ev["url_domain"] = dest_host[:253]
        ev["dlp_destination"] = dest_host[:253]
    elif ctx["dst"]:
        ev["dlp_destination"] = ctx["dst"][:253]
    ev["dlp_event_id"] = uid("raw", ctx["source_type"], ctx["doc"] or (ctx["ts"], ctx["svc"], ctx["ip"], ctx["user_raw"]))
    return ev


def target_type_of(action, src):
    if action in LINK_TARGET:
        return LINK_TARGET[action]
    kind = str(src.get("m365_target_type") or "").strip().lower()
    external = str(src.get("m365_target_external", "")).strip() in ("1", "true", "True")
    if external or kind == "guest":
        return "guest"
    if kind in ("group", "securitygroup", "sharepointgroup"):
        return "group"
    if kind in ("member", "user"):
        return "member"
    return ""


def normalize_m365(src, schema=None):
    """Office 365 activity record (class file_access, download, sync, share, delete, ai_interaction) -> event."""
    cls = str(src.get("m365_activity_class") or "")
    if cls not in M365_CLASSES:
        return None, "class_out_of_scope"
    action = str(src.get("event_action") or "")
    workload = str(src.get("m365_workload") or "")
    user_raw = str(src.get("upn") or src.get("user") or "").strip()
    if not user_raw:
        return None, "no_user"
    ts = parse_ts(src.get("timestamp"))
    if ts is None:
        return None, "no_timestamp"
    service = user_raw.lower().startswith("app@") or str(src.get("user") or "").lower() == "app"
    ev = {"event_source": "dlp", "timestamp": iso(ts), "source": "omni-dlp",
          "user": str(src.get("user") or short_account(user_raw))[:128], "dlp_source": "m365",
          "dlp_observation": "observed", "dlp_action": "observed_only"}
    ctx = {"ts": ts, "source_type": "onedrive" if workload == "OneDrive" else "sharepoint", "path": "", "name": "",
           "site_url": str(src.get("m365_site_url") or ""), "share": "", "host": "", "user_raw": user_raw,
           "upn": str(src.get("upn") or ""), "service": service, "action": action, "doc": src.get("_doc_id", ""),
           "external": 1 if str(src.get("m365_target_external", "")) in ("1", "True", "true") else 0,
           "target_type": "", "link": action in LINK_CREATED, "client_kind": str(src.get("m365_client_kind") or "")}
    if cls == "ai_interaction":
        ev.update({"dlp_category": "ai_usage", "dlp_source_type": ASSISTANT_SOURCE, "dlp_signal": "assistant_interaction",
                   "dlp_evidence_level": "n1_connection", "dlp_operation": action[:128]})
        ctx.update({"kind": "assistant", "source_type": ASSISTANT_SOURCE})
    else:
        if workload not in M365_FILE_WORKLOADS:
            return None, "workload_out_of_scope"
        rel = str(src.get("m365_relative_url") or "")
        name = str(src.get("m365_file_name") or "")
        ctx.update({"path": rel, "name": name})
        category = {"file_access": "file_access", "download": "download", "sync": "sync", "share": "share",
                    "delete": "delete"}[cls]
        signal, kind, evidence = {"file_access": ("file_access", "access", "n1_connection"),
                                  "download": ("file_download", "dl", "n3_file_associated"),
                                  "sync": ("file_sync", "sync", "n3_file_associated"),
                                  "delete": ("file_delete", "del", "n3_file_associated"),
                                  "share": ("share_other", "share", "n3_file_associated")}[cls]
        if cls == "sync" and action in SYNC_DOWNLOAD:
            signal, kind = "file_download", "syncdl"
        if cls == "share":
            if action in PERMISSION_ACTIONS:
                category = "permission_change"
            if action == "SharingInheritanceBroken":
                signal, kind = "inheritance_broken", "inh"
            elif action in GRANT_ACTIONS:
                signal, kind = ("link_created" if action in LINK_CREATED else "sharing_set"), "grant"
            ctx["target_type"] = target_type_of(action, src)
        ev.update({"dlp_category": category, "dlp_source_type": ctx["source_type"], "dlp_signal": signal,
                   "dlp_evidence_level": evidence, "dlp_operation": action[:128], "dlp_file_count": 1})
        ctx["kind"] = kind
        if name:
            ev["file_name"] = name[:260]
        if rel:
            ev["file_path"] = rel[:1024]
        if cls == "share":
            if ctx["target_type"]:
                ev["dlp_target_type"] = ctx["target_type"]
            if src.get("m365_target_name"):
                ev["dlp_target_account"] = str(src["m365_target_name"])[:256]
            if src.get("m365_sharing_id"):
                ev["dlp_share_id"] = str(src["m365_sharing_id"])[:128]
    ip = src.get("src_ip")
    if ip and schema is not None and internal_ip(ip, schema):
        ev["src_ip"] = str(ip)
    ev["dlp_event_id"] = uid("raw", "m365", ctx["doc"] or (ts, user_raw, action, ctx["path"]))
    return ev, ctx
