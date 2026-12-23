"""OMNI-DLP engine, AI sources: firewall and endpoint DNS records, destination catalogue, host-to-person attribution, the
AI / personal-cloud / file-sharing / unlisted-service rules and the chains. Offline, standard library plus pytest.
Every user, host, address, domain and application below is fictional (documentation ranges and `.example` names).
"""
from __future__ import annotations

import ast
import json
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
os.environ["OMNI_DLP_CATALOGUE"] = str(ROOT / "docs" / "dlp" / "rules-catalogue.json")
os.environ["OMNI_DLP_SCHEMA"] = str(ROOT / "docs" / "dlp" / "schema" / "event.schema.json")
sys.path.insert(0, str(ROOT / "deploye" / "lib" / "omni-siem"))
from omni_dlp import engine as eng  # noqa: E402
from omni_dlp.common import Settings, index_ts, load_json, parse_ts, validate_event  # noqa: E402
from omni_dlp.correlate import EVALUATED, NOT_EVALUATED  # noqa: E402
from omni_dlp.destinations import Destinations  # noqa: E402
from omni_dlp.identity import DhcpTable, HostSessions  # noqa: E402
from omni_dlp.normalize import normalize_endpoint_dns, normalize_logon, normalize_network  # noqa: E402
from omni_dlp.transport import OpenSearchReader  # noqa: E402

DLP = ROOT / "docs" / "dlp"
CATALOGUE = load_json(DLP / "rules-catalogue.json")
SCHEMA = load_json(DLP / "schema" / "event.schema.json")
T0 = parse_ts("2026-12-01 08:00:00.000")
MIB = 1024 * 1024
_COUNTER = [0]

DEST = {
    "schema_version": 1, "defaults": {"unlisted_status": "unknown"},
    "groups": {"g-research": {"kind": "user", "members": ["carol"]}, "g-kiosk": {"kind": "host", "members": ["ws-kiosk-01"]},
               "g-dir": {"kind": "host", "directory_group": "Directory-Group-X"}},
    "services": [
        {"id": "ai-provider-a", "label": "A", "type": "ai", "status": "personal", "account_scope": "mixed",
         "domains": [{"pattern": "chat.ai-provider-a.example", "match": "exact", "channel": "web_ui"},
                     {"pattern": "api.ai-provider-a.example", "match": "exact", "channel": "api"}],
         "apps": [{"name": "ProviderA", "channel": "web_ui"}, {"name": "ProviderA.API", "channel": "api"}],
         "overrides": [{"scope": {"type": "group", "id": "g-research"}, "status": "conditional", "expires": "2099-01-01"},
                       {"scope": {"type": "host", "id": "ws-old-01"}, "status": "authorized", "expires": "2020-01-01"}]},
        {"id": "ai-provider-b", "label": "B", "type": "ai", "status": "unknown", "account_scope": "business_only",
         "domains": [{"pattern": "assistant-b.example", "match": "suffix", "channel": "web_ui"}],
         "apps": [{"name": "ProviderB", "channel": "web_ui"}]},
        {"id": "ai-provider-c", "label": "C", "type": "ai", "status": "conditional", "account_scope": "business_only",
         "conditions": {"max_classification": "CONFIDENTIEL"},
         "domains": [{"pattern": "c.ai-provider-c.example", "match": "exact", "channel": "web_ui"}],
         "apps": [{"name": "ProviderC", "channel": "web_ui"}]},
        {"id": "ai-provider-d", "label": "D", "type": "ai", "status": "authorized", "account_scope": "business_only",
         "domains": [{"pattern": "d.ai-provider-d.example", "match": "exact", "channel": "web_ui"}],
         "apps": [{"name": "ProviderD", "channel": "web_ui"}]},
        {"id": "ai-provider-e", "label": "E", "type": "ai", "status": "unknown", "account_scope": "business_only",
         "domains": [{"pattern": "e.ai-provider-e.example", "match": "exact", "channel": "web_ui"}]},
        {"id": "ai-provider-f", "label": "F", "type": "ai", "status": "unknown", "account_scope": "business_only",
         "domains": [{"pattern": "f.ai-provider-f.example", "match": "exact", "channel": "web_ui"}]},
        {"id": "cloud-a", "label": "Cloud A", "type": "personal_cloud", "status": "personal", "account_scope": "personal_only",
         "domains": [{"pattern": "files.cloud-a.example", "match": "suffix", "channel": "app"}],
         "processes": ["cloud-a-sync.exe"], "apps": [{"name": "CloudA", "channel": "app"}]},
        {"id": "share-a", "label": "Share A", "type": "file_sharing", "status": "unauthorized", "account_scope": "personal_only",
         "domains": [{"pattern": "send.share-a.example", "match": "exact", "channel": "web_ui"}],
         "apps": [{"name": "ShareA", "channel": "web_ui"}]},
        {"id": "webmail-a", "label": "Webmail A", "type": "webmail", "status": "personal", "account_scope": "personal_only",
         "domains": [{"pattern": "mail.webmail-a.example", "match": "exact"}]},
    ]}
CLASSIFICATION = {
    "schema_version": 1, "default_level": "INTERNE",
    "rules": [
        {"id": "finance", "level": "CONFIDENTIEL", "applies_to": ["file_server"], "match": {"path_prefix": ["s:/finance/"]},
         "justification": "Accounting documents."},
        {"id": "board", "level": "STRICTEMENT_CONFIDENTIEL", "applies_to": ["file_server"], "match": {"path_prefix": ["s:/board/"]},
         "justification": "Board documents."}]}
DHCP = ("ip,hostname,mac\n192.0.2.10,\"ws-alpha-01\",\"00:00:5e:00:53:01\"\n192.0.2.11,\"ws-bravo-02\",\"00:00:5e:00:53:02\"\n"
        "192.0.2.20,\"ws-kiosk-01\",\"00:00:5e:00:53:03\"\n192.0.2.30,\"siem-01\",\"00:00:5e:00:53:04\"\n"
        "192.0.2.12,\"ws-carol-03\",\"00:00:5e:00:53:05\"\n")
SOURCES_ON = {"sources": {"network": {"enabled": True}, "endpoint": {"enabled": True}}}


def _doc():
    _COUNTER[0] += 1
    return f"ai-doc-{_COUNTER[0]}"


def ai_engine(site=None, exceptions=None, dest=DEST, now=T0):
    cfg = dict(SOURCES_ON)
    cfg.update(site or {})
    engine = eng.Engine(Settings(CATALOGUE, cfg, CLASSIFICATION, exceptions or {}, {}, {}, dest), SCHEMA, now=now)
    engine.set_address_table(DHCP)
    return engine


def _stamp(src, at):
    src.update({"timestamp": index_ts(at), "gl2_receive_timestamp": index_ts(at + 5), "_doc_id": _doc()})
    src["_recv"] = parse_ts(src["gl2_receive_timestamp"])
    return src


def traffic(ip, app, sent, at, appcat="GenAI", keyword=False):
    src = {"subtype": "forward", "app": app, "appcat": appcat, "src_ip": ip}
    src["sentbyte" if keyword else "bytes_sent"] = str(sent) if keyword else sent
    return ("network", _stamp(src, at))


def appctrl(ip, host, app, at, subtype="app-ctrl"):
    return ("network", _stamp({"subtype": subtype, "app": app, "appcat": "GenAI", "src_ip": ip, "hostname": host}, at))


def fw_dns(ip, qname, at):
    return ("network", _stamp({"subtype": "dns", "qname": qname, "src_ip": ip}, at))


def dns22(user, host, domain, at, process="browser.exe", account_class="user", status="0"):
    src = {"event_id": "22", "user": user, "host": host, "account_class": account_class, "process_name": process,
           "winlogbeat_winlog_event_data_QueryName": domain, "winlogbeat_winlog_event_data_QueryStatus": status,
           "winlogbeat_winlog_event_data_Image": "C:\\Program Files\\App\\" + process}
    return ("endpoint", _stamp(src, at))


def logon(user, host, at, logon_type="2", account_class="user"):
    src = {"user": user, "host": host + ".corp.example", "account_class": account_class,
           "winlogbeat_winlog_event_data_LogonType": logon_type}
    return ("logon", _stamp(src, at - 5))


def file_read(user, path, at):
    src = {"timestamp": index_ts(at), "gl2_receive_timestamp": index_ts(at + 5), "user": user, "source": "fs01", "event_id": "4663",
           "event_category": "acces_fichier", "file_path": path, "file_access_read": True, "_doc_id": _doc()}
    src["_recv"] = parse_ts(src["gl2_receive_timestamp"])
    return ("windows_security", src)


def rules_of(events, rule_id):
    return [e for e in events if e.get("dlp_rule_id") == rule_id]


def raw_ai(events):
    return [e for e in events if not e.get("dlp_rule_id") and e.get("dlp_service_id")]


ALICE = [logon("alice", "ws-alpha-01", T0 - 3600)]


# --------------------------------------------------------------------------- destination catalogue
def test_catalogue_matches_exact_suffix_apps_and_overrides():
    d = Destinations(DEST)
    assert d.lookup_host("CHAT.ai-provider-a.example.") == ("ai-provider-a", "web_ui")
    assert d.lookup_host("api.ai-provider-a.example") == ("ai-provider-a", "api")
    assert d.lookup_host("x.y.assistant-b.example") == ("ai-provider-b", "web_ui")
    assert d.lookup_host("assistant-b.example") == ("ai-provider-b", "web_ui")
    assert d.lookup_host("notassistant-b.example") is None and d.lookup_host("elsewhere.example") is None
    assert d.lookup_app("providera.api") == ("ai-provider-a", "api")
    d.learn("LearnedApp", "ai-provider-e", "web_ui")
    assert d.lookup_app("learnedapp") == ("ai-provider-e", "web_ui")
    assert d.status("ai-provider-a", "ws-alpha-01", "alice", "2026-12-01") == "personal"
    assert d.status("ai-provider-a", "ws-alpha-01", "carol", "2026-12-01") == "conditional"            # group override
    assert d.status("ai-provider-a", "ws-old-01", "alice", "2026-12-01") == "personal"                 # expired override
    assert d.status("ai-provider-a", "ws-old-01", "alice", "2019-01-01") == "authorized"
    assert d.status("missing", "h", "u", "2026-12-01") == "unknown"
    exact, suffix, apps = d.terms(("personal_cloud",))
    assert suffix == ["files.cloud-a.example"] and exact == [] and apps == ["clouda"]


def test_learned_applications_are_bounded():
    d = Destinations(DEST)
    for i in range(700):
        d.learn(f"app{i}", "ai-provider-e", "web_ui")
    assert len(d.learned) == 500


def test_empty_catalogue_matches_nothing():
    d = Destinations({})
    assert d.lookup_host("chat.ai-provider-a.example") is None and not d.services


# --------------------------------------------------------------------------- normalization
def test_network_traffic_converts_keyword_bytes_and_maps_the_application():
    event, ctx = normalize_network(traffic("192.0.2.10", "ProviderA", 3 * MIB, T0, keyword=True)[1], Destinations(DEST))
    assert ctx["by"] == 3 * MIB and ctx["n"] == 1 and ctx["svc"] == "ai-provider-a" and ctx["ch"] == "web_ui"
    assert event["dlp_service_id"] == "ai-provider-a" and event["dlp_ai_provider"] == "ai-provider-a"
    assert event["dlp_evidence_level"] == "n2_transfer" and event["dlp_source_type"] == "network"
    bad, _ = normalize_network(traffic("192.0.2.10", "ProviderA", "not-a-number", T0, keyword=True)[1], Destinations(DEST))
    assert bad["dlp_evidence_level"] == "n1_connection"          # unreadable byte count is zero, never an exception


def test_network_contact_dns_and_unlisted_records():
    d = Destinations(DEST)
    event, ctx = normalize_network(appctrl("192.0.2.10", "chat.ai-provider-a.example", "ProviderA", T0)[1], d)
    assert ctx["ct"] == 1 and ctx["n"] == 0 and event["dlp_signal"] == "destination_contact"
    assert "url" not in event and event["url_domain"] == "chat.ai-provider-a.example"
    event, ctx = normalize_network(fw_dns("192.0.2.10", "files.cloud-a.example", T0)[1], d)
    assert ctx["q"] == 1 and ctx["dtype"] == "personal_cloud" and event["dlp_category"] == "cloud_upload"
    event, ctx = normalize_network(traffic("192.0.2.10", "Unknown Bot.v2", 5 * MIB, T0)[1], d)
    assert ctx["svc"] == "unlisted" and event["dlp_service_id"] == "unlisted" and event["dlp_destination_type"] == "unknown"
    assert "dlp_ai_provider" not in event and event["dlp_category"] == "unknown_destination"
    assert normalize_network(traffic("192.0.2.10", "Plain App", MIB, T0, appcat="Business")[1], d) == (None, "not_in_catalogue")


def test_endpoint_dns_gives_host_user_and_process_and_skips_failures_and_service_accounts():
    d = Destinations(DEST)
    event, ctx = normalize_endpoint_dns(dns22("CORP\\alice", "ws-alpha-01.corp.example", "chat.ai-provider-a.example", T0)[1], d)
    assert ctx["host"] == "ws-alpha-01" and ctx["process"] == "browser.exe" and ctx["q"] == 1 and not ctx["service"]
    assert event["dlp_source_type"] == "endpoint" and event["dlp_signal"] == "dns_query"
    assert normalize_endpoint_dns(dns22("CORP\\alice", "h", "chat.ai-provider-a.example", T0, status="9003")[1], d)[0] is None
    assert normalize_endpoint_dns(dns22("CORP\\alice", "h", "elsewhere.example", T0)[1], d) == (None, "not_in_catalogue")
    _, ctx = normalize_endpoint_dns(dns22("NT AUTHORITY\\Local Service", "h", "chat.ai-provider-a.example", T0,
                                          account_class="service")[1], d)
    assert ctx["service"]
    _, ctx = normalize_endpoint_dns(dns22("CORP\\alice", "h", "files.cloud-a.example", T0, process="Cloud-A-Sync.exe")[1], d)
    assert ctx["pc"]


def test_logons_only_count_people_on_interactive_types():
    assert normalize_logon(logon("alice", "ws-alpha-01", T0)[1])[0][:2] == ("ws-alpha-01", "alice")
    for kind in ("3", "4", "5", "7", "9"):
        assert normalize_logon(logon("alice", "ws-alpha-01", T0, logon_type=kind)[1])[0] is None
    assert normalize_logon(logon("svc-x", "ws-alpha-01", T0, account_class="service")[1])[0] is None
    assert normalize_logon(logon("ws-alpha-01$", "ws-alpha-01", T0)[1])[0] is None


def test_address_table_and_sessions_are_pure_and_bounded():
    table = DhcpTable.from_csv(DHCP)
    assert table.host_of("192.0.2.10") == "ws-alpha-01" and table.host_of("203.0.113.9") == ""
    sessions = HostSessions(3600)
    sessions.add("WS-A.corp.example", "alice", T0)
    assert sessions.resolve("ws-a", T0 + 60) == ("alice", "deterministic")
    assert sessions.resolve("ws-a", T0 + 7200) == ("", "unknown")            # outside the look-back window
    assert sessions.resolve("ws-a", T0 - 60) == ("", "unknown")              # a logon after the event does not count
    sessions.add("ws-a", "bob", T0 + 30)
    assert sessions.resolve("ws-a", T0 + 60) == ("bob", "ambiguous")
    for i in range(500):
        sessions.add("ws-b", f"u{i}", T0 + i)
    assert sessions.size() < 300


# --------------------------------------------------------------------------- attribution through the engine
def test_attribution_deterministic_ambiguous_and_unknown():
    e = ai_engine()
    out = e.process(ALICE + [logon("bob", "ws-bravo-02", T0 - 600), logon("carol", "ws-bravo-02", T0 - 300),
                             traffic("192.0.2.10", "ProviderB", 2 * MIB, T0),            # one user on the host
                             traffic("192.0.2.11", "ProviderB", 2 * MIB, T0),            # two users on the host
                             traffic("192.0.2.20", "ProviderB", 2 * MIB, T0),            # a host without any session
                             traffic("203.0.113.9", "ProviderB", 2 * MIB, T0)],          # an address without a lease
                    T0 + 100)
    by_host = {}
    for x in raw_ai(out):
        by_host.setdefault(x.get("host_name") or x.get("src_ip", ""), []).append(x)
    assert [(x["dlp_attribution"], x["dlp_identity_key"]) for x in by_host["ws-alpha-01"]] == [("deterministic", "alice")]
    assert sorted((x["dlp_attribution"], x["dlp_identity_key"]) for x in by_host["ws-bravo-02"]) == [("ambiguous", "bob"), ("ambiguous", "carol")]
    assert [(x["dlp_attribution"], x["dlp_identity_key"]) for x in by_host["ws-kiosk-01"]] == [("unknown", "host:ws-kiosk-01")]
    assert any(x["dlp_identity_key"] == "ip:203.0.113.9" and x["dlp_attribution"] == "unknown" for x in raw_ai(out))
    assert {x["dlp_attribution"] for x in raw_ai(out)} == {"deterministic", "ambiguous", "unknown"}
    assert all(validate_event(x, SCHEMA) == [] for x in out), [validate_event(x, SCHEMA) for x in out if validate_event(x, SCHEMA)]


def test_a_host_with_many_recent_users_is_attributed_to_the_host_not_to_a_list_of_people():
    e = ai_engine()
    crowd = [logon(f"user{i}", "ws-bravo-02", T0 - 600 + i) for i in range(6)]
    out = e.process(crowd + [traffic("192.0.2.11", "ProviderB", 2 * MIB, T0)], T0 + 100)
    assert [(x["dlp_identity_key"], x["dlp_attribution"]) for x in raw_ai(out)] == [("host:ws-bravo-02", "ambiguous")]


def test_unknown_and_ambiguous_attribution_never_rise_above_a_hypothesis():
    e = ai_engine()
    hits = ALICE + [logon("bob", "ws-alpha-01", T0 - 300)] + [traffic("192.0.2.10", "ProviderA", 3 * MIB, T0 + i) for i in range(3)]
    out = e.process(hits, T0 + 100)
    found = rules_of(out, "DLP-009")
    assert found and all(x["dlp_observation"] == "hypothesis" and x["dlp_severity"] == "INFO" and x["dlp_confidence"] <= 45
                         for x in found)
    assert {x["dlp_attribution"] for x in found} == {"ambiguous"} and {x["dlp_identity_key"] for x in found} == {"alice", "bob"}


# --------------------------------------------------------------------------- DLP-009
def test_dlp009_transfer_to_a_catalogue_ai_service():
    e = ai_engine()
    out = e.process(ALICE + [traffic("192.0.2.10", "ProviderA", 2 * MIB, T0 + 30)], T0 + 100)
    found = rules_of(out, "DLP-009")
    assert len(found) == 1
    x = found[0]
    assert x["dlp_evidence_level"] == "n2_transfer" and x["dlp_observation"] == "observed" and x["dlp_severity"] == "INFO"
    assert x["dlp_service_id"] == "ai-provider-a" and x["dlp_ai_provider"] == "ai-provider-a" and x["dlp_ai_status"] == "personal"
    assert x["dlp_destination_channel"] == "web_ui" and x["dlp_bytes_transferred"] == 2 * MIB and x["dlp_session_count"] == 1
    assert x["dlp_attribution"] == "deterministic" and x["dlp_identity_key"] == "alice" and x["dlp_source_type"] == "network"
    assert x["dlp_confidence"] <= 65
    assert validate_event(x, SCHEMA) == [] and "dlp_file_count" not in x
    parts = json.loads(x["dlp_score_breakdown"])
    assert parts["destination_contact"] == 8 and parts["outbound_volume"] == 15 and parts["account_scope_mixed"] == -8


def test_dlp009_does_not_trigger_below_the_threshold_for_api_or_authorized_services():
    e = ai_engine()
    out = e.process(ALICE + [traffic("192.0.2.10", "ProviderA", 100 * 1024, T0),               # below 1 MiB
                             traffic("192.0.2.10", "ProviderA.API", 20 * MIB, T0 + 5),          # API channel: excluded by default
                             traffic("192.0.2.10", "ProviderD", 20 * MIB, T0 + 9)],             # authorized service
                    T0 + 100)
    assert rules_of(out, "DLP-009") == []
    assert raw_ai(out)                                                                           # the activity is still recorded
    included = ai_engine(site={"rules": {"DLP-009": {"thresholds": {"channels": ["web_ui", "app", "mixed", "api"]}}}})
    out = included.process(ALICE + [traffic("192.0.2.10", "ProviderA.API", 20 * MIB, T0)], T0 + 100)
    assert rules_of(out, "DLP-009")


def test_dlp009_application_learned_from_a_host_name_record():
    e = ai_engine()
    out = e.process(ALICE + [appctrl("192.0.2.10", "e.ai-provider-e.example", "Learned.Thing", T0),
                             traffic("192.0.2.10", "Learned.Thing", 2 * MIB, T0 + 10)], T0 + 100)
    assert [x["dlp_service_id"] for x in rules_of(out, "DLP-009")] == ["ai-provider-e"]


def test_dlp009_disabled_rule_and_opt_in_sources():
    e = ai_engine(site={"rules": {"DLP-009": {"state": "disabled"}}})
    assert rules_of(e.process(ALICE + [traffic("192.0.2.10", "ProviderA", 2 * MIB, T0)], T0 + 100), "DLP-009") == []
    off = eng.Engine(Settings(CATALOGUE, {}, CLASSIFICATION, {}, {}, {}, DEST), SCHEMA, now=T0)        # sources not enabled
    off.set_address_table(DHCP)
    out = off.process(ALICE + [traffic("192.0.2.10", "ProviderA", 2 * MIB, T0), dns22("CORP\\alice", "h", "chat.ai-provider-a.example", T0)],
                      T0 + 100)
    assert out == [] and off.counts["dropped"]["source_off"] == 2


# --------------------------------------------------------------------------- DLP-027 and DLP-028
def test_dlp027_unauthorized_ai_service_from_dns_with_the_policy_status():
    e = ai_engine()
    hits = [dns22("CORP\\alice", "ws-alpha-01.corp.example", "chat.ai-provider-a.example", T0 + i * 60) for i in range(3)]
    found = rules_of(e.process(hits, T0 + 600), "DLP-027")
    assert len(found) == 1
    x = found[0]
    assert x["dlp_evidence_level"] == "n1_connection" and x["dlp_confidence"] <= 40 and x["dlp_severity"] == "INFO"
    assert x["dlp_source_type"] == "endpoint" and x["dlp_ai_status"] == "personal" and x["dlp_attribution"] == "deterministic"
    assert "dlp_bytes_transferred" not in x and x["dlp_session_count"] == 3
    assert validate_event(x, SCHEMA) == []


def test_dlp027_does_not_trigger_for_unknown_status_few_queries_or_a_policy_override():
    e = ai_engine()
    unknown = [dns22("CORP\\alice", "ws-alpha-01.corp.example", "x.assistant-b.example", T0 + i) for i in range(10)]
    few = [dns22("CORP\\alice", "ws-alpha-01.corp.example", "chat.ai-provider-a.example", T0 + i) for i in range(2)]
    pilot = [dns22("CORP\\carol", "ws-carol-03.corp.example", "chat.ai-provider-a.example", T0 + i) for i in range(5)]
    assert rules_of(e.process(unknown + few + pilot, T0 + 600), "DLP-027") == []


def test_dlp027_service_account_dns_is_recorded_but_never_attributed_a_finding():
    e = ai_engine()
    hits = [dns22("NT AUTHORITY\\Network Service", "srv-01.corp.example", "chat.ai-provider-a.example", T0 + i, account_class="service")
            for i in range(6)]
    out = e.process(hits, T0 + 600)
    assert rules_of(out, "DLP-027") == [] and all(x["dlp_attribution"] == "unknown" for x in raw_ai(out))


def test_dlp028_unusual_volume_of_queries_or_many_services():
    e = ai_engine()
    many = [dns22("CORP\\alice", "ws-alpha-01.corp.example", "x.assistant-b.example", T0 + i * 600) for i in range(45)]
    found = rules_of(e.process(many, T0 + 40000), "DLP-028")
    assert found and found[0]["dlp_evidence_level"] == "n1_connection" and found[0]["dlp_severity"] == "INFO"
    assert validate_event(found[0], SCHEMA) == []
    spread = ai_engine()
    four = [dns22("CORP\\alice", "ws-alpha-01.corp.example", d, T0 + i * 60) for i, d in enumerate(
        ["x.assistant-b.example", "c.ai-provider-c.example", "e.ai-provider-e.example", "f.ai-provider-f.example"])]
    assert rules_of(spread.process(four, T0 + 600), "DLP-028")
    quiet = ai_engine()
    assert rules_of(quiet.process([dns22("CORP\\alice", "ws-alpha-01.corp.example", "x.assistant-b.example", T0 + i * 600)
                                   for i in range(30)], T0 + 40000), "DLP-028") == []


# --------------------------------------------------------------------------- DLP-032
def test_dlp032_unlisted_genai_application_receiving_data():
    e = ai_engine()
    big = [traffic("192.0.2.10", "Unlisted.Bot", 30 * MIB, T0 + i * 60) for i in range(4)]       # 120 MiB in 4 minutes
    out = e.process(ALICE + big, T0 + 600)
    found = rules_of(out, "DLP-032")
    assert len(found) == 1 and found[0]["dlp_service_id"] == "unlisted" and found[0]["dlp_evidence_level"] == "n2_transfer"
    assert found[0]["dlp_destination_type"] == "unknown" and found[0]["dlp_category"] == "unknown_destination"
    assert validate_event(found[0], SCHEMA) == []
    small = ai_engine().process(ALICE + [traffic("192.0.2.10", "Unlisted.Bot", 40 * MIB, T0)], T0 + 600)
    assert rules_of(small, "DLP-032") == [] and any(x["dlp_service_id"] == "unlisted" for x in raw_ai(small))
    listed = ai_engine().process(ALICE + [traffic("192.0.2.10", "ProviderB", 300 * MIB, T0)], T0 + 600)
    assert rules_of(listed, "DLP-032") == []        # a catalogue service is never an unlisted one


# --------------------------------------------------------------------------- DLP-003, DLP-005, DLP-012
def test_dlp003_and_dlp005_by_bytes_and_by_dns_when_no_byte_count_exists():
    e = ai_engine()
    out = e.process(ALICE + [traffic("192.0.2.10", "CloudA", 60 * MIB, T0), traffic("192.0.2.10", "ShareA", 25 * MIB, T0 + 5)], T0 + 100)
    assert [x["dlp_service_id"] for x in rules_of(out, "DLP-003")] == ["cloud-a"]
    assert [x["dlp_service_id"] for x in rules_of(out, "DLP-005")] == ["share-a"]
    assert rules_of(out, "DLP-003")[0]["dlp_evidence_level"] == "n2_transfer"
    quiet = ai_engine().process(ALICE + [traffic("192.0.2.10", "CloudA", 10 * MIB, T0), traffic("192.0.2.10", "ShareA", 5 * MIB, T0)], T0 + 100)
    assert rules_of(quiet, "DLP-003") == [] and rules_of(quiet, "DLP-005") == []
    dns_only = ai_engine().process([dns22("CORP\\alice", "ws-alpha-01.corp.example", "x.files.cloud-a.example", T0 + i) for i in range(3)]
                                   + [dns22("CORP\\alice", "ws-alpha-01.corp.example", "send.share-a.example", T0 + i) for i in range(2)],
                                   T0 + 100)
    found = rules_of(dns_only, "DLP-003") + rules_of(dns_only, "DLP-005")
    assert len(found) == 2 and {x["dlp_evidence_level"] for x in found} == {"n1_connection"}
    assert all(x["dlp_confidence"] <= 40 for x in found)


def test_dlp012_sync_client_is_a_hypothesis_without_a_byte_count_and_observed_with_one():
    e = ai_engine()
    out = e.process([dns22("CORP\\alice", "ws-alpha-01.corp.example", "x.files.cloud-a.example", T0, process="cloud-a-sync.exe")], T0 + 100)
    found = rules_of(out, "DLP-012")
    assert len(found) == 1 and found[0]["dlp_observation"] == "hypothesis" and "source_silent" in found[0]["dlp_score_breakdown"]
    browser = ai_engine().process([dns22("CORP\\alice", "ws-alpha-01.corp.example", "x.files.cloud-a.example", T0, process="browser.exe")],
                                  T0 + 100)
    assert rules_of(browser, "DLP-012") == []


# --------------------------------------------------------------------------- chains
def chain_hits(file_path="S:\\Board\\plan.xlsx", file_at=T0, sent=3 * MIB, send_at=None, app="ProviderB", user="alice"):
    send_at = file_at + 600 if send_at is None else send_at
    return ALICE + [file_read(user, file_path, file_at), traffic("192.0.2.10", app, sent, send_at)]


def test_dlp029_strictly_confidential_read_then_transfer_is_probable_and_capped():
    e = ai_engine()
    found = rules_of(e.process(chain_hits(), T0 + 1200), "DLP-029")
    assert len(found) == 1
    x = found[0]
    assert x["dlp_observation"] == "probable" and x["dlp_evidence_level"] == "n3_file_associated"
    assert x["dlp_confidence"] <= 70 and x["dlp_file_classification"] == "STRICTEMENT_CONFIDENTIEL"
    assert x["dlp_service_id"] == "ai-provider-b" and x["dlp_bytes_transferred"] == 3 * MIB and x["dlp_file_count"] == 1
    parts = json.loads(x["dlp_score_breakdown"])
    assert {"sensitive_access", "destination_contact", "outbound_volume", "proximity", "chain_stage"} <= set(parts)
    assert validate_event(x, SCHEMA) == []
    for name in ("Board", "plan", "xlsx", "S:"):
        assert name not in json.dumps(x)           # no file name or path in the event


def test_chain_needs_the_order_the_window_the_level_and_a_transfer():
    cases = {
        "transfer before the read": chain_hits(send_at=T0 - 100),
        "outside the 60-minute window": chain_hits(send_at=T0 + 4000),
        "file below the minimum level": chain_hits(file_path="S:\\Other\\a.xlsx"),
        "bytes below the threshold": chain_hits(sent=200 * 1024),
        "authorized service": chain_hits(app="ProviderD"),
    }
    for label, hits in cases.items():
        out = ai_engine().process(hits, T0 + 5000)
        assert rules_of(out, "DLP-029") == [], label


def test_chain_conditional_service_inside_its_policy_cap_is_not_a_finding():
    inside = ai_engine(site={"rules": {"DLP-023": {"thresholds": {"provider_id": "ai-provider-c"}}}})
    out = inside.process(chain_hits(file_path="S:\\Finance\\a.xlsx", app="ProviderC"), T0 + 1200)
    assert rules_of(out, "DLP-023") == []                                   # CONFIDENTIEL is allowed by the service condition
    above = ai_engine(site={"rules": {"DLP-023": {"thresholds": {"provider_id": "ai-provider-c"}}}})
    assert rules_of(above.process(chain_hits(file_path="S:\\Board\\a.xlsx", app="ProviderC"), T0 + 1200), "DLP-023")


def test_chain_slot_rules_are_idle_until_a_provider_is_assigned_and_follow_the_provider():
    idle = ai_engine()
    assert rules_of(idle.process(chain_hits(file_path="S:\\Finance\\a.xlsx"), T0 + 1200), "DLP-023") == []
    assert idle.coverage()["idle_slot_rules"] == ["DLP-023", "DLP-024", "DLP-025"]
    set_a = ai_engine(site={"rules": {"DLP-023": {"thresholds": {"provider_id": "ai-provider-b"}}}})
    out = set_a.process(chain_hits(file_path="S:\\Finance\\a.xlsx"), T0 + 1200)
    assert len(rules_of(out, "DLP-023")) == 1 and rules_of(out, "DLP-024") == []
    assert set_a.coverage()["idle_slot_rules"] == ["DLP-024", "DLP-025"]
    other = ai_engine(site={"rules": {"DLP-023": {"thresholds": {"provider_id": "ai-provider-a"}}}})
    assert rules_of(other.process(chain_hits(file_path="S:\\Finance\\a.xlsx"), T0 + 1200), "DLP-023") == []


def test_chain_unlisted_ai_application_counts_for_dlp029_only():
    out = ai_engine().process(chain_hits(app="Unlisted.Bot"), T0 + 1200)
    found = rules_of(out, "DLP-029")
    assert len(found) == 1 and found[0]["dlp_service_id"] == "unlisted"


def test_chain_with_an_ambiguous_person_is_a_hypothesis_and_never_high():
    hits = chain_hits() + [logon("bob", "ws-alpha-01", T0 - 100)]
    found = rules_of(ai_engine().process(hits, T0 + 1200), "DLP-029")
    assert found and found[0]["dlp_observation"] == "hypothesis" and found[0]["dlp_severity"] == "INFO"
    assert found[0]["dlp_confidence"] <= 45


def test_dlp030_repeated_chains_in_a_week():
    e = ai_engine(site={"rules": {"DLP-023": {"thresholds": {"provider_id": "ai-provider-b"}}}})
    seen = []
    for day in range(3):
        at = T0 + day * 86400
        hits = [logon("alice", "ws-alpha-01", at - 600), file_read("alice", "S:\\Finance\\a.xlsx", at),
                traffic("192.0.2.10", "ProviderB", 3 * MIB, at + 300)]
        seen.append(e.process(hits, at + 1200))
    assert rules_of(seen[0], "DLP-023") and rules_of(seen[1], "DLP-023") and rules_of(seen[2], "DLP-023")
    assert rules_of(seen[0], "DLP-030") == [] and rules_of(seen[1], "DLP-030") == []
    third = rules_of(seen[2], "DLP-030")
    assert len(third) == 1 and third[0]["dlp_observation"] == "probable" and third[0]["dlp_evidence_level"] == "n3_file_associated"
    assert validate_event(third[0], SCHEMA) == []


# --------------------------------------------------------------------------- exceptions
def exception(kind, value, rules, expires="2099-01-01"):
    return {"schema_version": 1, "exceptions": [{"id": "x1", "rules": rules, "kind": kind, "value": value,
                                                 "reason": "A documented reason.", "owner": "owner", "expires": expires}]}


def test_exception_by_host_exempts_the_siem_server_by_design():
    hits = [logon("svc-ai", "siem-01", T0 - 600)] + [traffic("192.0.2.30", "ProviderA", 5 * MIB, T0)]
    assert rules_of(ai_engine().process(hits, T0 + 100), "DLP-009")
    exempt = ai_engine(exceptions=exception("host", "siem-01", ["DLP-009"]))
    out = exempt.process(hits, T0 + 100)
    assert rules_of(out, "DLP-009") == [] and raw_ai(out)                    # still recorded, never a finding
    other_rule = ai_engine(exceptions=exception("host", "siem-01", ["DLP-027"]))
    assert rules_of(other_rule.process(hits, T0 + 100), "DLP-009")           # the exception names its rules
    expired = ai_engine(exceptions=exception("host", "siem-01", ["DLP-009"], expires="2020-01-01"))
    assert rules_of(expired.process(hits, T0 + 100), "DLP-009")
    star = ai_engine(exceptions=exception("host", "192.0.2.30", ["*"]))      # an address names a host that has no lease
    assert rules_of(star.process(hits, T0 + 100), "DLP-009") == []


def test_exception_by_host_group_user_group_process_and_destination_service():
    hits = [logon("kim", "ws-kiosk-01", T0 - 600), traffic("192.0.2.20", "ProviderA", 5 * MIB, T0)]
    assert rules_of(ai_engine().process(hits, T0 + 100), "DLP-009")
    grouped = ai_engine(exceptions=exception("host_group", "g-kiosk", ["DLP-009"]))
    assert rules_of(grouped.process(hits, T0 + 100), "DLP-009") == [] and not grouped.unsupported
    users = ai_engine(exceptions=exception("user_group", "g-research", ["DLP-027"]))
    dns = [dns22("CORP\\carol", "ws-carol-03.corp.example", "chat.ai-provider-a.example", T0 + i) for i in range(4)]
    assert rules_of(users.process(dns, T0 + 100), "DLP-027") == []
    by_process = ai_engine(exceptions=exception("process_name", "dev-tool.exe", ["DLP-027"]))
    tool = [dns22("CORP\\alice", "ws-alpha-01.corp.example", "chat.ai-provider-a.example", T0 + i, process="dev-tool.exe") for i in range(4)]
    assert rules_of(by_process.process(tool, T0 + 100), "DLP-027") == []
    assert rules_of(ai_engine().process(tool, T0 + 100), "DLP-027")
    by_service = ai_engine(exceptions=exception("destination_service", "ai-provider-a", ["DLP-009"]))
    assert rules_of(by_service.process(ALICE + [traffic("192.0.2.10", "ProviderA", 5 * MIB, T0)], T0 + 100), "DLP-009") == []


def test_exception_on_a_directory_group_is_reported_not_honoured():
    e = ai_engine(exceptions=exception("host_group", "g-dir", ["DLP-009"]))
    assert dict(e.unsupported) == {"host_group": 1}
    assert rules_of(e.process(ALICE + [traffic("192.0.2.10", "ProviderA", 5 * MIB, T0)], T0 + 100), "DLP-009")


# --------------------------------------------------------------------------- volume guard
def test_ten_thousand_connections_make_a_handful_of_aggregated_events():
    e = ai_engine()
    hits = ALICE + [traffic("192.0.2.10", "ProviderA", 1000, T0 + (i % 3000)) for i in range(10000)]
    out = e.process(hits, T0 + 3600)
    records = raw_ai(out)
    assert 1 <= len(records) <= 5                                   # one per 15-minute slice, not one per connection
    assert sum(x["dlp_session_count"] for x in records) == 10000
    assert sum(x["dlp_bytes_transferred"] for x in records) == 10000 * 1000
    assert len(out) < 20


def test_aggregation_is_per_person_service_channel_and_slice_and_the_guard_caps_one_pass(monkeypatch):
    e = ai_engine()
    out = e.process(ALICE + [traffic("192.0.2.10", "ProviderA", 10, T0), traffic("192.0.2.10", "ProviderB", 10, T0),
                             traffic("192.0.2.10", "ProviderA.API", 10, T0), traffic("192.0.2.10", "ProviderA", 10, T0 + 1000)],
                    T0 + 100)
    assert len(raw_ai(out)) == 4
    monkeypatch.setattr(eng, "MAX_AI_AGGREGATES", 20)
    guarded = ai_engine()
    flood = [traffic(f"198.51.100.{i}", "ProviderA", 10, T0) for i in range(1, 101)]
    out = guarded.process(flood, T0 + 100)
    assert len(raw_ai(out)) == 20 and guarded.counts["dropped"]["volume_guard"] == 80


def test_a_pass_is_idempotent_for_documents_already_seen():
    e = ai_engine()
    hits = ALICE + [traffic("192.0.2.10", "ProviderA", 2 * MIB, T0)]
    first = e.process(hits, T0 + 100)
    again = e.process(hits, T0 + 200)
    assert rules_of(first, "DLP-009") and not raw_ai(again) and not rules_of(again, "DLP-009")


# --------------------------------------------------------------------------- reader: every query is bounded and filtered
def test_queries_are_bounded_in_time_filtered_and_never_match_all():
    d = Destinations(DEST)
    for source in ("network", "endpoint", "logon"):
        text = json.dumps(OpenSearchReader.query(source, T0, T0 + 3600, d))
        assert "gl2_receive_timestamp" in text and "match_all" not in text, source
    network = json.dumps(OpenSearchReader.query("network", T0, T0 + 3600, d))
    assert "GenAI" in network and "case_insensitive" in network and "chat.ai-provider-a.example" in network
    assert "*.assistant-b.example" in network and '"terms": {"app"' in network
    endpoint = json.dumps(OpenSearchReader.query("endpoint", T0, T0 + 3600, d))
    assert '"event_id": "22"' in endpoint and "winlogbeat_winlog_event_data_QueryName" in endpoint
    logon_query = json.dumps(OpenSearchReader.query("logon", T0, T0 + 3600, d))
    assert '"4624"' in logon_query and '["2", "10", "11"]' in logon_query
    assert json.dumps(OpenSearchReader.query("endpoint", T0, T0 + 3600, None)).count("match_none") == 1


def test_reader_issues_no_request_for_firewall_or_endpoint_without_a_catalogue(monkeypatch):
    reader = OpenSearchReader("http://127.0.0.1:9")
    calls = []
    monkeypatch.setattr(reader, "_search", lambda index, body: calls.append(index) or {"hits": {"hits": []}})
    assert list(reader.fetch("network", T0, T0 + 3600)) == [] and list(reader.fetch("endpoint", T0, T0 + 3600, destinations=Destinations({}))) == []
    assert calls == []
    list(reader.fetch("network", T0, T0 + 3600, destinations=Destinations(DEST)))
    list(reader.fetch("logon", T0, T0 + 3600))
    assert calls == ["omni-fortigate_*", "omni-winsec_*"]


# --------------------------------------------------------------------------- end to end: modes, schema, console contract
class _Reader:
    data = []
    asked = []

    def __init__(self, *a, **k):
        pass

    def fetch(self, source, since, until, **kw):
        _Reader.asked.append(source)
        for name, src in self.data:
            if name == source:
                yield src


def _console_fields():
    source = (ROOT / "mobile" / "omni-mobile-api.py").read_text(encoding="utf-8")
    return set(ast.literal_eval(re.search(r"^DLP_FIELDS = (\[.*?\])", source, re.S | re.M).group(1)))


def test_every_ai_event_fits_the_schema_the_console_list_and_the_manifest():
    fields = _console_fields()
    manifest = load_json(ROOT / "integrations" / "dlp" / "manifest.json")
    hits = (ALICE + [file_read("alice", "S:\\Board\\a.xlsx", T0), traffic("192.0.2.10", "ProviderA", 3 * MIB, T0 + 300),
                     traffic("192.0.2.10", "Unlisted.Bot", 200 * MIB, T0 + 400), traffic("192.0.2.10", "CloudA", 80 * MIB, T0 + 500)]
            + [dns22("CORP\\alice", "ws-alpha-01.corp.example", "chat.ai-provider-a.example", T0 + i) for i in range(5)])
    out = ai_engine(site={"rules": {"DLP-023": {"thresholds": {"provider_id": "ai-provider-a"}}}}).process(hits, T0 + 1200)
    assert {x["dlp_rule_id"] for x in out if x.get("dlp_rule_id")} >= {"DLP-009", "DLP-027", "DLP-029", "DLP-023", "DLP-032", "DLP-003"}
    for x in out:
        assert validate_event(x, SCHEMA) == [], x
        assert set(x) <= fields | {"event_source", "message", "source", "dlp_action"}, set(x) - fields
        assert set(x) <= set(manifest["fields"]) | {"event_source", "message", "source", "dlp_action", "timestamp"}, set(x)
        rule = x.get("dlp_rule_id")
        if rule:
            assert x["dlp_severity"] in ("INFO", "ELEVE") and x["dlp_confidence"] <= {"n1_connection": 40, "n2_transfer": 65,
                                                                                       "n3_file_associated": 85}[x["dlp_evidence_level"]]
            if x["dlp_observation"] == "probable":
                assert x["dlp_confidence"] <= 70
            if rule in ("DLP-009", "DLP-027", "DLP-028", "DLP-032"):
                assert x["dlp_severity"] == "INFO"
    assert _console_fields() >= {"dlp_session_count", "dlp_service_id", "dlp_destination_channel", "dlp_ai_provider", "dlp_ai_status"}


def test_simulation_reads_the_new_sources_only_when_enabled_and_prints_counts_only(tmp_path, monkeypatch):
    monkeypatch.setattr(eng, "OpenSearchReader", _Reader)
    monkeypatch.setattr(eng, "read_dhcp_table", lambda: DHCP)
    site = tmp_path / "site"
    site.mkdir()
    (site / "destinations.json").write_text(json.dumps(DEST), encoding="utf-8")
    (site / "dlp.json").write_text(json.dumps(SOURCES_ON), encoding="utf-8")
    _Reader.data = ALICE + [traffic("192.0.2.10", "ProviderA", 3 * MIB, T0 + 30)] + [dns22("CORP\\alice", "ws-alpha-01.corp.example",
                                                                                           "chat.ai-provider-a.example", T0 + i) for i in range(4)]
    _Reader.asked = []
    printed = []
    summary, events = eng.simulate(days=1, site_dir=site, sink=str(tmp_path / "sim.jsonl"), now=T0 + 3600, out=printed.append)
    assert {"network", "endpoint", "logon"} <= set(_Reader.asked)
    assert summary["rules"].get("DLP-009") == 1 and summary["rules"].get("DLP-027") == 1
    assert summary["service"] == {"ai-provider-a": 2} and summary["raw_attribution"]
    out = "".join(printed)
    for forbidden in ("alice", "ws-alpha-01", "192.0.2", "corp.example"):
        assert forbidden not in out
    # without the opt-in the new sources are never requested
    (site / "dlp.json").write_text(json.dumps({"sources": {"network": {"enabled": False}}}), encoding="utf-8")
    _Reader.asked = []
    eng.simulate(days=1, site_dir=site, now=T0 + 3600, out=lambda *_: None)
    assert "network" not in _Reader.asked and "endpoint" not in _Reader.asked and "logon" not in _Reader.asked


def test_coverage_names_every_rule_evaluated_or_the_reason_it_is_not():
    listed = [r for rules in NOT_EVALUATED.values() for r in rules]
    assert sorted(listed + sorted(EVALUATED)) == [f"DLP-{n:03d}" for n in range(1, 39)]
    for rule in ("DLP-003", "DLP-005", "DLP-009", "DLP-012", "DLP-023", "DLP-024", "DLP-025", "DLP-027", "DLP-028", "DLP-029",
                 "DLP-030", "DLP-032"):
        assert rule in EVALUATED and EVALUATED[rule]["mode"] == "ai"
    reasons = {r: why for why, rules in NOT_EVALUATED.items() for r in rules}
    assert "destination_host" in reasons["DLP-004"] and "archive" in reasons["DLP-021"] and "source_code" in reasons["DLP-026"]
    cov = ai_engine().coverage()
    assert cov["sources_enabled"]["network"] and cov["sources_enabled"]["endpoint"] and cov["catalogue_services"] == len(DEST["services"])
    assert eng.Engine(Settings(CATALOGUE, {}, None, {}, {}), SCHEMA).coverage()["sources_enabled"]["network"] is False


def test_the_destination_catalogue_example_and_schema_stay_consistent():
    schema = load_json(DLP / "schema" / "destinations.schema.json")
    assert "apps" in schema["$defs"]["service"]["properties"]
    example = load_json(DLP / "schema" / "destinations.example.json")
    d = Destinations(example)
    assert d.lookup_app("Cloud-A.Sync") == ("personal-cloud-a", "app")
    assert all(p["pattern"].endswith(".example") for s in example["services"] for p in s["domains"])
