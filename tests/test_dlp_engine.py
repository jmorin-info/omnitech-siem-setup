"""OMNI-DLP engine: end-to-end scenarios on fictional data, contracts against the event schema and the console.

Offline, standard library plus pytest. Every user, host, path and site below is fictional.
"""
from __future__ import annotations

import ast
import http.server
import os
import json
import re
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
os.environ["OMNI_DLP_CATALOGUE"] = str(ROOT / "docs" / "dlp" / "rules-catalogue.json")      # never the production checkout
os.environ["OMNI_DLP_SCHEMA"] = str(ROOT / "docs" / "dlp" / "schema" / "event.schema.json")
sys.path.insert(0, str(ROOT / "deploye" / "lib" / "omni-siem"))

from omni_dlp import engine as eng  # noqa: E402
from omni_dlp.classify import Classifier  # noqa: E402
from omni_dlp.common import (LEVELS, Settings, index_ts, load_json, parse_ts, validate_event)  # noqa: E402
from omni_dlp.correlate import EVALUATED, NOT_EVALUATED, Correlator  # noqa: E402
from omni_dlp.identity import IdentityResolver, identity_key  # noqa: E402
from omni_dlp.normalize import normalize_file_server, normalize_m365  # noqa: E402
from omni_dlp.transport import GelfSender, OpenSearchReader  # noqa: E402

DLP = ROOT / "docs" / "dlp"
CATALOGUE = load_json(DLP / "rules-catalogue.json")
SCHEMA = load_json(DLP / "schema" / "event.schema.json")
T0 = parse_ts("2026-12-01 08:00:00.000")
SITE = "https://tenant.example.com/sites/mgmt"
SITE_STRICT = "https://tenant.example.com/sites/board"
_COUNTER = [0]

CLASSIFICATION = {
    "schema_version": 1, "default_level": "INTERNE",
    "rules": [
        {"id": "finance", "level": "CONFIDENTIEL", "applies_to": ["file_server"], "match": {"path_prefix": ["//fs01/finance/", "s:/finance/"]},
         "justification": "Accounting documents."},
        {"id": "board-site", "level": "STRICTEMENT_CONFIDENTIEL", "applies_to": ["sharepoint", "onedrive"],
         "match": {"site_url_prefix": SITE_STRICT}, "justification": "Board library."},
        {"id": "mgmt-site", "level": "CONFIDENTIEL", "applies_to": ["sharepoint", "onedrive"],
         "match": {"site_url_prefix": SITE}, "justification": "Management library."},
        {"id": "public", "level": "PUBLIC", "match": {"path_prefix": "s:/public/"}, "justification": "Published documents."},
    ]}


def settings(**overrides):
    site = overrides.pop("site", {})
    return Settings(CATALOGUE, site, overrides.pop("classification", CLASSIFICATION), overrides.pop("exceptions", {}),
                    overrides.pop("links", {}))


def new_engine(**kw):
    return eng.Engine(settings(**kw), SCHEMA)


def _doc():
    _COUNTER[0] += 1
    return f"doc-{_COUNTER[0]}"


def fs(user, path, at, flags=("read",), host="fs01", event_id="4663", receive=None):
    src = {"timestamp": index_ts(at), "gl2_receive_timestamp": index_ts(receive if receive is not None else at + 5),
           "user": user, "source": host, "event_id": event_id, "event_category": "acces_fichier", "file_path": path,
           "winlogbeat_winlog_event_data_ProcessName": "C:\\Windows\\explorer.exe", "_doc_id": _doc()}
    for flag in flags:
        src["file_access_" + flag if flag in ("read", "delete", "acl") else flag] = True
    src["_recv"] = parse_ts(src["gl2_receive_timestamp"])
    return ("windows_security", src)


def m365(user, action, cls, at, name, site=SITE, workload="SharePoint", receive=None, **extra):
    src = {"timestamp": index_ts(at), "gl2_receive_timestamp": index_ts(receive if receive is not None else at + 5),
           "user": user.split("@")[0], "upn": user if "@" in user else user + "@corp.example", "event_action": action,
           "m365_type": "activity", "m365_workload": workload, "m365_activity_class": cls, "m365_site_url": site,
           "m365_file_name": name, "_doc_id": _doc()}
    src.update(extra)
    src["_recv"] = parse_ts(src["gl2_receive_timestamp"])
    return ("m365", src)


def run(engine, hits, now):
    return engine.process(hits, now)


def rules_of(events, rule_id):
    return [e for e in events if e.get("dlp_rule_id") == rule_id]


def reads(user, n, start, spacing=2, prefix="s:\\Finance\\Sub\\f"):
    return [fs(user, f"{prefix}{i}.xlsx", start + i * spacing) for i in range(n)]


def downloads(user, n, start, spacing=1, site=SITE, action="FileDownloaded", cls="download", receive=None):
    return [m365(user, action, cls, start + i * spacing, f"d{i}.docx", site=site, receive=receive) for i in range(n)]


# --------------------------------------------------------------------------- normalize
def test_probes_and_machine_accounts_are_dropped_and_counted():
    for path in ("\\Device\\CdRom0", "\\Device\\HarddiskVolume3", "\\Device\\HarddiskVolume3\\Windows\\x.dll"):
        event, reason = normalize_file_server(fs("alice", path, T0)[1])
        assert event is None and reason == "device_object", path
    event, reason = normalize_file_server(fs("FS01$", "s:\\Finance\\a.xlsx", T0)[1])
    assert (event, reason) == (None, "machine_account")
    event, reason = normalize_file_server(fs("alice", "s:\\Finance\\a.xlsx", T0, flags=("write",))[1])
    assert event is None and reason == "access_not_relevant"


def test_file_server_event_is_closed_schema_and_local_path_shaped():
    event, ctx = normalize_file_server(fs("alice", "S:\\Finance\\Sub\\a.xlsx", T0)[1])
    assert validate_event(event, SCHEMA) == []
    assert event["event_source"] == "dlp" and event["dlp_action"] == "observed_only" and "dlp_rule_id" not in event
    assert event["file_name"] == "a.xlsx" and ctx["share"] == "s:/finance"


def test_mailbox_items_and_other_workloads_are_out_of_scope():
    assert normalize_m365(m365("alice", "HardDelete", "mail_delete", T0, "x")[1])[0] is None
    assert normalize_m365(m365("alice", "FileDownloaded", "download", T0, "x", workload="Exchange")[1])[0] is None


def test_m365_events_are_valid_and_keep_the_recipient_fields():
    hit = m365("alice", "SharingInvitationCreated", "share", T0, "a.docx", m365_target_name="bob@other.example",
               m365_target_type="Guest", m365_target_external=1, m365_sharing_id="abc", m365_relative_url="sites/mgmt/Docs/a.docx",
               src_ip="10.1.2.3")[1]
    event, ctx = normalize_m365(hit, SCHEMA)
    assert validate_event(event, SCHEMA) == []
    assert event["dlp_target_type"] == "guest" and event["dlp_target_account"] == "bob@other.example"
    assert event["dlp_category"] == "share" and event["src_ip"] == "10.1.2.3"
    public, _ = normalize_m365(m365("alice", "FileDownloaded", "download", T0, "a", src_ip="8.8.8.8")[1], SCHEMA)
    assert "src_ip" not in public      # the schema refuses public addresses: dropped, never sent


# --------------------------------------------------------------------------- classify
def test_classification_handles_local_server_paths_after_normalization():
    c = Classifier(CLASSIFICATION)
    assert c.classify("file_server", "S:\\Finance\\Sub\\file.xlsx", "file.xlsx") == ("CONFIDENTIEL", "path")
    assert c.classify("file_server", "\\\\FS01\\Finance\\x.xlsx", "x.xlsx") == ("CONFIDENTIEL", "path")
    assert c.classify("file_server", "S:\\Financeur\\x.xlsx", "x.xlsx") == ("INTERNE", "default")   # boundary: not a prefix
    assert c.classify("file_server", "S:\\Public\\x.pdf", "x.pdf") == ("PUBLIC", "path")
    assert c.classify("sharepoint", "", "a.docx", site_url=SITE + "/") == ("CONFIDENTIEL", "path")
    assert c.classify("sharepoint", "", "a.docx", site_url=SITE_STRICT) == ("STRICTEMENT_CONFIDENTIEL", "path")
    assert c.classify("sharepoint", "s:/finance/x", "x", site_url="") == ("INTERNE", "default")  # applies_to honoured


def test_highest_level_wins_name_extension_hash_and_bad_regex():
    cfg = {"schema_version": 1, "default_level": "PUBLIC", "rules": [
        {"id": "a", "level": "CONFIDENTIEL", "match": {"name_regex": "(?i)^contract[-_ ]"}, "justification": "naming"},
        {"id": "b", "level": "STRICTEMENT_CONFIDENTIEL", "match": {"extension_in": [".kdbx"]}, "justification": "keys"},
        {"id": "c", "level": "STRICTEMENT_CONFIDENTIEL", "match": {"hash_list": "known.sha256"}, "justification": "hashes"},
        {"id": "d", "level": "INTERNE", "match": {"path_contains": "/projects/"}, "justification": "contains"},
        {"id": "bad", "level": "STRICTEMENT_CONFIDENTIEL", "match": {"name_regex": "(["}, "justification": "broken"}]}
    c = Classifier(cfg, {"known.sha256": {"ab" * 16}})
    assert c.classify("file_server", "s:/x/Contract-1.docx", "Contract-1.docx") == ("CONFIDENTIEL", "name")
    assert c.classify("file_server", "s:/x/vault.KDBX", "vault.KDBX") == ("STRICTEMENT_CONFIDENTIEL", "extension")
    assert c.classify("file_server", "s:/x/z.bin", "z.bin", file_hash="AB" * 16) == ("STRICTEMENT_CONFIDENTIEL", "hash")
    assert c.classify("file_server", "S:\\Projects\\z", "z") == ("INTERNE", "path")
    assert c.classify("file_server", "s:/other/z", "z") == ("PUBLIC", "default")


def test_no_classification_file_means_interne_by_default_never_confidential():
    assert Classifier(None).classify("file_server", "s:/finance/x", "x") == ("INTERNE", "default")


# --------------------------------------------------------------------------- identity
def _console_identity_key():
    source = (ROOT / "mobile" / "omni-mobile-api.py").read_text(encoding="utf-8")
    wanted = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") in ("_ID_PREFIX", "_ID_SUFFIX") for t in node.targets):
            wanted.append(node)
        if isinstance(node, ast.FunctionDef) and node.name == "_identity_key":
            wanted.append(node)
    assert len(wanted) == 3
    namespace = {"re": re}
    exec(compile(ast.Module(body=wanted, type_ignores=[]), "console", "exec"), namespace)
    return namespace["_identity_key"]


def test_identity_key_is_the_console_function_not_a_second_model():
    console = _console_identity_key()
    for name in ("alice", "CORP\\alice", "alice@corp.example", "adm-alice", "alice-adm", "ADM_Alice@corp.example", "a.bob",
                 "FS01$", "", None, " carol ", "svc-backup", "admin.dave", "erin.admin"):
        assert identity_key(name) == console(name), name
    assert identity_key("CORP\\alice") == identity_key("alice@corp.example") == identity_key("adm-alice") == "alice"


def test_attribution_deterministic_ambiguous_unknown():
    resolver = IdentityResolver({"links": {"a.martin2@other.example": "amartin", "shared@corp.example": ["x", "y"]},
                                 "ambiguous": ["kiosk"], "service_accounts": ["svc-scan"]})
    assert resolver.resolve("alice", "alice@corp.example") == ("alice", "deterministic")
    assert resolver.resolve("a.martin2", "a.martin2@other.example") == ("amartin", "deterministic")
    assert resolver.resolve("shared", "shared@corp.example")[1] == "ambiguous"
    assert resolver.resolve("kiosk")[1] == "ambiguous"
    assert resolver.resolve("svc-scan")[1] == "unknown"
    assert resolver.resolve("FS01$")[1] == "unknown"
    assert resolver.resolve("app", "app@sharepoint", service=True)[1] == "unknown"
    assert resolver.resolve("")[1] == "unknown"


# --------------------------------------------------------------------------- DLP-013 and DLP-007
def test_dlp_013_and_007_trigger_on_files_read_and_not_below_threshold():
    e = new_engine()
    events = run(e, reads("alice", 200, T0), T0 + 600)
    r13, r7 = rules_of(events, "DLP-013"), rules_of(events, "DLP-007")
    assert len(r13) == 1 and len(r7) == 1
    ev = r13[0]
    assert ev["dlp_evidence_level"] == "n1_connection" and ev["dlp_observation"] == "observed"
    assert ev["dlp_severity"] == "INFO" and ev["dlp_confidence"] == 22 and ev["dlp_file_count"] == 200
    assert json.loads(ev["dlp_score_breakdown"]) == {"attribution": 4, "bulk_transfer": 8, "ceiling": 40, "sensitive_access": 10}
    assert ev["dlp_file_classification"] == "CONFIDENTIEL" and ev["dlp_identity_key"] == "alice"
    assert parse_ts(ev["timestamp"]) == pytest.approx(T0 + 398, abs=1)      # event time, not receive time
    assert not rules_of(run(new_engine(), reads("alice", 199, T0), T0 + 600), "DLP-013")
    assert rules_of(run(new_engine(), reads("alice", 99, T0), T0 + 600), "DLP-007") == []


def test_below_minimum_classification_and_machine_accounts_never_trigger():
    low = [fs("alice", f"s:\\Misc\\f{i}.txt", T0 + i) for i in range(400)]      # INTERNE by default < CONFIDENTIEL
    assert not [x for x in run(new_engine(), low, T0 + 900) if x.get("dlp_rule_id")]
    machine = [fs("FS02$", f"s:\\Finance\\f{i}.txt", T0 + i) for i in range(400)]
    assert run(new_engine(), machine, T0 + 900) == []
    probes = [fs("alice", "\\Device\\CdRom0", T0 + i) for i in range(400)]
    assert run(new_engine(), probes, T0 + 900) == []


def test_window_slides_on_event_time_not_ingestion_time():
    spread = [fs("alice", f"s:\\Finance\\f{i}.xlsx", T0 + i * 10) for i in range(200)]     # 200 files over 33 minutes
    assert not rules_of(run(new_engine(), spread, T0 + 4000), "DLP-013")


def test_deduplication_one_event_per_chain_across_runs():
    e = new_engine()
    hits = reads("alice", 200, T0)
    first = run(e, hits, T0 + 600)
    assert rules_of(first, "DLP-013")
    again = run(e, reads("alice", 5, T0 + 700), T0 + 800)       # same chain, no material change
    assert not [x for x in again if x.get("dlp_rule_id")]
    assert e.correlator.stats["deduplicated"]["DLP-013"] >= 1
    replay_same = run(e, hits, T0 + 900)                           # the same source documents again (overlap of the cursor)
    assert replay_same == []


def test_attribution_ambiguous_is_a_hypothesis_never_above_info():
    e = new_engine(links={"ambiguous": ["alice"]})
    ev = rules_of(run(e, reads("alice", 200, T0), T0 + 600), "DLP-013")[0]
    assert ev["dlp_attribution"] == "ambiguous" and ev["dlp_observation"] == "hypothesis"
    assert ev["dlp_confidence"] <= 45 and ev["dlp_severity"] == "INFO"
    assert json.loads(ev["dlp_score_breakdown"])["attribution"] == -12


def test_adaptive_threshold_raises_the_bar_after_seven_days_of_history():
    e = new_engine()
    c = e.correlator
    c.state["base"]["DLP-013|alice"] = {f"2026-11-{d:02d}": 400 for d in range(20, 29)}
    assert not rules_of(run(e, reads("alice", 300, T0), T0 + 700), "DLP-013")        # >= 200 default but < baseline 400
    events = rules_of(run(e, reads("alice", 450, T0 + 7200, spacing=1), T0 + 8000), "DLP-013")
    assert events and json.loads(events[0]["dlp_score_breakdown"])["anomaly"] == 12


def test_adaptive_threshold_needs_history_default_applies_before():
    e = new_engine()
    e.correlator.state["base"]["DLP-013|alice"] = {"2026-11-28": 900, "2026-11-29": 900}    # only two days
    assert rules_of(run(e, reads("alice", 200, T0), T0 + 600), "DLP-013")


# --------------------------------------------------------------------------- DLP-014
def test_dlp_014_new_share_needs_history_and_a_sensitive_share():
    e = new_engine()
    day = 86400
    for d in range(9):
        run(e, [fs("alice", f"s:\\Finance\\r{d}.xlsx", T0 + d * day)], T0 + d * day + 100)
    events = run(e, [fs("alice", "\\\\FS01\\Finance\\x.xlsx", T0 + 9 * day), fs("alice", "S:\\Hr\\p.xlsx", T0 + 9 * day + 5)],
                 T0 + 9 * day + 100)
    unc = rules_of(events, "DLP-014")             # the UNC form of the share is a new share for this user, CONFIDENTIEL
    assert len(unc) == 1 and unc[0]["dlp_observation"] == "observed"       # the HR folder is INTERNE: not reported
    # a share classified CONFIDENTIEL, never seen by a user who has history
    cfg = dict(CLASSIFICATION, rules=CLASSIFICATION["rules"] + [
        {"id": "hr", "level": "CONFIDENTIEL", "match": {"path_prefix": "s:/hr/"}, "justification": "HR"}])
    e2 = eng.Engine(Settings(CATALOGUE, {}, cfg, {}, {}), SCHEMA)
    for d in range(9):
        run(e2, [fs("alice", f"s:\\Finance\\r{d}.xlsx", T0 + d * day)], T0 + d * day + 100)
    out = rules_of(run(e2, [fs("alice", "S:\\Hr\\p.xlsx", T0 + 9 * day + 5)], T0 + 9 * day + 100), "DLP-014")
    assert len(out) == 1 and out[0]["dlp_confidence"] <= 40 and out[0]["dlp_severity"] == "INFO"
    fresh = eng.Engine(Settings(CATALOGUE, {}, cfg, {}, {}), SCHEMA)
    assert not rules_of(run(fresh, [fs("bob", "S:\\Hr\\p.xlsx", T0)], T0 + 100), "DLP-014")   # no history: not novel


# --------------------------------------------------------------------------- DLP-015 and late re-correlation
def test_dlp_015_mass_download_and_late_re_correlation_with_supersedes():
    e = new_engine()
    first = run(e, downloads("alice", 300, T0, spacing=1, receive=T0 + 400), T0 + 400)
    assert not rules_of(first, "DLP-015")
    late = run(e, downloads("alice", 300, T0 + 300, spacing=1, receive=T0 + 3 * 3600), T0 + 3 * 3600)    # arrives 3 hours late
    v1 = rules_of(late, "DLP-015")
    assert len(v1) == 1 and "dlp_supersedes" not in v1[0]
    assert v1[0]["dlp_evidence_level"] == "n3_file_associated" and v1[0]["dlp_confidence"] == 22
    assert parse_ts(v1[0]["timestamp"]) < T0 + 3600           # stamped with the event time
    # a later late event raises the level of the chain: a new version replaces the previous one
    bump = [m365("alice", "FileDownloaded", "download", T0 + 310, "board.docx", site=SITE_STRICT, receive=T0 + 4 * 3600)]
    v2 = rules_of(run(e, bump, T0 + 4 * 3600), "DLP-015")
    assert len(v2) == 1 and v2[0]["dlp_supersedes"] == v1[0]["dlp_event_id"]
    assert v2[0]["dlp_correlation_id"] == v1[0]["dlp_correlation_id"] and v2[0]["dlp_confidence"] == 27
    assert v2[0]["dlp_file_classification"] == "STRICTEMENT_CONFIDENTIEL"
    summary = eng.Engine.summarize(first + late + run(e, [], T0 + 5 * 3600) + v2)
    # 23/12/2026: DLP-022 (200 downloads) also gets a version when its count doubles (300 then 600): count DLP-015 only
    assert summary["rules"]["DLP-015"] == 1
    assert sum(1 for x in first + late + v2 if x.get("dlp_rule_id") == "DLP-015" and x.get("dlp_supersedes")) == 1


def test_dlp_015_ignores_uploads_and_service_actors():
    uploads = [m365("alice", "FileSyncUploadedFull", "sync", T0 + i, f"u{i}.docx") for i in range(600)]
    assert not [x for x in run(new_engine(), uploads, T0 + 700) if x.get("dlp_rule_id")]
    service = [m365("app@sharepoint", "FileDownloaded", "download", T0 + i, f"s{i}.docx") for i in range(600)]
    assert not [x for x in run(new_engine(), service, T0 + 700) if x.get("dlp_rule_id")]


def test_low_level_downloads_are_aggregated_per_user_site_and_quarter_hour():
    cfg_less = dict(CLASSIFICATION, rules=[])
    e = eng.Engine(Settings(CATALOGUE, {}, cfg_less, {}, {}), SCHEMA)
    events = run(e, downloads("alice", 40, T0), T0 + 100)
    assert len(events) == 1 and events[0]["dlp_file_count"] == 40 and "file_name" not in events[0]
    keep = run(new_engine(), downloads("alice", 3, T0), T0 + 100)      # CONFIDENTIEL: per-file detail kept
    assert len(keep) == 3 and all(x["file_name"].endswith(".docx") for x in keep)


# --------------------------------------------------------------------------- DLP-016, 017, 036, 035
def _link(user, at, kind="AnonymousLinkCreated", name=None, **extra):
    return m365(user, kind, "share", at, name or f"l{int(at)}.docx", **extra)


def test_dlp_016_many_organization_or_anonymous_links():
    events = run(new_engine(), [_link("alice", T0 + i * 60, "CompanyLinkCreated", f"l{i}.docx") for i in range(10)], T0 + 900)
    out = rules_of(events, "DLP-016")
    assert len(out) == 1 and out[0]["dlp_file_count"] == 10
    few = run(new_engine(), [_link("alice", T0 + i * 60, "CompanyLinkCreated", f"l{i}.docx") for i in range(9)], T0 + 900)
    assert not rules_of(few, "DLP-016")
    spread = run(new_engine(), [_link("alice", T0 + i * 600, "AnonymousLinkCreated", f"l{i}.docx") for i in range(10)], T0 + 7000)
    assert not rules_of(spread, "DLP-016")


def test_dlp_017_and_036_external_recipient_and_anyone_link():
    ext = m365("alice", "SharingInvitationCreated", "share", T0, "a.docx", m365_target_name="bob@other.example",
               m365_target_type="Guest", m365_target_external=1, m365_sharing_id="s1")
    internal = m365("alice", "SharingInvitationCreated", "share", T0 + 5, "b.docx", m365_target_name="carol@corp.example",
                    m365_target_type="Member", m365_target_external=0)
    events = run(new_engine(), [ext, internal], T0 + 100)
    assert len(rules_of(events, "DLP-017")) == 1 and len(rules_of(events, "DLP-036")) == 1
    guest = rules_of(events, "DLP-036")[0]
    assert json.loads(guest["dlp_score_breakdown"])["target_exposure"] == 8 and guest["dlp_category"] == "share"
    anyone = run(new_engine(), [_link("alice", T0)], T0 + 100)
    assert len(rules_of(anyone, "DLP-017")) == 1 and len(rules_of(anyone, "DLP-036")) == 1
    org = run(new_engine(), [_link("alice", T0, "CompanyLinkCreated")], T0 + 100)
    assert not rules_of(org, "DLP-017") and not rules_of(org, "DLP-036")      # an organization link is internal


def test_dlp_035_mass_sharing_or_broken_inheritance():
    sharing = [m365("alice", "SharingSet", "share", T0 + i * 30, f"s{i}.docx", m365_target_name="x@corp.example") for i in range(30)]
    assert len(rules_of(run(new_engine(), sharing, T0 + 1200), "DLP-035")) == 1
    inherit = [m365("alice", "SharingInheritanceBroken", "share", T0 + i * 30, f"i{i}.docx") for i in range(20)]
    out = rules_of(run(new_engine(), inherit, T0 + 1200), "DLP-035")
    assert len(out) == 1 and out[0]["dlp_category"] == "permission_change"
    assert not rules_of(run(new_engine(), inherit[:19], T0 + 1200), "DLP-035")


# --------------------------------------------------------------------------- DLP-022 (partial)
def test_dlp_022_partial_chain_is_a_hypothesis_capped_at_info():
    hits = [m365("alice", "FileSyncDownloadedFull", "sync", T0 + i * 20, f"y{i}.docx") for i in range(200)]
    out = rules_of(run(new_engine(), hits, T0 + 5000), "DLP-022")
    assert len(out) == 1
    ev = out[0]
    assert ev["dlp_observation"] == "hypothesis" and ev["dlp_severity"] == "INFO" and ev["dlp_confidence"] <= 40
    assert json.loads(ev["dlp_score_breakdown"])["source_silent"] == -10
    assert not rules_of(run(new_engine(), hits[:199], T0 + 5000), "DLP-022")


# --------------------------------------------------------------------------- DLP-033, 034
def test_dlp_033_counts_each_file_once_across_recycle_stages():
    stages = []
    for i in range(60):
        for step, action in enumerate(("FileDeleted", "FileDeletedFirstStageRecycleBin", "FileDeletedSecondStageRecycleBin")):
            stages.append(m365("alice", action, "delete", T0 + i * 5 + step, f"x{i}.docx"))
    assert not rules_of(run(new_engine(), stages, T0 + 900), "DLP-033")      # 60 files, 180 events: counted once per file
    many = [m365("alice", "FileDeleted", "delete", T0 + i * 5, f"x{i}.docx") for i in range(100)]
    assert len(rules_of(run(new_engine(), many, T0 + 900), "DLP-033")) == 1
    server = [fs("alice", f"s:\\Finance\\z{i}.xlsx", T0 + i, flags=("delete",)) for i in range(100)]
    assert len(rules_of(run(new_engine(), server, T0 + 900), "DLP-033")) == 1


def test_dlp_034_deletion_after_mass_download_probable_then_correlated_on_same_files():
    downloads_ = downloads("alice", 50, T0, spacing=2)
    other = [m365("alice", "FileDeleted", "delete", T0 + 600 + i, f"gone{i}.docx") for i in range(20)]
    out = rules_of(run(new_engine(), downloads_ + other, T0 + 1000), "DLP-034")
    assert len(out) == 1 and out[0]["dlp_observation"] == "probable" and out[0]["dlp_confidence"] <= 70
    same = [m365("alice", "FileDeleted", "delete", T0 + 600 + i, f"d{i}.docx") for i in range(20)]
    corr = rules_of(run(new_engine(), downloads("alice", 50, T0, spacing=2) + same, T0 + 1000), "DLP-034")
    assert len(corr) == 1 and corr[0]["dlp_observation"] == "correlated"
    assert "proximity" in json.loads(corr[0]["dlp_score_breakdown"])
    no_delete = run(new_engine(), downloads("alice", 50, T0, spacing=2), T0 + 1000)
    assert not rules_of(no_delete, "DLP-034")


# --------------------------------------------------------------------------- exceptions and periods
def test_exceptions_user_expired_and_unsupported():
    exc = {"exceptions": [
        {"id": "e1", "rules": ["DLP-013", "DLP-007"], "kind": "backup_job", "value": "svc-backup", "reason": "backup job reads all",
         "owner": "it", "expires": "2999-01-01"},
        {"id": "e2", "rules": ["DLP-013"], "kind": "user", "value": "bob", "reason": "expired exception", "owner": "it",
         "expires": "2020-01-01"},
        {"id": "e3", "rules": ["DLP-013"], "kind": "host_group", "value": "servers", "reason": "no directory in V1", "owner": "it",
         "expires": "2999-01-01"}]}
    e = new_engine(exceptions=exc)
    assert not [x for x in run(e, reads("svc-backup", 300, T0), T0 + 700) if x.get("dlp_rule_id")]
    assert rules_of(run(e, reads("bob", 200, T0), T0 + 700), "DLP-013")      # expired exception is ignored
    assert e.unsupported["host_group"] == 1


def test_period_suppress_and_tighten():
    suppress = {"periods": [{"id": "p", "label": "x", "rules": ["DLP-013"], "mode": "suppress",
                             "start": index_ts(T0 - 60).replace(" ", "T") + "Z", "end": index_ts(T0 + 3600).replace(" ", "T") + "Z"}]}
    e = new_engine(exceptions=suppress)
    out = run(e, reads("alice", 200, T0), T0 + 600)
    assert not rules_of(out, "DLP-013") and rules_of(out, "DLP-007")
    tighten = {"periods": [{"id": "p", "label": "x", "rules": ["DLP-013"], "mode": "tighten",
                            "start": index_ts(T0 - 60).replace(" ", "T") + "Z", "end": index_ts(T0 + 3600).replace(" ", "T") + "Z"}]}
    assert rules_of(run(new_engine(exceptions=tighten), reads("alice", 100, T0), T0 + 600), "DLP-013")   # threshold halved


def test_rule_disabled_by_the_site_is_not_evaluated():
    e = new_engine(site={"rules": {"DLP-013": {"state": "disabled"}, "DLP-007": {"thresholds": {"distinct_files": 50}}}})
    out = run(e, reads("alice", 60, T0), T0 + 600)
    assert not rules_of(out, "DLP-013") and rules_of(out, "DLP-007")


# --------------------------------------------------------------------------- contracts
def _console_contract():
    source = (ROOT / "mobile" / "omni-mobile-api.py").read_text(encoding="utf-8")
    fields = ast.literal_eval(re.search(r"^DLP_FIELDS = (\[.*?\])", source, re.S | re.M).group(1))
    types = re.search(r'^DLP_SOURCE_TYPES = (\[.*\])', source, re.M).group(1)
    types = eval(types, {})        # the console writes the assistant type in two pieces: evaluate the expression
    return fields, types


def test_every_emitted_event_fits_the_schema_and_the_console_field_list():
    fields, types = _console_contract()
    e = new_engine()
    hits = (reads("alice", 200, T0) + downloads("alice", 600, T0 + 3000) + [_link("alice", T0 + i, "CompanyLinkCreated") for i in range(12)]
            + [m365("alice", "SharingInvitationCreated", "share", T0 + 9000, "g.docx", m365_target_name="b@o.example",
                    m365_target_type="Guest", m365_target_external=1),
               m365("alice", "Co" + "pilotInteraction", "ai_interaction", T0 + 9100, "", workload="Co" + "pilot")])
    events = run(e, hits, T0 + 10000)
    assert events and {x["dlp_source_type"] for x in events} <= set(types)
    by_id = {r["id"]: r for r in CATALOGUE["rules"]}
    for event in events:
        assert validate_event(event, SCHEMA) == [], event
        assert set(event) <= set(fields) | {"event_source", "message", "source", "dlp_action"}, set(event) - set(fields)
        assert event["event_source"] == "dlp" and event["dlp_action"] == "observed_only"
        rule = event.get("dlp_rule_id")
        if rule:
            spec = by_id[rule]
            assert rule in EVALUATED and event["dlp_category"] == spec["category"]
            assert event["dlp_severity"] in ("INFO", "ELEVE") and (spec["severity"]["max"] == "ELEVE" or event["dlp_severity"] == "INFO")
            assert event["dlp_evidence_level"] != "n4_content_observed"
            order = ["n1_connection", "n2_transfer", "n3_file_associated"]
            assert order.index(event["dlp_evidence_level"]) <= order.index(spec["max_evidence_level"])
            assert event["dlp_confidence"] <= {"n1_connection": 40, "n2_transfer": 65, "n3_file_associated": 85}[event["dlp_evidence_level"]]
            if event["dlp_observation"] == "probable":
                assert event["dlp_confidence"] <= 70
            if event["dlp_observation"] == "hypothesis":
                assert event["dlp_confidence"] <= 45 and event["dlp_severity"] == "INFO"


def test_events_leak_no_name_in_the_score_and_the_message():
    e = new_engine()
    events = run(e, reads("alice", 200, T0), T0 + 600)
    for event in events:
        if event.get("dlp_rule_id"):
            assert "alice" not in event["message"] and "finance" not in event["message"].lower()
            assert "\\" not in event["dlp_score_breakdown"]


def test_rule_events_list_their_member_events_and_the_window_start():
    e = new_engine()
    events = run(e, reads("alice", 200, T0), T0 + 600)
    ev = rules_of(events, "DLP-013")[0]
    ids = ev["dlp_member_event_ids"].split(",")
    raw_ids = {x["dlp_event_id"] for x in events if not x.get("dlp_rule_id")}
    assert len(ids) == len(set(ids)) == 200 and set(ids) <= raw_ids
    assert parse_ts(ev["dlp_window_start"]) == pytest.approx(T0, abs=1) and ev["dlp_window_start"] <= ev["timestamp"]
    assert validate_event(ev, SCHEMA) == []
    assert "\\" not in ev["dlp_member_event_ids"] and "Finance" not in json.dumps(e.state)      # identifiers only, the state keeps no path
def test_member_list_of_an_event_rule_is_the_event_itself_and_is_capped():
    e = new_engine()
    events = run(e, [m365("alice", "SharingInvitationCreated", "share", T0, "a.docx", m365_target_name="bob@other.example",
                          m365_target_type="Guest", m365_target_external=1, m365_sharing_id="abc")], T0 + 600)
    ev = rules_of(events, "DLP-017")[0]
    raw = [x for x in events if not x.get("dlp_rule_id")]
    assert ev["dlp_member_event_ids"] == raw[0]["dlp_event_id"]
    big = run(new_engine(), reads("alice", 450, T0, spacing=1), T0 + 900)
    assert all(len(x["dlp_member_event_ids"].split(",")) <= 200 for x in big if x.get("dlp_member_event_ids"))
def test_late_state_holds_hashes_and_no_file_path():
    e = new_engine()
    run(e, reads("alice", 5, T0), T0 + 100)
    dumped = json.dumps(e.state)
    assert "Finance" not in dumped and "xlsx" not in dumped


def test_evaluated_and_not_evaluated_cover_the_catalogue_exactly_once():
    listed = [r for rules in NOT_EVALUATED.values() for r in rules]
    assert sorted(listed + sorted(EVALUATED)) == [f"DLP-{n:03d}" for n in range(1, 39)]
    assert sorted(EVALUATED) == ["DLP-003", "DLP-005", "DLP-007", "DLP-009", "DLP-012", "DLP-013", "DLP-014", "DLP-015",
                                 "DLP-016", "DLP-017", "DLP-022", "DLP-023", "DLP-024", "DLP-025", "DLP-027", "DLP-028",
                                 "DLP-029", "DLP-030", "DLP-032", "DLP-033", "DLP-034", "DLP-035", "DLP-036", "DLP-038"]
    for rule_id in EVALUATED:
        for name in ("thr",):
            for threshold in EVALUATED[rule_id].get("thr", []):
                assert any(t["name"] == threshold for t in {r["id"]: r for r in CATALOGUE["rules"]}[rule_id]["thresholds"]), (rule_id, threshold)


# --------------------------------------------------------------------------- transport
class _Collector(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):      # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        _Collector.seen.append((self.client_address[1], self.headers.get("Connection"), json.loads(body)))
        self.send_response(202)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def test_gelf_one_connection_per_message_with_connection_close():
    _Collector.seen = []
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        sender = GelfSender(f"http://127.0.0.1:{server.server_address[1]}/gelf")
        for i in range(5):
            sender.send({"timestamp": "2026-12-01T08:00:00.000Z", "event_source": "dlp", "dlp_event_id": str(i),
                         "dlp_signal": "file_read", "user": "alice", "dlp_file_count": i})
    finally:
        server.shutdown()
    assert len(_Collector.seen) == 5
    assert len({port for port, _, _ in _Collector.seen}) == 5          # a new source port each time: no connection reuse
    assert all(conn.lower() == "close" for _, conn, _ in _Collector.seen)
    msg = _Collector.seen[0][2]
    assert msg["version"] == "1.1" and msg["_event_source"] == "dlp" and msg["_dlp_file_count"] == 0 and "_timestamp" not in msg


def test_gelf_target_must_be_local():
    with pytest.raises(ValueError):
        GelfSender("http://192.0.2.10:12236/gelf")


def test_reader_is_read_only_and_excludes_probes_server_side():
    body = OpenSearchReader.query("windows_security", T0, T0 + 600)
    text = json.dumps(body)
    assert "gl2_receive_timestamp" in text and "prefix" in text and "Device" in text
    source = (ROOT / "deploye" / "lib" / "omni-siem" / "omni_dlp" / "transport.py").read_text(encoding="utf-8")
    assert 'method="GET"' in source and "_search" in source and not any(v.startswith("dlp_") for v in __import__("omni_dlp.common", fromlist=["x"]).SOURCE_INDICES.values())


# --------------------------------------------------------------------------- modes
class _FakeReader:
    data = []

    def __init__(self, *a, **k):
        pass

    def fetch(self, source, since, until, **kw):
        for src_source, src in self.data:
            if src_source == source:
                yield src


class _RecordingSender:
    sent = []
    fail = False

    def __init__(self, *a, **k):
        pass

    def send(self, event):
        if _RecordingSender.fail:
            raise OSError("down")
        _RecordingSender.sent.append(event)


def test_simulation_sends_nothing_persists_nothing_and_prints_counts_only(tmp_path, monkeypatch):
    monkeypatch.setattr(eng, "OpenSearchReader", _FakeReader)
    monkeypatch.setattr(eng, "GelfSender", _RecordingSender)
    monkeypatch.setattr(eng, "SITE_DIR", tmp_path / "nosite")
    _FakeReader.data = reads("alice", 200, T0)
    _RecordingSender.sent = []
    printed = []
    sink = tmp_path / "sim.jsonl"
    summary, events = eng.simulate(days=7, site_dir=tmp_path / "nosite", sink=str(sink), now=T0 + 3600, out=printed.append)
    assert _RecordingSender.sent == [] and not (tmp_path / "state").exists()
    assert sink.exists() and len(sink.read_text(encoding="utf-8").splitlines()) == len(events) > 0
    out = "".join(printed)
    for forbidden in ("alice", "Finance", "xlsx", "s:\\"):
        assert forbidden not in out
    assert summary["records_read"] == 200 and summary["coverage"]["evaluated"]


def test_run_persists_state_privately_resumes_from_the_cursor_and_retains_the_outbox(tmp_path, monkeypatch):
    monkeypatch.setattr(eng, "OpenSearchReader", _FakeReader)
    monkeypatch.setattr(eng, "GelfSender", _RecordingSender)
    monkeypatch.setattr(eng, "load_schema", lambda: SCHEMA)
    site = tmp_path / "site"
    site.mkdir()
    (site / "classification.json").write_text(json.dumps(CLASSIFICATION), encoding="utf-8")
    monkeypatch.setattr(Settings, "load", classmethod(lambda cls, d=None, c=None: settings(classification=CLASSIFICATION)))
    _FakeReader.data = reads("alice", 200, T0)
    _RecordingSender.sent, _RecordingSender.fail = [], True
    lines = []
    rc = eng.run_once(site_dir=site, state_dir=tmp_path / "state", now=T0 + 700, out=lines.append)
    assert rc == 2                                              # nothing delivered: the run says so
    state = json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))
    assert state["outbox"] and (tmp_path / "state").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "state" / "state.json").stat().st_mode & 0o777 == 0o600
    _RecordingSender.fail = False
    _FakeReader.data = []
    assert eng.run_once(site_dir=site, state_dir=tmp_path / "state", now=T0 + 1000, out=lines.append) == 0
    assert _RecordingSender.sent and {e["event_source"] for e in _RecordingSender.sent} == {"dlp"}
    assert json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))["outbox"] == []
    assert state["cursor"]["windows_security"] > 0
