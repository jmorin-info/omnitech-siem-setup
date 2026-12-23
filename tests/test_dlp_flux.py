"""OMNI-DLP engine: episodes, grouped signals, recipients in the signal, copy-then-delete and the collection-then-outbound
sequence (DLP-038). Offline, fictional data only (example domains, documentation addresses).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ["OMNI_DLP_CATALOGUE"] = str(ROOT / "docs" / "dlp" / "rules-catalogue.json")
os.environ["OMNI_DLP_SCHEMA"] = str(ROOT / "docs" / "dlp" / "schema" / "event.schema.json")
sys.path.insert(0, str(ROOT / "deploye" / "lib" / "omni-siem"))

from omni_dlp import engine as eng  # noqa: E402
from omni_dlp.common import Settings, index_ts, load_json, parse_ts, validate_event  # noqa: E402
from omni_dlp.correlate import EVALUATED, Correlator  # noqa: E402

DLP = ROOT / "docs" / "dlp"
CATALOGUE = load_json(DLP / "rules-catalogue.json")
SCHEMA = load_json(DLP / "schema" / "event.schema.json")
T0 = parse_ts("2026-12-01 08:00:00.000")
SITE = "https://tenant.example.com/sites/team"
MIB = 1024 * 1024
CLASSIFICATION = {"schema_version": 1, "default_level": "INTERNE", "rules": [
    {"id": "finance", "level": "CONFIDENTIEL", "applies_to": ["file_server"], "match": {"path_prefix": ["s:/finance/"]},
     "justification": "Accounting documents."},
    {"id": "board", "level": "STRICTEMENT_CONFIDENTIEL", "applies_to": ["file_server"], "match": {"path_prefix": ["s:/board/"]},
     "justification": "Board documents."}]}
_N = [0]


def _doc():
    _N[0] += 1
    return f"flux-{_N[0]}"


def settings(site=None):
    return Settings(CATALOGUE, site or {}, CLASSIFICATION, {}, {})


def new_engine(site=None):
    return eng.Engine(settings(site), SCHEMA)


def fs(user, path, at, flags=("read",)):
    src = {"timestamp": index_ts(at), "gl2_receive_timestamp": index_ts(at + 5), "user": user, "source": "fs01",
           "event_id": "4663", "event_category": "acces_fichier", "file_path": path, "_doc_id": _doc()}
    for flag in flags:
        src["file_access_" + flag] = True
    src["_recv"] = parse_ts(src["gl2_receive_timestamp"])
    return ("windows_security", src)


def m365(user, action, cls, at, name, site=SITE, **extra):
    src = {"timestamp": index_ts(at), "gl2_receive_timestamp": index_ts(at + 5), "user": user,
           "upn": user + "@corp.example", "event_action": action, "m365_type": "activity", "m365_workload": "OneDrive",
           "m365_activity_class": cls, "m365_site_url": site, "m365_file_name": name, "_doc_id": _doc()}
    src.update(extra)
    src["_recv"] = parse_ts(src["gl2_receive_timestamp"])
    return ("m365", src)


def share_ext(user, at, name, target="partner@other.example"):
    return m365(user, "SharingInvitationCreated", "share", at, name, m365_target_name=target, m365_target_type="Guest",
                m365_target_external=1)


def _uid(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def rules_of(events, rule_id):
    return [e for e in events if e.get("dlp_rule_id") == rule_id]


def ai_rec(t, t2, by, ty="ai", st="conditional", svc="svc-a", ei=None, at="deterministic"):
    """Compact AI record, as the engine builds it from firewall aggregates."""
    return {"t": t, "t2": t2, "k": "ai", "s": "network", "svc": svc, "ty": ty, "ch": "web_ui", "st": st, "mx": 0, "mc": -1,
            "by": by, "n": 1 if by else 0, "q": 0 if by else 1, "ct": 0, "d": ei or _doc(), "ei": ei or _doc(), "ex": [],
            "sv": 0, "at": at, "dst": "", "pc": 0, "l": 0, "f": "", "b": "none", "x": 0, "tt": "", "lk": 0, "sh": ""}


# --------------------------------------------------------------------------- one signal per episode
def test_neighbouring_windows_no_longer_alternate_as_versions_of_one_episode():
    """Two windows of one person less than a window apart: 2 MiB, then 30 MiB. The old engine emitted a new version at
    every pass (alternating confidence); now one signal, then silence."""
    cor = Correlator(settings(), None, {})
    first = [ai_rec(T0, T0 + 840, 2 * MIB, ei=_uid(1)), ai_rec(T0 + 1700, T0 + 1790, 30 * MIB, ei=_uid(2))]
    cor.ingest("alice", "alice", None, first)
    out = [e for e in cor.evaluate(T0 + 1800) if e["dlp_rule_id"] == "DLP-009"]
    assert len(out) == 1
    assert set(out[0]["dlp_member_event_ids"].split(",")) == {_uid(1), _uid(2)}
    assert out[0]["dlp_bytes_transferred"] == 30 * MIB                     # the strongest window describes the signal
    later = []
    for step in range(1, 6):        # five more passes: the user is touched again by an unrelated DNS-only record
        cor.ingest("alice", "alice", None, [ai_rec(T0 + 1800 + step * 300, T0 + 1800 + step * 300, 0)])
        later += [e for e in cor.evaluate(T0 + 1800 + step * 300) if e["dlp_rule_id"] == "DLP-009"]
    assert later == []
    assert cor.stats["merged"]["DLP-009"] >= 1


def test_a_falling_result_is_kept_silent():
    e = new_engine(site={"rules": {"DLP-013": {"thresholds": {"files_read": 50}}}})
    reads = ([fs("alice", f"s:\\Board\\b{i}.xlsx", T0 + i) for i in range(100)]
             + [fs("alice", f"s:\\Finance\\f{i}.xlsx", T0 + 100 + i) for i in range(100)])
    v1 = rules_of(e.process(reads, T0 + 600), "DLP-013")
    assert len(v1) == 1 and v1[0]["dlp_file_classification"] == "STRICTEMENT_CONFIDENTIEL"
    # the same chain re-evaluated once the strictly confidential reads have left the buffer: lower, kept silent
    e.correlator.state["buf"]["alice"]["r"] = e.correlator.state["buf"]["alice"]["r"][100:]
    e.correlator.dirty.add("alice")
    assert not rules_of(e.correlator.evaluate(T0 + 700), "DLP-013")
    assert e.correlator.stats["lower_kept_silent"]["DLP-013"] >= 1


def test_a_count_that_doubles_is_a_new_version_of_the_same_chain():
    e = new_engine()
    v1 = rules_of(e.process([fs("alice", f"s:\\Finance\\f{i}.xlsx", T0 + i) for i in range(200)], T0 + 300), "DLP-013")
    assert len(v1) == 1 and v1[0]["dlp_file_count"] == 200
    more = [fs("alice", f"s:\\Finance\\g{i}.xlsx", T0 + 200 + i) for i in range(400)]
    v2 = rules_of(e.process(more, T0 + 3600), "DLP-013")
    assert len(v2) == 1 and v2[0]["dlp_supersedes"] == v1[0]["dlp_event_id"] and v2[0]["dlp_file_count"] >= 400
    assert v2[0]["dlp_correlation_id"] == v1[0]["dlp_correlation_id"]


# --------------------------------------------------------------------------- grouped shares and recipients
def test_shares_of_one_person_close_in_time_make_one_signal_with_all_recipients():
    hits = [share_ext("alice", T0 + i * 20, f"s{i}.docx", target=f"p{i}@other.example") for i in range(8)]
    events = new_engine().process(hits, T0 + 600)
    for rule in ("DLP-017", "DLP-036"):
        out = rules_of(events, rule)
        assert len(out) == 1, rule
        assert out[0]["dlp_file_count"] == 8 and "8 shares" in out[0]["message"]
        assert len(out[0]["dlp_member_event_ids"].split(",")) == 8
        assert out[0]["dlp_target_account"].startswith("p0@other.example, p1@other.example")
        assert validate_event(out[0], SCHEMA) == []
    apart = [share_ext("alice", T0, "a.docx"), share_ext("alice", T0 + 3 * 3600, "b.docx")]
    assert len(rules_of(new_engine().process(apart, T0 + 4 * 3600), "DLP-017")) == 2      # hours apart: two signals


def test_a_late_share_joins_its_group_and_a_doubled_group_is_a_new_version():
    e = new_engine()
    first = rules_of(e.process([share_ext("alice", T0, "a.docx")], T0 + 300), "DLP-017")
    assert len(first) == 1 and first[0]["dlp_file_count"] == 1
    late = rules_of(e.process([share_ext("alice", T0 + 60, "b.docx")], T0 + 3 * 3600), "DLP-017")
    assert len(late) == 1 and late[0]["dlp_supersedes"] == first[0]["dlp_event_id"] and late[0]["dlp_file_count"] == 2
    again = rules_of(e.process([share_ext("alice", T0 + 90, "c.docx")], T0 + 4 * 3600), "DLP-017")
    assert again == []                                         # 3 is not double 2: same signal, no new version


def test_recipient_list_is_cut_at_the_field_length_and_the_state_keeps_no_recipient():
    hits = [share_ext("alice", T0 + i, f"s{i}.docx", target=f"partner-number-{i:02d}@other.example") for i in range(30)]
    e = new_engine()
    ev = rules_of(e.process(hits, T0 + 600), "DLP-017")[0]
    assert len(ev["dlp_target_account"]) <= 256 and ev["dlp_target_account"].endswith(".example")
    assert "other.example" not in json.dumps(e.state)


# --------------------------------------------------------------------------- DLP-034: copy then delete
def test_dlp_034_counts_file_server_reads_as_the_copy_stage():
    reads = [fs("alice", f"s:\\Team\\r{i}.docx", T0 + i * 5) for i in range(50)]
    deletes = [fs("alice", f"s:\\Team\\r{i}.docx", T0 + 600 + i, flags=("delete",)) for i in range(20)]
    out = rules_of(new_engine().process(reads + deletes, T0 + 1200), "DLP-034")
    assert len(out) == 1 and out[0]["dlp_observation"] == "correlated" and out[0]["dlp_source_type"] == "file_server"
    assert not rules_of(new_engine().process(reads[:49] + deletes, T0 + 1200), "DLP-034")


# --------------------------------------------------------------------------- DLP-038
def test_dlp_038_is_evaluated_in_burn_in_and_listed_by_the_catalogue():
    by_id = {r["id"]: r for r in CATALOGUE["rules"]}
    assert "DLP-038" in EVALUATED and by_id["DLP-038"]["default_state"] == "burn_in"
    assert {t["name"] for t in by_id["DLP-038"]["thresholds"]} >= set(EVALUATED["DLP-038"]["thr"])


def test_dlp_038_mass_download_then_external_share():
    dls = [m365("alice", "FileDownloaded", "download", T0 + i * 10, f"d{i}.docx") for i in range(60)]
    out = rules_of(new_engine().process(dls + [share_ext("alice", T0 + 1800, "other.docx")], T0 + 2400), "DLP-038")
    assert len(out) == 1
    ev = out[0]
    assert ev["dlp_observation"] == "probable" and ev["dlp_file_count"] == 60 and ev["dlp_severity"] == "INFO"
    assert ev["dlp_target_account"] == "partner@other.example"
    assert "external share" in ev["message"] and "alice" not in ev["message"]
    assert validate_event(ev, SCHEMA) == []
    parts = json.loads(ev["dlp_score_breakdown"])
    assert parts["target_exposure"] == 8 and parts["bulk_transfer"] == 8 and "proximity" in parts
    # the shared file is one of the collected files: correlated
    same = rules_of(new_engine().process(dls + [share_ext("alice", T0 + 1800, "d3.docx")], T0 + 2400), "DLP-038")
    assert same[0]["dlp_observation"] == "correlated"


def test_dlp_038_needs_the_order_the_volume_and_an_external_target():
    dls = [m365("alice", "FileDownloaded", "download", T0 + 3600 + i * 10, f"d{i}.docx") for i in range(60)]
    before = [share_ext("alice", T0, "x.docx")]                                   # share before the collection
    assert not rules_of(new_engine().process(before + dls, T0 + 7200), "DLP-038")
    few = [m365("alice", "FileDownloaded", "download", T0 + i * 10, f"d{i}.docx") for i in range(49)]
    assert not rules_of(new_engine().process(few + [share_ext("alice", T0 + 1800, "o.docx")], T0 + 2400), "DLP-038")
    internal = m365("alice", "SharingInvitationCreated", "share", T0 + 4800, "o.docx", m365_target_name="bob@corp.example",
                    m365_target_type="Member", m365_target_external=0)
    assert not rules_of(new_engine().process(dls + [internal], T0 + 7200), "DLP-038")
    late = [share_ext("alice", T0 + 3600 + 600 + 5 * 3600, "o.docx")]           # more than the window after
    assert not rules_of(new_engine().process(dls + late, T0 + 12 * 3600), "DLP-038")


def test_dlp_038_upload_to_a_personal_cloud_after_collection_but_not_to_a_conditional_ai():
    cor = Correlator(settings(), None, {})
    files = [{"t": T0 + i * 10, "k": "dl", "f": f"f{i}", "l": 1, "b": "default", "s": "onedrive", "sh": "", "x": 0, "tt": "",
              "lk": 0, "d": f"r{i}", "ex": [], "sv": 0, "ei": _uid(i)} for i in range(60)]
    cor.ingest("alice", "alice", "deterministic", files)
    cor.ingest("alice", "alice", None, [ai_rec(T0 + 1200, T0 + 1500, 40 * MIB, ty="personal_cloud", st="personal",
                                               svc="cloud-x", ei=_uid(999))])
    out = [e for e in cor.evaluate(T0 + 1600) if e["dlp_rule_id"] == "DLP-038"]
    assert len(out) == 1
    ev = out[0]
    assert ev["dlp_service_id"] == "cloud-x" and ev["dlp_bytes_transferred"] == 40 * MIB
    assert ev["dlp_evidence_level"] == "n2_transfer" and ev["dlp_confidence"] <= 65
    assert "personal cloud service" in ev["message"] and ev["dlp_member_event_ids"].endswith(_uid(999))
    assert validate_event(ev, SCHEMA) == []
    cor2 = Correlator(settings(), None, {})
    cor2.ingest("alice", "alice", "deterministic", files)
    cor2.ingest("alice", "alice", None, [ai_rec(T0 + 1200, T0 + 1500, 40 * MIB, ty="ai", st="conditional")])
    assert not [e for e in cor2.evaluate(T0 + 1600) if e["dlp_rule_id"] == "DLP-038"]
    small = Correlator(settings(), None, {})
    small.ingest("alice", "alice", "deterministic", files)
    small.ingest("alice", "alice", None, [ai_rec(T0 + 1200, T0 + 1500, 4 * MIB, ty="personal_cloud", st="personal")])
    assert not [e for e in small.evaluate(T0 + 1600) if e["dlp_rule_id"] == "DLP-038"]      # below sent_mib


def test_dlp_038_honours_an_exception_and_a_disabled_state():
    dls = [m365("svc-sync", "FileDownloaded", "download", T0 + i * 10, f"d{i}.docx") for i in range(60)]
    hits = dls + [share_ext("svc-sync", T0 + 1800, "o.docx")]
    exc = {"exceptions": [{"id": "x", "rules": ["DLP-038"], "kind": "user", "value": "svc-sync", "reason": "sync job",
                           "owner": "it", "expires": "2999-01-01"}]}
    e = eng.Engine(Settings(CATALOGUE, {}, CLASSIFICATION, exc, {}), SCHEMA)
    assert not rules_of(e.process(hits, T0 + 2400), "DLP-038")
    off = new_engine(site={"rules": {"DLP-038": {"state": "disabled"}}})
    assert not rules_of(off.process(hits, T0 + 2400), "DLP-038")
