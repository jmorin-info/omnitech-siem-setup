"""OMNI-DLP engine: episodes, grouped signals, recipients in the signal, copy-then-delete.
Offline, fictional data only (example domains, documentation addresses).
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
