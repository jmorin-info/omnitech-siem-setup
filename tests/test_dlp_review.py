"""OMNI-DLP engine, corrections after review (23/12/2026): each section states the defect it covers.
Offline, fictional data only (example domains, documentation addresses).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_dlp_flux import (SCHEMA, T0, Correlator, _uid, fs, new_engine, rules_of, settings, share_ext)  # noqa: E402
from omni_dlp.common import parse_ts, validate_event  # noqa: E402


def _rec(t, k, f, ei, l=1, s="sharepoint", x=0, tt="", d=None):
    return {"t": t, "k": k, "f": f, "l": l, "b": "default", "s": s, "sh": "", "x": x, "tt": tt, "lk": 0, "d": d or ei,
            "ex": [], "sv": 0, "ei": ei}


# --------------------------------------------------------------------------- DLP-034: no file-server reads as copy stage
def test_folder_cleanup_with_reads_then_deletes_is_not_a_dlp_034_signal():
    """Reads then deletes on a file server are also an ordinary cleanup (measured: the only real signal was one)."""
    reads = [fs("alice", f"s:\\Team\\r{i}.docx", T0 + i * 5) for i in range(50)]
    deletes = [fs("alice", f"s:\\Team\\r{i}.docx", T0 + 600 + i, flags=("delete",)) for i in range(20)]
    assert not rules_of(new_engine().process(reads + deletes, T0 + 1200), "DLP-034")


# --------------------------------------------------------------------------- recipients in a field of their own
def test_signal_lists_recipients_in_its_own_field_and_raw_events_keep_one_recipient():
    hits = [share_ext("alice", T0 + i * 20, f"s{i}.docx", target=f"p{i}@other.example") for i in range(3)]
    events = new_engine().process(hits, T0 + 600)
    sig = rules_of(events, "DLP-017")[0]
    assert "dlp_target_account" not in sig
    assert sig["dlp_target_list"] == "p0@other.example, p1@other.example, p2@other.example"
    assert validate_event(sig, SCHEMA) == []
    raw = [e for e in events if not e.get("dlp_rule_id")]
    assert sorted(e["dlp_target_account"] for e in raw) == [f"p{i}@other.example" for i in range(3)]


# --------------------------------------------------------------------------- merged volume
def test_merged_volume_is_the_union_of_the_members_not_the_largest_part():
    first = [fs("alice", f"s:\\Finance\\a{i}.xlsx", T0 + i, flags=("delete",)) for i in range(120)]
    second = [fs("alice", f"s:\\Finance\\b{i}.xlsx", T0 + 1000 + i, flags=("delete",)) for i in range(120)]
    out = rules_of(new_engine().process(first + second, T0 + 1500), "DLP-033")
    assert len(out) == 1 and out[0]["dlp_file_count"] == 240
    again = [fs("alice", f"s:\\Finance\\a{i}.xlsx", T0 + 1200 + i, flags=("delete",)) for i in range(20)]
    out = rules_of(new_engine().process(first + second + again, T0 + 1500), "DLP-033")
    assert out[0]["dlp_file_count"] == 240                    # the same files again are not counted twice


# --------------------------------------------------------------------------- episode growth and maximum duration
def test_a_share_to_a_new_guest_every_14_minutes_makes_a_version_each_time_and_the_episode_closes():
    e = new_engine()
    out = []
    for i in range(22):                       # 22 shares, 14 minutes apart: 4 h 54 min
        t = T0 + i * 840
        out += rules_of(e.process([share_ext("alice", t, f"s{i}.docx", target=f"g{i}@other.example")], t + 60), "DLP-017")
    assert len(out) == 22                     # every new recipient or document is a version (or a new signal)
    cids = list(dict.fromkeys(x["dlp_correlation_id"] for x in out))
    assert len(cids) == 2
    for cid in cids:
        versions = [x for x in out if x["dlp_correlation_id"] == cid]
        assert parse_ts(versions[-1]["timestamp"]) - parse_ts(versions[0]["dlp_window_start"]) <= 4 * 3600
    # nothing new: silent
    assert not rules_of(e.process([fs("alice", "s:\\Team\\x.docx", T0 + 22 * 840)], T0 + 22 * 840 + 60), "DLP-017")


def test_new_activity_joining_an_episode_is_published_even_without_a_doubling():
    cor = Correlator(settings(), None, {})
    first = [_rec(T0 + i, "dl", f"a{i}", _uid(i), l=3) for i in range(250)]
    cor.ingest("alice", "alice", "deterministic", first)
    v1 = [x for x in cor.evaluate(T0 + 600) if x["dlp_rule_id"] == "DLP-022"]
    assert len(v1) == 1 and v1[0]["dlp_file_count"] == 250
    later = [_rec(T0 + 3 * 3600 + i, "dl", f"b{i}", _uid(1000 + i), l=1) for i in range(150)]   # other files, lower level
    cor.ingest("alice", "alice", "deterministic", later)
    v2 = [x for x in cor.evaluate(T0 + 3 * 3600 + 600) if x["dlp_rule_id"] == "DLP-022"]
    assert len(v2) == 1 and v2[0]["dlp_supersedes"] == v1[0]["dlp_event_id"] and v2[0]["dlp_file_count"] == 400
    assert v2[0]["dlp_member_event_ids"].endswith(_uid(1149))


def test_a_slow_leak_gets_a_version_at_each_half_step():
    cor = Correlator(settings(), None, {})
    cor.ingest("alice", "alice", "deterministic", [_rec(T0 + i, "dl", f"f{i}", _uid(i)) for i in range(200)])
    out = [x for x in cor.evaluate(T0 + 300) if x["dlp_rule_id"] == "DLP-022"]
    for step in range(1, 5):                  # +50 files per pass: 250, 300, 350, 400
        recs = [_rec(T0 + step * 600 + i, "dl", f"g{step}-{i}", _uid(step * 1000 + i)) for i in range(50)]
        cor.ingest("alice", "alice", "deterministic", recs)
        out += [x for x in cor.evaluate(T0 + step * 600 + 300) if x["dlp_rule_id"] == "DLP-022"]
    assert [x["dlp_file_count"] for x in out] == [200, 300, 400]


def test_an_episode_spans_at_most_four_hours_or_the_rule_window_when_longer():
    cor = Correlator(settings(), None, {})
    assert cor._episode_s("DLP-017") == 4 * 3600                     # shares: a burst is cut after 4 hours
    assert cor._episode_s("DLP-028") == 24 * 3600                    # a daily rule keeps one episode per day


def test_an_informational_ai_signal_gets_no_version_for_its_growth_alone():
    from omni_dlp.correlate import EVALUATED
    cor = Correlator(settings(), None, {})
    spec = EVALUATED["DLP-003"]
    episode = {"conf": 0, "sev": "INFO", "lvl": 0, "m": 1, "pn": 4}
    finding = {"m": 1, "lvl": 0, "thr": 1}
    assert cor._grew(spec, episode, finding, 0, "INFO", 40) == (False, False)        # confidence 0: an ordinary use
    assert cor._grew(spec, dict(episode, conf=20), finding, 20, "INFO", 4)[0]          # scored: its growth is published


# --------------------------------------------------------------------------- recipients accumulated over the episode
def test_each_version_carries_all_recipients_of_the_episode_and_the_state_keeps_a_bounded_list():
    e = new_engine()
    v1 = rules_of(e.process([share_ext("alice", T0, "a.docx", target="a@other.example")], T0 + 60), "DLP-017")
    v2 = rules_of(e.process([share_ext("alice", T0 + 300, "b.docx", target="b@other.example")], T0 + 360), "DLP-017")
    assert v1[0]["dlp_target_list"] == "a@other.example"
    assert v2[0]["dlp_supersedes"] == v1[0]["dlp_event_id"]
    assert v2[0]["dlp_target_list"] == "a@other.example, b@other.example"
    for i in range(40):
        e.process([share_ext("alice", T0 + 400 + i * 10, f"c{i}.docx", target=f"c{i}@other.example")], T0 + 400 + i * 10 + 5)
    episode = e.correlator.state["ep"]["DLP-017|alice"][0]
    assert len(episode["ctx"]["t"]) <= 20 and len(episode["ctx"]["h"]) <= 10


# --------------------------------------------------------------------------- DLP-038 cost
def test_dlp_038_cost_stays_linear_for_one_heavy_person():
    """20,000 reads and 2,000 external shares of one person in one buffer: one pass must stay far below the 5-minute
    cadence (it took tens of seconds when the collected files were rebuilt for every outbound record)."""
    cor = Correlator(settings(), None, {})
    recs = [_rec(T0 + i * 0.5, "read", f"f{i % 5000}", _uid(i), s="file_server") for i in range(20000)]
    recs += [_rec(T0 + 600 + i * 5, "grant", f"g{i}", _uid(100000 + i), x=1, tt="guest") for i in range(2000)]
    cor.ingest("alice", "alice", "deterministic", recs)
    start = time.perf_counter()
    events = cor.evaluate(T0 + 11000)
    elapsed = time.perf_counter() - start
    assert [x for x in events if x["dlp_rule_id"] == "DLP-038"]
    assert elapsed < 3.0, elapsed
