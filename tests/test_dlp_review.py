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
