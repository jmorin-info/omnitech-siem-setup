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
