"""Robots and libraries not reviewed by the first quality pass (24 December 2026, second pass), offline."""
from __future__ import annotations

import io
import json
import runpy
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SBIN = ROOT / "deploye" / "sbin"


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


# ------------------------------------------------------------------ text files end with a newline
def test_every_robot_ends_with_a_newline():
    # a robot without a final newline cannot be embedded in an installer here-document as is, and an
    # appended line would be glued to its last statement
    robots = sorted(p for p in list(SBIN.iterdir()) + list((ROOT / "triage").glob("omni-*")) if p.is_file())
    missing = [p.name for p in robots if not p.read_bytes().endswith(b"\n")]
    assert not missing, f"no final newline: {missing}"