"""The loopback address is shared by every host: it must never key a cross-host correlation."""
from __future__ import annotations

import yaml


def _signals(rules_path):
    with open(rules_path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)["signals"]


def test_spray_signals_exclude_loopback(rules_path):
    sig = _signals(rules_path)
    for name in ("S_SPRAY_WIN", "S_LOGON_SUCCESS_IP"):
        query = sig[name]["query"]
        assert sig[name]["entity_field"] == "src_ip"
        assert 'NOT src_ip:"127.0.0.1"' in query, name
        assert 'NOT src_ip:"::1"' in query, name
