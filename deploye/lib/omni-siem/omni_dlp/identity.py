"""omni-dlp-identity: one logical identity key per person, whatever the source.

The key function is a mirror of the SOC console's `_identity_key` (mobile/omni-mobile-api.py): "alice",
"CORP\\alice", "alice@corp.example" and the administrator account of the same person resolve to the same key. A test
extracts the console function from its source and compares both, so the two can never drift apart (no second model).

V1 has no directory source: the local part of a cloud sign-in name is taken as the directory account name, then the
optional table of linked accounts (`identity-links.json`) adds mail aliases. Host sessions (interactive logons) are not
a V1 source: attribution therefore describes how safely the *account* was named by the source.
"""
from __future__ import annotations

import re

# --- mirror of the console (keep identical: tests/test_dlp_engine.py compares them) ---------------------------------
_ID_PREFIX = re.compile(r"^(adm|admin|a)[-_.]", re.I)
_ID_SUFFIX = re.compile(r"[-_.](adm|admin)$", re.I)


def identity_key(name):
    s = str(name or "").strip()
    if not s:
        return ""
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    s = s.strip().lower()
    if not s or s.endswith("$"):          # machine account -> identity is itself
        return s
    s = _ID_PREFIX.sub("", s)
    s = _ID_SUFFIX.sub("", s)
    return s
# --- end of the mirror -----------------------------------------------------------------------------------------------


class IdentityResolver:
    """links = {"links": {alias: key or [keys]}, "ambiguous": [accounts], "service_accounts": [accounts]}."""

    def __init__(self, links=None):
        links = links or {}
        self.links = {str(k).strip().lower(): v for k, v in (links.get("links") or {}).items()}
        self.ambiguous = {str(a).strip().lower() for a in links.get("ambiguous", [])}
        self.service = {str(a).strip().lower() for a in links.get("service_accounts", [])}

    def resolve(self, raw_user, upn="", service=False):
        """(identity key, attribution). attribution is deterministic, ambiguous or unknown."""
        candidates = [c for c in (str(raw_user or "").strip().lower(), str(upn or "").strip().lower()) if c]
        if not candidates:
            return "", "unknown"
        for cand in candidates:
            if cand.endswith("$") or cand in self.service or cand.split("@")[0] in self.service:
                return identity_key(cand), "unknown"
        if service:
            return identity_key(candidates[0]), "unknown"
        for cand in candidates:
            if cand in self.ambiguous or cand.split("@")[0] in self.ambiguous:
                return identity_key(cand), "ambiguous"
        for cand in candidates:
            hit = self.links.get(cand)
            if isinstance(hit, list):
                return identity_key(hit[0]) if hit else identity_key(cand), "ambiguous"
            if isinstance(hit, str) and hit:
                return identity_key(hit), "deterministic"
        key = identity_key(candidates[0])
        return (key, "deterministic") if key else ("", "unknown")
