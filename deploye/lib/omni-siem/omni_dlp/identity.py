"""omni-dlp-identity: one logical identity key per person, whatever the source.

The key function is a mirror of the SOC console's `_identity_key` (mobile/omni-mobile-api.py): "alice",
"CORP\\alice", "alice@corp.example" and the administrator account of the same person resolve to the same key. A test
extracts the console function from its source and compares both, so the two can never drift apart (no second model).

V1 has no directory source: the local part of a cloud sign-in name is taken as the directory account name, then the
optional table of linked accounts (`identity-links.json`) adds mail aliases. Firewall records are attributed in two
steps: the address names a host (DHCP table), then the interactive logons of the look-back window name the person
(`HostSessions`): one user is deterministic, several ambiguous, none unknown. Endpoint DNS records name the account.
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


# --- network and endpoint attribution: address -> host (DHCP table), host -> person (interactive logons) --------------------
LOGON_TYPES = {"2", "10", "11"}          # interactive, remote interactive, cached interactive: never service or network logons
SESSIONS_PER_HOST_MAX = 200


def host_label(name):
    return str(name or "").strip().lower().rstrip(".").split(".")[0]


class DhcpTable:
    """Address -> host name, from the lookup table kept by the DHCP fetcher (CSV: ip,hostname,mac). The table holds the
    current leases only, so an old address may name another host today: the attribution says so through the sessions,
    never through the table alone."""

    def __init__(self, mapping=None):
        self.map = {str(ip).strip(): host_label(host) for ip, host in (mapping or {}).items() if host_label(host)}

    @classmethod
    def from_csv(cls, text):
        mapping = {}
        for line in str(text or "").splitlines()[1:]:
            parts = [p.strip().strip('"') for p in line.split(",")]
            if len(parts) >= 2 and parts[0] and parts[1]:
                mapping[parts[0]] = parts[1]
        return cls(mapping)

    def host_of(self, ip):
        return self.map.get(str(ip or "").strip(), "")


class HostSessions:
    """Interactive logons per host, rebuilt at every pass from the source (nothing is persisted).
    One user with a logon in the look-back window gives `deterministic`; several give `ambiguous` (the most recent logon
    is named, flagged so that no rule raises it above INFO); none gives `unknown`."""

    def __init__(self, lookback_s=12 * 3600):
        self.lookback_s = lookback_s
        self.by_host = {}

    def add(self, host, key, ts):
        host = host_label(host)
        if not host or not key or ts is None:
            return False
        rows = self.by_host.setdefault(host, [])
        if (ts, key) in rows:
            return False
        if len(rows) >= SESSIONS_PER_HOST_MAX:
            rows.sort()
            del rows[0]
        rows.append((ts, key))
        return True

    def resolve(self, host, ts):
        """(identity key or '', attribution)."""
        rows = [(t, k) for t, k in self.by_host.get(host_label(host), []) if ts - self.lookback_s <= t <= ts]
        users = {k for _, k in rows}
        if not users:
            return "", "unknown"
        latest = max(rows)[1]
        return (latest, "deterministic") if len(users) == 1 else (latest, "ambiguous")

    def candidates(self, host, ts):
        """Every user with a logon in the look-back window, most recent first (the people an ambiguous host may be)."""
        rows = sorted(((t, k) for t, k in self.by_host.get(host_label(host), []) if ts - self.lookback_s <= t <= ts), reverse=True)
        out = []
        for _, key in rows:
            if key not in out:
                out.append(key)
        return out

    def size(self):
        return sum(len(v) for v in self.by_host.values())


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
