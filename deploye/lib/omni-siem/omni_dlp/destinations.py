"""omni-dlp-destinations: the catalogue of external services (site file destinations.json).

Pure functions and one small class, no input or output. It answers four questions for the network and endpoint
sources: which service is behind a host name (exact or suffix match), which service is behind a firewall application
name (explicit list, or learned from a record that carries both), which status applies to a given host or user once
the per-group overrides and their expiry dates are applied, and which terms an index query must filter on.
Host names, users and groups never leave the site file.
"""
from __future__ import annotations
import re
from .common import LEVEL_RANK

SERVICE_TYPES = ("ai", "personal_cloud", "file_sharing", "webmail")
LEARNED_MAX = 500                   # application names learned at run time: bounded state
_SLUG = re.compile(r"[^a-z0-9]+")


def short_host(name):
    """First label of a host name, lower-cased ('PC01.corp.example' -> 'pc01')."""
    return str(name or "").strip().lower().rstrip(".").split(".")[0]


def slug(text, limit=60):
    return _SLUG.sub("-", str(text or "").strip().lower()).strip("-")[:limit]


class Destinations:
    """Index over destinations.json. An empty or missing file gives an empty catalogue (nothing is matched)."""

    def __init__(self, data=None):
        data = data or {}
        self.services, self.exact, self.suffix, self.apps = {}, {}, [], {}
        self.learned = {}                          # application name -> [service id, channel]; owned by the engine state
        self.groups = {}
        for gid, group in (data.get("groups") or {}).items():
            members = {str(m).strip().lower() for m in (group.get("members") or []) if str(m).strip()}
            self.groups[str(gid)] = {"kind": group.get("kind", ""), "members": members,
                                     "directory_only": bool(group.get("directory_group")) and not members}
        for svc in data.get("services") or []:
            sid = svc.get("id")
            if not sid:
                continue
            conditions = svc.get("conditions") or {}
            self.services[sid] = {
                "id": sid, "type": svc.get("type", ""), "status": svc.get("status", "unknown"),
                "scope": svc.get("account_scope", "unknown"),
                "max_level": LEVEL_RANK.get(conditions.get("max_classification"), -1),
                "processes": {str(p).strip().lower() for p in (svc.get("processes") or []) if str(p).strip()},
                "overrides": list(svc.get("overrides") or [])}
            for dom in svc.get("domains") or []:
                pattern = str(dom.get("pattern", "")).strip().lower().rstrip(".")
                channel = dom.get("channel", "web_ui")
                if not pattern:
                    continue
                if dom.get("match") == "suffix":
                    self.suffix.append((pattern, sid, channel))
                else:
                    self.exact[pattern] = (sid, channel)
            for app in svc.get("apps") or []:
                name = app.get("name") if isinstance(app, dict) else app
                channel = app.get("channel", "mixed") if isinstance(app, dict) else "mixed"
                if name:
                    self.apps[str(name).strip().lower()] = (sid, channel)
        self.suffix.sort(key=lambda item: -len(item[0]))

    # ------------------------------------------------------------------ lookups
    def lookup_host(self, host):
        """(service id, channel) of a host name, or None."""
        host = str(host or "").strip().lower().rstrip(".")
        if not host:
            return None
        hit = self.exact.get(host)
        if hit:
            return hit
        for pattern, sid, channel in self.suffix:
            if host == pattern or host.endswith("." + pattern):
                return sid, channel
        return None

    def lookup_app(self, app):
        key = str(app or "").strip().lower()
        if not key:
            return None
        hit = self.apps.get(key)
        if hit:
            return hit
        learned = self.learned.get(key)
        return (learned[0], learned[1]) if learned and learned[0] in self.services else None

    def learn(self, app, sid, channel):
        """Remember that a firewall application name stands for a catalogue service (seen next to its host name)."""
        key = str(app or "").strip().lower()
        if not key or key in self.apps or key in self.learned and self.learned[key][0] == sid:
            return
        if len(self.learned) >= LEARNED_MAX and key not in self.learned:
            return
        self.learned[key] = [sid, channel]

    def in_group(self, gid, host="", user=""):
        group = self.groups.get(gid)
        if not group or group["directory_only"]:
            return False
        host, user = short_host(host), str(user or "").strip().lower()
        if group["kind"] == "host":
            return bool(host) and host in {short_host(m) for m in group["members"]}
        return bool(user) and user in group["members"]

    def status(self, sid, host="", user="", today=""):
        """Status of a service for this host or user: the first override in force, else the catalogue status."""
        svc = self.services.get(sid)
        if not svc:
            return "unknown"
        for item in svc["overrides"]:
            if item.get("expires") and today and str(item["expires"]) < today:
                continue
            scope = item.get("scope") or {}
            kind, ident = scope.get("type"), str(scope.get("id", ""))
            if kind == "group" and self.in_group(ident, host, user):
                return item.get("status", svc["status"])
            if kind == "host" and short_host(ident) == short_host(host) and host:
                return item.get("status", svc["status"])
            if kind == "user" and user and ident.strip().lower() == str(user).strip().lower():
                return item.get("status", svc["status"])
        return svc["status"]

    # ------------------------------------------------------------------ query terms
    def terms(self, types):
        """(exact domains, suffix domains, application names) of the services of these types, for index filters."""
        wanted = set(types)
        exact = sorted({d for d, (sid, _) in self.exact.items() if self.services[sid]["type"] in wanted})
        suffix = sorted({d for d, sid, _ in self.suffix if self.services[sid]["type"] in wanted})
        apps = sorted({a for a, (sid, _) in self.apps.items() if self.services[sid]["type"] in wanted})
        return exact, suffix, apps

    def has_services(self, types):
        wanted = set(types)
        return any(s["type"] in wanted for s in self.services.values())
