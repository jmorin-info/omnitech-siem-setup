"""omni-dlp-correlate: rules over per-user state, sliding windows on event time, late re-correlation, confidence.

Per-user buffers hold compact records (no names, no paths: a short hash identifies a file). Every run adds the new
records and evaluates again every user touched by a new record over the whole buffer, so a late event (the Microsoft 365
audit lags by up to six hours) re-evaluates every chain that overlaps its event time. A chain keeps its
`dlp_correlation_id`; when the result changes by at least 5 points or changes level or severity, a new event is written
with `dlp_supersedes` set to the previous one. Earlier events are never edited or deleted.

Rules evaluated in V1 are the ones the two available sources can compute: file-server audit (4663) and Microsoft 365
SharePoint/OneDrive activity. See EVALUATED and NOT_EVALUATED.
"""
from __future__ import annotations

import bisect
import datetime as dt
import hashlib
import json
from collections import deque

from .common import (EVIDENCE_CEILING, LEVEL_RANK, LEVELS, OBSERVATION_CEILING, day_of, iso, uid)
from .correlate_ai import (AI_EVALUATED, ATTRIBUTION_ORDER, CHAIN_LOG_TTL_S, CHAIN_RULES, MIB, POLICY_POINTS, UNLISTED,
                           _extra, ai_findings)

BUFFER_S = 13 * 3600            # longest window (360 min) + late arrival (360 min) + margin
MEMBER_MAX = 200                # a rule event lists at most this many member events (the most recent ones)
BUFFER_AI_S = 26 * 3600         # AI records are compact aggregates: the 24-hour rule needs a day and a late margin
EPISODE_TTL_S = 2 * 86400
MATERIAL_POINTS = 5
SEVERITY_RANK = {"INFO": 0, "ELEVE": 1}
# 23/12/2026 (review): growth of an episode. Since its last version, an episode gets a new version when its count grew by
# half of it or by half of the rule threshold (the smaller), or when enough member events were never published: any for a
# share (event mode, every recipient or document is new information), MIN_NEW_MEMBERS or half of those published for the
# file rules, AI_MIN_NEW_MEMBERS or as many as published for the AI rules (15-minute aggregates). Members already published
# never count again: windows that take turns over the same records stay silent (the 221 re-emissions of 22/12).
EPISODE_MAX_S = 4 * 3600        # an episode starts at most this (or the rule window, if longer) after its first activity
EP_HASH_MAX = 400               # hashed identifiers of the published member events kept per episode (no names)
MIN_NEW_MEMBERS = 5
AI_MIN_NEW_MEMBERS = 4
EVENT_GROUP_MIN_S = 900         # event-mode rules group the records of one person closer than this (or the rule window)
TARGET_LIST_MAX = 512           # dlp_target_list: recipients of a signal, comma-separated (display only)
CTX_TARGETS_MAX = 20            # recipients kept per episode in the state (personal data, see _remember_context)
CTX_HOSTS_MAX = 10
LEVEL_POINTS = {0: 0, 1: 3, 2: 10, 3: 15}          # sensitive_access: PUBLIC / INTERNE / CONFIDENTIEL / STRICTEMENT_CONFIDENTIEL
EXPOSURE_POINTS = {0: 0, 1: 4, 2: 8}               # member / organization link / guest, external or anonymous
EXTERNAL_TARGETS = {"guest", "anyone_link"}


def member_hash(ident):
    """Short hash of a member event identifier: what the episode keeps to know which members it already published."""
    return hashlib.sha1(str(ident).encode("utf-8")).hexdigest()[:10]


def fid_of(*parts):
    return hashlib.sha1("|".join(str(p).lower() for p in parts).encode("utf-8")).hexdigest()[:12]


def exposure_rank(target_type, external):
    if external or target_type in EXTERNAL_TARGETS:
        return 2
    return 1 if target_type == "org_link" else 0


# --------------------------------------------------------------------------- rule table
# kinds: read (file server read), fdel (file server delete), dl (download), syncdl (sync download), del (platform delete),
# grant (share, invitation or link created), inh (inheritance broken).
def _grp_read(r):
    return 0 if r["k"] == "read" else None


def _grp_dl(r):
    return 0 if r["k"] in ("dl", "syncdl") else None


def _grp_link(r):
    return 0 if r["k"] == "grant" and r.get("lk") else None


def _grp_del(r):
    return 0 if r["k"] in ("del", "fdel") else None


def _grp_chain_del(r):
    # 23/12/2026 (review): file-server reads are NOT a copy stage. Without write events a move cannot be told from an
    # ordinary cleanup (files opened, then deleted in the same folders): the only real signal they gave was such a cleanup.
    return 0 if r["k"] in ("dl", "syncdl") else (1 if r["k"] in ("del", "fdel") else None)


def _grp_share(r):
    return 0 if r["k"] == "grant" else (1 if r["k"] == "inh" else None)


def _external_share(r):
    return r["k"] == "grant" and (r["x"] or r["tt"] == "anyone_link")


def _guest_grant(r):
    return r["k"] == "grant" and (r["tt"] in EXTERNAL_TARGETS or r["x"])


EVALUATED = {
    "DLP-007": dict(mode="slide", group=_grp_read, metric="distinct", thr=["distinct_files"], minlevel="min_classification",
                    evidence="n1_connection", observation="observed", source="file_server", signal="file_read",
                    comps=("sensitive", "bulk", "anomaly"), unit="files", note="Distinct files read"),
    "DLP-013": dict(mode="slide", group=_grp_read, metric="count", thr=["files_read"], minlevel="min_classification",
                    evidence="n1_connection", observation="observed", source="file_server", signal="file_read",
                    comps=("sensitive", "bulk", "anomaly"), unit="files", note="Files read"),
    "DLP-014": dict(mode="novelty", evidence="n1_connection", observation="observed", source="file_server",
                    signal="share_novelty", comps=("sensitive", "novelty"), unit="share", note="New share for the user"),
    "DLP-015": dict(mode="slide", group=_grp_dl, metric="count", thr=["files_downloaded"], minlevel="min_classification",
                    evidence="n3_file_associated", observation="observed", source="sharepoint", signal="file_download",
                    comps=("sensitive", "bulk", "anomaly"), unit="files", note="Files downloaded or synchronized"),
    "DLP-016": dict(mode="slide", group=_grp_link, metric="count", thr=["links_created"], minlevel=None,
                    evidence="n3_file_associated", observation="observed", source="sharepoint", signal="link_created",
                    comps=("sensitive", "bulk", "exposure", "anomaly"), unit="links", note="Organization or anonymous links created"),
    "DLP-017": dict(mode="event", select=_external_share, minlevel="min_classification", evidence="n3_file_associated",
                    observation="observed", source="sharepoint", signal="external_share",
                    comps=("sensitive", "exposure"), unit="shares", note="External share"),
    "DLP-022": dict(mode="slide", group=_grp_dl, metric="count", thr=["min_files_downloaded"], minlevel=None,
                    evidence="n1_connection", observation="hypothesis", source="sharepoint", signal="file_download",
                    comps=("sensitive", "bulk", "anomaly", "missing_source"), unit="files",
                    note="Download or synchronization stage only: destination and volume stages are not V1 sources"),
    "DLP-033": dict(mode="slide", group=_grp_del, metric="distinct", thr=["files_deleted"], minlevel="min_classification",
                    evidence="n3_file_associated", observation="observed", source="sharepoint", signal="file_delete",
                    comps=("sensitive", "bulk", "anomaly"), unit="files", note="Files deleted, counted once per file"),
    "DLP-034": dict(mode="chain", group=_grp_chain_del, metric="distinct", thr=["min_files_downloaded", "files_deleted"],
                    minlevel=None, evidence="n3_file_associated", observation="probable", source="sharepoint",
                    signal="chain_order", comps=("sensitive", "bulk", "proximity", "anomaly"), unit="files",
                    note="Deletion after a mass download"),
    "DLP-035": dict(mode="slide", group=_grp_share, metric="count", thr=["sharing_operations", "inheritance_breaks"],
                    minlevel="min_classification", evidence="n3_file_associated", observation="observed", source="sharepoint",
                    signal="sharing_set", comps=("sensitive", "bulk", "exposure", "anomaly"), unit="operations",
                    note="Mass sharing or broken inheritance"),
    "DLP-036": dict(mode="event", select=_guest_grant, minlevel="min_classification", evidence="n3_file_associated",
                    observation="observed", source="sharepoint", signal="share_granted",
                    comps=("sensitive", "exposure"), unit="shares", note="Access granted to a guest or an anyone link"),
    # 23/12/2026: sequence rule, collection then outbound transfer by the same person (see _sequence_findings).
    "DLP-038": dict(mode="sequence", thr=["min_files_collected", "sent_mib"], minlevel="min_classification",
                    evidence="n3_file_associated", observation="probable", source="sharepoint", signal="chain_order",
                    comps=("sensitive", "bulk", "proximity", "exposure", "volume", "policy"), unit="files",
                    note="Mass collection of files, then an outbound transfer"),
}
COLLECT_KINDS = ("read", "dl", "syncdl")
# Destination types whose upload closes a DLP-038 sequence; an AI service does only with one of OUTBOUND_AI_STATUSES.
OUTBOUND_TYPES = ("personal_cloud", "file_sharing", UNLISTED)
OUTBOUND_AI_STATUSES = ("personal", "unauthorized", "unknown")

# The AI, personal-cloud, file-sharing and unlisted-service rules come from correlate_ai (network and endpoint DNS sources).
EVALUATED.update(AI_EVALUATED)
NOT_EVALUATED = {
    "endpoint_source_is_dns_only_no_usb_archive_or_audit_events": ["DLP-001", "DLP-002", "DLP-006", "DLP-010", "DLP-011"],
    "no_source_code_signal_in_any_source": ["DLP-026"],
    "traffic_logs_carry_no_destination_host_so_no_per_host_volume": ["DLP-004"],
    "needs_the_archive_process_stage_not_read": ["DLP-021"],
    "no_nextcloud_source": ["DLP-018", "DLP-019", "DLP-020", "DLP-031"],
    "no_directory_source": ["DLP-037"],
    "overlaps_dlp_013_and_dlp_007_decision_pending": ["DLP-008"],
}


# --------------------------------------------------------------------------- periods (exceptions.json)
class Periods:
    def __init__(self, exceptions=None, tzname=None):
        self.items = (exceptions or {}).get("periods", [])
        try:
            from zoneinfo import ZoneInfo
            self.tz = ZoneInfo(tzname) if tzname else dt.timezone.utc
        except Exception:   # zoneinfo or tz database missing: UTC, documented
            self.tz = dt.timezone.utc

    def mode(self, rule_id, ts):
        """'suppress', 'tighten' or '' for a rule at an event time."""
        local = dt.datetime.fromtimestamp(ts, self.tz)
        for item in self.items:
            if "*" not in item.get("rules", []) and rule_id not in item.get("rules", []):
                continue
            if self._inside(item, ts, local):
                return item.get("mode", "")
        return ""

    @staticmethod
    def _inside(item, ts, local):
        if item.get("start") or item.get("end"):
            from .common import parse_ts
            lo, hi = parse_ts(item.get("start")), parse_ts(item.get("end"))
            if (lo is not None and ts < lo) or (hi is not None and ts > hi):
                return False
        rec = item.get("recurrence")
        if rec:
            days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
            if rec.get("days_of_week") and days[local.weekday()] not in rec["days_of_week"]:
                return False
            hhmm = local.strftime("%H:%M")
            if hhmm < rec.get("from_local_time", "00:00") or hhmm > rec.get("to_local_time", "23:59"):
                return False
        return bool(rec or item.get("start") or item.get("end"))


# --------------------------------------------------------------------------- sliding window
class Window:
    """Incremental counters over the records inside the window (O(1) per record)."""

    def __init__(self, group):
        self.group, self.dq = group, deque()
        self.ids = [{}, {}]
        self.n = [0, 0]
        self.levels = [0, 0, 0, 0]
        self.basis = {}
        self.src = {}
        self.expo = 0
        self.both = 0

    def add(self, r):
        g = self.group(r)
        self.dq.append((r, g))
        self.levels[r["l"]] += 1
        self.basis[r["l"]] = r.get("b", "default")
        self.src[r["s"]] = self.src.get(r["s"], 0) + 1
        if g is None:
            return
        self.n[g] += 1
        ids = self.ids[g]
        ids[r["f"]] = ids.get(r["f"], 0) + 1
        if ids[r["f"]] == 1 and r["f"] in self.ids[1 - g]:
            self.both += 1

    def drop(self, limit):
        while self.dq and self.dq[0][0]["t"] < limit:
            r, g = self.dq.popleft()
            self.levels[r["l"]] -= 1
            self.src[r["s"]] -= 1
            if g is None:
                continue
            self.n[g] -= 1
            ids = self.ids[g]
            ids[r["f"]] -= 1
            if ids[r["f"]] == 0:
                del ids[r["f"]]
                if r["f"] in self.ids[1 - g]:
                    self.both -= 1

    def max_level(self):
        return max((i for i, c in enumerate(self.levels) if c > 0), default=0)

    def exposure(self):
        return max((exposure_rank(r["tt"], r["x"]) for r, g in self.dq if g is not None), default=0)

    def top_source(self):
        return max(self.src.items(), key=lambda kv: kv[1])[0] if self.src else ""

    def value(self, g, metric):
        return len(self.ids[g]) if metric == "distinct" else self.n[g]


def clamp(value, low, high):
    return max(low, min(high, value))


class Correlator:
    """State layout (JSON serializable): buf, ep, base, shares, first, stats are dicts owned by the engine."""

    def __init__(self, settings, classifier=None, state=None, periods=None):
        self.cfg = settings
        self.state = state if state is not None else {}
        for key in ("buf", "ep", "base", "shares", "first", "chainlog"):
            self.state.setdefault(key, {})
        self.periods = periods or Periods(settings.exceptions)
        self.stats = {}
        self.dirty = set()
        # 23/12/2026: context of the member events of the current pass (event identifier -> share recipient, host), set by
        # the engine before evaluate(); what a rule event needs of it is kept per episode, bounded (_remember_context).
        self.context = {}

    # ------------------------------------------------------------------ helpers
    def count(self, *path):
        node = self.stats
        for part in path[:-1]:
            node = node.setdefault(part, {})
        node[path[-1]] = node.get(path[-1], 0) + 1

    def _enabled(self, rule_id):
        return rule_id in EVALUATED and self.cfg.rule_state(rule_id) != "disabled"

    def _minlevel(self, rule_id, spec):
        if not spec.get("minlevel"):
            return 0
        return LEVEL_RANK.get(str(self.cfg.threshold(rule_id, spec["minlevel"]) or "INTERNE"), 1)

    def _window_s(self, rule_id):
        return int(((self.cfg.catalogue.get(rule_id) or {}).get("window") or {}).get("size_minutes", 15)) * 60

    # ------------------------------------------------------------------ ingest
    def ingest(self, ukey, display, attribution, recs):
        """Add records of one user to the buffer (kept ordered by event time) and mark the user for evaluation."""
        if not ukey or not recs:
            return
        entry = self.state["buf"].setdefault(ukey, {"u": display, "at": attribution or "unknown", "r": []})
        entry["u"] = display
        if attribution:          # AI records carry their own attribution and must not change the one of the file sources
            entry["at"] = attribution
        entry["r"].extend(recs)
        entry["r"].sort(key=lambda r: r["t"])
        self.dirty.add(ukey)
        for rec in recs:
            if rec["k"] == "read":
                self._novelty(ukey, entry, rec)

    def _novelty(self, ukey, entry, rec):
        """DLP-014: first read of a share by a user with enough history. Findings are queued, evaluated in evaluate()."""
        rule_id = "DLP-014"
        if not self._enabled(rule_id) or not rec.get("sh") or "DLP-014" in rec.get("ex", ()):
            return
        first = self.state["first"].setdefault(ukey, rec["t"])
        if rec["t"] < first:
            self.state["first"][ukey] = first = rec["t"]
        seen = self.state["shares"].setdefault(ukey, {})
        lookback = int(self.cfg.threshold(rule_id, "lookback_days") or 21) * 86400
        share_key = hashlib.sha1(rec["sh"].encode()).hexdigest()[:10]       # a hash: the state holds no path
        last = seen.get(share_key)
        novel = last is None or rec["t"] - last > lookback
        seen[share_key] = max(rec["t"], last or 0)
        min_hist = self.cfg.adaptive(rule_id)["min_history_days"] * 86400
        minlevel = LEVEL_RANK.get(str(self.cfg.threshold(rule_id, "min_share_classification") or "CONFIDENTIEL"), 2)
        if novel and rec["t"] - first >= min_hist and rec["l"] >= minlevel:
            entry.setdefault("nov", []).append({"t": rec["t"], "d": rec["d"], "l": rec["l"], "b": rec.get("b", "default"),
                                                "s": rec["s"], "ei": rec.get("ei")})

    # ------------------------------------------------------------------ baseline
    def _baseline(self, rule_id, ukey, day):
        adaptive = self.cfg.adaptive(rule_id)
        if not adaptive["enabled"]:
            return None
        days = self.state["base"].get(f"{rule_id}|{ukey}", {})
        cutoff = dt.datetime.strptime(day, "%Y-%m-%d") - dt.timedelta(days=adaptive["reference_days"])
        values = [v for d, v in days.items()
                  if d < day and dt.datetime.strptime(d, "%Y-%m-%d") >= cutoff]
        if len(values) < adaptive["min_history_days"]:
            return None
        mean = sum(values) / len(values)
        std = (sum((v - mean) ** 2 for v in values) / len(values)) ** 0.5
        return mean, std, adaptive["z"]

    def _record_peaks(self, rule_id, ukey, peaks):
        if not peaks:
            return
        store = self.state["base"].setdefault(f"{rule_id}|{ukey}", {})
        for day, peak in peaks.items():
            store[day] = max(store.get(day, 0), peak)
        keep = sorted(store)[-(self.cfg.adaptive(rule_id)["reference_days"] + 2):]
        for day in list(store):
            if day not in keep:
                del store[day]

    # ------------------------------------------------------------------ evaluation
    def evaluate(self, now):
        """Evaluate every user touched since the last call. Returns the rule events to emit."""
        events = []
        for ukey in sorted(self.dirty):
            entry = self.state["buf"].get(ukey)
            if not entry:
                continue
            for rule_id, spec in EVALUATED.items():
                if not self._enabled(rule_id):
                    continue
                recs = [r for r in entry["r"] if rule_id not in r.get("ex", ()) and not r.get("sv")]
                if spec["mode"] == "ai":
                    findings = ai_findings(self, rule_id, spec, ukey, recs)
                elif spec["mode"] == "novelty":
                    findings = [self._novelty_finding(rule_id, spec, n) for n in entry.get("nov", [])]
                elif spec["mode"] == "event":
                    findings = self._event_findings(rule_id, spec, ukey, recs)
                elif spec["mode"] == "sequence":
                    findings = self._sequence_findings(rule_id, spec, entry, recs)
                else:
                    findings = self._window_findings(rule_id, spec, ukey, recs)
                if spec["mode"] not in ("event", "novelty"):
                    findings = self._merge_episode_findings(rule_id, spec, entry, findings)
                if spec["mode"] in ("slide", "chain", "sequence"):
                    for finding in findings:
                        self._measure(rule_id, spec, recs, finding)
                for finding in findings:
                    event = self._to_event(rule_id, spec, ukey, entry, finding)
                    if event:
                        events.append(event)
        self.dirty.clear()
        self._prune(now)
        events.sort(key=lambda e: (e["timestamp"], e["dlp_rule_id"]))
        return events

    def _prune(self, now):
        limit = now - BUFFER_S
        limit_ai = now - BUFFER_AI_S
        for ukey in list(self.state["chainlog"]):
            self.state["chainlog"][ukey] = [e for e in self.state["chainlog"][ukey] if e["t"] >= now - CHAIN_LOG_TTL_S]
            if not self.state["chainlog"][ukey]:
                del self.state["chainlog"][ukey]
        for ukey in list(self.state["buf"]):
            entry = self.state["buf"][ukey]
            entry["r"] = [r for r in entry["r"] if r["t"] >= (limit_ai if r["k"] == "ai" else limit)]
            entry["nov"] = [n for n in entry.get("nov", []) if n["t"] >= limit]
            if not entry["r"] and not entry["nov"]:
                del self.state["buf"][ukey]
        for key in list(self.state["ep"]):
            self.state["ep"][key] = [e for e in self.state["ep"][key] if e["e"] >= now - EPISODE_TTL_S]
            if not self.state["ep"][key]:
                del self.state["ep"][key]

    def _novelty_finding(self, rule_id, spec, nov):
        return {"s": nov["t"], "e": nov["t"], "m": 1, "n": 1, "lvl": nov["l"], "basis": nov["b"], "src": nov["s"],
                "expo": 0, "ov": False, "gap": None, "doc": nov["d"], "novelty": True, "z": None, "thr": 1,
                "eis": [nov.get("ei")]}

    def _group_s(self, rule_id):
        return max(self._window_s(rule_id), EVENT_GROUP_MIN_S)

    def _event_findings(self, rule_id, spec, ukey, recs):
        """23/12/2026: the records of one person that are less than the grouping horizon apart make one finding (one
        signal "8 shares" instead of eight signals "1 shares"), with every record as a member event."""
        minlevel = self._minlevel(rule_id, spec)
        horizon = self._group_s(rule_id)
        out, cur = [], None
        for r in sorted(recs, key=lambda x: x["t"]):
            if not (spec["select"](r) and r["l"] >= minlevel):
                continue
            if cur is None or r["t"] - cur["e"] > horizon or r["t"] - cur["s"] > self._episode_s(rule_id):
                cur = {"s": r["t"], "e": r["t"], "m": 0, "n": 0, "lvl": r["l"], "basis": r.get("b", "default"),
                       "src": r["s"], "expo": 0, "ov": False, "gap": None, "doc": r["d"], "z": None, "thr": 1, "eis": []}
                out.append(cur)
            cur["e"] = r["t"]
            cur["m"] += 1
            cur["n"] += 1
            if r["l"] > cur["lvl"]:
                cur["lvl"], cur["basis"] = r["l"], r.get("b", "default")
            cur["expo"] = max(cur["expo"], exposure_rank(r["tt"], r["x"]))
            cur["eis"].append(r.get("ei"))
        return out

    def _sequence_findings(self, rule_id, spec, entry, recs):
        """DLP-038 (23/12/2026): at least `min_files_collected` distinct files downloaded, synchronized or read, then, within
        the window, an outbound transfer by the same person: a share with an external recipient or an anyone link, or at
        least `sent_mib` sent to a personal cloud, file-sharing or unlisted service, or to an AI service whose status is
        personal, unauthorized or unknown. The stages are joined by person and time (probable); the chain is correlated
        when the shared file is one of the collected files. Only collection records before the outbound one count.

        Linear (23/12/2026, review: rebuilding the collected files for every outbound record took 50 s for 20,000 reads and
        2,000 shares of one person, beyond the 5-minute cadence). The buffer is in time order: the collected files enter and
        leave one sliding window (two indices, counters) while the outbound records are walked once; the window is the
        `size_minutes` before the start of the outbound record. The count and the members of a cluster are measured once."""
        minlevel = self._minlevel(rule_id, spec)
        window = self._window_s(rule_id)
        min_files, min_mib = self._thresholds(rule_id, spec)
        files = [r for r in recs if r["k"] in COLLECT_KINDS and r["l"] >= minlevel]
        if len({f["f"] for f in files}) < min_files * 0.5:      # not even the tightened threshold can be reached
            return []
        counts, levels, latest, sources = {}, [0, 0, 0, 0], {}, {}
        lo = hi = 0
        candidates = []
        for o in recs:
            if o["k"] == "grant" and (o["x"] or o["tt"] == "anyone_link"):
                kind = "share"
            elif o["k"] == "ai" and o["by"] >= min_mib * MIB and (
                    o["ty"] in OUTBOUND_TYPES or (o["ty"] == "ai" and o["st"] in OUTBOUND_AI_STATUSES)):
                kind = "upload"
            else:
                continue
            while hi < len(files) and files[hi]["t"] <= o["t"]:
                f = files[hi]
                counts[f["f"]] = counts.get(f["f"], 0) + 1
                levels[f["l"]] += 1
                latest[f["l"]] = f
                sources[f["s"]] = sources.get(f["s"], 0) + 1
                hi += 1
            while lo < hi and files[lo]["t"] < o["t"] - window:
                f = files[lo]
                if counts[f["f"]] == 1:
                    del counts[f["f"]]
                else:
                    counts[f["f"]] -= 1
                levels[f["l"]] -= 1
                sources[f["s"]] -= 1
                lo += 1
            end = o.get("t2", o["t"])
            factor = 0.5 if self.periods.mode(rule_id, end) == "tighten" else 1.0
            if lo == hi or len(counts) < min_files * factor:
                continue
            lvl = max(i for i, c in enumerate(levels) if c > 0)
            candidates.append({"s": files[lo]["t"], "e": end, "m": len(counts), "lvl": lvl,
                               "basis": latest[lvl].get("b", "default"),
                               "src": max(sorted(s for s, c in sources.items() if c > 0), key=lambda s: sources[s]),
                               "expo": exposure_rank(o["tt"], o["x"]) if kind == "share" else 0,
                               "ov": kind == "share" and o["f"] in counts, "gap": max(0.0, o["t"] - files[hi - 1]["t"]),
                               "doc": o["d"], "z": None, "thr": min_files, "kind": kind, "o": o, "outs": [o.get("ei")],
                               "last": o["t"]})
        out, cur = [], None
        for cand in candidates:
            if cur is not None and cand["e"] - cur["e"] <= window:
                peak = cand if cand["m"] > cur["m"] else cur
                cur = dict(peak, s=min(cur["s"], cand["s"]), e=max(cur["e"], cand["e"]), lvl=max(cur["lvl"], cand["lvl"]),
                           expo=max(cur["expo"], cand["expo"]), ov=cur["ov"] or cand["ov"], gap=cur["gap"], doc=cur["doc"],
                           outs=(cur["outs"] + cand["outs"])[-50:], last=max(cur["last"], cand["last"]))
                out[-1] = cur
            else:
                cur = cand
                out.append(cur)
        if not out:
            return []
        times = [f["t"] for f in files]
        for cluster in out:
            a, b = bisect.bisect_left(times, cluster["s"]), bisect.bisect_right(times, cluster["last"])
            cluster["m"] = len({f["f"] for f in files[a:b]})      # every file collected over the cluster, once
            cluster["n"] = (b - a) + len(cluster["outs"])
            eis, seen = [], set()
            for f in reversed(files[a:b]):                          # most recent members first, bounded
                ident = f.get("ei")
                if ident and ident not in seen:
                    seen.add(ident)
                    eis.append(ident)
                    if len(eis) >= MEMBER_MAX - len(cluster["outs"]):
                        break
            cluster["eis"] = eis[::-1] + cluster["outs"]
            o = cluster.pop("o")
            if cluster.pop("kind") == "upload":
                weakest = min((entry.get("at") or "unknown", o.get("at") or "unknown"), key=lambda x: ATTRIBUTION_ORDER.get(x, 0))
                cluster.update(vol=o["by"] / (min_mib * MIB), pol=POLICY_POINTS.get(o["st"], 0), ev="n2_transfer", att=weakest,
                               extra=_extra(o, o["by"], o["n"] + o["q"] + o["ct"]),
                               msg=f"{cluster['m']} files collected, then {o['by'] / MIB:.1f} MiB sent to a "
                                   f"{o['ty'].replace('_', ' ')} service")
            else:
                cluster["msg"] = f"{cluster['m']} files collected, then an external share"
            cluster.pop("outs")
            cluster.pop("last")
        return out

    def _thresholds(self, rule_id, spec):
        values = []
        for name in spec["thr"]:
            try:
                values.append(float(self.cfg.threshold(rule_id, name)))
            except (TypeError, ValueError):
                values.append(float("inf"))
        return values

    def _window_findings(self, rule_id, spec, ukey, recs):
        minlevel = self._minlevel(rule_id, spec)
        recs = [r for r in recs if spec["group"](r) is not None and r["l"] >= minlevel]
        if not recs:
            return []
        window = self._window_s(rule_id)
        base_thr = self._thresholds(rule_id, spec)
        win = Window(spec["group"])
        candidates, peaks = [], {}
        last_dl = None
        baselines = {}
        for r in recs:
            win.drop(r["t"] - window)
            win.add(r)
            g = spec["group"](r)
            if spec["mode"] == "chain" and g == 0:
                last_dl = r["t"]
            day = day_of(r["t"])
            m0 = win.value(0, spec["metric"])
            peaks[day] = max(peaks.get(day, 0), m0)
            if day not in baselines:
                baselines[day] = self._baseline(rule_id, ukey, day)
            base = baselines[day]
            factor = 0.5 if self.periods.mode(rule_id, r["t"]) == "tighten" else 1.0
            thr0 = base_thr[0]
            if base:
                thr0 = max(thr0, base[0] + base[2] * base[1])
            thr0 *= factor
            if spec["mode"] == "chain":
                m1 = win.value(1, spec["metric"])
                hit = m0 >= thr0 and m1 >= base_thr[1] * factor and g == 1
                metric = m1
            elif rule_id == "DLP-035":
                m1 = win.value(1, "count")
                hit = m0 >= thr0 or m1 >= base_thr[1] * factor
                metric = max(m0, m1)
            else:
                hit, metric = m0 >= thr0, m0
            if not hit:
                continue
            z = None
            if base:
                z = (m0 - base[0]) / max(base[1], 1.0)
            candidates.append({"s": win.dq[0][0]["t"], "e": r["t"], "m": metric, "n": len(win.dq),
                               "lvl": win.max_level(), "basis": win.basis.get(win.max_level(), "default"),
                               "src": win.top_source(), "expo": win.exposure() if "exposure" in spec["comps"] else 0, "ov": win.both > 0,
                               "gap": (r["t"] - last_dl) if (spec["mode"] == "chain" and last_dl is not None) else None,
                               "doc": r["d"], "z": z, "thr": thr0})
        self._record_peaks(rule_id, ukey, peaks)
        clusters = self._clusters(candidates, window)
        for cluster in clusters:
            # member events: the compact records of the group inside the cluster (identifiers only)
            cluster["eis"] = [r.get("ei") for r in recs if cluster["s"] <= r["t"] <= cluster["e"] and spec["group"](r) is not None]
        return clusters

    def _measure(self, rule_id, spec, recs, finding):
        """23/12/2026 (review): the count of a window or chain finding is the whole of its extent, not the peak of one
        window: two folded clusters of 60 files are 120 files, and a file met twice counts once for a distinct metric.
        A chain counts its second stage (the deletions of DLP-034); DLP-035 the larger of its two operations."""
        minlevel = self._minlevel(rule_id, spec)
        if spec["mode"] == "sequence":          # DLP-038: the files collected over the whole (folded) extent
            m = len({r["f"] for r in recs if finding["s"] <= r["t"] <= finding["e"] and r["k"] in COLLECT_KINDS
                     and r["l"] >= minlevel})
            if m > finding["m"]:
                finding["m"] = m
                finding["msg"] = f"{m} files collected" + finding.get("msg", "").split(" files collected", 1)[-1]
            return
        stages = ([], [])
        for r in recs:
            if r["t"] < finding["s"]:
                continue
            if r["t"] > finding["e"]:
                break
            g = spec["group"](r)
            if g is not None and r["l"] >= minlevel:
                stages[g].append(r)
        if spec["mode"] == "chain":
            m = len({r["f"] for r in stages[1]})
        elif rule_id == "DLP-035":
            m = max(len(stages[0]), len(stages[1]))
        elif spec["metric"] == "distinct":
            m = len({r["f"] for r in stages[0]})
        else:
            m = len(stages[0])
        finding["m"] = max(m, finding["m"])

    def _episode_s(self, rule_id):
        """Longest span of an episode: EPISODE_MAX_S, or the rule window when it is longer (a daily rule such as DLP-028
        keeps one episode per day; cut at 4 hours, it was re-emitted as 4 new signals a day in the replay of 23/12/2026)."""
        return max(EPISODE_MAX_S, self._window_s(rule_id))

    def _merge_episode_findings(self, rule_id, spec, entry, findings):
        """One finding per episode (23/12/2026). Two clusters of one rule and one person that are less than a window apart
        fall into the same episode of `_to_event`. Evaluated separately, they took turns as the "new version" of that
        episode at every pass (measured: one chain re-emitted 221 times in 26 hours). They are folded here into the
        strongest one: earliest start, latest end, union of the member events, highest level and exposure."""
        if len(findings) < 2:
            return findings
        pad = self._window_s(rule_id)
        out = []
        for finding in sorted(findings, key=lambda f: (f["s"], f["e"])):
            if out and finding["s"] - pad <= out[-1]["e"] and finding["s"] - out[-1]["s"] < self._episode_s(rule_id):
                out[-1] = self._fold(rule_id, spec, entry, out[-1], finding)
            else:
                out.append(finding)
        return out

    def _fold(self, rule_id, spec, entry, a, b):
        def strength(f):
            conf = self.score(rule_id, spec, f, f.get("att") or entry["at"])[0]
            return conf, f["lvl"], f["m"], f["e"]
        best, other = (a, b) if strength(a) >= strength(b) else (b, a)
        merged = dict(best, s=min(a["s"], b["s"]), e=max(a["e"], b["e"]), lvl=max(a["lvl"], b["lvl"]),
                      expo=max(a.get("expo", 0), b.get("expo", 0)), ov=bool(a.get("ov") or b.get("ov")))
        if spec["mode"] != "ai":
            merged["m"] = max(a["m"], b["m"])        # AI findings keep the byte count that goes with their own message
        if other["lvl"] > best["lvl"]:
            merged["basis"] = other.get("basis", merged.get("basis"))
        seen, eis = set(), []
        for ident in list(a.get("eis") or []) + list(b.get("eis") or []):
            if ident and ident not in seen:
                seen.add(ident)
                eis.append(ident)
        merged["eis"] = eis
        self.count("merged", rule_id)
        return merged

    @staticmethod
    def _clusters(candidates, window):
        out, cur = [], None
        for cand in candidates:
            if cur is None or cand["e"] - cur["e"] > window:
                if cur:
                    out.append(cur)
                cur = dict(cand, first=cand)
                continue
            peak = cand if cand["m"] > cur["m"] else cur
            cur = dict(peak, s=cur["s"], first=cur["first"], e=cand["e"], ov=cur["ov"] or cand["ov"],
                       lvl=max(cur["lvl"], cand["lvl"]), expo=max(cur["expo"], cand["expo"]),
                       eis=list(cur.get("eis") or []) + [x for x in (cand.get("eis") or []) if x not in (cur.get("eis") or [])])
            cur["doc"] = cur["first"]["doc"]
        if cur:
            out.append(cur)
        for item in out:
            if item.get("first") and item["first"].get("gap") is not None:
                item["gap"] = item["first"]["gap"]
            item.pop("first", None)
        return out

    def _remember_context(self, episode, members):
        """Recipients and hosts of the members of this pass, accumulated over the episode (23/12/2026, review: a version
        carried only the recipients of its own pass, so version 2 lost those of version 1 and the recipients met during a
        silent pass appeared nowhere). Kept in the episode of the persistent state, bounded (CTX_TARGETS_MAX recipients,
        CTX_HOSTS_MAX hosts) and pruned with the episode (EPISODE_TTL_S): personal data, in /var/lib/omni-dlp (mode 0700)."""
        if not self.context:
            return
        ctx = episode.get("ctx")
        for ident in members:
            item = self.context.get(ident)
            if not item or not (item.get("t") or item.get("h")):
                continue
            if ctx is None:
                ctx = episode["ctx"] = {"t": [], "h": {}, "x": 0}
            target = str(item.get("t") or "")[:256]
            if target and target not in ctx["t"]:
                if len(ctx["t"]) < CTX_TARGETS_MAX:
                    ctx["t"].append(target)
                else:
                    ctx["x"] += 1           # recipients beyond the bound are counted, not kept
            host = str(item.get("h") or "")[:128]
            if host and (host in ctx["h"] or len(ctx["h"]) < CTX_HOSTS_MAX):
                ctx["h"][host] = ctx["h"].get(host, 0) + 1

    @staticmethod
    def _apply_context(event, episode):
        """The recipients of the whole episode go to `dlp_target_list` (distinct, in order, cut at the field length; never
        to `dlp_target_account`, one recipient per raw event, which the console aggregates and searches); the most frequent
        host goes to `host_name` when the event has none."""
        ctx = episode.get("ctx")
        if not ctx:
            return
        text, kept = "", 0
        for target in ctx["t"]:
            candidate = (text + ", " + target) if text else target
            if len(candidate) > TARGET_LIST_MAX - 16:
                break
            text, kept = candidate, kept + 1
        more = len(ctx["t"]) - kept + ctx.get("x", 0)
        if text:
            event["dlp_target_list"] = text + (f" (+{more} more)" if more else "")
        if ctx["h"] and not event.get("host_name"):
            event["host_name"] = max(sorted(ctx["h"]), key=lambda h: ctx["h"][h])[:128]

    # ------------------------------------------------------------------ scoring and emission
    def score(self, rule_id, spec, finding, attribution):
        """Confidence model of the design: signal points, penalties, ceilings. Returns (confidence, parts, ceiling)."""
        parts = {}
        comps = spec["comps"]
        lvl = finding["lvl"]
        if "sensitive" in comps and LEVEL_POINTS[lvl]:
            parts["sensitive_access"] = LEVEL_POINTS[lvl]
        if "bulk" in comps:
            parts["bulk_transfer"] = 8
        if "exposure" in comps and EXPOSURE_POINTS[finding["expo"]]:
            parts["target_exposure"] = EXPOSURE_POINTS[finding["expo"]]
        z = finding.get("z")
        if "anomaly" in comps and z is not None and z >= 3:
            parts["anomaly"] = 12 if z >= 5 else 8
        if "novelty" in comps and finding.get("novelty"):
            parts["anomaly"] = 8
        gap = finding.get("gap")
        if "proximity" in comps and gap is not None:
            pts = 12 if gap <= 300 else 8 if gap <= 900 else 4 if gap <= 3600 else 0
            if pts:
                parts["proximity"] = pts
        if "contact" in comps:
            parts["destination_contact"] = 8
        if "volume" in comps and finding.get("vol"):
            ratio = finding["vol"]
            if ratio >= 10:
                parts["outbound_volume"] = 20
            elif ratio >= 1:
                parts["outbound_volume"] = 15
        if "policy" in comps and finding.get("pol"):
            parts["destination_policy"] = finding["pol"]
        if "scope" in comps and finding.get("mixed"):
            parts["account_scope_mixed"] = -8
        if "stage" in comps and finding.get("stages", 0) > 2:
            parts["chain_stage"] = 4 * min(2, finding["stages"] - 2)
        if attribution == "deterministic":
            parts["attribution"] = 4
        elif attribution == "ambiguous":
            parts["attribution"] = -12
        else:
            parts["attribution"] = -25
        if "missing_source" in comps or finding.get("silent"):
            parts["source_silent"] = -10
        observation = finding.get("obs") or spec["observation"]
        if rule_id in ("DLP-034", "DLP-038") and finding.get("ov"):
            observation = "correlated"
        if attribution != "deterministic" and observation in ("observed", "correlated", "probable"):
            observation = "hypothesis"      # design: ambiguous attribution is a hypothesis, never raised above INFO
        evidence = finding.get("ev") or spec["evidence"]
        ceiling = min(EVIDENCE_CEILING[evidence], OBSERVATION_CEILING[observation])
        raw = sum(parts.values())
        return clamp(raw, 0, ceiling), parts, ceiling, evidence, observation

    def _grew(self, spec, episode, finding, confidence, severity, new_members):
        """(changed, fell) of a finding against its episode (23/12/2026, review). Changed: the assessment rises (confidence
        by MATERIAL_POINTS, severity, level), or the episode grew (see EPISODE_MAX_S above). A fall stays silent."""
        rises = (confidence - episode["conf"] >= MATERIAL_POINTS
                 or SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(episode["sev"], 0)
                 or finding["lvl"] > episode["lvl"])
        published = episode.get("pn") or 0
        if spec["mode"] == "event":
            need = 1
        elif spec["mode"] == "ai":
            # an informational AI signal (confidence 0 before and now) gets no version for its growth alone: its members
            # are 15-minute aggregates, so their number is the duration of an ordinary use (replay of 23/12/2026: 239 of
            # the 258 growth versions of DLP-003 were at confidence 0)
            need = max(AI_MIN_NEW_MEMBERS, published) if (confidence or episode["conf"]) else float("inf")
        else:
            need = max(MIN_NEW_MEMBERS, -(-published // 2))
        last = episode.get("m") or 0
        step = max(1.0, min(-(-last // 2), (finding.get("thr") or 1) / 2))
        counted = spec["mode"] not in ("ai", "event", "novelty") and last > 0 and finding["m"] - last >= step
        fell = (episode["conf"] - confidence >= MATERIAL_POINTS or finding["lvl"] < episode["lvl"]
                or SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(episode["sev"], 0))
        return bool(rises or new_members >= need or counted), fell

    def _to_event(self, rule_id, spec, ukey, entry, finding):
        mode = self.periods.mode(rule_id, finding["e"])
        if mode == "suppress":
            self.count("suppressed", rule_id)
            return None
        attribution = finding.get("att") or entry["at"]
        confidence, parts, ceiling, evidence, observation = self.score(rule_id, spec, finding, attribution)
        parts["ceiling"] = ceiling
        severity_cap = self.cfg.severity_max(rule_id)
        severity = "ELEVE" if (confidence >= 65 and finding["lvl"] >= 2 and severity_cap == "ELEVE") else "INFO"
        window = self._window_s(rule_id)
        members = list(dict.fromkeys(x for x in (finding.get("eis") or []) if x))
        hashes = [member_hash(x) for x in members]
        if spec["mode"] == "novelty":
            cid = uid("chain", rule_id, ukey, finding["doc"])
            pad = 0
        else:
            # 23/12/2026: an event-mode finding is a group of records (see _event_findings): it overlaps its episode, a late
            # record being inside its group. Window findings join an episode less than a window away. An episode spans at
            # most EPISODE_MAX_S: a finding that starts later opens a new one (review: a share every 14 minutes never closed).
            cid = None
            pad = 0 if spec["mode"] == "event" else window
        eps = self.state["ep"].setdefault(f"{rule_id}|{ukey}", [])
        episode = None
        if cid:
            episode = next((e for e in eps if e["cid"] == cid), None)
        else:
            episode = next((e for e in eps if finding["s"] - pad <= e["e"] and finding["e"] + pad >= e["s"]
                            and finding["s"] < e["s"] + self._episode_s(rule_id)), None)
            cid = episode["cid"] if episode else uid("chain", rule_id, ukey, round(finding["s"]))
        version = 1
        supersedes = None
        if episode:
            if "mh" not in episode:     # written by an earlier engine: what it covers counts as published, no re-emission
                episode["mh"], episode["pn"] = hashes[-EP_HASH_MAX:], len(hashes)
            known = set(episode["mh"])
            new = [h for h in hashes if h not in known]
            changed, fell = self._grew(spec, episode, finding, confidence, severity, len(new))
            self._remember_context(episode, members)      # also when silent: the next version carries them
            episode["s"], episode["e"] = min(episode["s"], finding["s"]), max(episode["e"], finding["e"])
            if not changed:
                self.count("lower_kept_silent" if fell else "deduplicated", rule_id)
                return None
            version = episode["v"] + 1
            supersedes = episode["id"]
            event_id = uid("rule", cid, version)
            # the episode keeps its highest assessment, so a fall followed by a rise back is no new version
            episode.update(id=event_id, v=version, conf=max(episode["conf"], confidence), lvl=max(episode["lvl"], finding["lvl"]),
                           sev=severity if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(episode["sev"], 0) else episode["sev"],
                           m=max(episode.get("m") or 0, finding["m"]), mh=(episode["mh"] + new)[-EP_HASH_MAX:],
                           pn=episode["pn"] + len(new))
        else:
            if hashes and eps:
                published = set()
                for other in eps:
                    published.update(other.get("mh") or ())
                if all(h in published for h in hashes):
                    self.count("already_published", rule_id)   # e.g. a group re-cut after its first records left the buffer
                    return None
            event_id = uid("rule", cid, version)
            episode = {"cid": cid, "s": finding["s"], "e": finding["e"], "id": event_id, "conf": confidence, "sev": severity,
                       "lvl": finding["lvl"], "v": version, "m": finding["m"], "mh": hashes[-EP_HASH_MAX:], "pn": len(hashes)}
            eps.append(episode)
            self._remember_context(episode, members)
        title = ((self.cfg.catalogue.get(rule_id) or {}).get("title") or rule_id).replace("DLP - ", "", 1)
        event = {"event_source": "dlp", "timestamp": iso(finding["e"]), "source": "omni-dlp", "user": entry["u"][:128],
                 "dlp_event_id": event_id, "dlp_rule_id": rule_id,
                 "dlp_category": (self.cfg.catalogue.get(rule_id) or {}).get("category", "file_access"),
                 "dlp_severity": severity, "dlp_confidence": int(confidence), "dlp_evidence_level": evidence,
                 "dlp_observation": observation, "dlp_source": "omni-dlp-correlate",
                 "dlp_source_type": finding["src"] or spec["source"], "dlp_signal": spec["signal"],
                 "dlp_identity_key": ukey[:128], "dlp_attribution": attribution, "dlp_correlation_id": cid,
                 "dlp_action": "observed_only", "dlp_file_count": int(finding["m"]),
                 "dlp_score_breakdown": json.dumps(parts, sort_keys=True, separators=(",", ":")),
                 "message": f"{title}: {int(finding['m'])} {spec['unit']} (version {version})"[:512]}
        if spec["mode"] == "sequence":
            event.update(finding.get("extra") or {})
            event["message"] = f"{title}: {finding.get('msg') or spec['note']} (version {version})"[:512]
        if spec["mode"] == "ai":
            # AI rules count bytes, sessions or queries, not files: the destination describes the finding instead.
            event.pop("dlp_file_count")
            event.update(finding.get("extra") or {})
            event["message"] = f"{title}: {finding.get('msg') or spec['note']} (version {version})"[:512]
            if rule_id in CHAIN_RULES:
                event["dlp_file_count"] = int(finding["m"])
                log = self.state["chainlog"].setdefault(ukey, [])
                row = next((e for e in log if e["cid"] == cid), None)
                if row is None:
                    log.append({"cid": cid, "t": finding["e"], "c": int(confidence), "l": finding["lvl"],
                                "b": finding["basis"], "a": attribution})
                else:
                    row.update(t=max(row["t"], finding["e"]), c=int(confidence), l=max(row["l"], finding["lvl"]), a=attribution)
        if supersedes:
            event["dlp_supersedes"] = supersedes
        # 21/12/2026 (console refonte): the rule event names its member events and its window, so the console can show the proof.
        if members:
            event["dlp_member_event_ids"] = ",".join(members[-MEMBER_MAX:])
        self._apply_context(event, episode)
        event["dlp_window_start"] = iso(finding["s"])
        if spec["source"] == "file_server" or finding["src"] == "file_server":
            event["dlp_source_type"] = "file_server"
        if finding["lvl"] >= 0:
            event["dlp_file_classification"] = LEVELS[finding["lvl"]]
            event["dlp_classification_basis"] = finding["basis"] if finding["basis"] in (
                "path", "name", "extension", "hash", "default", "none") else "default"
        self.count("rule_events", rule_id)
        return event
