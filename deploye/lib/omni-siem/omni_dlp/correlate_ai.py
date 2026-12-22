"""omni-dlp-correlate-ai: rules on the use of AI, personal cloud, file-sharing and unlisted services.

Input: the compact AI records of one person (kind `ai`, one per person, service, channel, source and 15-minute slice,
already aggregated by the engine: a transfer of ten thousand connections is a handful of records) plus the file records
the file-server and SharePoint sources already put in the same buffer. Output: findings in the shape the correlator
already turns into events (scoring, ceilings, episodes, late re-correlation are the correlator's own).

Evidence is what the sources give: a DNS query or an application-control record is a connection (n1), a firewall
session with bytes is a transfer (n2). A file read followed by a transfer by the same person inside the window is
`probable` and never more: the file is not seen in the transfer. Records whose person is only a host (`host:...`) or an
address carry the attribution `unknown` and therefore a hypothesis ceiling.
"""
from __future__ import annotations
from collections import Counter, deque
from .common import LEVEL_RANK, day_of

MIB = 1024 * 1024
UNLISTED = "unlisted"
SLOT_RULES = ("DLP-023", "DLP-024", "DLP-025")
CHAIN_RULES = SLOT_RULES + ("DLP-029",)
FILE_KINDS = ("read", "dl", "syncdl")
ATTRIBUTION_ORDER = {"unknown": 0, "ambiguous": 1, "deterministic": 2}
POLICY_POINTS = {"personal": 8, "unauthorized": 8, "unknown": 4}
CHAIN_LOG_TTL_S = 8 * 86400
EXCLUDED_STATUSES_DEFAULT = ["authorized"]

# Specs share the keys the correlator reads (evidence, observation, source, signal, comps, unit, note); `ai` names the
# evaluation, `types` the destination types counted, `thr` the catalogue thresholds the rule reads.
AI_EVALUATED = {
    "DLP-003": dict(mode="ai", ai="volume", types=("personal_cloud",), thr=["sent_mib", "min_dns_queries"],
                    evidence="n2_transfer", observation="observed", source="network", signal="session_bytes",
                    comps=("contact", "volume", "policy", "scope", "anomaly"), unit="MiB",
                    note="Bytes sent to a personal cloud service, or DNS queries when no byte count exists"),
    "DLP-005": dict(mode="ai", ai="volume", types=("file_sharing",), thr=["sent_mib", "min_dns_queries"],
                    evidence="n2_transfer", observation="observed", source="network", signal="session_bytes",
                    comps=("contact", "volume", "policy", "scope"), unit="MiB",
                    note="Bytes sent to a file-sharing service, or DNS queries when no byte count exists"),
    "DLP-009": dict(mode="ai", ai="volume", types=("ai",), thr=["sent_mib", "min_sessions"],
                    evidence="n2_transfer", observation="observed", source="network", signal="session_bytes",
                    comps=("contact", "volume", "policy", "scope", "anomaly"), unit="MiB",
                    note="Bytes sent to a catalogue AI service"),
    "DLP-012": dict(mode="ai", ai="sync", types=("personal_cloud",), thr=["sent_mib", "client_launches"],
                    evidence="n2_transfer", observation="observed", source="endpoint", signal="dns_query",
                    comps=("contact", "volume", "policy", "scope", "anomaly"), unit="MiB",
                    note="A sync client of a personal cloud service talks to it; hypothesis while no byte count exists"),
    "DLP-027": dict(mode="ai", ai="contact", types=("ai",), thr=["min_queries"],
                    evidence="n1_connection", observation="observed", source="endpoint", signal="dns_query",
                    comps=("contact", "policy", "scope"), unit="queries",
                    note="AI service whose catalogue status is personal or unauthorized"),
    "DLP-028": dict(mode="ai", ai="daily", types=("ai",), thr=["min_queries_per_day", "min_distinct_services"],
                    evidence="n1_connection", observation="observed", source="endpoint", signal="dns_query",
                    comps=("contact", "anomaly"), unit="queries", note="AI activity far above the personal baseline"),
    "DLP-032": dict(mode="ai", ai="volume", types=(UNLISTED,), thr=["sent_mib"],
                    evidence="n2_transfer", observation="observed", source="network", signal="session_bytes",
                    comps=("contact", "volume", "policy", "anomaly"), unit="MiB", group="dst",
                    note="Bytes sent to a GenAI application that no catalogue entry lists"),
    "DLP-023": dict(mode="ai", ai="chain", types=("ai",), thr=["provider_id", "min_classification", "sent_mib"],
                    evidence="n3_file_associated", observation="probable", source="network", signal="chain_order",
                    comps=("sensitive", "contact", "volume", "proximity", "policy", "scope", "stage"), unit="files",
                    note="Classified file read, then bytes sent to the provider of slot A (idle until assigned)"),
    "DLP-024": dict(mode="ai", ai="chain", types=("ai",), thr=["provider_id", "min_classification", "sent_mib"],
                    evidence="n3_file_associated", observation="probable", source="network", signal="chain_order",
                    comps=("sensitive", "contact", "volume", "proximity", "policy", "scope", "stage"), unit="files",
                    note="Classified file read, then bytes sent to the provider of slot B (idle until assigned)"),
    "DLP-025": dict(mode="ai", ai="chain", types=("ai",), thr=["provider_id", "min_classification", "sent_mib"],
                    evidence="n3_file_associated", observation="probable", source="network", signal="chain_order",
                    comps=("sensitive", "contact", "volume", "proximity", "policy", "scope", "stage"), unit="files",
                    note="Classified file read, then bytes sent to the provider of slot C (idle until assigned)"),
    "DLP-029": dict(mode="ai", ai="chain", types=("ai", UNLISTED), thr=["min_classification", "sent_mib"],
                    evidence="n3_file_associated", observation="probable", source="network", signal="chain_order",
                    comps=("sensitive", "contact", "volume", "proximity", "policy", "scope", "stage"), unit="files",
                    note="Strictly confidential file read, then bytes sent to any AI service, listed or not"),
    "DLP-030": dict(mode="ai", ai="repeat", types=("ai",), thr=["occurrences", "min_confidence"],
                    evidence="n3_file_associated", observation="probable", source="network", signal="chain_order",
                    comps=("sensitive", "bulk"), unit="chains", note="The same person triggers the chain several times in a week"),
}


class _Window:
    """Counters over the AI records inside a sliding window."""

    def __init__(self):
        self.dq = deque()
        self.by = self.n = self.q = self.ct = self.pc = 0
        self.svc, self.status, self.att, self.src, self.dst = {}, Counter(), Counter(), Counter(), Counter()

    def add(self, r):
        self.dq.append(r)
        self.by += r["by"]
        self.n += r["n"]
        self.q += r["q"]
        self.ct += r["ct"]
        self.pc += r["q"] if r.get("pc") else 0
        slot = self.svc.setdefault(r["svc"], {"by": 0, "c": 0, "last": r, "k": 0})
        slot["by"] += r["by"]
        slot["c"] += r["n"] + r["q"] + r["ct"]
        slot["k"] += 1
        slot["last"] = r
        self.status[r["st"]] += 1
        self.att[r["at"]] += 1
        self.src[r["s"]] += 1
        self.dst[r.get("dst", "")] += 1

    def drop(self, limit):
        while self.dq and self.dq[0]["t"] < limit:
            r = self.dq.popleft()
            self.by -= r["by"]
            self.n -= r["n"]
            self.q -= r["q"]
            self.ct -= r["ct"]
            self.pc -= r["q"] if r.get("pc") else 0
            slot = self.svc[r["svc"]]
            slot["by"] -= r["by"]
            slot["c"] -= r["n"] + r["q"] + r["ct"]
            slot["k"] -= 1
            if slot["k"] <= 0:
                del self.svc[r["svc"]]
            for counter, key in ((self.status, r["st"]), (self.att, r["at"]), (self.src, r["s"]), (self.dst, r.get("dst", ""))):
                counter[key] -= 1
                if counter[key] <= 0:
                    del counter[key]

    def top(self):
        sid = max(self.svc, key=lambda s: (self.svc[s]["by"], self.svc[s]["c"]))
        return sid, self.svc[sid]["last"]

    def weakest(self):
        return min(self.att, key=lambda a: ATTRIBUTION_ORDER.get(a, 0)) if self.att else "unknown"

    def policy(self):
        return max((POLICY_POINTS.get(s, 0) for s in self.status), default=0)

    def top_source(self):
        return max(self.src.items(), key=lambda kv: kv[1])[0] if self.src else "network"


def _extra(rec, win_by, count):
    """Event fields describing the destination of a finding (catalogue identifiers only, no host or address)."""
    extra = {"dlp_service_id": rec["svc"], "dlp_ai_status": rec["st"] if rec["st"] in (
        "authorized", "conditional", "personal", "unauthorized", "unknown") else "unknown",
        "dlp_destination_channel": rec["ch"],
        "dlp_destination_type": {"ai": "ai", "personal_cloud": "personal_cloud", "file_sharing": "file_sharing",
                                 "webmail": "webmail"}.get(rec["ty"], "unknown")}
    if rec["ty"] == "ai":
        extra["dlp_ai_provider"] = rec["svc"]
    if win_by:
        extra["dlp_bytes_transferred"] = int(win_by)
    if count:
        extra["dlp_session_count"] = int(count)
    return extra


def _base(win, r_end, metric, source=None):
    sid, rec = win.top()
    count = win.n or (win.q + win.ct)
    return {"s": win.dq[0]["t"], "e": r_end.get("t2", r_end["t"]), "m": metric, "n": len(win.dq), "lvl": -1, "basis": "none",
            "src": source or win.top_source(), "expo": 0, "ov": False, "gap": None, "doc": r_end["d"], "z": None, "thr": 1,
            "att": win.weakest(), "mixed": bool(rec["mx"]), "pol": win.policy(), "extra": _extra(rec, win.by, count),
            "svc": sid}


def _select(cor, rule_id, spec, recs):
    """AI records of the destination types of the rule, in the channels the rule counts, minus excluded statuses."""
    channels = cor.cfg.threshold_list(rule_id, "channels")
    statuses = cor.cfg.threshold_list(rule_id, "statuses")
    excluded = set(cor.cfg.threshold_list(rule_id, "exclude_statuses") or EXCLUDED_STATUSES_DEFAULT)
    out = []
    for r in recs:
        if r["k"] != "ai" or r["ty"] not in spec["types"]:
            continue
        if channels and r["ch"] not in channels:
            continue
        if statuses:
            if r["st"] not in statuses:
                continue
        elif r["st"] in excluded:
            continue
        out.append(r)
    out.sort(key=lambda r: r["t"])
    return out


def _num(cor, rule_id, name, default):
    try:
        return float(cor.cfg.threshold(rule_id, name))
    except (TypeError, ValueError):
        return default


def ai_findings(cor, rule_id, spec, ukey, recs):
    kind = spec["ai"]
    if kind == "chain":
        return _chain(cor, rule_id, spec, ukey, recs)
    if kind == "repeat":
        return _repeat(cor, rule_id, spec, ukey)
    return _scan(cor, rule_id, spec, ukey, _select(cor, rule_id, spec, recs), kind)


def _scan(cor, rule_id, spec, ukey, sel, kind):
    if not sel:
        return []
    window = cor._window_s(rule_id)
    base_by = _num(cor, rule_id, "sent_mib", 1.0) * MIB
    min_dns = _num(cor, rule_id, "min_dns_queries", _num(cor, rule_id, "min_queries", 3))
    min_sessions = _num(cor, rule_id, "min_sessions", 1)
    launches = _num(cor, rule_id, "client_launches", 1)
    floor = _num(cor, rule_id, "min_queries_per_day", 40)
    distinct_min = _num(cor, rule_id, "min_distinct_services", 4)
    groups = {}
    for r in sel:
        groups.setdefault(r.get("dst", "") if spec.get("group") == "dst" else "", []).append(r)
    candidates, peaks, baselines = [], {}, {}
    for recs in groups.values():
        win = _Window()
        for r in recs:
            win.drop(r["t"] - window)
            win.add(r)
            day = day_of(r["t"])
            metric_now = (win.q + win.ct) if kind == "daily" else win.by
            peaks[day] = max(peaks.get(day, 0), metric_now)
            if day not in baselines:
                baselines[day] = cor._baseline(rule_id, ukey, day)
            base = baselines[day]
            factor = 0.5 if cor.periods.mode(rule_id, r["t"]) == "tighten" else 1.0
            z = None
            if kind == "daily":
                thr = floor
                if base:
                    thr = max(thr, base[0] + base[2] * base[1])
                    z = (metric_now - base[0]) / max(base[1], 1.0)
                thr *= factor
                services = {s for s in win.svc}
                if not (metric_now >= thr or len(services) >= distinct_min):
                    continue
                cand = _base(win, r, metric_now)
                cand.update(thr=thr, z=z, vol=0)
                cand["extra"].pop("dlp_bytes_transferred", None)
            elif kind == "contact":
                contacts = max(win.q, win.ct, win.n)
                if contacts < min_dns * factor:
                    continue
                cand = _base(win, r, contacts)
                cand.update(thr=min_dns, vol=0)
            else:
                thr = base_by
                if base:
                    thr = max(thr, base[0] + base[2] * base[1])
                    z = (win.by - base[0]) / max(base[1], 1.0)
                thr *= factor
                cand = _base(win, r, win.by)
                if kind == "sync":
                    if win.pc < launches:
                        continue
                    if win.by < thr:
                        cand.update(obs="hypothesis", silent=True, ev="n1_connection")
                elif win.by >= thr and win.n >= (min_sessions if rule_id == "DLP-009" else 1):
                    pass
                elif rule_id in ("DLP-003", "DLP-005") and win.n == 0 and (win.q + win.ct) >= min_dns * factor:
                    cand.update(ev="n1_connection")      # no byte count exists for this window: the DNS fallback of the rule
                else:
                    continue
                cand.update(thr=thr, z=z, vol=win.by / base_by if base_by else 0)
            cand["msg"] = _message(spec, cand, win, kind)
            candidates.append(cand)
    cor._record_peaks(rule_id, ukey, peaks)
    candidates.sort(key=lambda c: c["e"])
    clusters = cor._clusters(candidates, window)
    for cluster in clusters:
        cluster["eis"] = [r.get("ei") for r in sel if r["t"] <= cluster["e"] and r.get("t2", r["t"]) >= cluster["s"]]
    return clusters


def _message(spec, cand, win, kind):
    if kind in ("volume", "sync"):
        return f"{spec['note'].split(',')[0]}: {win.by / MIB:.1f} MiB in {win.n or (win.q + win.ct)} records"
    return f"{spec['note']}: {int(cand['m'])} {spec['unit']}"


def _chain(cor, rule_id, spec, ukey, recs):
    slot = rule_id in SLOT_RULES
    provider = str(cor.cfg.threshold(rule_id, "provider_id") or "").strip().lower() if slot else ""
    if slot and not provider:
        return []                                  # idle slot: no provider assigned, nothing to chain
    minlevel = LEVEL_RANK.get(str(cor.cfg.threshold(rule_id, "min_classification") or "CONFIDENTIEL"), 2)
    channels = cor.cfg.threshold_list(rule_id, "channels")
    base_by = _num(cor, rule_id, "sent_mib", 1.0) * MIB
    window = cor._window_s(rule_id)
    files = sorted((r for r in recs if r["k"] in FILE_KINDS and r["l"] >= minlevel), key=lambda r: r["t"])
    if not files:
        return []
    out = []
    for a in recs:
        if a["k"] != "ai" or a["ty"] not in spec["types"] or a["by"] < base_by:
            continue
        if (channels and a["ch"] not in channels) or a["st"] == "authorized" or (slot and a["svc"] != provider):
            continue
        end = a.get("t2", a["t"])
        prior = [f for f in files if end - window <= f["t"] <= end
                 and not (a["st"] == "conditional" and a["mc"] >= f["l"])]       # inside what the policy allows
        if not prior:
            continue
        top = max(prior, key=lambda f: (f["l"], f["t"]))
        win = _Window()
        win.add(a)
        cand = _base(win, a, len({f["f"] for f in prior}))
        cand.update(s=min(f["t"] for f in prior), e=end, lvl=max(f["l"] for f in prior), basis=top.get("b", "default"),
                    gap=end - max(f["t"] for f in prior), vol=a["by"] / base_by, stages=3, att=a["at"],
                    src=a["s"] if a["s"] in ("network", "endpoint") else "network",
                    msg=f"{spec['note'].split(',')[0]}: {len({f['f'] for f in prior})} files then {a['by'] / MIB:.1f} MiB")
        cand["eis"] = [f.get("ei") for f in prior] + [a.get("ei")]
        out.append(cand)
    out.sort(key=lambda c: c["e"])
    return cor._clusters(out, window)


def _repeat(cor, rule_id, spec, ukey):
    log = cor.state.get("chainlog", {}).get(ukey, [])
    occurrences = int(_num(cor, rule_id, "occurrences", 3))
    min_conf = _num(cor, rule_id, "min_confidence", 40)
    horizon = cor._window_s(rule_id)
    rows = sorted((e for e in log if e["c"] >= min_conf), key=lambda e: e["t"])
    out = []
    for i, row in enumerate(rows):
        inside = [e for e in rows[:i + 1] if row["t"] - e["t"] <= horizon]
        if len({e["cid"] for e in inside}) >= occurrences:
            out.append({"s": inside[0]["t"], "e": row["t"], "m": len({e["cid"] for e in inside}), "n": len(inside),
                        "lvl": max(e["l"] for e in inside), "basis": row.get("b", "default"), "src": "network", "expo": 0,
                        "ov": False, "gap": None, "doc": row["cid"], "z": None, "thr": occurrences,
                        "att": min((e.get("a", "unknown") for e in inside), key=lambda a: ATTRIBUTION_ORDER.get(a, 0)),
                        "extra": {}, "msg": f"Repeated confidential-to-AI chains: {len({e['cid'] for e in inside})} in the window"})
    return cor._clusters(out, horizon)
