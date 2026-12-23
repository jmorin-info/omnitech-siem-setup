"""Engine: reads the V1 sources (file servers, Microsoft 365) and, when the site enables them, the firewall and the\nendpoint DNS sources, runs normalize -> classify -> identity -> correlate, emits GELF.

Modes: `run` (one pass, state in the state directory), `--simuler` (real data, nothing sent, nothing persisted, events
written to a local JSONL file, counts printed), `replay` (offline sample files). Counts only are ever printed.
"""
from __future__ import annotations

import datetime as dt
import fcntl
import json
import os
import time
from collections import Counter
from pathlib import Path

from . import __version__
from .classify import Classifier
from .common import (LEVEL_RANK, OPENSEARCH_URL, SCHEMA_PATH, SITE_DIR, STATE_DIR, Settings, day_of, index_ts, internal_ip,
                     iso, load_json, uid, validate_event)
from .correlate import EVALUATED, NOT_EVALUATED, Correlator, Periods, fid_of
from .correlate_ai import SLOT_RULES
from .destinations import Destinations, short_host
from .identity import DhcpTable, HostSessions, IdentityResolver
from .normalize import (CATEGORY_OF, normalize_endpoint_dns, normalize_file_server, normalize_logon, normalize_m365,
                        normalize_network)
from .transport import GelfSender, OpenSearchReader, read_dhcp_table

OVERLAP_S = 600                  # the cursor is on gl2_receive_timestamp; re-reading the last 10 minutes is harmless (seen ids)
SEEN_TTL_S = 86400
OUTBOX_MAX = 50000
INITIAL_LOOKBACK_S = 3600
LAG_S = 15                       # do not read the very last seconds: indexing may be partial
BUFFERED_KINDS = {"read", "fdel", "dl", "syncdl", "del", "grant", "inh"}
AGGREGATED_KINDS = {"access", "dl"}      # high volume: aggregated per user, site and 15 minutes below CONFIDENTIEL
SOURCES = ("windows_security", "m365", "network", "endpoint")
SOURCE_OF_TYPE = {"windows_security": "file_server", "m365": "sharepoint", "network": "network", "endpoint": "endpoint"}
AI_SOURCES = ("network", "endpoint")
MAX_AI_AGGREGATES = 5000         # volume guard: aggregated AI records created by one pass (a normal pass makes a few hundred)
AI_SLICE_S = 900                 # one record per person, service, channel and 15 minutes
AMBIGUOUS_MAX = 3                # a host with more recent users than this is attributed to the host, not to a list of people


def _source_on(settings, source):
    """Network and endpoint are opt-in (the site file must enable them); the V1 sources stay on unless disabled."""
    if source in AI_SOURCES:
        return settings.source_opted_in(source)
    return settings.source_enabled(SOURCE_OF_TYPE[source])


def parse_exceptions(exceptions, today, groups=None):
    """Active exceptions (not expired). Groups come from the destination catalogue (static members); a group that only
    names a directory group, and the kinds V1 has no data for, are reported as unsupported, never silently honoured."""
    active, unsupported = [], Counter()
    groups = groups or {}
    for item in (exceptions or {}).get("exceptions", []):
        if str(item.get("expires", "")) < today:
            continue
        kind = item.get("kind")
        rules = {str(r) for r in item.get("rules", [])}
        value = str(item.get("value", "")).lower()
        if kind in ("host_group", "user_group"):
            group = groups.get(str(item.get("value", "")))
            if not group or group["directory_only"] or not group["members"]:
                unsupported[kind] += 1
                continue
            member_kind = "host" if kind == "host_group" else "user"
            active.extend((rules, member_kind, member) for member in sorted(group["members"]))
            continue
        if kind not in ("user", "host", "share", "path_prefix", "site", "backup_job", "process_name", "destination_service"):
            unsupported[kind] += 1      # directory groups, device serials, parent processes: not V1 data
            continue
        active.append((rules, kind, value))
    return active, unsupported


class Engine:
    def __init__(self, settings, schema, state=None, sender=None, tzname=None, now=None):
        self.cfg, self.schema = settings, schema
        self.state = state if state is not None else {}
        for key in ("cursor", "seen", "outbox"):
            self.state.setdefault(key, {} if key != "outbox" else [])
        self.classifier = Classifier(settings.classification, getattr(settings, "hashes", {}))
        self.resolver = IdentityResolver(settings.links)
        self.correlator = Correlator(settings, self.classifier, self.state.setdefault("corr", {}), Periods(settings.exceptions, tzname or os.environ.get("OMNI_DLP_TZ")))
        self.sender = sender
        self.hosts = settings.file_server_hosts()
        self.dest = Destinations(settings.destinations)
        self.dest.learned = self.state.setdefault("appmap", {})     # application names learned from host names: bounded
        self.dhcp = DhcpTable()
        self.sessions = HostSessions(settings.lookback_s())
        self.exceptions, self.unsupported = parse_exceptions(settings.exceptions, day_of(now or time.time()), self.dest.groups)
        self.today = day_of(now or time.time())
        self.stats = Counter()
        self.counts = {}

    def set_address_table(self, csv_text):
        """Address -> host table (the DHCP lookup, read only). Absent: network records are attributed to the address."""
        self.dhcp = DhcpTable.from_csv(csv_text)

    # ------------------------------------------------------------------ small helpers
    def bump(self, group, key, n=1):
        self.counts.setdefault(group, Counter())[key] += n

    def _excepted(self, key, ctx):
        rules = set()
        user_forms = {key, str(ctx["user_raw"]).lower(), str(ctx["user_raw"]).lower().split("\\")[-1]}
        path = str(ctx["path"]).replace("\\", "/").lower()
        for ruleset, kind, value in self.exceptions:
            hit = False
            if kind in ("user", "backup_job"):
                hit = value in user_forms or value.split("\\")[-1] in user_forms
            elif kind == "host":
                hit = (bool(ctx["host"]) and ctx["host"].split(".")[0] == value.split(".")[0]) or (
                    bool(ctx.get("ip")) and ctx["ip"] == value)      # a host without a lease can be named by its address
            elif kind == "process_name":
                hit = bool(ctx.get("process")) and ctx["process"] == value
            elif kind == "destination_service":
                hit = bool(ctx.get("svc")) and ctx["svc"] == value
            elif kind == "share":
                hit = ctx["share"] == value.replace("\\", "/")
            elif kind == "path_prefix":
                hit = path.startswith(value.replace("\\", "/"))
            elif kind == "site":
                hit = bool(ctx["site_url"]) and ctx["site_url"].lower().startswith(value)
            if hit:
                rules |= ruleset
        if "*" in rules:
            rules |= set(EVALUATED)
        return sorted(r for r in rules if r in EVALUATED)

    # ------------------------------------------------------------------ one batch
    def process(self, hits, now):
        """hits: list of (source name, source dict). Returns the events to emit (raw first, then rule events)."""
        raw, aggregates, per_user = [], {}, {}
        ai_aggregates, ai_users = {}, {}
        context = {}          # 23/12/2026: member event identifier -> recipient and host, for the rule events of this pass
        seen = self.state["seen"]
        self._learn_sessions_and_applications(hits)
        for source, src in hits:
            if source == "logon":
                continue                  # sessions are re-read at every pass: they are not subject to the seen filter
            doc = src.get("_doc_id")
            if doc:
                if doc in seen:
                    self.bump("dropped", "already_seen")
                    continue
                seen[doc] = src.get("_recv") or now
            if source in AI_SOURCES:
                self._ai_record(source, src, ai_aggregates)
                continue
            if source == "m365":
                event, ctx = normalize_m365(src, self.schema)
            else:
                event, ctx = normalize_file_server(src, self.hosts)
            if event is None:
                self.bump("dropped", ctx)
                continue
            if not self.cfg.source_enabled(ctx["source_type"]):
                self.bump("dropped", "source_off")
                continue
            level, basis = (0, "none")
            if ctx["kind"] != "assistant":
                name_level, basis = self.classifier.classify(ctx["source_type"], ctx["path"], ctx["name"], ctx["site_url"])
                level = LEVEL_RANK[name_level]
                event["dlp_file_classification"], event["dlp_classification_basis"] = name_level, basis
            else:
                event["dlp_classification_basis"] = "none"
            key, attribution = self.resolver.resolve(ctx["user_raw"], ctx["upn"], ctx["service"])
            if not key:
                self.bump("dropped", "no_identity")
                continue
            event["dlp_identity_key"], event["dlp_attribution"] = key, attribution
            rec = None
            if ctx["kind"] in BUFFERED_KINDS:
                fid = fid_of(ctx["path"]) if ctx["source_type"] == "file_server" else fid_of(ctx["site_url"], ctx["name"])
                rec = {"t": ctx["ts"], "k": ctx["kind"], "f": fid, "l": level, "b": basis, "s": ctx["source_type"],
                       "sh": ctx["share"], "x": ctx["external"], "tt": ctx["target_type"], "lk": 1 if ctx["link"] else 0,
                       "d": src.get("_doc_id") or event["dlp_event_id"], "ex": self._excepted(key, ctx),
                       "sv": 1 if ctx["service"] else 0}
                slot = per_user.setdefault(key, {"u": event.get("user", key), "at": attribution, "r": []})
                slot["r"].append(rec)
                slot["at"] = attribution
            if ctx["kind"] in AGGREGATED_KINDS and level < LEVEL_RANK["CONFIDENTIEL"]:
                bucket = int(ctx["ts"] // 900)
                akey = (key, ctx["site_url"], bucket, event["dlp_category"])
                agg = aggregates.get(akey)
                if agg is None:
                    event.pop("file_name", None)
                    event.pop("file_path", None)
                    event["dlp_file_count"] = 0
                    event["dlp_event_id"] = uid("agg", *akey, doc or ctx["ts"])
                    aggregates[akey] = agg = event
                agg["dlp_file_count"] += 1
                agg["timestamp"] = min(agg["timestamp"], event["timestamp"])
                if rec is not None:
                    rec["ei"] = agg["dlp_event_id"]      # 21/12/2026: the compact record names the event that carries it (an identifier, never a name)
                continue
            if rec is not None:
                rec["ei"] = event["dlp_event_id"]
                if event.get("dlp_target_account") or event.get("host_name"):
                    context[event["dlp_event_id"]] = {"t": event.get("dlp_target_account", ""), "h": event.get("host_name", "")}
            raw.append(event)
        raw.extend(aggregates.values())
        for agg in ai_aggregates.values():
            raw.append(agg["event"])
            if agg["event"].get("host_name"):
                context[agg["event"]["dlp_event_id"]] = {"t": "", "h": agg["event"]["host_name"]}
            slot = ai_users.setdefault(agg["key"], {"u": agg["display"], "r": []})
            slot["r"].append(agg["rec"])
        for key, slot in per_user.items():
            self.correlator.ingest(key, slot["u"], slot["at"], slot["r"])
        for key, slot in ai_users.items():
            self.correlator.ingest(key, slot["u"], None, slot["r"])
        self.correlator.context = context
        try:
            rule_events = self.correlator.evaluate(now)
        finally:
            self.correlator.context = {}
        out = []
        for event in raw + rule_events:
            problems = validate_event(event, self.schema)
            if problems:
                self.bump("invalid", problems[0].split(":")[0])
                continue
            out.append(event)
        self._prune_seen(now)
        return out

    # ------------------------------------------------------------------ network and endpoint records
    def _learn_sessions_and_applications(self, hits):
        """Before anything is normalized: interactive logons of the batch (address -> host -> person) and the firewall
        application names that appear next to a catalogue host name (the traffic records carry the application only)."""
        for source, src in hits:
            if source == "logon":
                found, _ = normalize_logon(src)
                if found:
                    host, user, ts = found
                    key, _attr = self.resolver.resolve(user)
                    if key and self.sessions.add(host, key, ts):
                        self.bump("sessions", "logons_used")
            elif source == "network" and src.get("app"):
                name = src.get("hostname") or src.get("sni") or src.get("qname")
                match = self.dest.lookup_host(str(name or "").strip().lower()) if name else None
                if match:
                    self.dest.learn(src["app"], match[0], match[1])

    def _ai_record(self, source, src, aggregates):
        """One firewall or DNS record -> aggregated per person, service, channel, source and 15 minutes."""
        if not self.cfg.source_opted_in(source):
            self.bump("dropped", "source_off")
            return
        if source == "network":
            event, ctx = normalize_network(src, self.dest)
        else:
            event, ctx = normalize_endpoint_dns(src, self.dest)
        if event is None:
            self.bump("dropped", ctx)
            return
        if source == "network":
            host = self.dhcp.host_of(ctx["ip"])
            ctx["host"] = host
            people = self.sessions.candidates(host, ctx["ts"]) if host else []
            host_key = ("host:" + host) if host else ("ip:" + ctx["ip"] if ctx["ip"] else "")
            reason = ("no_lease" if not host else "no_logon_in_window" if not people else "one_user" if len(people) == 1
                      else "few_users" if len(people) <= AMBIGUOUS_MAX else "many_users")
            self.bump("network_attribution_reason", reason)
            if len(people) == 1:
                targets = [(people[0], "deterministic")]
            elif 1 < len(people) <= AMBIGUOUS_MAX:
                targets = [(person, "ambiguous") for person in people]      # each candidate, flagged: never one name chosen
            else:
                targets = [(host_key, "ambiguous" if people else "unknown")]
        else:
            host = ctx["host"]
            key, attribution = self.resolver.resolve(ctx["user_raw"], "", ctx["service"])
            targets = [(key or (("host:" + host) if host else ""), attribution)]
        for key, attribution in targets:
            if not key:
                self.bump("dropped", "no_identity")
                continue
            self.bump("attribution", attribution)
            self._ai_add(aggregates, dict(event), dict(ctx, user_raw=key if source == "network" and not key.startswith(("host:", "ip:")) else ctx["user_raw"]),
                         src, key, attribution, host)

    def _ai_add(self, aggregates, event, ctx, src, key, attribution, host):
        ex = self._excepted(key, ctx)
        for rule in ex:
            self.bump("exempted", rule)
        status = "unknown" if ctx["dtype"] == "unlisted" else self.dest.status(ctx["svc"], host, key, self.today)
        svc = self.dest.services.get(ctx["svc"]) or {}
        akey = (key, ctx["svc"], ctx["dst"] if ctx["dtype"] == "unlisted" else "", ctx["ch"], ctx["source_type"],
                int(ctx["ts"] // AI_SLICE_S), tuple(ex), ctx["pc"], ctx["service"])
        agg = aggregates.get(akey)
        if agg is None:
            if len(aggregates) >= MAX_AI_AGGREGATES:
                self.bump("dropped", "volume_guard")
                return
            if host:
                event["host_name"] = host[:128]
            if ctx["ip"] and internal_ip(ctx["ip"], self.schema):
                event["src_ip"] = ctx["ip"]
            if ctx["process"]:
                event["process_name"] = ctx["process"][:260]
            event["user"] = (ctx["user_raw"] or key)[:128]
            event["dlp_identity_key"], event["dlp_attribution"] = key[:128], attribution
            event["dlp_ai_status"] = status
            event["dlp_event_id"] = uid("agg-ai", *[str(p) for p in akey], src.get("_doc_id") or ctx["ts"])
            rec = {"t": ctx["ts"], "t2": ctx["ts"], "k": "ai", "s": ctx["source_type"], "svc": ctx["svc"], "ty": ctx["dtype"],
                   "ch": ctx["ch"], "st": status, "mx": 1 if svc.get("scope") == "mixed" else 0,
                   "mc": svc.get("max_level", -1), "by": 0, "n": 0, "q": 0, "ct": 0, "d": src.get("_doc_id") or event["dlp_event_id"],
                   "ei": event["dlp_event_id"], "ex": ex, "sv": 1 if ctx["service"] else 0, "at": attribution, "dst": ctx["dst"] if ctx["dtype"] == "unlisted" else "",
                   "pc": 1 if ctx["pc"] else 0, "l": 0, "f": "", "b": "none", "x": 0, "tt": "", "lk": 0, "sh": ""}
            agg = aggregates[akey] = {"event": event, "rec": rec, "key": key, "display": ctx["user_raw"] or key}
        rec = agg["rec"]
        rec["by"] += ctx["by"]
        rec["n"] += ctx["n"]
        rec["q"] += ctx["q"]
        rec["ct"] += ctx["ct"]
        rec["t"], rec["t2"] = min(rec["t"], ctx["ts"]), max(rec["t2"], ctx["ts"])
        ev = agg["event"]
        ev["timestamp"] = min(ev["timestamp"], event["timestamp"])
        if rec["by"]:
            ev["dlp_bytes_transferred"] = rec["by"]
            ev["dlp_evidence_level"] = "n2_transfer"
            ev["dlp_category"] = CATEGORY_OF.get(ctx["dtype"], ("ai_usage", "ai_transfer"))[1]
        ev["dlp_session_count"] = rec["n"] + rec["q"] + rec["ct"]

    def _prune_seen(self, now):
        seen = self.state["seen"]
        if len(seen) > 5000:
            limit = now - SEEN_TTL_S
            for doc in [d for d, t in seen.items() if t < limit]:
                del seen[doc]

    # ------------------------------------------------------------------ summaries (counts only)
    @staticmethod
    def summarize(events):
        """Counts by rule, severity, evidence level, observation class and source. Superseded versions are not counted."""
        replaced = {e["dlp_supersedes"] for e in events if e.get("dlp_supersedes")}
        current = [e for e in events if e["dlp_event_id"] not in replaced]
        rules = [e for e in current if e.get("dlp_rule_id")]
        raw = [e for e in current if not e.get("dlp_rule_id")]
        by = lambda items, field: dict(sorted(Counter(i.get(field, "") for i in items).items()))
        return {"events_emitted": len(events), "superseded_versions": len(replaced),
                "rule_events_current": len(rules), "raw_events": len(raw),
                "rules": by(rules, "dlp_rule_id"), "severity": by(rules, "dlp_severity"),
                "evidence": by(rules, "dlp_evidence_level"), "observation": by(rules, "dlp_observation"),
                "source_type": by(rules, "dlp_source_type"), "attribution": by(rules, "dlp_attribution"),
                "raw_by_category": by(raw, "dlp_category"), "raw_by_source_type": by(raw, "dlp_source_type"),
                "service": by(rules, "dlp_service_id"), "raw_by_service": by(raw, "dlp_service_id"),
                "raw_attribution": by(raw, "dlp_attribution"),
                "rule_by": {name: dict(sorted(Counter(f"{e['dlp_rule_id']}|{e.get(field, '')}" for e in rules).items()))
                            for name, field in (("severity", "dlp_severity"), ("observation", "dlp_observation"),
                                                ("evidence", "dlp_evidence_level"), ("attribution", "dlp_attribution"),
                                                ("service", "dlp_service_id"), ("status", "dlp_ai_status"))},
                "raw_bytes_total_mib": round(sum(e.get("dlp_bytes_transferred", 0) for e in raw) / 1048576, 1),
                "chains": len({e.get("dlp_correlation_id") for e in rules}),
                "identities_with_rule_events": len({e.get("dlp_identity_key") for e in rules}),
                "identities_seen": len({e.get("dlp_identity_key") for e in events})}

    def coverage(self):
        idle = [r for r in SLOT_RULES if not str(self.cfg.threshold(r, "provider_id") or "").strip()]
        return {"evaluated": sorted(EVALUATED), "not_evaluated": NOT_EVALUATED,
                "states": {r: self.cfg.rule_state(r) for r in sorted(EVALUATED)},
                "sources_enabled": {s: _source_on(self.cfg, s) for s in SOURCES},
                "idle_slot_rules": idle, "catalogue_services": len(self.dest.services)}


# --------------------------------------------------------------------------- state file
class StateFile:
    def __init__(self, directory):
        self.dir = Path(directory)
        self.path = self.dir / "state.json"
        self.lock = None

    def open(self):
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        self.lock = open(self.dir / "run.lock", "w")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit("another omni-dlp run holds the lock")
        return load_json(self.path, {}) or {}

    def close(self):
        if self.lock:
            self.lock.close()
            self.lock = None

    def save(self, state):
        tmp = self.dir / "state.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, separators=(",", ":"))
        os.replace(tmp, self.path)


def load_schema():
    schema = load_json(SCHEMA_PATH)
    if not schema:
        raise SystemExit("event schema not found: " + str(SCHEMA_PATH))
    return schema


# --------------------------------------------------------------------------- modes
def run_once(site_dir=None, state_dir=None, url=None, gelf_url=None, now=None, out=print):
    now = now or time.time()
    settings = Settings.load(site_dir or SITE_DIR)
    schema = load_schema()
    store = StateFile(state_dir or STATE_DIR)
    state = store.open()
    sender = GelfSender(gelf_url) if gelf_url else GelfSender()
    engine = Engine(settings, schema, state, sender, now=now)
    reader = OpenSearchReader(url or OPENSEARCH_URL)
    until = now - LAG_S
    hits = []
    engine.set_address_table(read_dhcp_table())
    if any(settings.source_opted_in(s) for s in AI_SOURCES):
        # interactive logons of the look-back window name the person behind a host: small, bounded, re-read every pass
        hits.extend(("logon", src) for src in reader.fetch("logon", now - settings.lookback_s() - OVERLAP_S, until))
    for source in SOURCES:
        if not _source_on(settings, source):
            continue
        last = state["cursor"].get(source)
        since = (float(last) - OVERLAP_S) if last else now - INITIAL_LOOKBACK_S
        newest = float(last or 0)
        for src in reader.fetch(source, since, until, destinations=engine.dest):
            hits.append((source, src))
            newest = max(newest, src.get("_recv") or 0)
        if newest:
            state["cursor"][source] = newest
    events = engine.process(hits, now)
    outbox = state["outbox"]
    outbox.extend(events)
    if len(outbox) > OUTBOX_MAX:
        engine.bump("dropped", "outbox_overflow", len(outbox) - OUTBOX_MAX)
        del outbox[:len(outbox) - OUTBOX_MAX]
    sent, failed = 0, 0
    while outbox:
        try:
            sender.send(outbox[0])
        except OSError:
            failed = len(outbox)
            break
        outbox.pop(0)
        sent += 1
    store.save(state)
    store.close()
    out(json.dumps({"version": __version__, "read": len(hits), "emitted": len(events), "sent": sent, "pending": failed,
                    "dropped": {k: dict(v) for k, v in engine.counts.items()}, "rules": engine.correlator.stats},
                   sort_keys=True))
    return 2 if failed else 0


def simulate(days=7, site_dir=None, url=None, sink=None, now=None, out=print, slot_s=1800):
    """Real data, read only. Nothing is sent, nothing persisted. Events go to `sink` (JSONL), counts to `out`."""
    now = now or time.time()
    settings = Settings.load(site_dir or SITE_DIR)
    schema = load_schema()
    engine = Engine(settings, schema, {}, None, now=now)
    reader = OpenSearchReader(url or OPENSEARCH_URL)
    hits = []
    engine.set_address_table(read_dhcp_table())
    for source in SOURCES:
        if _source_on(settings, source):
            hits.extend((source, src) for src in reader.fetch(source, now - days * 86400, now - LAG_S, limit=2000000,
                                                              destinations=engine.dest))
    if any(settings.source_opted_in(s) for s in AI_SOURCES):
        hits.extend(("logon", src) for src in reader.fetch("logon", now - days * 86400 - settings.lookback_s(), now - LAG_S,
                                                            limit=2000000))
    hits.sort(key=lambda h: h[1].get("_recv") or 0)
    return _replay(engine, hits, sink, out, slot_s, now - days * 86400, now)


def replay(records, site_dir=None, sink=None, out=print, slot_s=1800, settings=None):
    """Offline: `records` = list of (source, source dict) in the shapes the two indices give."""
    settings = settings or Settings.load(site_dir or SITE_DIR)
    engine = Engine(settings, load_schema(), {}, None)
    hits = sorted(records, key=lambda h: h[1].get("_recv") or 0)
    low = hits[0][1].get("_recv") or 0 if hits else 0
    return _replay(engine, hits, sink, out, slot_s, low, (hits[-1][1].get("_recv") or 0) if hits else 0)


def _replay(engine, hits, sink, out, slot_s, start, end):
    events, batch, slot_end = [], [], None
    handle = open(sink, "w", encoding="utf-8") if sink else None
    if handle:
        os.chmod(sink, 0o600)

    def flush(at):
        if not batch:
            return
        for event in engine.process(list(batch), at):
            events.append(event)
            if handle:
                handle.write(json.dumps(event, sort_keys=True) + "\n")
        batch.clear()

    for source, src in hits:
        recv = src.get("_recv") or 0
        if slot_end is None:
            slot_end = recv + slot_s
        while recv >= slot_end:
            flush(slot_end)
            slot_end += slot_s
        batch.append((source, src))
    flush(slot_end or end)
    if handle:
        handle.close()
    summary = engine.summarize(events)
    summary.update({"records_read": len(hits), "dropped": {k: dict(v) for k, v in engine.counts.items()},
                    "rule_stats": engine.correlator.stats, "coverage": engine.coverage(),
                    "unsupported_exceptions": dict(engine.unsupported)})
    out(json.dumps(summary, sort_keys=True, indent=1))
    return summary, events
