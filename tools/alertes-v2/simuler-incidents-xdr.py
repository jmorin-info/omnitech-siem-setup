#!/usr/bin/env python3
"""Read-only simulation of the mails a Graylog event definition on correlated incidents would send.

The correlation engine (oms-xdr) writes one document per incident (``event_source:xdr_incident``) with the fields
``rule_id``, ``severity`` and ``entities``. A Graylog aggregation event definition evaluates them on a fixed grid
(every EVERY minutes, over the last WINDOW minutes), builds one event per group-by key that matches and then notifies
unless the key is inside its grace period. This tool replays that on the incidents of the last N days and counts the
notifications, so the grouping and the grace period can be chosen from a measured volume rather than guessed.

Only ``_search`` (a read) is sent to OpenSearch; nothing is created, changed or notified. Use ``--input`` to replay a
saved ``_search`` answer (or a JSON list of incidents) without any network access.

Exit code: 0 on success, 3 on a usage or reading error.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import sys
import urllib.error
import urllib.request

SEVERITIES = ("low", "medium", "high", "critical")
FIELDS = ["timestamp", "rule_id", "severity", "entities"]


def parse_time(text):
    """Graylog timestamps ('2026-01-02 03:04:05.678', UTC) or ISO 8601 -> epoch seconds."""
    text = str(text).replace("T", " ").rstrip("Z")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            pass
    raise ValueError(f"unreadable timestamp: {text!r}")


def normalise(documents):
    """Documents (``_source`` dicts) -> sorted list of incidents with an epoch time."""
    out = []
    for doc in documents:
        src = doc.get("_source", doc)
        try:
            when = parse_time(src["timestamp"])
        except (KeyError, ValueError):
            continue
        out.append({"t": when, "rule": str(src.get("rule_id") or ""), "entity": str(src.get("entities") or ""),
                    "severity": str(src.get("severity") or "")})
    return sorted(out, key=lambda i: i["t"])


def select(incidents, severity="critical", exclude=()):
    """Keep one severity; ``exclude`` holds ``RULE=ENTITY`` pairs (``*`` for any rule) to drop."""
    pairs = []
    for item in exclude:
        rule, _, entity = item.partition("=")
        pairs.append((rule or "*", entity))
    keep = []
    for inc in incidents:
        if inc["severity"] != severity:
            continue
        if any(r in ("*", inc["rule"]) and e == inc["entity"] for r, e in pairs):
            continue
        keep.append(inc)
    return keep


def group_key(inc, group_by):
    """Event key of an incident for a group-by list drawn from ``rule``, ``entity`` (empty list: one key)."""
    return tuple(inc[name] for name in group_by)


def simulate(incidents, window_min=30, every_min=30, group_by=("rule", "entity"), grace_min=0, triage_dedup_min=0, min_count=1):
    """Replay the scheduler: returns the notifications as dicts (time, key, rule, entity, incidents merged).

    ``min_count`` is the threshold of the definition: a key only raises an event when at least that many items fall in
    the window (count() >= min_count)."""
    if not incidents:
        return []
    every = every_min * 60
    window = max(window_min, every_min) * 60            # Graylog forces window >= interval in the installers
    grace = grace_min * 60
    last_sent = {}
    last_triage = {}
    mails = []
    first = int(incidents[0]["t"] // every) * every
    last = incidents[-1]["t"] + window
    run = first
    start = 0
    while run <= last + every:
        while start < len(incidents) and incidents[start]["t"] <= run - window:
            start += 1
        hits = []
        for inc in incidents[start:]:
            if inc["t"] > run:
                break
            hits.append(inc)
        if hits:
            by_key = collections.OrderedDict()
            for inc in hits:
                by_key.setdefault(group_key(inc, group_by), []).append(inc)
            for key, members in by_key.items():
                if len(members) < min_count:
                    continue
                if key in last_sent and run - last_sent[key] < grace:
                    continue
                last_sent[key] = run
                rule = members[0]["rule"]
                entity = members[0]["entity"]
                if triage_dedup_min:
                    tkey = (rule, entity)
                    if tkey in last_triage and run - last_triage[tkey] < triage_dedup_min * 60:
                        continue
                    last_triage[tkey] = run
                mails.append({"t": run, "key": key, "rule": rule, "entity": entity, "incidents": len(members)})
        run += every
    return mails


def summarise(mails, days):
    """Counters used by the report: totals, per rule, per day, worst day, mails per week."""
    per_rule = collections.Counter(m["rule"] for m in mails)
    per_day = collections.Counter(dt.datetime.fromtimestamp(m["t"], dt.timezone.utc).strftime("%Y-%m-%d") for m in mails)
    return {"mails": len(mails), "per_week": round(len(mails) * 7 / days, 2) if days else 0.0,
            "per_rule": dict(sorted(per_rule.items())), "per_day": dict(sorted(per_day.items())),
            "worst_day": max(per_day.values()) if per_day else 0, "days_with_mail": len(per_day)}


def scenarios(window_min, every_min):
    """The comparison set: no grouping (one key for the whole definition) against rule+entity, with several graces."""
    rows = []
    for label, group_by in (("none", ()), ("entity", ("entity",)), ("rule", ("rule",)), ("rule+entity", ("rule", "entity"))):
        for grace in (0, 60, 360, 1440):
            rows.append({"group_by": label, "keys": group_by, "grace_min": grace,
                         "window_min": window_min, "every_min": every_min})
    return rows


def fetch(url, index, days, severity):
    """One read-only ``_search`` for the incidents of the period (size 10000, bounded time)."""
    body = {"size": 10000, "timeout": "30s", "sort": [{"timestamp": "asc"}], "_source": FIELDS,
            "query": {"bool": {"filter": [{"term": {"event_source": "xdr_incident"}},
                                          {"term": {"severity": severity}},
                                          {"range": {"timestamp": {"gte": f"now-{days}d"}}}]}}}
    req = urllib.request.Request(f"{url.rstrip('/')}/{index}/_search", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        answer = json.load(resp)
    if answer.get("timed_out"):
        raise RuntimeError("OpenSearch search timed out: refusing a partial count")
    return answer["hits"]["hits"]


def load_documents(args):
    if args.input:
        with open(args.input, encoding="utf-8") as handle:
            data = json.load(handle)
        return data["hits"]["hits"] if isinstance(data, dict) else data
    return fetch(args.opensearch, args.index, args.days, args.severity)


def render(chosen, rows, days, listing):
    lines = [f"Incidents kept: {len(chosen)} over {days} days", ""]
    lines += ["| grouping | grace (min) | mails | per week | worst day | days with a mail |", "|---|---|---|---|---|---|"]
    for row in rows:
        s = row["summary"]
        lines.append(f"| {row['group_by']} | {row['grace_min']} | {s['mails']} | {s['per_week']} | {s['worst_day']} | {s['days_with_mail']} |")
    if listing:
        lines += ["", "| UTC time | rule | entity | severity |", "|---|---|---|---|"]
        for inc in chosen:
            when = dt.datetime.fromtimestamp(inc["t"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M")
            lines.append(f"| {when} | {inc['rule']} | {inc['entity']} | {inc['severity']} |")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--opensearch", default="http://127.0.0.1:9200")
    ap.add_argument("--index", default="omni-interne_*")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--severity", default="critical", choices=SEVERITIES)
    ap.add_argument("--exclude", action="append", default=[], metavar="RULE=ENTITY",
                    help="drop incidents of RULE (or * for any) on ENTITY; repeatable")
    ap.add_argument("--window", type=int, default=30, help="search window of the definition, minutes")
    ap.add_argument("--every", type=int, default=30, help="run interval of the definition, minutes")
    ap.add_argument("--triage-dedup", type=int, default=60, help="mail triage de-duplication window, minutes (0: none)")
    ap.add_argument("--input", help="saved _search answer or JSON list of documents (no network)")
    ap.add_argument("--list", action="store_true", help="also list the incidents")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        incidents = normalise(load_documents(args))
    except (OSError, ValueError, KeyError, RuntimeError, urllib.error.URLError) as exc:
        print(f"cannot read the incidents: {exc}", file=sys.stderr)
        return 3
    chosen = select(incidents, args.severity, args.exclude)
    rows = []
    for row in scenarios(args.window, args.every):
        mails = simulate(chosen, args.window, args.every, row["keys"], row["grace_min"], args.triage_dedup)
        rows.append({**{k: row[k] for k in ("group_by", "grace_min", "window_min", "every_min")},
                     "summary": summarise(mails, args.days)})
    if args.json:
        print(json.dumps({"incidents": len(chosen), "days": args.days, "scenarios": rows}, indent=1))
    else:
        print(render(chosen, rows, args.days, args.list))
    return 0


if __name__ == "__main__":
    sys.exit(main())

