#!/usr/bin/env python3
"""Read-only study of the backup-job warnings that the failure alert does not see.

The Veeam failure definition only looks at jobs that finished with Failed or Error. A job that finishes with
Warning (low space on the repository or the datastore, a guest agent that is not running, a locked restore point)
is tagged for the dashboards and never reaches anyone. This tool classifies the warnings of the last N days by cause,
shows which ones repeat, follows the free space the repository reports, and replays candidate alert definitions
(count per job over a window, quiet period) to size their mails, with the same scheduler model as
``simuler-incidents-xdr.py``.

Only ``_search`` (a read) is sent to OpenSearch. ``--input`` replays a saved answer without network.
Exit code: 0 on success, 3 on a usage or reading error.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import importlib.util
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _incident_simulator():
    spec = importlib.util.spec_from_file_location("simuler_incidents_xdr_lib", HERE / "simuler-incidents-xdr.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SIM = _incident_simulator()
FIELDS = ["timestamp", "message", "winlogbeat_winlog_event_id", "veeam_job", "veeam_result"]
# (cause, pattern) in priority order; the first match wins.
CAUSES = (
    ("repository_space", re.compile(r"Backup location .{0,80}low on free disk space", re.I | re.S)),
    ("datastore_space", re.compile(r"datastore .{0,120}low on free", re.I | re.S)),
    ("vmware_tools", re.compile(r"VMware Tools", re.I)),
    ("guest_agent", re.compile(r"guest (agent|OS|processing|system)", re.I)),
    ("locked_restore_point", re.compile(r"locked by another job", re.I)),
)
PROPOSED_DAYS_MIN = 3 * 24 * 60      # window and quiet period of the proposed definition (equal: no stale repeat after a run ends)
JOB = re.compile(r"(?:Backup|Backup copy|Replication|Restore) job '([^']+)'", re.I)
VM = re.compile(r"^VM (.+?) task has finished", re.I)
PROCESSING = re.compile(r"(?:^|Job details: )Processing (.+)$", re.M)     # the first VM follows "Job details:"
FREE = re.compile(r"\(([\d.,]+) (GB|TB) free of ([\d.,]+) (GB|TB)\)", re.I)


def classify(text):
    """Cause key of a warning message; ``task_detail_missing`` when the job message names VMs but no reason."""
    for cause, pattern in CAUSES:
        if pattern.search(text or ""):
            return cause
    if PROCESSING.search(text or ""):
        return "task_detail_missing"
    return "no_detail"


def processed_vms(text):
    """VM names listed after ``Processing`` in the job message."""
    return [m.group(1).strip() for m in PROCESSING.finditer(text or "")]


def free_gb(text):
    """Free space (GB) and capacity (GB) quoted by a repository warning, or None."""
    m = FREE.search(text or "")
    if not m:
        return None

    def gb(value, unit):
        number = float(value.replace(",", "."))
        return number * 1024 if unit.upper() == "TB" else number
    return gb(m.group(1), m.group(2)), gb(m.group(3), m.group(4))


def build(documents):
    """Documents -> (job warnings, task warnings); each with an epoch time, job or VM, cause, message."""
    jobs, tasks = [], []
    for doc in documents:
        src = doc.get("_source", doc)
        try:
            when = SIM.parse_time(src["timestamp"])
        except (KeyError, ValueError):
            continue
        text = str(src.get("message") or "")
        eid = str(src.get("winlogbeat_winlog_event_id") or "")
        if eid == "190":
            m = JOB.search(text)
            jobs.append({"t": when, "job": src.get("veeam_job") or (m.group(1) if m else "?"), "text": text,
                         "cause": classify(text), "vms": processed_vms(text)})
        elif eid in ("150", "450"):
            m = VM.search(text)
            tasks.append({"t": when, "vm": m.group(1) if m else "?", "text": text, "cause": classify(text)})
    jobs.sort(key=lambda i: i["t"])
    tasks.sort(key=lambda i: i["t"])
    return jobs, tasks


def resolve_causes(jobs, tasks, lookback_s=4 * 3600):
    """A job message that only lists ``Processing <VM>`` takes the cause of that VM's task warning just before it."""
    for job in jobs:
        if job["cause"] != "task_detail_missing":
            continue
        found = collections.Counter()
        for task in tasks:
            if task["vm"] in job["vms"] and job["t"] - lookback_s <= task["t"] <= job["t"] and task["cause"] != "no_detail":
                found[task["cause"]] += 1
        if found:
            job["cause"] = found.most_common(1)[0][0]
    return jobs


def streaks(jobs, gap_s=3 * 3600):
    """Runs of warnings of one job separated by less than ``gap_s``: {job: [lengths]}."""
    last, length, out = {}, collections.Counter(), collections.defaultdict(list)
    for item in jobs:
        name = item["job"]
        if name in last and item["t"] - last[name] > gap_s:
            out[name].append(length[name])
            length[name] = 0
        length[name] += 1
        last[name] = item["t"]
    for name, n in length.items():
        out[name].append(n)
    return dict(out)


def space_trend(jobs):
    """First, lowest and last free space (GB) quoted by the repository warnings, with their dates."""
    points = [(j["t"], free_gb(j["text"])) for j in jobs if j["cause"] == "repository_space" and free_gb(j["text"])]
    if not points:
        return None
    first, last = points[0], points[-1]
    low = min(points, key=lambda p: p[1][0])

    def day(t):
        return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d")
    return {"first": {"day": day(first[0]), "free_gb": round(first[1][0], 1)}, "lowest": {"day": day(low[0]), "free_gb": round(low[1][0], 1)},
            "last": {"day": day(last[0]), "free_gb": round(last[1][0], 1)}, "capacity_gb": round(last[1][1]), "samples": len(points)}


def items(jobs, key="job"):
    """Warnings as the simulator's items: the job is the grouping key."""
    return [{"t": j["t"], "rule": j[key], "entity": "", "severity": "warning"} for j in jobs]


def candidates():
    """Candidate definitions: (label, window_min, every_min, group_by, grace_min, min_count, cause filter)."""
    return [
        ("A. every warning, per job, no quiet period", 60, 60, ("rule",), 0, 1, None),
        ("B. every warning, per job, 24 h quiet period", 60, 60, ("rule",), 1440, 1, None),
        ("C. 3 warnings of one job in 24 h, 24 h quiet period", 1440, 60, ("rule",), 1440, 3, None),
        ("D. repository or datastore space only, per job, 24 h quiet period", 60, 60, ("rule",), 1440, 1,
         ("repository_space", "datastore_space")),
        ("E. 3 warnings of one job in 3 days, 3 day quiet period", PROPOSED_DAYS_MIN, 60, ("rule",), PROPOSED_DAYS_MIN, 3, None),
        ("F. 2 warnings of one job in 3 days, 3 day quiet period (proposed)", PROPOSED_DAYS_MIN, 60, ("rule",), PROPOSED_DAYS_MIN, 2, None),
    ]


def run_candidates(jobs, days):
    rows = []
    for label, window, every, keys, grace, minimum, causes in candidates():
        chosen = [j for j in jobs if not causes or j["cause"] in causes]
        mails = SIM.simulate(items(chosen), window, every, keys, grace, min_count=minimum)
        rows.append({"label": label, "warnings": len(chosen), "summary": SIM.summarise(mails, days), "mails": mails})
    return rows


def fetch(url, index, days):
    body = {"size": 10000, "timeout": "40s", "sort": [{"timestamp": "asc"}], "_source": FIELDS,
            "query": {"bool": {"filter": [{"term": {"event_source": "veeam"}},
                                          {"terms": {"winlogbeat_winlog_event_id": ["150", "190", "450"]}},
                                          {"term": {"veeam_result": "warning"}},
                                          {"range": {"timestamp": {"gte": f"now-{days}d"}}}]}}}
    req = urllib.request.Request(f"{url.rstrip('/')}/{index}/_search", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        answer = json.load(resp)
    if answer.get("timed_out"):
        raise RuntimeError("OpenSearch search timed out: refusing a partial count")
    return answer["hits"]["hits"]


def render(jobs, tasks, rows, days):
    lines = [f"Job warnings: {len(jobs)} over {days} days; task warnings: {len(tasks)}", ""]
    lines += ["| cause | job warnings |", "|---|---|"]
    for cause, n in collections.Counter(j["cause"] for j in jobs).most_common():
        lines.append(f"| {cause} | {n} |")
    lines += ["", "| job | warnings | longest run | runs |", "|---|---|---|---|"]
    runs = streaks(jobs)
    for name, n in collections.Counter(j["job"] for j in jobs).most_common():
        lines.append(f"| {name} | {n} | {max(runs[name])} | {len(runs[name])} |")
    trend = space_trend(jobs)
    if trend:
        lines += ["", f"Repository free space quoted by the warnings: {trend['first']['free_gb']} GB on {trend['first']['day']}, "
                      f"lowest {trend['lowest']['free_gb']} GB on {trend['lowest']['day']}, last {trend['last']['free_gb']} GB on "
                      f"{trend['last']['day']} (capacity about {trend['capacity_gb']} GB, {trend['samples']} samples)"]
    lines += ["", "| candidate | warnings kept | mails | per week | worst day | days with a mail |", "|---|---|---|---|---|---|"]
    for r in rows:
        s = r["summary"]
        lines.append(f"| {r['label']} | {r['warnings']} | {s['mails']} | {s['per_week']} | {s['worst_day']} | {s['days_with_mail']} |")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--opensearch", default="http://127.0.0.1:9200")
    ap.add_argument("--index", default="omni-winother_*")
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--input", help="saved _search answer or JSON list of documents (no network)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.input:
            data = json.loads(Path(args.input).read_text(encoding="utf-8"))
            documents = data["hits"]["hits"] if isinstance(data, dict) else data
        else:
            documents = fetch(args.opensearch, args.index, args.days)
        jobs, tasks = build(documents)
    except (OSError, ValueError, KeyError, RuntimeError, urllib.error.URLError) as exc:
        print(f"cannot read the warnings: {exc}", file=sys.stderr)
        return 3
    resolve_causes(jobs, tasks)
    rows = run_candidates(jobs, args.days)
    if args.json:
        print(json.dumps({"job_warnings": len(jobs), "task_warnings": len(tasks),
                          "causes": dict(collections.Counter(j["cause"] for j in jobs)),
                          "space_trend": space_trend(jobs),
                          "candidates": [{k: v for k, v in r.items() if k != "mails"} for r in rows]}, indent=1))
    else:
        print(render(jobs, tasks, rows, args.days))
    return 0


if __name__ == "__main__":
    sys.exit(main())

