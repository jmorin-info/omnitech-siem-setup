#!/usr/bin/env python3
"""One read-only entry point to prepare an update of any host: profile, preflight, ordered runbook.

  omni-platform-update.py [plan]            host profile + preflight per layer + the commands to run, in order
  omni-platform-update.py profile           what this host is (platform, volumes, modules, checkout method)
  omni-platform-update.py preflight         the preflight only

Layers: code (repository), deploy (robots, units, console), os (Debian/Ubuntu packages through oms-maj-siem),
stack (Graylog, OpenSearch, MongoDB, Logstash). Default: all four. Nothing is fetched, installed, restarted or written:
this tool only reads the host and prints what to run. Exit code: 0 ready, 1 attention, 2 a layer is blocked.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from omni_update import hostplan  # noqa: E402
from omni_update.system import System  # noqa: E402
def main(argv=None, system=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", choices=["plan", "profile", "preflight"], default="plan")
    parser.add_argument("--layer", action="append", choices=hostplan.LAYERS, help="limit to a layer (repeatable)")
    parser.add_argument("--json", action="store_true", help="stable JSON (schema_version 1)")
    parser.add_argument("--source", type=Path, default=ROOT, help="installed checkout to examine (default: this one)")
    parser.add_argument("--updater-state-dir", type=Path, default=Path("/var/lib/omni-siem-updater"))
    parser.add_argument("--deploy-state-dir", type=Path, default=Path("/var/lib/omni-siem-deploy"))
    args = parser.parse_args(argv)
    system = system or System()
    layers = tuple(args.layer or hostplan.LAYERS)
    report = hostplan.plan(system, args.source.resolve(), layers, updater_state=args.updater_state_dir,
                           deploy_state=args.deploy_state_dir, repository=ROOT, with_runbook=args.command == "plan")
    if args.command == "profile":
        report = {"schema_version": 1, "read_only": True, "host": report["host"]}
        print(hostplan.to_json(report) if args.json else hostplan.render_text(
            {**report, "preflight": {}, "ready": {}, "summary": {}}))
        return 0
    print(hostplan.to_json(report) if args.json else hostplan.render_text(report))
    states = set(report["summary"].values())
    return 2 if "blocking" in states else 1 if "attention" in states else 0
if __name__ == "__main__":
    raise SystemExit(main())