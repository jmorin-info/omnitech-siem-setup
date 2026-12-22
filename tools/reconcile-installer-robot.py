#!/usr/bin/env python3
"""Make the copy of a robot embedded in a numbered installer identical to the published one.

deploye/sbin/<robot> is what omni-deploy publishes and what runs in production. A numbered installer that embeds
an older copy would reinstall it when re-run. This tool rewrites the embedded body from the published file.

  reconcile-installer-robot.py ROBOT [ROBOT ...]            plan: show the difference, change nothing
  reconcile-installer-robot.py ROBOT [ROBOT ...] --apply    rewrite the installer (a .avant-reconcile copy is kept)

Only quoted here-documents (<<'EOF') are rewritten: an unquoted one expands variables and cannot be compared
byte for byte. The rewritten installer must still pass `bash -n`, otherwise the original is restored.
Review a robot whose installer copy is NEWER than the published one before applying: that change would be lost.
"""
from __future__ import annotations
import argparse
import difflib
from pathlib import Path
import re
import shutil
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
HEREDOC = re.compile(r"(cat\s*>\s*(/usr/local/sbin/[A-Za-z0-9._-]+)\s*<<\s*(['\"]?)([A-Za-z0-9_]+)\3[^\n]*\n)(.*?)(\n\4\n)", re.S)
def embedded_copies(robot: str, root: Path = ROOT):
    """(installer path, match) for every numbered installer that embeds ``robot``."""
    found = []
    for script in sorted(root.glob("[0-9][0-9]-*.sh")):
        text = script.read_text(encoding="utf-8")
        for match in HEREDOC.finditer(text):
            if match.group(2).rsplit("/", 1)[1] == robot:
                found.append((script, match))
    return found
def reconcile(robot: str, apply: bool, root: Path = ROOT) -> dict:
    published = root / "deploye/sbin" / robot
    if not published.is_file():
        raise ValueError(f"{robot}: not published under deploye/sbin")
    body = published.read_text(encoding="utf-8")
    report = {"robot": robot, "installers": []}
    copies = embedded_copies(robot, root)
    twice = {s for s, _ in copies if sum(1 for c, _ in copies if c == s) > 1}
    for script, match in copies:
        item = {"installer": script.name, "quoted": match.group(3) in ("'", '"'),
                "identical": match.group(5).strip("\n") == body.strip("\n")}
        old, new = match.group(5).strip("\n").splitlines(), body.strip("\n").splitlines()
        item["installer_only_lines"] = sum(1 for d in difflib.ndiff(old, new) if d.startswith("- "))
        item["published_only_lines"] = sum(1 for d in difflib.ndiff(old, new) if d.startswith("+ "))
        if script in twice:
            item["action"] = "refused: the installer embeds this robot twice"
        elif not item["quoted"]:
            item["action"] = "refused: unquoted here-document"
        elif item["identical"]:
            item["action"] = "already identical"
        elif not apply:
            item["action"] = "would rewrite"
        else:
            original = script.read_text(encoding="utf-8")
            backup = script.with_name(script.name + ".avant-reconcile")
            if not backup.exists():
                shutil.copy2(script, backup)
            terminator = match.group(4)
            if re.search(rf"(?m)^{re.escape(terminator)}$", body):
                item["action"] = "refused: the robot contains its own terminator line"
            else:
                rewritten = original[:match.start(5)] + body.strip("\n") + original[match.end(5):]
                script.write_text(rewritten, encoding="utf-8")
                check = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
                if check.returncode:
                    script.write_text(original, encoding="utf-8")
                    item["action"] = "restored: bash -n failed after the rewrite"
                else:
                    item["action"] = "rewritten"
        report["installers"].append(item)
    if not report["installers"]:
        raise ValueError(f"{robot}: not embedded in any numbered installer")
    return report
def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("robots", nargs="+")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    status = 0
    for robot in args.robots:
        try:
            report = reconcile(robot, args.apply)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            status = 1
            continue
        for item in report["installers"]:
            print(f"{robot} <- {item['installer']}: {item['action']} "
                  f"(installer-only {item['installer_only_lines']} lines, published-only {item['published_only_lines']} lines)")
            if item["action"].startswith(("refused", "restored")):
                status = 1
    if not args.apply:
        print("Plan only. Add --apply to rewrite the installer copies.")
    return status
if __name__ == "__main__":
    raise SystemExit(main())
