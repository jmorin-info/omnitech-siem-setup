"""Graylog catalogues must be read page by page: a fixed page silently truncates them and makes installers
create duplicate alert definitions once the catalogue outgrows the page."""
from pathlib import Path
import re
import subprocess
ROOT = Path(__file__).resolve().parents[1]
FIXED_PAGE = re.compile(r"events/definitions\?per_page=(?!1\b)\d+")  # per_page=1 only reads the total
def tracked(*suffixes):
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    return [ROOT / n for n in names if n.endswith(suffixes) or n.startswith(("deploye/sbin/", "triage/"))]
def test_numbered_installers_use_the_paginated_helper():
    offenders = []
    for path in sorted(ROOT.glob("[0-9][0-9]-*.sh")):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "events/definitions?per_page=300" in text:
            offenders.append(path.name)
    assert offenders == [], "use all_event_defs (lib-graylog.sh) instead of a fixed page: " + ", ".join(offenders)
def test_weekly_report_pages_through_the_definitions():
    for relative in ("34-weekly-report.sh", "deploye/sbin/omni-weekly-report"):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert "events/definitions?per_page=300" not in text
        assert 'events/definitions?per_page=100&page=%d' in text, relative
def test_no_robot_or_installer_reads_a_fixed_page_of_definitions():
    offenders = []
    for path in tracked(".sh"):
        if "tools/ponctuel/" in path.as_posix() or "tests/" in path.as_posix() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if FIXED_PAGE.search(line) and "&page" not in line:
                offenders.append(f"{path.relative_to(ROOT)}:{number}")
    assert offenders == [], offenders