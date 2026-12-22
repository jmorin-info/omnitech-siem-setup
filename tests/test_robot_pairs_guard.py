"""Guard for robots that exist twice: embedded in a numbered installer and published in deploye/sbin.

Re-running a numbered installer reinstalls ITS copy over the deployed robot, so any difference between the two
copies is a way to silently go back to an older version. The 18 pairs below already differed when this guard
was added (baseline file). The test fails when a new pair starts to differ, and when a baseline pair has been
reconciled but not removed from the baseline, so that the list can only shrink.
To reconcile a pair, make the numbered script install the file from deploye/sbin (or make both identical).
"""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "tests/robot-pairs-baseline.txt"
HEREDOC = re.compile(r"cat\s*>\s*(/usr/local/sbin/[A-Za-z0-9._-]+)\s*<<\s*(['\"]?)([A-Za-z0-9_]+)\2[^\n]*\n(.*?)\n\3\n", re.S)
def divergent_pairs():
    pairs = set()
    for script in sorted(ROOT.glob("[0-9][0-9]-*.sh")):
        text = script.read_text(encoding="utf-8", errors="replace")
        for match in HEREDOC.finditer(text):
            name = match.group(1).rsplit("/", 1)[1]
            deployed = ROOT / "deploye/sbin" / name
            if deployed.is_file() and match.group(4).strip("\n") != deployed.read_text(encoding="utf-8", errors="replace").strip("\n"):
                pairs.add(f"{script.name} {name}")
    return pairs
def baseline():
    return {line.strip() for line in BASELINE.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")}
def test_no_new_divergence_between_installer_and_deployed_robot():
    new = sorted(divergent_pairs() - baseline())
    assert new == [], "robot copy differs from deploye/sbin (the installer would downgrade it): " + ", ".join(new)
def test_reconciled_pairs_are_removed_from_the_baseline():
    stale = sorted(baseline() - divergent_pairs())
    assert stale == [], "pair now identical, remove it from tests/robot-pairs-baseline.txt: " + ", ".join(stale)
def test_every_deployed_robot_copy_is_found():
    # Sanity check of the extraction itself: the installers embed dozens of robots.
    count = sum(len(HEREDOC.findall(p.read_text(encoding="utf-8", errors="replace"))) for p in ROOT.glob("[0-9][0-9]-*.sh"))
    assert count >= 30