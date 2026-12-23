"""A pipeline rule or a pipeline written by several numbered installers must have one source.

ensure_rule and ensure_pipeline replace an existing object whose source differs. Two installers that carry
different sources for the same title therefore undo each other: the last one run wins, and re-running the other
one alone silently brings its older text back. The same holds inside one installer that writes a pipeline twice
with two different lists of rules: between the two writes the pipeline runs with the first list only.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
HEREDOC = re.compile(r'(ensure_rule|ensure_pipeline)\s+"([^"$]+)"\s*<<-?\s*([\'"]?)(\w+)\3[^\n]*\n(.*?)\n\4\n', re.S)

# Divergences known on 23 December 2026, kept visible here until they are decided. Remove an entry when the
# installers agree: the test then refuses the divergence if it comes back.
#   "OMNI - Detections complementaires": 47-detections-extra.sh wires omni-extra-10-m365risk and not the three
#   rules added by 49-enrich-lots.sh (explicit-cred, masq-path, masq-name); 49-enrich-lots.sh wires those three
#   and not m365risk. Running 47 alone after 49 detaches three detections until 49 is run again.
KNOWN_DIVERGENCES = {
    ("ensure_pipeline", "OMNI - Detections complementaires"): {"47-detections-extra.sh", "49-enrich-lots.sh"},
}


def rendered(body: str, quote: str) -> str:
    """Text bash passes to the helper: an unquoted here-document removes the backslash before $, ` and \\."""
    return body if quote else re.sub(r"\\([$`\\])", r"\1", body)


def objects():
    found = defaultdict(list)
    for script in sorted(ROOT.glob("[0-9][0-9]-*.sh")):
        text = script.read_text(encoding="utf-8")
        for match in HEREDOC.finditer(text):
            found[(match.group(1), match.group(2))].append((script.name, rendered(match.group(5), match.group(3))))
    return found


def test_the_inventory_sees_the_installers():
    found = objects()
    assert sum(1 for kind, _ in found if kind == "ensure_rule") > 250
    assert ("ensure_pipeline", "OMNI - FortiGate") in found


def test_an_object_shared_by_installers_has_one_source():
    diverging = {key: {name for name, _ in copies} for key, copies in objects().items()
                 if len({source for _, source in copies}) > 1}
    assert diverging == KNOWN_DIVERGENCES, (
        "same title, different sources (the installers undo each other): "
        + "; ".join(f"{kind} {title!r} in {sorted(names)}" for (kind, title), names in sorted(diverging.items())))


def test_an_installer_writes_each_object_once():
    repeated = []
    for (kind, title), copies in objects().items():
        names = [name for name, _ in copies]
        repeated += [f"{name}: {kind} {title!r}" for name in sorted(set(names)) if names.count(name) > 1]
    assert not repeated, "written twice by the same installer (transient state between the writes): " + "; ".join(repeated)
