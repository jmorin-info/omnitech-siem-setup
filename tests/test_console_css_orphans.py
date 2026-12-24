"""Console style sheets (24 December 2026): no selector for a class or id that no script, page or API response can produce.
The check is conservative: a name counts as used when it appears anywhere in the scripts, the page or the API module, or when a
script builds it from a prefix ending in '-' or '_' ("sev-" + level, `tdi-${kind}`). app-tokens.css is the design-system
vocabulary (utility modifiers kept even when no page uses them yet) and is not checked."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"


def code():
    parts = [p.read_text(encoding="utf-8") for p in SOC.glob("*.js") if ".min." not in p.name]
    parts.append((SOC / "index.html").read_text(encoding="utf-8"))
    parts.append((ROOT / "mobile/omni-mobile-api.py").read_text(encoding="utf-8"))
    return "".join(parts)


def vocabulary(text):
    words = set(re.findall(r"[\w-]+", text))
    prefixes = set(re.findall(r"""([\w-]*[-_])["'`]\s*\+""", text)) | set(re.findall(r"([\w-]*[-_])\$\{", text))
    return words, prefixes


def used(name, vocab):
    words, prefixes = vocab
    if name in words:
        return True
    pieces = re.split(r"(?<=[-_])", name)
    return any("".join(pieces[:i]) in prefixes for i in range(1, len(pieces)))

def selectors(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    for head in re.findall(r"([^{}@]+)\{", css):
        flat, depth = "", 0
        for ch in head:      # names inside :not(...), :is(...), attribute brackets do not make a selector unmatched
            depth += ch in "([" ; depth -= ch in ")]"
            if depth == 0 and ch not in ")]":
                flat += ch
        yield flat


def test_no_selector_names_a_class_or_id_that_nothing_produces():
    text = vocabulary(code())
    found = {}
    for sheet in sorted(SOC.glob("*.css")):
        if sheet.name == "app-tokens.css":
            continue
        for head in selectors(sheet.read_text(encoding="utf-8")):
            for part in head.split(","):
                names = re.findall(r"(?<![\w-])\.([A-Za-z_][\w-]*)", part) + re.findall(r"#([A-Za-z_][\w-]*)", part)
                missing = [n for n in names if not used(n, text)]
                if missing:
                    found.setdefault(sheet.name, set()).update(missing)
    assert not found, {k: sorted(v) for k, v in found.items()}


def test_style_sheets_stay_balanced_and_without_empty_rules():
    for sheet in sorted(SOC.glob("*.css")):
        css = re.sub(r"/\*.*?\*/", "", sheet.read_text(encoding="utf-8"), flags=re.S)
        css = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', css)
        assert css.count("{") == css.count("}"), sheet.name
        assert not re.search(r"[^{};@\s][^{};]*\{\s*\}", css), "empty rule in " + sheet.name

