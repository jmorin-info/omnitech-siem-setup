"""Console style sheets (24 December 2026): no selector for a class or id that no script, page or API response can produce.
The check is conservative: a name counts as used when it appears anywhere in the scripts, the page or the API module, or when a
script builds it from a prefix ending in '-' or '_' ("sev-" + level, `tdi-${kind}`). app-tokens.css is the design-system
vocabulary (utility modifiers kept even when no page uses them yet) and is not checked."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"


def without_comments(text):
    """Script text minus block comments and whole-line or trailing '//' comments: a name only a comment mentions is not produced."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"(?m)(^|\s)//[^\n]*$", r"\1", text)


def code():
    parts = [without_comments(p.read_text(encoding="utf-8")) for p in SOC.glob("*.js") if ".min." not in p.name]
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


# --- 24 December 2026, after review: the opposite direction (a class the scripts do emit must keep its rule) ---

def sheet_text():
    return "".join(re.sub(r"/\*.*?\*/", "", p.read_text(encoding="utf-8"), flags=re.S) for p in sorted(SOC.glob("*.css")))


def has_rule(name, css):
    return re.search(r"\." + re.escape(name) + r"(?![\w-])", css) is not None


# Classes written as literals by the scripts whose rules were once dropped by mistake (the first pruning skipped
# "app-admin.js" because its name contains "min.js"). Each one must keep a rule in some sheet.
MUST_KEEP = (
    "adm-modal", "adm-modal__head", "adm-modal__title", "adm-modal__body", "adm-modal__foot", "adm-askscrim",
    "adm-ask-field", "adm-ask-check", "adm-ask-err", "adm-diff",
    "adm-row", "adm-main", "adm-actions", "adm-toolbar", "adm-section-note", "adm-contrast", "adm-sample", "adm-ratio",
    "adm-color", "adm-color--bad", "adm-colors", "adm-logo-box", "adm-form", "adm-help",
)


def test_classes_emitted_by_the_scripts_keep_their_rule():
    css = sheet_text()
    assert [n for n in MUST_KEEP if not has_rule(n, css)] == []


# Hooks the scripts emit on purpose with no rule of their own.
UNSTYLED_HOOKS = {"adm-navlabel", "ix-err", "ix-navlabel"}


def test_every_admin_and_interaction_class_written_by_a_script_has_a_rule():
    css = sheet_text()
    missing = set()
    for name in ("app-admin.js", "app-interactions.js"):
        js = without_comments((SOC / name).read_text(encoding="utf-8"))
        for lit in re.findall(r'class=\\?"([^"\\<>+]*)\\?"', js):
            for cls in lit.split():
                if re.fullmatch(r"(?:adm|ix)-[\w-]+", cls) and not has_rule(cls, css):
                    missing.add(cls)
    assert sorted(missing - UNSTYLED_HOOKS) == []


def test_confirmation_box_is_positioned_over_the_page():
    css = sheet_text()
    box = re.search(r"(?<![\w-])\.adm-modal\s*\{([^}]*)\}", css)
    assert box and re.search(r"position:\s*fixed", box.group(1)), ".adm-modal must be fixed (window.socAsk renders it in the body)"
    scrim = re.search(r"(?<![\w-])\.adm-askscrim\s*\{([^}]*)\}", css)
    assert scrim and "z-index" in scrim.group(1)
