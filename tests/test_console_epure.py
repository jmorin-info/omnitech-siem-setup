"""Console SOC épurée, lot E1 : le réglage « Affichage classique » coupe la feuille épurée, le menu fusionné garde toutes les routes."""
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
GATE = ':not([data-ui="classic"])'
FREE_MARK = "/* ---------- 99. Toujours actif"
def read(name):
    return (SOC / name).read_text(encoding="utf-8")
def rule_preludes(css):
    """Selectors of every style rule (also inside @media), comments and at-rule headers left out."""
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    found, i, n = [], 0, len(css)
    def walk(text):
        pos = 0
        while pos < len(text):
            j = text.find("{", pos)
            if j < 0:
                return
            depth, k = 1, j + 1
            while depth:
                depth += {"{": 1, "}": -1}.get(text[k], 0)
                k += 1
            head = text[pos:j].strip()
            if head.startswith("@media"):
                walk(text[j + 1:k - 1])
            elif not head.startswith("@"):
                found.append(head)
            pos = k
    walk(css)
    return found
def split_selectors(prelude):
    parts, depth, cur = [], 0, ""
    for ch in prelude:
        depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(ch, 0)
        if ch == "," and depth == 0:
            parts.append(cur); cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts]
def test_every_epure_rule_is_switched_off_by_the_classic_display():
    css = read("app-epure.css")
    assert FREE_MARK in css
    gated = css[:css.index(FREE_MARK)]
    bad = [s for pre in rule_preludes(gated) for s in split_selectors(pre) if GATE not in s]
    assert bad == [], bad[:5]
def test_the_always_on_rules_are_only_the_account_menu_and_its_button():
    free = read("app-epure.css")
    free = free[free.index(FREE_MARK):]
    for pre in rule_preludes(free):
        for sel in split_selectors(pre):
            assert re.match(r"^(#acctBtn|\.acct|\.ep-tabs\[hidden\]|\.ep-head\[hidden\]|\.ui-scrim|\.adm-modal)", sel), sel
def test_tokens_section_7_is_switched_off_by_the_classic_display():
    tokens = read("app-tokens.css")
    tail = tokens[tokens.index("/* 7. Direction épurée"):]
    sels = [s for pre in rule_preludes(tail) for s in split_selectors(pre)]
    assert sels and all(GATE in s for s in sels), sels
def test_classic_display_is_a_local_preference_set_before_the_first_paint():
    theme = read("app-theme.js")
    assert 'lsGet("soc_ui") === "classic"' in theme and 'root.setAttribute("data-ui", "classic")' in theme
    assert "window.socUi" in theme and "soc:ui" in theme
    index = read("index.html")
    assert index.index("app-theme.js") < index.index("app-tokens.css") < index.index("app-epure.css")
    assert 'id="acctBtn"' in index and "/soc/app-epure.js?v=" in index
def test_merged_menu_covers_every_page_and_keeps_the_old_links():
    prof = read("app-professional.js")
    index = read("index.html")
    nav = re.search(r'<nav id="nav">(.*?)</nav>', index, re.S).group(1)
    static = set(re.findall(r'<a[^>]*data-p="([a-z0-9-]+)"', nav))
    tabs = set(re.findall(r'\["([a-z]+)", "[^"]+", "[^"]+"\]', prof))
    items = set(re.findall(r'"((?!@)[a-z]+)"', re.search(r"var epGroups = \[(.*?)\];", prof, re.S).group(1))) - {"now", "investigate", "manage"}
    # every page of the console is a menu entry or a tab ("dlp" and "interactions" are added at run time)
    assert static - tabs - items == set(), static - tabs - items
    assert {"attack", "graph", "twin", "health", "ops", "modules", "deploy", "ems", "network", "kpi", "report", "soar", "playbooks", "leaks", "globe"} <= tabs
    # the merged entries are built by the script; the static page links are never removed from index.html
    assert len(static) == 19
    assert "ep-sub" in prof and "ep-head" in prof and "soc:ui" in prof
def test_menu_has_at_most_eleven_entries():
    prof = read("app-professional.js")
    groups = re.search(r"var epGroups = \[(.*?)\];", prof, re.S).group(1)
    entries = re.findall(r"items:\[([^\]]*)\]", groups)
    total = sum(len(re.findall(r'"[^"]+"', e)) for e in entries)
    assert total <= 11, total
def test_account_menu_uses_no_inline_style_and_no_inner_html():
    js = read("app-epure.js")
    assert "innerHTML" not in js and ".style." not in js and "setAttribute(\"style\"" not in js
    assert "socEmpty" in js and 'event.key === "Escape"' in js
def test_sheet_offers_the_classic_display_and_the_merged_entries():
    v3 = read("app-v3.js")
    assert "socUiMode" in v3 and "ep-head" in v3
