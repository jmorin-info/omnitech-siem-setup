"""Console SOC épurée, lot E4 (Plateforme) : feuille neutralisée par l'affichage classique, rendu sans style ni gestionnaire en ligne,
branchement sur les cinq fonctions de rendu existantes, aucune date inventée à partir d'un nombre nu."""
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
GATE = ':not([data-ui="classic"])'
ALWAYS_HIDDEN = ".pf-epure-only"   # default state of the elements reserved to the minimalist display
def read(name):
    return (SOC / name).read_text(encoding="utf-8")
def selectors(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    out = []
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
                out.extend(s.strip() for s in head.split(","))
            pos = k
    walk(css)
    return out
def test_every_platform_rule_is_switched_off_by_the_classic_display():
    bad = [s for s in selectors(read("app-platform.css")) if GATE not in s and s != ALWAYS_HIDDEN]
    assert bad == [], bad[:5]
def test_platform_stylesheet_uses_tokens_only():
    css = re.sub(r"/\*.*?\*/", "", read("app-platform.css"), flags=re.S)
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(", css)
def test_platform_script_has_no_inline_style_no_inline_handler_and_no_html_injection():
    js = read("app-platform.js")
    assert ".style." not in js and 'setAttribute("style"' not in js and "data-onclick" not in js and "document.write" not in js
    assert not re.search(r"innerHTML\s*=", js) and "insertAdjacentHTML" not in js
    # the only HTML string handed over is the serialisation of nodes built with textContent, for the common drawer
    assert js.count("innerHTML") == 1 and "body: tmp.innerHTML" in js
def test_platform_script_wraps_the_five_render_functions_and_follows_the_display_switch():
    js = read("app-platform.js")
    for name in ("renderHealth", "renderOps", "renderEms", "renderNetwork", "renderDeploy"):
        assert name + ":" in js, name
    assert "if (!classic())" in js and 'doc.addEventListener("soc:ui"' in js and 'doc.addEventListener("soc:lang"' in js
    assert "socDrawer" in js and "socEmpty" in js
def test_a_bare_number_is_never_read_as_a_date():
    js = read("app-platform.js")
    parse = js[js.index("function parseTs"):js.index("function stamp")]
    assert r"/^\d{4}-\d{2}-\d{2}/" in parse
    # the operations page formats dates only for the four dated items; "Failed services" is a count
    assert "var DATE_KEYS = { maj: 1, snap: 1, snaptest: 1, backup: 1 }" in js and 'k === "failed"' in js
def test_platform_files_are_shipped_with_one_version_in_index_and_service_worker():
    index, sw = read("index.html"), read("sw.js")
    for name in ("app-platform.js", "app-platform.css", "app-modules.js"):
        a = re.findall(r"/soc/%s\?v=(\d+)" % re.escape(name), index)
        b = re.findall(r"/soc/%s\?v=(\d+)" % re.escape(name), sw)
        assert len(a) == 1 and len(b) == 1 and a == b, (name, a, b)
    # the platform script loads after the scripts whose render functions it wraps
    for before in ("app-exploit.js", "app-soar.js", "app-epure.js"):
        assert index.index("/soc/" + before) < index.index("/soc/app-platform.js")
def test_environment_page_keeps_the_classic_markup_and_adds_the_minimalist_state_line():
    js = read("app-modules.js")
    assert "function classic()" in js and "pf-epure-only" in js and 'node(epure?"details":"section"' in js
    assert 'document.addEventListener("soc:ui"' in js

