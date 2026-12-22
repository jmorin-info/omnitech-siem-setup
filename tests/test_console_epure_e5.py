"""Minimalist SOC console, lot E5 (ATT&CK, leaks, response, indicators, report, administration):
the stylesheet is gated by the classic display, the module wraps existing renderers without replacing them,
and nothing is injected through inline styles, inline handlers or innerHTML."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
GATE = ':not([data-ui="classic"])'


def read(name):
    return (SOC / name).read_text(encoding="utf-8")


def rule_preludes(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    found = []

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
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def test_every_e5_rule_is_switched_off_by_the_classic_display():
    selectors = [s for p in rule_preludes(read("app-epure-e5.css")) for s in split_selectors(p)]
    assert len(selectors) > 100
    assert [s for s in selectors if GATE not in s] == []


def test_e5_stylesheet_uses_tokens_only():
    css = re.sub(r"/\*.*?\*/", "", read("app-epure-e5.css"), flags=re.S)
    for decl in re.findall(r":\s*([^;{}]*);", css):
        assert not re.search(r"(^|[\s(,])#[0-9a-fA-F]{3,8}\b", decl), decl


def test_e5_print_is_untouched():
    css = read("app-epure-e5.css")
    assert "@media print { " in css and ".e5-head" in css.split("@media print { ")[1].split("}")[0]
    # the report sheet is only restyled on screen: its print rules stay those of the production
    assert css.index("@media screen {") < css.index("#p-report .report {")

def test_e5_script_is_loaded_in_page_and_service_worker_with_the_same_version():
    index, sw = read("index.html"), read("sw.js")
    for name in ("app-epure-e5.css", "app-epure-e5.js", "app-kpi.js"):
        a = re.search(r"/soc/%s\?v=(\d+)" % re.escape(name), index)
        b = re.search(r'"/soc/%s\?v=(\d+)"' % re.escape(name), sw)
        assert a and b and a.group(1) == b.group(1), name
    assert index.index("app-epure.js") < index.index("app-epure-e5.js")


def test_e5_script_has_no_inline_style_handler_or_innerhtml():
    code = read("app-epure-e5.js")
    assert "innerHTML" not in code and "outerHTML" not in code and "insertAdjacentHTML" not in code
    assert ".style." not in code and "setAttribute(\"style\"" not in code and "cssText" not in code
    assert "onclick" not in code.lower().replace("data-onclick", "")
    assert "eval(" not in code and "new Function" not in code


def test_e5_wraps_the_existing_renderers_and_replays_them_on_classic_switch():
    code = read("app-epure-e5.js")
    for name in ("renderMatrix", "renderTwin", "renderLeaks", "renderSoar", "renderReport"):
        assert 'wrap("%s"' % name in code
    assert 'addEventListener("soc:ui", replay)' in code
    assert "if (!classic())" in code
    app = read("app.js") + read("app-soar.js")
    for name in ("renderMatrix", "renderTwin", "renderLeaks", "renderSoar", "renderReport"):
        assert re.search(r"(function %s\b|window\.%s\s*=)" % (name, name), app), name


def test_unblock_and_playbook_controls_are_not_redefined():
    code = read("app-epure-e5.js")
    for name in ("socUnblockForm", "socUnblock", "loadSoar", "admDecide", "ixTab"):
        assert name not in code
    soar = read("app-soar.js")
    assert "data-onclick=\"event.stopPropagation();socUnblockForm(${i})\"" in soar   # same control, same role gate (adm)
    assert "const adm=!!SOARD.is_admin" in soar


def test_kpi_page_folds_method_tables_only_in_the_minimalist_display():
    kpi = read("app-kpi.js")
    assert "function epure()" in kpi and "window.socUi && !window.socUi.classic()" in kpi
    assert "function fold(c)" in kpi and "if (!epure()) return c;" in kpi
    assert 'document.addEventListener("soc:ui"' in kpi
    assert "innerHTML" not in kpi


def test_kpi_previous_period_is_derived_without_a_server_change():
    kpi = read("app-kpi.js")
    assert "days * 2" in kpi and "days > 45" in kpi   # window doubled, only up to the 90 day cap of the API


def test_report_trends_use_existing_keys_only():
    code = read("app-epure-e5.js")
    api = (ROOT / "mobile/omni-mobile-api.py").read_text(encoding="utf-8")
    for key in ("incidents_critiques_7j", "alertes_24h"):
        assert '"%s"' % key in code and ('"%s": _trend(' % key) in api


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not available")
def test_e5_script_parses():
    subprocess.run(["node", "--check", str(SOC / "app-epure-e5.js")], check=True)
