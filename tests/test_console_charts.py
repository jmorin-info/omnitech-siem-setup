"""Console SOC épurée, lot G : graphiques SVG communs (app-charts.js), règle du mode classique, rendu sur séries limites."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_console_epure import GATE, read, rule_preludes, split_selectors

ROOT = Path(__file__).resolve().parents[1]
HARNESS = ROOT / "tests/fixtures/charts_harness.js"
NODE = shutil.which("node")


def test_every_chart_rule_is_switched_off_by_the_classic_display():
    css = read("app-charts.css")
    bad = [s for pre in rule_preludes(css) for s in split_selectors(pre) if GATE not in s]
    assert bad == [], bad[:5]
    assert "@keyframes" in css and "prefers-reduced-motion: no-preference" in css  # the only motion, off on request


def test_chart_module_has_no_inline_style_no_inner_html_and_no_hard_coded_colour():
    js = read("app-charts.js")
    assert "innerHTML" not in js and 'setAttribute("style"' not in js and "eval(" not in js
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", js)
    css = read("app-charts.css")
    assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", css)  # colours come from tokens only
    assert 'role: "img"' in js and "aria-label" in js and "socEmpty" in js and "ArrowRight" in js and "pointerdown" in js


def test_chart_files_are_loaded_and_cached_with_the_same_version():
    index, sw = read("index.html"), read("sw.js")
    for name in ("app-charts.css", "app-charts.js"):
        versions = set(re.findall(r"/soc/" + re.escape(name) + r"\?v=(\d+)", index)) | set(re.findall(r"/soc/" + re.escape(name) + r"\?v=(\d+)", sw))
        assert len(versions) == 1, (name, versions)
        assert f"/soc/{name}?v=" in index and f'"/soc/{name}?v=' in sw
    assert index.index("app-charts.js") < index.index("/soc/app.js?v=")
    assert index.index("app-epure.css") < index.index("app-charts.css")


def test_classic_display_keeps_chartjs_and_the_old_bars():
    app = read("app.js")
    # the overview curve and the dossier timelines still go through Chart.js when the classic display is on
    assert 'mk("cTs",{type:"line"' in app and 'mk(id,{type:"bar"' in app
    assert "scOn()" in app and "scHostOff" in app and '"soc:ui"' in app
    dlp = read("app-dlp.js")
    assert "dlp-colfill" in dlp and "window.socChart.enabled()" in dlp  # HTML columns remain for the classic display
    assert "chart.min.js" not in read("app-charts.js")


@pytest.fixture(scope="module")
def rendered():
    if not NODE:
        pytest.skip("Node is required for the render tests")
    run = subprocess.run([NODE, str(HARNESS), str(ROOT / "mobile/soc/app-charts.js")], capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def test_empty_series_uses_the_shared_empty_state(rendered):
    assert rendered["empty"] == {"svg": False, "emptyCalls": 1, "title": "Rien"}
    assert rendered["columnsEmpty"]["svg"] is False


def test_single_value_is_a_dot_with_a_summary_and_no_line(rendered):
    one = rendered["single"]
    assert one["svg"] and one["line"] == 0 and one["role"] == "img" and not one["nan"]
    assert "Dernière valeur : 7" in one["aria"] and one["aria"].startswith("Titre.")


def test_zero_and_invalid_values_never_produce_nan(rendered):
    assert not rendered["zeros"]["nan"] and "Aucune valeur non nulle" in rendered["zeros"]["aria"]
    assert not rendered["invalid"]["nan"]
    assert rendered["columnsZero"] == {"bars": 0, "nan": False}
    assert rendered["columnsOne"] == {"bars": 1, "nan": False}
    assert rendered["ticksFor"]["zero"] == [0, 1] and rendered["ticksFor"]["one"] == [0, 1]


def test_large_values_are_abbreviated_and_the_exact_value_stays_in_the_summary(rendered):
    big = rendered["big"]
    assert "2\u202fM" in big["ticks"] and not big["nan"] and big["dash"] == 1  # last hour dashed
    assert "3\u202f100\u202f000" in big["aria"]
    assert rendered["abbr"] == {"a": "950", "b": "1,2\u202fk", "c": "2,5\u202fM", "d": "1\u202fM", "e": "0"}
    assert rendered["ticksFor"]["seven"] == [0, 3, 6, 9] and len(rendered["ticksFor"]["big"]) <= 5


def test_trend_word_and_english_labels(rendered):
    assert rendered["trend"] == {"up": "up", "down": "down", "flat": "stable", "short": "stable"}
    assert rendered["english"]["aria"].startswith("Latest value: 3.") and "Trend: steady" in rendered["english"]["aria"]


def test_keyboard_browses_values_and_escape_hides_the_tooltip(rendered):
    key = rendered["keyboard"]
    assert key["tabindex"] == "0" and key["focus"].endswith("30 det")
    assert key["left"].endswith("20 det") and key["home"].endswith("10 det")
    assert key["hiddenAfterEscape"] is True and "10 det" in key["live"]


def test_stacked_columns_keep_the_meaning_tokens_and_redraw_does_not_pile_up(rendered):
    cols = rendered["columns"]
    assert cols["bars"] == 2 and cols["toneOk"] >= 2 and cols["toneBad"] >= 2 and not cols["nan"]  # legend dots + bars
    assert rendered["redraw"] == {"svgs": 1, "tips": 1}

