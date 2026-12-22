"""Console SOC épurée, intégration (22/12/2026) : tendances prudentes, graphiques branchés, mobile, cohérence des pages."""
import json
import re
import shutil
import subprocess
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
NODE = shutil.which("node")
def read(name):
    return (SOC / name).read_text(encoding="utf-8")
# --------------------------------------------------------------------------- 1. tendances
@pytest.fixture(scope="module")
def trend_helper():
    """window.socTrend extracted from app-epure.js and run in Node (no DOM needed)."""
    if not NODE:
        pytest.skip("Node is required")
    js = read("app-epure.js")
    start = js.index("var DAYMS = 86400000;")
    end = js.index("/* ---------- états vides")
    code = "var T=function(fr,en){return fr;};var window={};\n" + js[start:end] + """
var DAY=86400000, now=Date.now(), iso=function(d){return new Date(now-d*DAY).toISOString();};
console.log(JSON.stringify({
  recent30: window.socTrend.covers(iso(8), 30),            /* data for 8 days only, 30-day comparison : no */
  old30: window.socTrend.covers(iso(75), 30),              /* data since 75 days : yes */
  edge7: window.socTrend.covers(iso(14.3), 7),             /* within a tenth of the period */
  late7: window.socTrend.covers(iso(10), 7),
  dayOnly: window.socTrend.covers(new Date(now-61*DAY).toISOString().slice(0,10), 30),
  none: window.socTrend.covers(null, 7), bad: window.socTrend.covers("not a date", 7), zero: window.socTrend.covers(iso(400), 0),
  w24: window.socTrend.windowDays("24 h"), w7: window.socTrend.windowDays("7 j"), w26: window.socTrend.windowDays("26 h"), wnone: window.socTrend.windowDays("")
}));"""
    run = subprocess.run([NODE, "-e", code], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)
def test_a_trend_needs_a_previous_period_covered_by_data(trend_helper):
    r = trend_helper
    assert r["recent30"] is False and r["old30"] is True
    assert r["edge7"] is True and r["late7"] is False
    assert r["dayOnly"] is True and r["none"] is False and r["bad"] is False and r["zero"] is False
    assert (r["w24"], r["w7"], round(r["w26"], 3), r["wnone"]) == (1, 7, round(26 / 24, 3), 0)
def test_every_trend_of_the_minimalist_display_goes_through_the_coverage_rule():
    assert "socTrend.covers(first, d.days)" in read("app-dlp.js")                       # DLP overview
    assert "socTrend.covers(first, days)" in read("app-kpi.js") and "par_jour" in read("app-kpi.js")  # Indicators
    assert "socTrend.covers(DATA_FROM" in read("app-epure-e5.js")                       # Report
    app = read("app.js")
    assert "socTrend.covers(KTREND_FROM" in app and "t.data_from" in app                # Overview
    api = (ROOT / "mobile/omni-mobile-api.py").read_text(encoding="utf-8")
    assert '"data_from": get_data_from()' in api and "def get_data_from" in api
def test_the_data_start_is_read_once_an_hour_and_never_fails_the_trend_route(api, monkeypatch):
    calls = []
    def fake(index, body):
        calls.append(body)
        return {"aggregations": {"first": {"value": 1763164800000.0}}}   # 2025-11-15T00:00:00Z
    monkeypatch.setattr(api, "os_search", fake)
    monkeypatch.setitem(api._DATA_FROM, "value", None)
    monkeypatch.setitem(api._DATA_FROM, "at", 0.0)
    assert api.get_data_from() == "2025-11-15T00:00:00Z"
    assert api.get_data_from() == "2025-11-15T00:00:00Z" and len(calls) == 1      # cached for an hour
    def boom(index, body):
        raise api.SearchBackendError(503)
    monkeypatch.setattr(api, "os_search", boom)
    monkeypatch.setitem(api._DATA_FROM, "at", 0.0)
    assert api.get_data_from() == "2025-11-15T00:00:00Z"                           # a failed read keeps the last known value
    monkeypatch.setitem(api._DATA_FROM, "value", None)
    assert api.get_data_from() is None                                              # unknown : the console then hides the trend# --------------------------------------------------------------------------- 2. graphiques branchés sur le module commun
def gated(css):
    from test_console_epure import GATE, rule_preludes, split_selectors
    return [s for pre in rule_preludes(css) for s in split_selectors(pre) if GATE not in s]
def test_ranked_bars_are_svg_geometry_without_inline_style_and_gated_by_the_classic_display():
    js = read("app-charts.js")
    body = js[js.index("function bars(host, o)"):js.index("/* ---------- infobulle")]
    assert "setAttribute(\"style\"" not in body
    assert ".style" not in body and "innerHTML" not in body and 'preserveAspectRatio: "none"' in body and "width: r1(" in body
    assert "bars: bars," in js
    assert gated(read("app-charts.css")) == []
def test_every_fallback_and_repartition_uses_the_common_module_in_the_minimalist_display():
    dlp = read("app-dlp.js")
    assert "window.socChart.bars(el(\"div\", \"dlp-bars\")" in dlp and "window.socChart.enabled()" in dlp            # overview, AI, shares, destinations
    platform = read("app-platform.js")
    assert platform.count("barList(") >= 3 and "barsSection(w, T(\"Types d'événements\"" in platform           # EMS types, Aruba subsystems and client IPs
    modules = read("app-modules.js")
    assert 'window.socChart.area(ch,' in modules and 'window.socChart.bars(bx,' in modules                      # timeseries and terms widgets
    assert "widget.type === \"timeseries\"" in modules and "meter" in modules                                   # the classic gauges remain
# --------------------------------------------------------------------------- 3. mobile
def test_mobile_detections_fold_secondary_filters_and_incident_rows_have_fixed_rows():
    app, css = read("app.js"), read("app-epure.css")
    assert app.count("dfmobmore") >= 3 and 'classList.toggle("det--more",mo)' in app
    assert ".card:not(.det--more) :is(#detGroup, .dfmobmore)" in css and "#incFeed .inc.grp::after" in css
def test_the_about_button_keeps_an_accessible_name_when_only_its_icon_shows():
    js = read("app-professional.js")
    assert 'about.setAttribute("aria-label", aboutLabel.textContent)' in js
# --------------------------------------------------------------------------- 4. tiroir de détection
def test_detection_drawer_separates_the_occurrence_grid_from_the_examples():
    assert '.ui-drawer .ui-kv + .ui-timeline{ margin-top:' in read("app-epure.css")# --------------------------------------------------------------------------- 6. affichage classique identique à la production
def test_classic_display_keeps_the_production_todo_list_and_detection_header():
    soar = read("app-soar.js")
    assert "const TOPN=EP?4:L.length" in soar and '${EP?"socTodoGo":"goNav"}' in soar and 'document.addEventListener("soc:ui"' in soar
    app = read("app.js")
    assert 'class="det-kinds__help"' in app and 'aria-pressed="false"${epureOn()?` title="${k[2]}"`:""}' in app
