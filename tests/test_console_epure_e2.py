"""Console SOC épurée, lot E2 : incidents denses, détections regroupées, entités avec raison, consommateurs de l'API regroupée."""
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
def read(p):
    return (ROOT / p).read_text(encoding="utf-8")
def test_fused_risk_names_the_dominant_signal(api):
    assert api._fused_risk({"ml": {"score": 20}, "ueba": {"score": 90}}, {}, 0)["main"] == "ueba"
    assert api._fused_risk({"ml": {"score": 95}, "ueba": {"score": 10}}, {}, 0)["main"] == "ml"
    assert api._fused_risk({}, {"critical": 3}, 3)["main"] == "detection"
def test_entities_browse_exposes_the_main_signal(api, monkeypatch):
    def fake(index, body):
        aggs = body.get("aggs", {}).get("e", {})
        if "s" in aggs.get("aggs", {}):
            src = body["query"]["bool"]["filter"][0]["term"]["event_source"]
            return {"aggregations": {"e": {"buckets": [{"key": "alice", "s": {"value": 90}}] if src == "ueba_score" else []}}}
        key = "alice" if aggs["terms"]["field"] == "user" else "pc-1"
        return {"aggregations": {"e": {"buckets": [{"key": key, "doc_count": 4, "sev": {"buckets": [{"key": "high", "doc_count": 4}]}, "sev_recent": {"s": {"buckets": []}}}]}}}
    monkeypatch.setattr(api, "os_search", fake)
    monkeypatch.setattr(api, "load_watch", lambda: {})
    out = api.get_entities_browse()
    assert out["users"][0]["risk"]["main"] == "ueba"
    assert out["machines"][0]["risk"]["main"] == "detection"
def test_every_console_call_to_detections_states_its_grouping():
    for path in ("mobile/soc/app.js", "mobile/www/index.html"):
        calls = [l for l in read(path).splitlines() if re.search(r'j\("/detections', l)]
        assert calls, path
        assert all("group=" in l or "+qs" in l for l in calls), calls
    app = read("mobile/soc/app.js")
    assert 'const detGroupOn=()=>epureOn()&&!detFlat;' in app      # classic display keeps asking for the flat list
    assert '"&group="+(detGroupOn()?1:0)' in app
def test_classic_display_keeps_the_old_shell_elements_out():
    app = read("mobile/soc/app.js")
    assert 'epureOn()?`<span class="ui-seg" id="detGroup"' in app and 'epureOn()?`<button type="button" class="ui-btn ui-btn--sm" id="detMoreBtn"' in app
    cases = read("mobile/soc/app-cases.js")
    assert 'if (ep) html += ' in cases and "SECOND.indexOf(f) >= 0" in cases
    assert 'addEventListener("soc:ui"' in cases
def test_labels_are_singular_or_plural_not_both():
    for f in ("app-cases.js", "app-soar.js"):
        t = read("mobile/soc/" + f)
        assert "groupe(s)" not in t and "hôte(s) silencieux" not in t and "robot(s)" not in t, f
def test_empty_states_use_the_shared_helper():
    assert read("mobile/soc/app-cases.js").count("socEmpty(feed") >= 2
    assert read("mobile/soc/app.js").count("socEmpty(") >= 2
def test_sentinel_moves_under_more_details_and_comes_back_in_classic_display():
    js = read("mobile/soc/app-epure.js")
    assert "function placeSentinel" in js and '"soc:ui"' in js and "page.insertBefore(card, anchor)" in js
def test_todo_lines_open_the_filtered_page():
    soar = read("mobile/soc/app-soar.js")
    assert 'if(k==="hot")return go("incidents",{f:"hot"})' in soar and "oldest_todo" in soar
def test_e2_stylesheet_section_exists_and_is_gated():
    css = read("mobile/soc/app-epure.css")
    sec = css[css.index("14. Lot E2"):css.index("99. Toujours actif")]
    assert "#incFeed .inc.grp" in sec and ".incbar--more" in sec and ".dfilter--more" in sec and ".entwhy" in sec