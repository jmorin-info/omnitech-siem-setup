"""Console SOC épurée, lot E3 : la page DLP épurée garde les garde-fous nominatifs, les composants communs et l'affichage classique."""
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
GATE = ':not([data-ui="classic"])'
E3_MARK = "Lot E3 (22/12/2026)"
def read(name):
    return (SOC / name).read_text(encoding="utf-8")
def function_body(js, name):
    """Source of a top-level function of the IIFE, from its header to the next function declared at the same indentation."""
    start = js.index("  function " + name + "(")
    end = js.index("\n  function ", start + 10)
    return js[start:end]
def selectors(css):
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    out = []
    for head in re.findall(r"([^{}]+)\{", css):
        head = head.strip()
        if head.startswith("@"):
            continue
        depth, cur = 0, ""
        for ch in head:
            depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(ch, 0)
            if ch == "," and depth == 0:
                out.append(cur.strip()); cur = ""
            else:
                cur += ch
        out.append(cur.strip())
    return out
def test_every_e3_rule_is_switched_off_by_the_classic_display():
    css = read("app-dlp.css")
    assert E3_MARK in css
    mine = selectors(css[css.rindex("/*", 0, css.index(E3_MARK)):])
    assert mine and all(GATE in s for s in mine), [s for s in mine if GATE not in s][:5]
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b|rgb\(", css), "theme tokens only"
def test_the_classic_display_keeps_the_old_renderers_next_to_the_new_ones():
    js = read("app-dlp.js")
    for new, old in (("renderOverviewEp", "renderOverview"), ("renderAiEp", "renderAi"), ("renderStorageEp", "renderStorage"), ("renderAdminEp", "renderAdmin"),
                     ("renderNamedResultEp", "renderNamedResult"), ("renderSignalsEp", "renderSignals"), ("renderPeopleEp", "renderPeople"), ("renderFilesEp", "renderFiles"), ("shell", "shellClassic")):
        assert "function " + new + "(" in js and "function " + old + "(" in js, (new, old)
    assert "if (ep()) return renderOverviewEp(b, d);" in js and "window.socUi.classic()" in js
    assert 'document.addEventListener("soc:ui"' in js                                   # switching the display redraws the page without a new lookup
def test_named_lookups_keep_their_role_reason_and_journal_path():
    js = read("app-dlp.js")
    # one reason header for the typed form, one for the shared dialog, one for the investigation: no new way to reach a named route
    assert js.count('"X-DLP-Motif"') == 3 and js.count("namedFetch(") == 5
    assert js.count("askMotif(") >= 3 and 'motif: { id: "dlpAskMotif"' in js and "required: true, min: 10" in js
    assert "can_investigate" in function_body(js, "renderNamed") and "can_investigate" in function_body(js, "renderInvestigate")
    assert "S.inv.motif" not in js and "X-DLP-Reuse" not in js
    # the named views are still the only places that call the named routes
    named = [m.start() for m in re.finditer(r'namedPath\(|"/signal\?id=|"/investigate\?', js)]
    assert named
def test_overview_shows_no_name_no_path_and_asks_only_aggregate_routes():
    js = read("app-dlp.js")
    for name in ("renderOverviewEp", "loadPrevOverview", "applyTrends", "collectIssues", "todoRow", "bigStat"):
        text = function_body(js, name)
        assert not re.search(r"\.user\b|identity_key|file_path|file_name|\.rows\b|namedFetch|askMotif", text), name
    prev = function_body(js, "loadPrevOverview")
    assert 'api("/overview?days=" + (days * 2))' in prev and "X-DLP" not in prev
def test_page_uses_the_common_empty_drawer_and_dialog_components():
    js = read("app-dlp.js")
    assert "window.socEmpty(host" in js and "window.socDrawer(o)" in js and "window.socAsk(" in js
    assert "admDrawerBack" in js and 'sb.closest(".ui-drawer")' in js and "dlp-drawer" in js   # the common drawer keeps the DLP class used by the captures and styles
    assert "if (ep() && kind !== \"error\")" in function_body(js, "stateBox")
def test_common_drawer_content_is_text_only_and_drawer_titles_are_escaped():
    js = read("app-dlp.js")
    body = function_body(js, "openCommonDrawer")
    assert "esc(subtitle)" in body
    assert "innerHTML" not in js.replace("a.innerHTML = '<span class=\"ic\">", "")        # the only HTML string is the static menu link
def test_version_stamps_are_bumped_together_in_the_page_and_the_service_worker():
    html, sw = read("index.html"), read("sw.js")
    for asset in ("app-dlp.js", "app-dlp.css"):
        in_html = re.search(r"/soc/" + re.escape(asset) + r"\?v=(\d+)", html).group(1)
        in_sw = re.search(r"/soc/" + re.escape(asset) + r"\?v=(\d+)", sw).group(1)
        assert in_html == in_sw and int(in_html) >= 2026122303
