"""Console, second quality pass (24 December 2026): session, targeted refresh, palette, report title, touch targets.

The real functions of the console are cut out of their file and run in Node with small stand-ins for the page."""
import json
from pathlib import Path
import re
import shutil
import subprocess
import pytest

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(not NODE, reason="Node is required to run the console functions")


def read(name):
    return (SOC / name).read_text(encoding="utf-8")


def cut(source, start, end):
    return source[source.index(start):source.index(end, source.index(start) + len(start))]


def run_node(script, tmp_path, *args):
    path = tmp_path / "run.js"
    path.write_text(script, encoding="utf-8")
    process = subprocess.run([NODE, str(path)] + [str(a) for a in args], capture_output=True, text=True, timeout=30)
    assert process.returncode == 0, process.stderr
    return json.loads(process.stdout)


# ---------------------------------------------------------------- session, refresh, palette, report, touch targets
SESSION = r'''
const order = [];
const window = { caches: true };
const caches = { delete: name => { order.push("delete:" + name); return new Promise(r => setTimeout(() => { order.push("deleted"); r(true); }, 20)); } };
const localStorage = { removeItem: k => order.push("forget:" + k) };
const API = "/m/api", LANG = "fr", location = { reload() {} };
const u = { value: "a" }, p = { value: "b" };
function $() { return { textContent: "" }; }
function toastWarn() {}
function start() { order.push("start"); }
let reply = { ok: true };
function fetch(url) { order.push("fetch:" + url); return Promise.resolve(reply); }
'''


@needs_node
def test_sign_in_clears_the_offline_data_before_the_first_reads_and_sign_out_forgets_the_incident_search(tmp_path):
    source = cut(read("app.js"), "function login(e){", "function start(){")
    script = SESSION + source + r'''
login({ preventDefault() {}, target: null });
setTimeout(() => { const signIn = order.slice(); order.length = 0; logout();
  setTimeout(() => { const signOut = order.slice(); order.length = 0; window.caches = undefined; login({ preventDefault() {}, target: null });
    setTimeout(() => console.log(JSON.stringify({ signIn, signOut, noCache: order })), 60); }, 30); }, 80);
'''
    out = run_node(script, tmp_path)
    assert out["signIn"] == ["fetch:/m/api/login", "delete:soc-data-v1", "deleted", "start"]
    assert out["signOut"][:2] == ["forget:soc.inc.q", "fetch:/m/api/logout"]
    assert out["noCache"] == ["fetch:/m/api/login", "start"]                 # a browser without Cache Storage still signs in


def test_back_on_the_tab_only_the_reads_of_the_visible_page_are_made():
    shell = read("app-v3.js")
    handler = cut(shell, 'document.addEventListener("visibilitychange",function(){if(document.hidden)return;', "/* ---------- installation de l'application")
    assert "loadAll({quiet:true,page:socCurPage()})" in handler and "Date.now()-UPD_AT>45000" in handler
    assert handler.count("refreshNow()") == 1 and "else refreshNow()" in handler        # only the fallback when the targeted refresh is absent


@needs_node
def test_back_on_the_overview_the_to_do_strip_is_redrawn_even_when_every_read_is_fresh():
    from test_console_quality import refresh_calls
    fresh = {u: 5000 for u in ("/overview-stats", "/timeseries", "/risk", "/by-tactic", "/top-sources", "/top-detections", "/kpi-trend", "/geo", "/attack-graph", "/case-groups")}
    result = refresh_calls(page="overview", min_age=20000, ages=fresh, todo=True)
    assert result == {"calls": [], "marks": 0, "todo": 1}
    assert refresh_calls(page="attack", min_age=20000, ages={"/case-groups": 5000, "/attack-matrix": 5000}, todo=True)["todo"] == 0


@needs_node
def test_palette_clears_old_detections_at_once_and_stops_its_search_when_closed(tmp_path):
    source = read("app.js")
    block = cut(source, 'window.addEventListener("load",()=>{const base=window.renderPal;', "function deepLink(){")
    block = block[:block.rindex("});") + 3]
    script = r'''
const calls = []; let onLoad = null, closed = 0, palDetTok = 0;
const window = { addEventListener: (t, f) => { onLoad = f; }, renderPal: q => "base:" + q, closePal: () => { closed++; return "closed"; } };
function palDetSearch(q) { calls.push(q); }
''' + block + r'''
onLoad();
const out = { reopen: window.renderPal("") };
out.afterReopen = calls.slice();                       // synchronous: nothing left on screen for 250 ms
window.renderPal("ab"); out.pending = calls.slice();
out.close = window.closePal(); out.tok = palDetTok; out.closed = closed;
setTimeout(() => { out.afterClose = calls.slice(); window.renderPal("abc");
  setTimeout(() => { out.afterPause = calls.slice(); console.log(JSON.stringify(out)); }, 330); }, 330);
'''
    out = run_node(script, tmp_path)
    assert out["reopen"] == "base:" and out["afterReopen"] == [""] and out["pending"] == [""]
    assert out["close"] == "closed" and out["closed"] == 1 and out["tok"] == 1
    assert out["afterClose"] == [""], "a search still left after the palette was closed"
    assert out["afterPause"] == ["", "abc"]
    cases = read("app-cases.js")
    assert "window.closePal = function () { clearTimeout(PAL_T); PALTOK++; return close.apply(this, arguments); };" in cases


def test_report_page_title_is_not_shown_twice_and_stays_out_of_print():
    html = read("index.html")
    assert '<h3 class="sec ui-sr" style="margin:0" data-i18n="card_posture">' in html           # kept for screen readers, the sheet has its own h1
    assert re.search(r"\.ui-sr\s*\{[^}]*clip:", read("app-tokens.css"))
    assert "#p-report .iconbtn,#p-report .sec{display:none!important}" in read("app-base.css")


def test_small_targets_get_a_24_pixel_hit_area_without_moving_the_layout():
    css = re.sub(r"/\*.*?\*/", "", read("app-shell.css"), flags=re.S)
    assert re.search(r"\.pro-crumb,\s*\.echip\s*\{\s*position:\s*relative;\s*\}", css)
    assert re.search(r"\.pro-crumb::after,\s*\.echip::after\s*\{[^}]*height:\s*24px;[^}]*\}", css)
