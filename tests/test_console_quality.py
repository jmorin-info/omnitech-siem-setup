"""Console quality pass (24 December 2026): targeted refresh, shared reads and the checks that keep them honest.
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


def run_node(script):
    process = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=20)
    assert process.returncode == 0, process.stderr
    return json.loads(process.stdout)


def refresh_calls(page=None, min_age=None, ages=None, todo=False):
    """Which reads one call of loadAll() makes. `ages` = {read: milliseconds since its last success}."""
    source = read("app.js")
    controller = source[source.index("async function loadAll("):source.index("\nlet TOPE=")]
    opts = {}
    if page:
        opts.update(quiet=True, page=page)
    if min_age is not None:
        opts["minAge"] = min_age
    script = '''let RELOADING=false,QUIET_RELOAD=false,LAST_REFRESH_FAILED=false,UPD_AT=1,marks=0,calls=[],todo=0,DATA_AGE=0,KTREND_FROM=null;
const document={body:{classList:{remove(){},contains(){return false;},toggle(){}}},dispatchEvent(){}};
function CustomEvent(type,o){this.detail=o.detail;}
function setSpin(){} function tickUpd(){} function markUpdated(){marks++;}
function renderUnavailable(){} function toastNet(){} function toastWarn(){} function setTimeout(){}
const window={};''' + ("function loadTodo(){todo++;}window.loadTodo=loadTodo;" if todo else "") + '''
function renderKpis(){} function renderTs(){} function renderTac(){} function renderDet(){} function renderSrc(){} function renderMatrix(){}
function renderCases(){} function loadDetections(){calls.push("loadDetections");} function renderLeaks(){} function renderHealth(){} function renderRisk(){}
function renderKpiTrend(){} function renderGeo(){} function renderSentinelPosture(){}
function $(){return null;} function loadGlobe(){return Promise.resolve(true);}
function j(path){calls.push(path.split("?")[0]);return Promise.resolve({});}
''' + controller + '''
const opts=''' + json.dumps(opts) + ''',ages=''' + json.dumps(ages or {}) + ''';
for(const k in ages)READ_OK[k]=Date.now()-ages[k];
const run=Object.keys(opts).length?loadAll(opts):loadAll();
run.then(()=>new Promise(r=>setImmediate(r))).then(()=>console.log(JSON.stringify({calls:calls.slice().sort(),marks,todo})));'''
    return run_node(script)


ALL_READS = sorted(["/overview-stats", "/timeseries", "/by-tactic", "/top-detections", "/top-sources", "/case-groups", "/attack-matrix",
                    "/health", "/risk", "/leaks2", "/kpi-trend", "/geo", "/attack-graph", "loadDetections"])


@needs_node
def test_full_refresh_still_reads_everything():
    """First load, the refresh button and a language change keep reading every point."""
    assert refresh_calls()["calls"] == ALL_READS


@needs_node
@pytest.mark.parametrize("page", ["playbooks", "report", "dlp", "admin", "modules", "kpi", "soar", "ops", "interactions", "incidents"])
def test_pages_without_their_own_reads_only_refresh_the_incident_list(page):
    """The incident list stays current everywhere (tab title, notifications); nothing else is read for a page that does not show it."""
    assert refresh_calls(page=page)["calls"] == ["/case-groups"]


@needs_node
def test_overview_cycle_skips_slow_reads_that_are_fresh_and_never_reads_other_pages():
    fresh = {u: 30000 for u in ("/by-tactic", "/top-sources", "/top-detections", "/kpi-trend", "/geo", "/attack-graph")}
    result = refresh_calls(page="overview", ages=fresh, todo=True)
    assert result["calls"] == sorted(["/overview-stats", "/timeseries", "/risk", "/case-groups"])
    assert result["todo"] == 1


@needs_node
def test_overview_cycle_rereads_slow_reads_once_they_are_old_enough():
    old = {"/by-tactic": 181000, "/top-sources": 181000, "/top-detections": 181000, "/kpi-trend": 301000, "/geo": 301000, "/attack-graph": 301000}
    calls = refresh_calls(page="overview", ages=old)["calls"]
    for url in old:
        assert url in calls
    assert "/attack-matrix" not in calls and "/health" not in calls and "/leaks2" not in calls


@needs_node
@pytest.mark.parametrize("page,reads", [("attack", ["/attack-matrix"]), ("health", ["/health"]), ("leaks", ["/leaks2"])])
def test_each_data_page_refreshes_its_own_read(page, reads):
    assert refresh_calls(page=page)["calls"] == sorted(reads + ["/case-groups"])


@needs_node
def test_opening_a_page_rereads_only_what_is_older_than_twenty_seconds():
    fresh = {"/case-groups": 5000, "/attack-matrix": 5000}
    quiet = refresh_calls(page="attack", min_age=20000, ages=fresh)
    assert quiet["calls"] == [] and quiet["marks"] == 0, "a page opened right after a read must not trigger a cycle"
    stale = refresh_calls(page="attack", min_age=20000, ages={"/case-groups": 5000, "/attack-matrix": 25000})
    assert stale["calls"] == ["/attack-matrix"] and stale["marks"] == 1


@needs_node
def test_detections_page_keeps_its_own_loader_only_when_shown():
    assert "loadDetections" in refresh_calls(page="detections")["calls"]
    assert "loadDetections" not in refresh_calls(page="overview")["calls"]


def test_page_open_and_timer_use_the_targeted_refresh():
    app = read("app.js")
    assert "loadAll({quiet:true,page:socCurPage()})" in app
    assert re.search(r'socPageRefresh\(pg\);\s*\n\s*if\(pg==="globe"\)', app), "the menu handler asks for the page's reads"
    plan = app[app.index("const READ_PLAN="):app.index("const READ_OK=")]
    for url in ("/case-groups", "/attack-matrix", "/health", "/leaks2", "/overview-stats", "/risk"):
        assert '"%s"' % url in plan


def test_slow_overview_strip_reads_are_shared_and_cached():
    soar = read("app-soar.js")
    todo = soar[soar.index("window.loadTodo="):]
    assert "SOC_TODO_CACHE" in todo and "FRESH=300000" in todo
    assert todo.count('j("/siem-ops")') == 0 and todo.count('j("/soar")') == 0, "the strip reads through the cache only"
    v3 = read("app-v3.js")
    assert "SOC_TODO_CACHE" in v3[v3.index("window.loadSoar="):v3.index("/* ---------- thème")]



def test_environment_editor_labels_follow_the_language():
    """The administration editor of the Environment page used to stay French in English mode (24 December 2026)."""
    source = read("app-modules.js")
    for fragment in ("Retour aux pages publiées", "Créer une page", "Rôle minimum", "Simuler le changement", "Publier ces réglages",
                     "Motif du changement", "Ajouter un widget", "Supprimer cette page", "Période en jours", "Streams inclus dans la page",
                     "Mode simulation : aucun réglage", "Réglages enregistrés.", "Votre réseau n'autorise pas", "Relancer la simulation"):
        positions = [m.start() for m in re.finditer(re.escape(fragment), source)]
        assert positions, fragment
        for at in positions:
            assert source[max(0, at - 3):at] == 'T("', "untranslated label: " + fragment



def test_session_name_is_read_once_at_start():
    assert "window.SOC_ME_USER=d.user" in read("app.js")
    cases = read("app-cases.js")
    assert "window.SOC_ME_USER" in cases[cases.index("function loadMe()"):cases.index("document.addEventListener(\"soc:data-state\", function once")]


def test_static_attributes_that_users_hear_or_see_are_translatable():
    html = read("index.html")
    for tag in re.findall(r"<[a-z0-9]+[^>]*>", html):
        if 'id="themeBtn"' in tag:
            continue   # its label follows the language in socTheme()
        for attr, marker in (("aria-label", "data-i18n-al"), ("title", "data-i18n-t")):
            m = re.search(r'\b%s="([^"]*[àâçéèêëîïôûùü][^"]*)"' % attr, tag)
            if m:
                assert marker in tag or "data-i18n" in tag, "French %s without translation: %s" % (attr, m.group(1))


