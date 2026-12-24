"""Console audit (23 December 2026): late answers, typing bursts, false success, escaping and labels.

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
TIMERS = ("let timers=[];function setTimeout(f,ms){timers.push({f,ms,on:true});return timers.length;}"
          "function clearTimeout(i){if(timers[i-1])timers[i-1].on=false;}\n")


def read(name):
    return (SOC / name).read_text(encoding="utf-8")


def piece(source, start, end):
    begin = source.index(start)
    return source[begin:source.index(end, begin)]


def execute(script):
    process = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=10)
    assert process.returncode == 0, process.stderr
    return json.loads(process.stdout)


@needs_node
@pytest.mark.parametrize("replaced", [False, True])
@pytest.mark.parametrize("failed", [False, True])
def test_investigation_answer_of_a_replaced_dossier_is_dropped(replaced, failed):
    loader = piece(read("app.js"), "function loadInvestigation(", "\nconst LTYPE=")
    script = ('let ENT_TOK=1,LANG="fr",rendered=[],pending=[];const box={innerHTML:""};\n'
              'function $(){return box;} function ic(){return "";} function t(k){return k;}\n'
              'function renderInvestigation(d){rendered.push(d.who);}\n'
              'function j(){return new Promise((ok,ko)=>pending.push({ok,ko}));}\n' + loader + '\nloadInvestigation("a","user");const first=box.innerHTML;\n'
              + ('ENT_TOK=2;box.innerHTML="dossier b";\n' if replaced else '')
              + ('pending[0].ko(new Error("down"));' if failed else 'pending[0].ok({who:"a"});')
              + '\nsetImmediate(()=>console.log(JSON.stringify({rendered,changed:box.innerHTML!==(ENT_TOK===2?"dossier b":first)})));')
    result = execute(script)
    assert result["rendered"] == ([] if replaced or failed else ["a"])
    # the dossier opened meanwhile is never rewritten, neither by the late answer nor by its error message
    assert result["changed"] == (failed and not replaced)


@needs_node
@pytest.mark.parametrize("left", [False, True])
def test_overview_answer_for_a_scope_left_meanwhile_is_not_drawn(left):
    controller = piece(read("app.js"), "async function loadAll(", "\nlet TOPE=")
    script = ('let RELOADING=false,QUIET_RELOAD=false,LAST_REFRESH_FAILED=false,UPD_AT=0,DATA_AGE=0,KTREND_FROM=null,drawn=[],held=[];\n'
              'const window={socScope:"behavior"};\n'
              'const document={body:{classList:{remove(){},contains(){return false;},toggle(){}}},dispatchEvent(){}};\n'
              'function CustomEvent(){} function setSpin(){} function tickUpd(){} function markUpdated(){} function renderUnavailable(){} function toastNet(){} function toastWarn(){}\n'
              'function renderKpis(){drawn.push("kpis");} function renderTs(){drawn.push("ts");} function renderTac(){drawn.push("tac");} function renderDet(){drawn.push("det");}\n'
              'function renderSrc(){drawn.push("src");} function renderMatrix(){} function renderCases(){} function loadDetections(){} function renderLeaks(){} function renderHealth(){}\n'
              'function renderRisk(){} function renderKpiTrend(){} function renderGeo(){} function renderSentinelPosture(){} function $(){return null;}\n'
              'function j(path){return /scope=/.test(path)?new Promise(ok=>held.push(ok)):Promise.resolve({});}\n' + controller
              + '\nconst run=loadAll();setImmediate(()=>{' + ('window.socScope="ti";' if left else '') + 'held.forEach(ok=>ok({}));});\n'
              'run.then(()=>console.log(JSON.stringify({drawn:drawn.sort(),held:held.length})));')
    result = execute(script)
    assert result["held"] == 3
    assert result["drawn"] == (["kpis", "src"] if left else ["det", "kpis", "src", "tac", "ts"])


@needs_node
def test_only_the_last_scope_chosen_is_drawn():
    chooser = piece(read("app.js"), "function setScope(", "\n/* Évolution")
    script = ('const window={socScope:"behavior"},localStorage={setItem(){}};let drawn=[],pending={};\n'
              'function ovScopeBar(){} function renderTs(d){drawn.push("ts:"+d.s);} function renderTac(d){drawn.push("tac:"+d.s);} function renderDet(d){drawn.push("det:"+d.s);}\n'
              'function j(path){return new Promise(ok=>{(pending[path]=pending[path]||[]).push(ok);});}\n' + chooser
              + '\nsetScope("ti");setScope("all");\n'
              'for(const s of ["all","ti"])Object.keys(pending).filter(p=>p.endsWith("scope="+s)).forEach(p=>pending[p].forEach(ok=>ok({s})));\n'
              'setImmediate(()=>console.log(JSON.stringify({drawn:drawn.sort(),asked:Object.keys(pending).length})));')
    result = execute(script)
    assert result["asked"] == 6
    assert result["drawn"] == ["det:all", "tac:all", "ts:all"]


@needs_node
def test_entity_search_sends_one_request_per_typing_pause_and_ignores_older_answers():
    search = piece(read("app.js"), "let ENT_Q_TOK=", "\n// --- Chronologie unifiée")
    script = (TIMERS + 'let queries=[],pending={},ENTS=[];const box={innerHTML:""};\n'
              'function $(){return box;} function t(k){return k;} function ic(){return "";} function esc(v){return String(v);}\n'
              'function j(p){queries.push(p);return new Promise(ok=>{pending[decodeURIComponent(p.split("q=")[1])]=ok;});}\n' + search
              + '\n["de","dem","demo"].forEach(q=>entSearchDo(q));\n'
              'const waiting=timers.filter(x=>x.on);waiting.forEach(x=>x.f());const afterBurst=queries.slice();\n'
              'entSearchDo("demo-new");timers.filter(x=>x.on).slice(-1)[0].f();\n'
              'pending["demo-new"]({results:[{entity:"new",n:1}]});\n'
              'setImmediate(()=>{pending["demo"]({results:[{entity:"old",n:1}]});\n'
              ' setImmediate(()=>{entSearchDo("d");console.log(JSON.stringify({afterBurst,delays:waiting.map(x=>x.ms),shown:ENTS.map(e=>e.entity),cleared:box.innerHTML===""}));});});')
    result = execute(script)
    assert result["afterBurst"] == ["/entity-search?q=demo"] and result["delays"] == [250]
    assert result["shown"] == ["new"], "an older answer replaced the newer one"
    assert result["cleared"], "a query under two characters empties the list at once"


@needs_node
def test_palette_detection_search_waits_for_a_typing_pause():
    wrapper = piece(read("app.js"), 'window.addEventListener("load",()=>{const base=window.renderPal;', "// deep-link depuis un mail")
    script = (TIMERS + 'let calls=[],loaded;const window={renderPal(q){return "base:"+q;},addEventListener(n,f){loaded=f;}};\n'
              'function palDetSearch(q){calls.push(q);}\n' + wrapper
              + '\nloaded();const shown=["d","de","dem","demo"].map(q=>window.renderPal(q));const before=calls.length;\n'
              'const waiting=timers.filter(x=>x.on);waiting.forEach(x=>x.f());\n'
              'console.log(JSON.stringify({shown,before,calls,delays:waiting.map(x=>x.ms)}));')
    result = execute(script)
    assert result["shown"][-1] == "base:demo", "the palette itself is still drawn at every key"
    # 24 December 2026: an entry shorter than two characters (here "d", and the empty entry of a reopened palette) clears the
    # detection box at once; it sends nothing (palDetSearch returns before any request under two characters).
    assert result["before"] == 1 and result["calls"] == ["d", "demo"] and result["delays"] == [250]


@needs_node
@pytest.mark.parametrize("status,body,toasts,reloads,lists", [
    (200, {"ok": True, "watched": True, "count": 1}, ["ok:watch_added"], 0, 1),
    (200, {"ok": True, "watched": False, "count": 0}, ["ok:watch_removed"], 0, 1),
    (403, {"error": "forbidden"}, ["err"], 0, 0),
    (500, {}, ["err"], 0, 0),
    (200, {"error": "unavailable"}, ["err"], 0, 0),
    (401, {"error": "auth"}, [], 1, 0),
])
def test_watchlist_change_is_announced_only_when_the_server_did_it(status, body, toasts, reloads, lists):
    toggle = piece(read("app.js"), "function toggleWatch(", "\nfunction rkChip(")
    script = ('let ENT_CUR={full:"demo"},LANG="fr",toasts=[],reloads=0,lists=0;const API="/m/api",location={reload(){reloads++;}};\n'
              'function $(){return null;} function t(k){return k;} function toast(m,k){toasts.push(k+":"+m);} function toastErr(){toasts.push("err");} function loadWatchlist(){lists++;}\n'
              'const answer=' + json.dumps({"status": status, "body": body}) + ';\n'
              'function fetch(){return Promise.resolve({status:answer.status,ok:answer.status<300,json(){return Promise.resolve(answer.body);}});}\n' + toggle
              + '\ntoggleWatch();setTimeout(()=>console.log(JSON.stringify({toasts,reloads,lists})),20);')
    assert execute(script) == {"toasts": toasts, "reloads": reloads, "lists": lists}


@needs_node
@pytest.mark.parametrize("renderer,end,data", [
    ("function renderEms(", "\nfunction renderNetwork(", {"total": 1, "events": [{"ts": "<img src=x>", "msg": "m", "host": "h"}]}),
    ("function renderNetwork(", "\nfunction copyTxt(", {"aruba": {"total": 1, "events": [{"ts": "<img src=x>", "sw": "s", "msg": "m"}]}}),
])
def test_an_event_time_that_is_not_a_date_is_shown_as_text(renderer, end, data):
    source = read("app.js")
    script = ('const LANG="fr",box={innerHTML:""};function $(){return box;}\n' + piece(source, "const esc=", "\nwindow.socTimeText=") + "\n"
              + piece(source, "function _jsq(", "\n") + "\n" + piece(source, renderer, end)
              + "\n" + renderer[len("function "):] + json.dumps(data) + ');console.log(JSON.stringify({html:box.innerHTML}));')
    html = execute(script)["html"]
    assert "&lt;img src=x&gt;" in html and "<img" not in html


@needs_node
def test_handler_arguments_use_the_handler_escaping():
    source = read("app.js")
    script = piece(source, "function _jsq(", "\n") + '\nconsole.log(JSON.stringify({v:_jsq("a\'b\\\\c<d>\\"")}));'
    assert execute(script)["v"] == "a\\'b\\\\c&lt;d&gt;&quot;"
    # esc() turns a quote into an entity that the HTML parser turns back into a quote: inside the quoted argument of a
    # data-on* handler it ends the argument. Only _jsq() (backslash before quote and backslash) is valid there.
    bad = []
    for path in sorted(SOC.glob("app*.js")):
        text = path.read_text(encoding="utf-8")
        bad += [path.name + ": " + m.group(0) for m in re.finditer(r"[(,]\s*(?:\\''\s*\+\s*|'\$\{)esc\(", text)]
    assert bad == []


@needs_node
@pytest.mark.parametrize("age_ms,expected", [(0, ["/siem-ops", "/soar"]), (200000, ["/siem-ops", "/soar"]), (400000, ["/health", "/siem-ops", "/soar"]), (None, ["/health", "/siem-ops", "/soar"])])
def test_to_handle_list_reuses_the_health_read_of_the_refresh(age_ms, expected):
    todo = piece(read("app-soar.js"), "window.loadTodo=function(){", "window.socTheme=function")
    held = "undefined" if age_ms is None else "{d:{dark_hosts:[]},at:Date.now()-%d}" % age_ms
    script = ('var LANG="fr";const window={SOC_CG:{groups:[]},SOC_HEALTH:' + held + '};let calls=[];\n'
              'function j(p){calls.push(p);return Promise.resolve({});} function $(){return null;} function sevClass(){return "low";}\n' + todo
              + '\nwindow.loadTodo();setTimeout(()=>console.log(JSON.stringify({calls:calls.sort()})),10);')
    assert execute(script)["calls"] == expected
    assert "window.SOC_HEALTH={d:h,at:Date.now()}" in piece(read("app.js"), "async function loadAll(", "\nlet TOPE=")


def i18n_keys():
    table = piece(read("app.js"), "const I18N={", "\nfunction t(k)")
    french, english = table.split("\n en:{", 1)
    names = lambda block: set(re.findall(r'(?:^|[\s,{])([A-Za-z_]\w*):"', block))
    return names(french), names(english)


def test_every_label_key_of_the_page_exists_in_french_and_english():
    french, english = i18n_keys()
    used = set(re.findall(r'data-i18n(?:-ph|-al|-t)?="(\w+)"', read("index.html")))
    # a module may add its own labels to the table: such a key must then be defined twice (French, English) in the scripts
    scripts = "".join(p.read_text(encoding="utf-8") for p in sorted(SOC.glob("app*.js")))
    missing = sorted(k for k in used if not (k in french and k in english) and len(re.findall(r"\b" + k + r'\s*[:=]\s*"', scripts)) < 2)
    assert missing == []
    assert {"al_graph", "al_globe", "globe_day", "globe_night", "t_helpclose", "al_helpclose", "help_dens"} <= french & english


def test_static_french_labels_found_in_english_mode_are_translated():
    index, app = read("index.html"), read("app.js")
    assert 'data-i18n-al="al_graph"' in index and 'data-i18n-al="al_globe"' in index and 'data-i18n="globe_day"' in index
    assert 'data-i18n-t="t_helpclose"' in index and 'data-i18n="help_dens"' in index
    assert "'☾ Nuit'" not in app and 'aria-label="Fermer">×' not in app
    meta = piece(app, "var TOAST_META={", "};")
    assert meta.count("title:") == 4 and meta.count("en:") == 4
    assert 'toastWarn("Session expirée — reconnexion à la console SOC' not in app


def test_entity_actions_never_leave_one_button_alone_on_a_phone():
    css = read("app-epure.css")
    block = piece(css, "@media (max-width: 480px){\n  html:not([data-ui=\"classic\"]) #emc:not(.cs-case) .ent-acts{", "\n}\n")
    assert "grid-template-columns: 1fr 1fr" in block and "grid-auto-flow: dense" in block
    assert '[data-cs-act="respond-ent"]{ grid-column: 1 / -1; }' in block
    # the button it targets is the one the dossier builds
    assert 'respondBtn("respond-ent")' in read("app-cases.js")
