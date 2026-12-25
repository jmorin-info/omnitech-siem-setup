"""Console, third quality pass (25 December 2026): unreadable qualification register, end of session, offline cache,
duplicate read of the site capabilities, labels and touch targets.

The real functions of the console are cut out of their file and run in Node with small stand-ins for the page."""
from pathlib import Path
import re
import shutil
import pytest

from test_console_wave2_ergonomics import cut, read, run_node
from test_console_wave2_hooks import DOM, dlp_list

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(not NODE, reason="Node is required to run the console functions")


# ---------------------------------------------------------------- qualification register that cannot be read
@needs_node
def test_an_unreadable_register_is_said_in_the_signal_list_and_only_when_the_server_says_so(tmp_path):
    broken = dlp_list(tmp_path, {"case_register_error": True})
    assert broken["on"] is False and broken["filter"] is None                      # the server sends no case field: no column, no filter
    for mode in ("epure", "classic"):
        assert "Dossier" not in broken[mode]["head"]
        assert len(broken[mode]["banner"]) == 1 and "ne peut pas être lu" in broken[mode]["banner"][0]
    for answer in ({}, {"case_register_error": False}, {"case_register_error": "yes"}):
        quiet = dlp_list(tmp_path, answer)
        assert quiet["epure"]["banner"] == [] and quiet["classic"]["banner"] == [], answer


@needs_node
def test_the_register_notice_is_a_status_message_in_both_languages(tmp_path):
    script = DOM + r'''
require(process.argv[2]);
const out = {};
for (const lang of ["fr", "en"]) {
  document.documentElement.lang = lang;
  const p = window.dlpCases.registerError({ case_register_error: true });
  out[lang] = { tag: p.tag, cls: p.className, role: p.getAttribute("role"), text: p.textContent };
}
out.none = [window.dlpCases.registerError({}), window.dlpCases.registerError(null), window.dlpCases.registerError({ case_register_error: 1 })];
console.log(JSON.stringify(out));
'''
    out = run_node(script, tmp_path, SOC / "app-dlp-cases.js")
    assert out["none"] == [None, None, None]
    assert out["fr"]["role"] == "status" and "ui-note--warn" in out["fr"]["cls"] and "Prévenez un administrateur" in out["fr"]["text"]
    assert out["en"]["role"] == "status" and "cannot be read" in out["en"]["text"] and not re.search(r"[éèàç]", out["en"]["text"])


def test_the_signal_sheet_keeps_its_qualification_section_to_say_why_it_is_empty():
    page = read("app-dlp.js")
    sheet = cut(page, "    if (d.case && window.dlpCases && typeof window.dlpCases.mount", '    var who = section(T("Qui", "Who"));')
    assert "!d.case && d.case_register_error && window.dlpCases" in sheet and "window.dlpCases.registerError(d)" in sheet
    assert 'section(T("Qualification", "Qualification"))' in sheet and "bodyEl.appendChild(caseSec)" in sheet
    # every call of the notice sits behind the server field
    for line in page.splitlines():
        if "window.dlpCases.registerError(" in line:
            assert "case_register_error &&" in line


# ---------------------------------------------------------------- end of session
FORGET = r'''
const order = [];
const window = { socIncForget: () => order.push("memory") };
const localStorage = { removeItem: k => order.push("forget:" + k) };
'''


@needs_node
def test_the_end_of_a_session_forgets_the_incident_search_in_storage_and_in_memory(tmp_path):
    source = cut(read("app.js"), "function socForgetSession(){", "function logout(){")
    out = run_node(FORGET + source + '\nsocForgetSession();window.socIncForget=undefined;socForgetSession();console.log(JSON.stringify(order));', tmp_path)
    assert out == ["forget:soc.inc.q", "memory", "forget:soc.inc.q"]                # the page part is optional (script not loaded yet)
    line = [x for x in read("app-cases.js").splitlines() if x.startswith("window.socIncForget = ")]
    assert len(line) == 1
    script = 'var QUERY = "left by the previous account", window = {}, field = { value: "left by the previous account" };\nfunction q1() { return field; }\n' + \
        line[0] + '\nwindow.socIncForget();console.log(JSON.stringify({ query: QUERY, field: field.value }));'
    assert run_node(script, tmp_path) == {"query": "", "field": ""}


def test_an_expired_session_ends_like_a_sign_out():
    app, shell = read("app.js"), read("app-v3.js")
    assert "function logout(){socForgetSession();fetch(" in app
    assert 'j("/me").then(d=>{if(d.user){window.SOC_ME_USER=d.user;start();}}).catch(e=>{if(e==="auth")socForgetSession();});' in app
    branch = [x for x in shell.splitlines() if "r.status===401" in x and "/m/api/login" in x]
    assert len(branch) == 1 and "purgeData();" in branch[0] and "socForgetSession()" in branch[0]


GUARD = r'''
const order = [], t0 = Date.now();
const posted = [];
const navigator = { serviceWorker: { controller: { postMessage: m => posted.push(m.type) } } };
const window = { caches: true };
const caches = { delete: name => { order.push("delete:" + name); return new Promise(() => {}); } };     // storage that never answers
const localStorage = { removeItem() {} };
const API = "/m/api", LANG = "fr", location = { reload() {} };
const u = { value: "a" }, p = { value: "b" };
function $() { return { textContent: "" }; }
function toastWarn() {}
function start() { order.push("start"); console.log(JSON.stringify({ order, posted, waited: Date.now() - t0, limit: SOC_PURGE_WAIT_MS })); }
function fetch(url) { order.push("fetch:" + url); return Promise.resolve({ ok: true }); }
'''


@needs_node
def test_sign_in_does_not_wait_for_ever_for_the_offline_purge_and_tells_the_service_worker(tmp_path):
    source = cut(read("app.js"), "function login(e){", "function start(){")
    out = run_node(GUARD + source + "\nlogin({ preventDefault() {}, target: null });", tmp_path)
    assert out["order"] == ["fetch:/m/api/login", "delete:soc-data-v1", "start"]
    assert 500 <= out["limit"] <= 3000 and out["limit"] - 50 <= out["waited"] < out["limit"] + 1500
    assert out["posted"] == ["purge-data"]


# ---------------------------------------------------------------- service worker: a late answer of the previous session is not stored
WORKER = r'''
const fs = require("fs"), vm = require("vm");
const handlers = {}, store = new Map(), held = [];
const key = r => typeof r === "string" ? r : r.url;
const caches = {
  open: async name => { if (!store.has(name)) store.set(name, new Map()); const m = store.get(name);
    return { put: async (r, v) => { m.set(key(r), v); }, match: async r => m.get(key(r)), keys: async () => [...m.keys()].map(url => ({ url })), delete: async r => m.delete(key(r)) }; },
  delete: async name => store.delete(name), keys: async () => [...store.keys()] };
const context = { self: { addEventListener: (t, f) => { handlers[t] = f; }, location: { origin: "https://siem.example" }, clients: {}, registration: {}, skipWaiting() {} },
  caches, fetch: request => new Promise((resolve, reject) => held.push({ request, resolve, reject })), URL, Request, Response, Headers, Date, Promise, Set, console, setTimeout, clearTimeout };
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), context);
const pause = () => new Promise(r => setTimeout(r, 10));
const origin = "https://siem.example";
function read(path) { let answer; handlers.fetch({ request: { method: "GET", url: origin + path }, respondWith: p => { answer = p; } }); return answer; }
const ok = () => new Response(JSON.stringify({ sample: true }), { status: 200, headers: { "Content-Type": "application/json" } });
const kept = path => !!(store.get("soc-data-v1") && store.get("soc-data-v1").has(origin + path));
(async () => {
  const out = {};
  let p = read("/m/api/cases"); await pause(); held.shift().resolve(ok()); await p; await pause();
  out.plain = kept("/m/api/cases");                                           // control: a read is kept for the offline screen
  store.clear();
  p = read("/m/api/cases"); await pause();
  const waits = []; handlers.message({ data: { type: "purge-data" }, waitUntil: w => waits.push(w) }); await Promise.all(waits);
  held.shift().resolve(ok()); await p; await pause();
  out.lateAfterPurge = kept("/m/api/cases");
  p = read("/m/api/kpis"); await pause(); held.shift().resolve(ok()); await p; await pause();
  out.nextRead = kept("/m/api/kpis");                                         // the purge does not stop later reads from being kept
  const slow = read("/m/api/entities"); await pause();
  const denied = read("/m/api/me"); await pause();
  held.pop().resolve(new Response("{}", { status: 401 })); await denied; await pause();
  out.afterDenied = kept("/m/api/kpis");
  held.shift().resolve(ok()); await slow; await pause();
  out.lateAfterDenied = kept("/m/api/entities");
  const off = []; handlers.message({ data: { type: "cfg", cfg: { offline: false } }, waitUntil: w => off.push(w) }); await Promise.all(off);
  out.offlineOff = store.has("soc-data-v1");
  console.log(JSON.stringify(out));
})();
'''


@needs_node
def test_the_service_worker_does_not_store_an_answer_that_left_before_a_purge(tmp_path):
    out = run_node(WORKER, tmp_path, SOC / "sw.js")
    assert out == {"plain": True, "lateAfterPurge": False, "nextRead": True, "afterDenied": False, "lateAfterDenied": False, "offlineOff": False}


LIBRARY = r'''
const fs = require("fs"), vm = require("vm");
const handlers = {}, store = new Map(), precached = [];
let network = 0;
const key = r => typeof r === "string" ? r : r.url;
const caches = {
  open: async name => { if (!store.has(name)) store.set(name, new Map()); const m = store.get(name);
    return { addAll: async list => { list.forEach(r => precached.push(key(r))); }, put: async (r, v) => { m.set(key(r), v); }, match: async r => m.get(key(r)) }; },
  delete: async name => store.delete(name), keys: async () => [...store.keys()] };
let kind = "application/javascript";
const answer = () => { const k = kind; return { ok: true, type: "basic", status: 200, headers: { get: () => k }, clone() { return this; } }; };
const context = { self: { addEventListener: (t, f) => { handlers[t] = f; }, location: { origin: "https://siem.example" }, clients: {}, registration: {}, skipWaiting() {} },
  caches, fetch: async () => { network++; return answer(); }, URL, Request: function (url) { this.url = url; }, Response, Headers, Date, Promise, Set, console, setTimeout, clearTimeout };
vm.runInNewContext(fs.readFileSync(process.argv[2], "utf8"), context);
function get(path) { let p; handlers.fetch({ request: { method: "GET", mode: "no-cors", url: "https://siem.example" + path }, respondWith: x => { p = x; } }); return p; }
(async () => {
  const waits = []; handlers.install({ waitUntil: w => waits.push(w) }); await Promise.all(waits);
  const out = { precached: precached.length, chartInShell: precached.some(u => /chart\.min\.js/.test(u)), appInShell: precached.some(u => /\/soc\/app\.js\?v=/.test(u)) };
  await get("/soc/chart.min.js"); out.firstUse = network;
  await get("/soc/chart.min.js"); out.secondUse = network;
  out.keptIn = [...store.keys()].filter(n => store.get(n).has("https://siem.example/soc/chart.min.js"));
  kind = "text/html"; store.get("soc-libs-v1").clear(); network = 0;
  await get("/soc/chart.min.js"); await get("/soc/chart.min.js"); out.wrongKindAsked = network;
  out.wrongKindKept = store.get("soc-libs-v1").size;
  console.log(JSON.stringify(out));
})();
'''


@needs_node
def test_the_chart_library_is_no_longer_downloaded_with_every_console_version(tmp_path):
    """It is kept at its first use in the libraries cache, which survives a version change (the default display never asks for it)."""
    out = run_node(LIBRARY, tmp_path, SOC / "sw.js")
    assert out["chartInShell"] is False and out["appInShell"] is True and out["precached"] > 30
    assert out["firstUse"] == 1 and out["secondUse"] == 1 and out["keptIn"] == ["soc-libs-v1"]
    assert out["wrongKindAsked"] == 2 and out["wrongKindKept"] == 0          # an HTML page answered in its place is never kept
    assert 'loadScript("/soc/chart.min.js")' in read("app.js")                 # still loaded on demand by the page


# ---------------------------------------------------------------- one read of the site capabilities at a time
SITE = r'''
const handlers = {}, pendingReads = [];
let calls = 0;
global.window = global;
global.document = { readyState: "complete", documentElement: { lang: "fr", setAttribute() {} }, addEventListener: (t, f) => { handlers[t] = f; },
  querySelector: () => null, getElementById: () => null };
global.fetch = () => { calls++; return new Promise(resolve => pendingReads.push(resolve)); };
require(process.argv[2]);
const pause = () => new Promise(r => setTimeout(r, 5));
(async () => {
  const out = { atLoad: calls };
  handlers["soc:data-state"](); handlers["soc:data-state"]();
  out.whileWaiting = calls;                                                   // the first read has not answered yet
  pendingReads.shift()({ ok: false }); await pause();
  handlers["soc:data-state"](); out.afterRefusal = calls;                    // no session yet: asked again at the next refresh
  pendingReads.shift()({ ok: true, json: () => Promise.resolve({ pages: {}, legacy: true }) }); await pause();
  handlers["soc:data-state"](); out.onceApplied = calls;
  console.log(JSON.stringify(out));
})();
'''


@needs_node
def test_the_site_capabilities_are_not_asked_twice_at_the_same_time(tmp_path):
    out = run_node(SITE, tmp_path, SOC / "app-site.js")
    assert out == {"atLoad": 1, "whileWaiting": 1, "afterRefusal": 2, "onceApplied": 2}


# ---------------------------------------------------------------- labels, time format, names for assistive tools, touch targets
@needs_node
def test_every_label_key_used_by_the_page_exists_in_french_and_in_english(tmp_path):
    """A key missing from a dictionary is shown as is (or stays in French). Keys added by another script (I18N.fr.x = ...) count."""
    script = r'''
const fs = require("fs"), dir = process.argv[2];
const src = fs.readFileSync(dir + "/app.js", "utf8");
const a = src.indexOf("const I18N={"), b = src.indexOf("function t(k)");
const I18N = eval("(" + src.slice(a + "const I18N=".length, b).trim().replace(/;$/, "") + ")");
const keys = new Set();
fs.readFileSync(dir + "/index.html", "utf8").replace(/data-i18n(?:-ph|-al|-t)?="([^"]+)"/g, (m, k) => keys.add(k));
fs.readdirSync(dir).filter(f => /^app.*\.js$/.test(f)).forEach(f => fs.readFileSync(dir + "/" + f, "utf8")
  .replace(/(?<![\w$.])t\("([a-z0-9_]+)"\)/g, (m, k) => keys.add(k)).replace(/I18N\.(fr|en)\.([a-z0-9_]+)\s*=/g, (m, lang, k) => { I18N[lang][k] = "added"; }));
const missing = { fr: [], en: [] };
for (const k of keys) { if (!(k in I18N.fr)) missing.fr.push(k); if (!(k in I18N.en)) missing.en.push(k); }
console.log(JSON.stringify({ n: keys.size, missing, onlyFr: Object.keys(I18N.fr).filter(k => !(k in I18N.en)), onlyEn: Object.keys(I18N.en).filter(k => !(k in I18N.fr)),
  foot: [I18N.fr.side_foot_role, I18N.en.side_foot_role] }));
'''
    out = run_node(script, tmp_path, SOC)
    assert out["n"] > 200 and out["missing"] == {"fr": [], "en": []} and out["onlyFr"] == [] and out["onlyEn"] == []
    assert out["foot"] == ["Détection et corrélation SIEM", "SIEM detection and correlation"]
    foot = re.search(r'<div class="side-foot">(.*?)</div>', read("index.html")).group(1)
    assert re.sub(r'<span data-i18n="side_foot_(app|role)">[^<]+</span>', "", foot) == "<br>"          # no text left outside the two translated spans


@needs_node
def test_the_qualification_history_uses_the_time_format_of_the_console(tmp_path):
    script = DOM + r'''
process.env.TZ = "UTC";
require(process.argv[2]);
const c = { enabled: true, id: "chain-1", status: "in_progress", history: [{ ts: "2026-12-03T10:00:00+01:00", by: "alice", action: "note", motif: "A reason" }] };
const draw = () => { const root = mk("div"); window.dlpCases.mount(root, c); return texts(root).filter(t => t.indexOf("alice") >= 0)[0]; };
const out = {};
document.documentElement.lang = "en"; out.en = draw();
document.documentElement.lang = "fr"; out.fr = draw();
window.socTimeText = d => "console:" + d.toISOString(); out.shared = draw();
console.log(JSON.stringify(out));
'''
    out = run_node(script, tmp_path, SOC / "app-dlp-cases.js")
    assert out["en"].startswith("03/12/2026") and out["fr"].startswith("03/12/2026")          # day first in both languages
    assert out["shared"].startswith("console:2026-12-03T09:00:00.000Z")                        # the console formatter when the page provides it


def test_filter_groups_are_named_and_the_message_close_button_gets_a_larger_hit_area():
    segment = cut(read("app-dlp.js"), "  function segment(label, options, current, onPick) {", "  function selectFilter(")
    assert 'seg.setAttribute("role", "group"); seg.setAttribute("aria-label", label);' in segment
    css = re.sub(r"/\*.*?\*/", "", read("app-shell.css"), flags=re.S)
    assert re.search(r"\.toast \.tx \{ position: relative; \}", css)
    assert re.search(r"\.toast \.tx::after \{[^}]*width: 24px; height: 24px;", css)
    assert "html[data-theme=light] .idulb { color: var(--ok); }" in css
