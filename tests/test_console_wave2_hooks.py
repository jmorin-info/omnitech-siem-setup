"""Console, second quality pass (24 December 2026): hooks of the optional functions.

The optional functions (DLP qualification, entity dossier export) must add nothing to the screen until the server announces
them. The real functions of the console are cut out of their file and run in Node with small stand-ins for the page."""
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


# A small DOM: enough for the scripts that build nodes with createElement / textContent only.
DOM = r'''
function mk(tag) { const n = { tag, nodeType: 1, className: "", textContent: "", title: "", children: [], attrs: {}, listeners: {}, type: "",
  appendChild(c) { c.parent = n; n.children.push(c); return c; }, removeChild(c) { n.children = n.children.filter(x => x !== c); return c; },
  setAttribute(k, v) { n.attrs[k] = String(v); }, getAttribute(k) { return k in n.attrs ? n.attrs[k] : null; },
  addEventListener(t, f) { n.listeners[t] = f; } };
  Object.defineProperty(n, "firstChild", { get() { return n.children[0] || null; } });
  return n; }
function walk(n, out) { out.push(n); (n.children || []).forEach(c => walk(c, out)); return out; }
const texts = n => walk(n, []).map(x => x.textContent).filter(Boolean);
global.window = global;
global.document = { documentElement: Object.assign(mk("html"), { lang: "fr" }), createElement: mk, getElementById: () => null, dispatchEvent() {}, addEventListener() {} };
global.CustomEvent = function (n, o) { this.detail = o.detail; };
global.location = { reload() {} };
'''


# ---------------------------------------------------------------- site capabilities and optional functions
@needs_node
def test_site_notice_is_drawn_and_optional_functions_are_off_unless_announced(tmp_path):
    """The notice helper used to take a parameter named like the translation function: drawing a notice threw, and the rest of
    the site configuration was skipped."""
    script = DOM + r'''
const section = mk("section"); section.querySelector = () => null; section.insertBefore = (b) => { section.children.unshift(b); };
document.getElementById = id => id === "p-ems" ? section : null;
document.querySelector = () => null;
document.readyState = "complete";
global.fetch = () => Promise.resolve({ ok: false });
require(process.argv[2]);
const out = { before: window.socFeature("entity_dossier_export") };
window.socSiteApply({ legacy: true, pages: { ems: { visible: true, notice: "No endpoint source on this site." } }, detections: { configured: true } });
out.notice = texts(section);
out.plain = window.socFeature("entity_dossier_export");
window.socSiteApply({ legacy: true, pages: {}, detections: { configured: true }, console_features: ["entity_dossier_export"] });
out.announced = window.socFeature("entity_dossier_export");
out.other = window.socFeature("something_else");
console.log(JSON.stringify(out));
'''
    out = run_node(script, tmp_path, SOC / "app-site.js")
    assert out["notice"] == ["Non configuré sur ce site", "No endpoint source on this site."]
    assert out["before"] is False and out["plain"] is False and out["announced"] is True and out["other"] is False


def test_the_server_announces_the_dossier_export_only_when_the_site_enabled_it(api, monkeypatch):
    monkeypatch.setattr(api, "site_profile", lambda: {"caps": {}, "profile": None, "error": None})
    monkeypatch.setattr(api, "_alerts_seen", lambda days=30: True)
    assert api.SOC_DOSSIER_EXPORT is False and "console_features" not in api.get_site()
    monkeypatch.setattr(api, "SOC_DOSSIER_EXPORT", True)
    assert api.get_site()["console_features"] == ["entity_dossier_export"]


def test_the_dossier_export_button_exists_only_behind_the_announced_function():
    cases = read("app-cases.js")
    head = cut(cases, "function entHead(top) {", "function chromeEnt() {")
    assert head.count('data-cs-act="export-ent"') == 1
    line = [l for l in head.splitlines() if 'data-cs-act="export-ent"' in l][0]
    assert line.lstrip().startswith('(window.socFeature && window.socFeature("entity_dossier_export")') and line.rstrip().endswith(': "") +')
    export = cut(cases, "function exportEnt(btn, top) {", "function onDrawerClick(e) {")
    assert '"/m/api/entity-dossier?u=" + encodeURIComponent(' in export and "window.socDownload(" in export
    assert "innerHTML" not in export


# ---------------------------------------------------------------- DLP qualification in the signal list
DLP_LIST = r'''
const fs = require("fs");
require(process.argv[2]);                      // app-dlp-cases.js : window.dlpCases
const src = fs.readFileSync(process.argv[3], "utf8");
const cutOut = (a, b) => src.slice(src.indexOf(a), src.indexOf(b, src.indexOf(a) + a.length));
const S = { nv: { signals: { "case": "" } }, casePick: null };
const T = (fr, en) => document.documentElement.lang === "en" ? en : fr;
const seen = { tables: [], segments: [] };
function table(head, rows, empty, opts) { const t = mk("div"); t.classList = { add() {} }; seen.tables.push({ head, cells: rows.map(r => r.length), cls: opts.cls, last: rows.map(r => r[r.length - 1]) }); return t; }
function segment(label, options, current) { seen.segments.push({ label, options, current }); return mk("div"); }
const el = (tag, cls, text) => { const n = mk(tag); n.className = cls || ""; if (text !== undefined) n.textContent = text; return n; };
const stub = () => mk("span"), txt = () => "x";
const caption = stub, mutedNote = stub, ell = stub, prioPill = stub, whoCell = stub, shortTimeEl = stub, whenCell = stub, ruleCell = stub, personCell = stub, fileCell = stub, sensCell = stub, pager = stub, emptyCard = stub;
const plural = txt, num = txt, ruleTitle = txt, ruleExplain = txt, whatText = txt, destText = txt, bandText = txt, clockOf = txt, L = txt, TARGET = {};
function emptyList() {} function openSignal() {} function renderPeopleEp() {} function renderFilesEp() {} function renderPeople() {} function renderFiles() {}
let EP = true; const ep = () => EP;
eval(cutOut("  function casesOn(res) {", "  var CLASS_OPTIONS = function () {"));
eval(cutOut("  function renderSignalsEp(out, res) {", "  function renderPeopleEp(out, res) {"));
eval(cutOut("  function renderSignals(out, res) {", "  function renderPeople(out, res) {"));
eval(cutOut("  function fillNamedOut(out, view) {", "  function fileCell(f, host) {"));
const res = JSON.parse(process.argv[4]);
S.nres = { signals: res };
const result = {};
for (const mode of ["epure", "classic"]) {
  EP = mode === "epure"; seen.tables = [];
  const out = mk("div"); fillNamedOut(out, "signals");
  const t = seen.tables[0];
  result[mode] = { head: t.head, cells: t.cells, cls: t.cls, banner: walk(out, []).filter(n => /ui-note--warn/.test(n.className)).map(n => n.textContent),
    last: t.last.map(n => n && n.tag ? texts(n) : null) };
}
result.on = casesOn(res);
result.filter = result.on ? (caseFilter(res, () => {}), seen.segments[0]) : null;
console.log(JSON.stringify(result));
'''
ROWS = [{"dlp_event_id": "e1", "dlp_correlation_id": "chain-1", "dlp_rule_id": "R1", "priority": "normale", "timestamp": "2026-12-01T10:00:00Z"},
        {"dlp_event_id": "e2", "dlp_correlation_id": "chain-2", "dlp_rule_id": "R1", "priority": "normale", "timestamp": "2026-12-01T11:00:00Z"}]


def dlp_list(tmp_path, response):
    base = {"state": "ready", "total": 2, "days": 7, "page": 1, "pages": 1, "rows": ROWS}
    return run_node(DOM + DLP_LIST, tmp_path, SOC / "app-dlp-cases.js", SOC / "app-dlp.js", json.dumps(dict(base, **response)))


@needs_node
def test_without_the_site_setting_the_signal_list_gains_no_column_no_filter_and_no_banner(tmp_path):
    """A server without DLP_CASES_ENABLED sends no case field: the list is drawn exactly as before."""
    out = dlp_list(tmp_path, {})
    assert out["on"] is False and out["filter"] is None
    assert out["epure"]["head"] == ["Gravité", "Règle", "Qui", "Quoi", "Vers", "Quand"] and out["epure"]["cells"] == [6, 6] and len(out["epure"]["cls"]) == 6
    assert len(out["classic"]["head"]) == 7 and out["classic"]["cells"] == [7, 7] and len(out["classic"]["cls"]) == 7
    assert "Dossier" not in out["epure"]["head"] + out["classic"]["head"]
    assert out["epure"]["banner"] == [] and out["classic"]["banner"] == []


@needs_node
def test_with_the_setting_the_list_shows_the_case_state_the_filter_and_the_register_warning(tmp_path):
    rows = [dict(ROWS[0], case_status="in_progress", case_verdict="undetermined", case_assignee="alice"), dict(ROWS[1], case_status="new", case_verdict="", case_assignee="")]
    out = dlp_list(tmp_path, {"rows": rows, "case_counts": {"new": 4, "in_progress": 2, "reopened": 1, "closed": 9}, "case_register_reset": True})
    assert out["on"] is True
    for mode, width in (("epure", 7), ("classic", 8)):
        assert out[mode]["head"][-1] == "Dossier" and out[mode]["cells"] == [width, width] and out[mode]["cls"][-1] == "dlp-c-case"
        assert out[mode]["last"] == [["En cours", "À suivre"], ["Non traité"]]
        assert len(out[mode]["banner"]) == 1 and "mis de côté" in out[mode]["banner"][0]
    assert out["filter"]["label"] == "Dossier" and out["filter"]["current"] == ""
    assert out["filter"]["options"] == [["", "Tous"], ["todo", "À traiter (7)"], ["in_progress", "En cours (2)"], ["closed", "Clos (9)"]]
    quiet = dlp_list(tmp_path, {"rows": rows, "case_counts": {"new": 1, "in_progress": 1, "reopened": 0, "closed": 0}, "case_register_reset": False})
    assert quiet["epure"]["banner"] == []


@needs_node
def test_a_qualification_saved_in_the_sheet_updates_the_open_list_without_a_new_lookup(tmp_path):
    script = DOM + r'''
require(process.argv[2]);
const res = { case_counts: { new: 2, in_progress: 0, reopened: 0, closed: 0 }, rows: [
  { dlp_correlation_id: "chain-1", case_status: "new", case_verdict: "", case_assignee: "" }, { dlp_correlation_id: "chain-2", case_status: "new" }] };
const out = { hit: window.dlpCases.applyChange(res, { id: "chain-1", status: "closed", verdict: "false_positive", assignee: "alice" }) };
out.rows = res.rows; out.counts = res.case_counts;
out.miss = window.dlpCases.applyChange(res, { id: "chain-9", status: "closed" });
out.off = window.dlpCases.applyChange({ rows: res.rows }, { id: "chain-2", status: "closed" });
const cell = window.dlpCases.stateCell(res.rows[0]);
out.cell = { id: cell.getAttribute("data-case-id"), text: texts(cell), tip: cell.children[0].title };
console.log(JSON.stringify(out));
'''
    out = run_node(script, tmp_path, SOC / "app-dlp-cases.js")
    assert out["hit"] is True and out["miss"] is False and out["off"] is False
    assert out["rows"][0] == {"dlp_correlation_id": "chain-1", "case_status": "closed", "case_verdict": "false_positive", "case_assignee": "alice"}
    assert out["rows"][1]["case_status"] == "new" and out["counts"] == {"new": 1, "in_progress": 0, "reopened": 0, "closed": 1}
    assert out["cell"] == {"id": "chain-1", "text": ["Clos", "Faux positif"], "tip": "Clos · Faux positif · pris en charge par alice"}
    page = read("app-dlp.js")
    listener = cut(page, 'document.addEventListener("dlp-case-changed"', 'document.addEventListener("soc:ui"')
    assert "applyChange(res, d)" in listener and "casesOn(res)" in listener
    assert "refreshNamed" not in listener and "namedFetch" not in listener and "api(" not in listener      # no named lookup, so no new reason asked
    assert 'detail: { id: state.c.id, status: state.c.status, verdict: state.c.verdict, assignee: state.c.assignee }' in read("app-dlp-cases.js")


SETTINGS = r'''
require(process.argv[2]);
let asked = null, download = null, calls = [];
window.socAsk = o => { asked = o; };
window.socDownload = (url, headers, fallback) => { download = { url, headers, fallback }; return Promise.resolve({ ok: true, name: "dlp-qualifications-20261224.csv" }); };
const reply = JSON.parse(process.argv[3]);
global.fetch = (url, o) => { calls.push(url); return Promise.resolve({ status: reply.status || 200, json: () => Promise.resolve(reply.data) }); };
const host = mk("div"), tables = [];
const kit = { isAdmin: process.argv[4] === "admin", table: (head, rows, empty, opts) => { tables.push({ head, rows, empty, cls: opts.cls }); return mk("table"); } };
window.dlpCases.settings(host, kit).then(async () => {
  const buttons = walk(host, []).filter(n => n.tag === "button");
  const out = { calls, text: texts(host), tables, buttons: buttons.map(b => b.textContent) };
  if (buttons.length) { buttons[0].listeners.click(); out.asked = { title: asked.title, motif: asked.motif }; out.result = await asked.run({ motif: "  Quarterly review of the register  " }); out.download = download; }
  console.log(JSON.stringify(out));
});
'''
STATS = {"available": True, "enabled": True, "total": 12, "by_status": {"new": 1, "in_progress": 3, "closed": 8},
         "rules": [{"id": "DLP-R1", "title": "Bulk copy", "cases": 12, "closed": 8, "qualified": 10, "false_positive_share": 0.8,
                    "verdicts": {"legitimate": 1, "policy_breach": 1, "confirmed_leak": 0, "false_positive": 8, "undetermined": 0}}],
         "proposals": [{"rule": "DLP-R1", "title": "Bulk copy", "false_positive": 8, "qualified": 10}],
         "proposal_threshold": {"false_positive_min": 5, "share_min": 0.8}}


@needs_node
def test_settings_card_counts_cases_by_rule_and_only_proposes(tmp_path):
    out = run_node(DOM + SETTINGS, tmp_path, SOC / "app-dlp-cases.js", json.dumps({"data": STATS}), "analyst")
    assert out["calls"] == ["/m/api/dlp/cases"] and out["buttons"] == []           # the register export is for administrators
    table = out["tables"][0]
    assert table["head"] == ["Règle", "Dossiers", "Clos", "Justifié", "Écart sans fuite", "Fuite confirmée", "Faux positif", "À suivre", "Part de faux positifs"]
    assert table["rows"] == [["Bulk copy (DLP-R1)", 12, 8, 1, 1, 0, 8, 0, "80 %"]] and len(table["cls"]) == 9
    text = " ".join(out["text"])
    assert "12 (en cours 3, clos 8)" in text and "rien n'est créé" in text and "8 faux positifs sur 10" in text and "5 faux positifs et 80 %" in text


@needs_node
def test_register_export_is_offered_to_administrators_with_a_reason_sent_in_a_header(tmp_path):
    out = run_node(DOM + SETTINGS, tmp_path, SOC / "app-dlp-cases.js", json.dumps({"data": STATS}), "admin")
    assert out["buttons"] == ["Exporter le registre (CSV)…"]
    assert out["asked"]["motif"]["required"] is True and out["asked"]["motif"]["min"] == 10
    assert out["download"]["url"] == "/m/api/dlp/cases/export" and out["download"]["headers"] == {"X-DLP-Motif": "Quarterly%20review%20of%20the%20register"}
    assert out["result"] == {"ok": True, "message": "Registre exporté : dlp-qualifications-20261224.csv"}


@needs_node
def test_settings_card_says_so_when_the_statistics_cannot_be_read(tmp_path):
    out = run_node(DOM + SETTINGS, tmp_path, SOC / "app-dlp-cases.js", json.dumps({"status": 403, "data": {"available": False, "message": "Vue réservée aux analystes DLP."}}), "admin")
    assert out["text"] == ["Vue réservée aux analystes DLP."] and out["tables"] == [] and out["buttons"] == []


def test_every_qualification_hook_of_the_dlp_page_is_guarded_by_a_server_field():
    """Static guard: outside the signal sheet (guarded by d.case), the page calls the qualification script only behind
    casesOn(res) (the list response carries case_counts) or st.cases_enabled (the status response)."""
    page = read("app-dlp.js")
    for number, line in enumerate(page.splitlines(), 1):
        if "window.dlpCases." not in line or line.lstrip().startswith(("/*", "//")):
            continue
        calls = re.findall(r"window\.dlpCases\.(\w+)\(", line)
        for name in calls:
            if name == "mount":
                assert "d.case &&" in line, number
            elif name == "listOn":
                assert "function casesOn(res)" in line, number
            elif name == "settings":
                assert True          # checked below with its block
            elif name == "registerError":                  # 25 December 2026: notice of an unreadable register, sent by the server only then
                assert "case_register_error &&" in line, number
            else:
                assert name in ("filterOptions", "stateCell", "listBanner", "applyChange"), (number, name)
    assert page.count("st.cases_enabled && window.dlpCases") == 2                       # Settings view, both displays
    assert page.count("if (casesOn(res)) bar.appendChild(caseFilter(") == 2             # filter, both displays
    assert page.count("on ? [window.dlpCases.stateCell(r)] : []") == 2                  # column, both displays
    assert 'if (view === "signals" && casesOn(res)) { var reset = window.dlpCases.listBanner(res);' in page
    api_source = (ROOT / "mobile/omni-mobile-api.py").read_text(encoding="utf-8")
    assert '**({"cases_enabled": True} if DLP_CASES_ENABLED else {})' in api_source and 'if cases is not None:\n        pool = ' in api_source


def test_new_classes_have_a_rule_and_the_new_script_part_stays_free_of_markup_injection():
    css = read("app-dlp.css")
    for name in ("dlp-case-cell", "dlp-c-case"):
        assert re.search(r"\." + name + r"\s*\{", css), name
    script = read("app-dlp-cases.js")
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script and ".style" not in script
