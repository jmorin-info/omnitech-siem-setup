"""Console side of the DLP qualification: the new script, its three hooks, and a run of it against a minimal fake DOM."""
from pathlib import Path
import json
import re
import shutil
import subprocess
import pytest
ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile" / "soc"
def read(name):
    return (SOC / name).read_text(encoding="utf-8")
def test_the_script_is_loaded_cached_and_hooked_with_one_version_everywhere():
    html, sw = read("index.html"), read("sw.js")
    tag = re.findall(r'<script src="(/soc/app-dlp-cases\.js\?v=\d+)"></script>', html)
    assert len(tag) == 1 and sw.count('"' + tag[0] + '"') == 1
    assert html.index(tag[0]) > html.index("/soc/app-dlp.js?v=")        # after the page that calls it
    hook = [line for line in read("app-dlp.js").splitlines() if "dlpCases.mount" in line]
    assert len(hook) == 1 and "d.case &&" in hook[0] and "mount(bodyEl, d.case)" in hook[0]      # one line, guarded by the server field
def test_every_front_end_file_touched_by_the_feature_gets_a_new_version_tag_and_a_new_cache():
    """Review 24/12/2026: app.js and app-dlp.js were changed without a new ?v= and without a new service worker VERSION, so a
    browser holding the old shell would never see the Qualification section nor the refusal message."""
    html, sw = read("index.html"), read("sw.js")
    for name in ("app.js", "app-dlp.js", "app-dlp-cases.js"):
        tag = re.findall(r'<script src="(/soc/' + re.escape(name) + r'\?v=\d+)"></script>', html)
        assert len(tag) == 1 and sw.count('"' + tag[0] + '"') == 1, name
    # the tags must differ from the ones of the integration base (the integrator sets the final value)
    for name, base in (("app.js", "2026122408"), ("app-dlp.js", "2026122408")):
        assert re.search(re.escape(name) + r"\?v=\d+", html) and not re.search(re.escape(name) + r"\?v=" + base + r"\b", html), name
    assert 'const VERSION = "soc-v33-2026122323"' not in sw          # the value of the integration base
def test_the_script_builds_its_dom_without_html_injection_and_with_no_colour_or_inline_style():
    js = read("app-dlp-cases.js")
    assert "innerHTML" not in js and "insertAdjacentHTML" not in js and ".style" not in js and "eval(" not in js
    assert not re.search(r"#[0-9a-fA-F]{3,6}\b|rgb\(", js)
    assert js.count("esc(") >= 4 and "textContent" in js                    # the only markup is the static select, every value escaped
    assert not re.search(r"triage|/soar|/block\b|isolate\b", js, re.I)      # qualification is not a response action
    assert re.search(r'"/m/api/dlp/case"', js) and "credentials: \"same-origin\"" in js
def test_the_reason_is_asked_by_the_common_dialog_and_never_prefilled():
    js = read("app-dlp-cases.js")
    assert "window.socAsk" in js and "min: 10" in js and "required: true" in js
    assert not re.search(r"motif\.value\s*=|localStorage|sessionStorage", js)
NODE = shutil.which("node")
DRIVER = r'''
const fs = require("fs");
function mk(tag) { return { tag, className: "", textContent: "", children: [], listeners: {}, type: "",
  appendChild(c) { this.children.push(c); return c; }, addEventListener(t, f) { this.listeners[t] = f; } }; }
function walk(n, out) { out.push(n); (n.children || []).forEach(c => walk(c, out)); return out; }
global.window = global;
global.document = { documentElement: { lang: process.argv[3] || "fr" }, createElement: mk, getElementById: () => null, dispatchEvent() {} };
global.CustomEvent = function (n, o) { this.detail = o.detail; };
global.location = { reload() {} };
let asked = null, posted = null;
window.socAsk = function (o) { asked = o; return Promise.resolve(true); };
const reply = JSON.parse(process.argv[4] || "{}");
global.fetch = (url, o) => { posted = { url, o, body: JSON.parse(o.body) }; return Promise.resolve({ status: reply.status || 200, json: () => Promise.resolve(reply.data) }); };
require(process.argv[2]);
const root = mk("div");
const c = JSON.parse(process.argv[5]);
window.dlpCases.mount(root, c);
const text = () => walk(root, []).map(n => n.textContent).filter(Boolean);
const buttons = () => walk(root, []).filter(n => n.tag === "button");
const out = { first: text(), labels: buttons().map(b => b.textContent) };
const pick = process.argv[6];
if (pick) {
  buttons().filter(b => b.textContent === pick)[0].listeners.click();
  out.asked = { title: asked.title, motif: asked.motif, html: asked.html || "", kv: asked.kv };
  asked.run({ motif: "A reason that is long enough" }).then(r => { out.result = r; out.posted = posted && posted.body; out.url = posted && posted.url; out.after = text(); console.log(JSON.stringify(out)); });
} else { console.log(JSON.stringify(out)); }
'''
def drive(tmp_path, lang, case, reply=None, pick=""):
    script = tmp_path / "drive.js"
    script.write_text(DRIVER, encoding="utf-8")
    run = subprocess.run([NODE, str(script), str(SOC / "app-dlp-cases.js"), lang, json.dumps(reply or {}), json.dumps(case), pick], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)
CASE = {"enabled": True, "id": "chain-1", "status": "new", "assignee": "", "verdict": "", "history": [], "verdicts": []}
needs_node = pytest.mark.skipif(NODE is None, reason="node is not available")
@needs_node
def test_a_new_signal_offers_the_actions_and_says_nobody_looked_at_it(tmp_path):
    out = drive(tmp_path, "fr", CASE)
    assert out["labels"] == ["Prendre en charge", "Commenter", "Qualifier…", "Clore…"]
    assert "Non traité" in out["first"] and any("pas encore été regardé" in t for t in out["first"])
    assert any("ne met pas la personne en sourdine" in t for t in out["first"])
    assert drive(tmp_path, "en", CASE)["labels"] == ["Take it", "Comment", "Qualify…", "Close…"]
@needs_node
def test_a_closed_case_can_only_be_reopened_or_requalified(tmp_path):
    closed = dict(CASE, status="closed", verdict="false_positive", history=[{"ts": "2026-12-01T10:00:00+01:00", "by": "alice", "action": "close", "value": "false_positive", "motif": "Backup tool"}])
    out = drive(tmp_path, "en", closed)
    assert out["labels"] == ["Comment", "Qualify…", "Reopen"] and "False positive" in out["first"] and any("Backup tool" in t for t in out["first"])
@needs_node
def test_closing_asks_for_a_reason_and_a_firm_verdict_then_posts_once_and_redraws(tmp_path):
    reply = {"data": {"ok": True, "case": {"status": "closed", "verdict": "legitimate", "assignee": "", "history": [{"ts": "2026-12-01T10:00:00+01:00", "by": "alice", "action": "close", "value": "legitimate", "motif": "A reason that is long enough"}]}}}
    out = drive(tmp_path, "fr", CASE, reply, "Clore…")
    assert out["asked"]["motif"]["min"] == 10 and out["asked"]["motif"]["required"] is True
    assert 'value="undetermined"' not in out["asked"]["html"] and 'value="legitimate"' in out["asked"]["html"]      # to follow cannot close
    assert out["url"] == "/m/api/dlp/case" and out["posted"]["action"] == "close" and out["posted"]["ids"] == ["chain-1"] and out["posted"]["motif"] == "A reason that is long enough"
    assert out["result"]["ok"] is True and "Clos" in out["after"] and "Justifié" in out["after"]
@needs_node
def test_a_refusal_of_the_server_keeps_the_form_open_with_its_message(tmp_path):
    reply = {"status": 400, "data": {"ok": False, "error": "motif_required", "message": "motif obligatoire (10 caractères minimum)"}}
    out = drive(tmp_path, "fr", CASE, reply, "Prendre en charge")
    assert out["result"] == {"ok": False, "error": "motif obligatoire (10 caractères minimum)"} and "Non traité" in out["after"]
@needs_node
def test_a_signal_without_chain_identifier_cannot_be_qualified(tmp_path):
    out = drive(tmp_path, "fr", dict(CASE, id=""))
    assert out["labels"] == [] and any("ne peut pas être qualifié" in t for t in out["first"])
