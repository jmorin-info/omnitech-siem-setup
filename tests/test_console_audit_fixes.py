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
