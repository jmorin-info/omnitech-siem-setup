"""Console SOC: every name called from a data-on* attribute must be reachable by the restricted handler parser.

app-csp.js resolves a called name through window.__socH (generated in app-handlers.js, needed for top-level
let and const) and then through window (top-level function declarations and window.x assignments).
A renamed function, or a function turned into a const without a getter in app-handlers.js, breaks a button
silently: the only trace is a console.error. This static test makes that visible in CI.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"

# data-onclick="...", data-onclick=\"...\" (inside a JS string) or data-onclick='...'
ATTR = re.compile(r"""data-on(?:click|input|change|keydown|submit)=\\?(["'])""")
IGNORED_HEADS = {"this", "event", "window", "document", "true", "false", "null", "undefined"}
HEAD = re.compile(r"(?:^|;)\s*([A-Za-z_$][\w$]*)\s*[.(]")


def handler_heads(text):
    """Return the first identifier of every statement written in a data-on* attribute of `text`."""
    heads = set()
    for m in ATTR.finditer(text):
        end = text.find(m.group(1), m.end())
        code = text[m.end(): end if end > 0 else m.end() + 300]
        # the value may be cut by a JS string concatenation ('+expr+'): keep the part before the first quote
        for part in re.split(r"""\\?['"]""", code, maxsplit=1)[:1]:
            for h in HEAD.findall(part):
                if h not in IGNORED_HEADS:
                    heads.add(h)
    return heads


def declared_names(sources, handlers_text):
    """Names resolvable at run time: top-level functions, window.x assignments, getters of app-handlers.js."""
    names = set(re.findall(r"^(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(", "\n".join(sources), re.M))
    names |= set(re.findall(r"\bwindow\.([A-Za-z_$][\w$]*)\s*=(?!=)", "\n".join(sources)))
    names |= set(re.findall(r"\bget\s+([A-Za-z_$][\w$]*)\s*\(\)", handlers_text))
    return names


def unresolved(sources, handlers_text):
    used = set()
    for text in sources:
        used |= handler_heads(text)
    return sorted(used - declared_names(sources, handlers_text))


def soc_sources():
    files = [SOC / "index.html"] + sorted(SOC.glob("app*.js"))
    return [f.read_text(encoding="utf-8") for f in files]


def test_every_called_handler_is_declared():
    sources = soc_sources()
    handlers = (SOC / "app-handlers.js").read_text(encoding="utf-8")
    assert unresolved(sources, handlers) == []


def test_the_scan_finds_the_handlers_in_use():
    # guards against a regular expression that silently matches nothing
    used = set()
    for text in soc_sources():
        used |= handler_heads(text)
    assert len(used) >= 60, sorted(used)
    assert {"login", "socThemeFlip", "setLangFlip"} <= used


def test_scan_detects_a_missing_handler_and_accepts_the_three_declaration_forms():
    page = ('<button data-onclick="gone(1)">x</button>'
            '<a data-onclick="a.b(2);viaWindow(this)">y</a>'
            """<i data-onchange='viaGetter(this.value)'></i>"""
            "h='<b data-onclick=\\\"topFn(\\'x\\')\\\">';")
    code = "function topFn(){}\nwindow.viaWindow = function(){};\nconst a = {b(){}};\n"
    handlers = "window.__socH={\n  get viaGetter(){return typeof viaGetter!==\"undefined\"?viaGetter:undefined}\n};\n"
    assert unresolved([page, code], handlers) == ["a", "gone"]


def test_console_scripts_parse_with_node():
    """Syntax check of every console script; skipped where Node is not installed (tools/check-js-syntax.sh)."""
    import os
    import shutil
    import subprocess
    import pytest

    node = os.environ.get("NODE") or shutil.which("node")
    if not node:
        pytest.skip("Node is not installed")
    done = subprocess.run(["bash", str(ROOT / "tools/check-js-syntax.sh")], env={**os.environ, "NODE": node},
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr
