"""Console SOC : aucun indicateur de chargement sans délai maximal ni état d'erreur, aucun cercle animé en boucle.

Anti-récidive du 29/11/2026 : icône d'actualisation qui tournait à chaque actualisation automatique
(lecture /health de ~10 s attendue par toute la page), pastilles lumineuses qui clignotaient sans fin,
textes « Chargement… » qui pouvaient rester affichés indéfiniment.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
# Animations sans fin tolérées : états de chargement transitoires, eux-mêmes bornés par le garde-fou.
TRANSIENT = ("spin", "skel", "firstload", "_loading", "pro-refreshing")


def read(name):
    return (SOC / name).read_text(encoding="utf-8")


def stylesheets():
    yield "index.html", read("index.html")
    for path in sorted(SOC.glob("app*.css")):
        yield path.name, path.read_text(encoding="utf-8")


def test_no_decorative_animation_runs_forever():
    offenders = []
    for name, css in stylesheets():
        for rule in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
            selector, body = rule.group(1).strip(), rule.group(2)
            if re.search(r"animation\s*:[^;]*\binfinite\b", body) and not any(t in selector for t in TRANSIENT):
                offenders.append(name + " : " + selector[-90:])
    assert not offenders, offenders


def test_negative_a_pulsing_dot_would_be_reported():
    css = ".tdot{width:15px;border-radius:50%;animation:pulse 1.6s infinite}"
    found = [m.group(1) for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", css)
             if re.search(r"animation\s*:[^;]*\binfinite\b", m.group(2)) and not any(t in m.group(1) for t in TRANSIENT)]
    assert found == [".tdot"]


def test_every_api_read_has_a_maximum_delay():
    app = read("app.js")
    helper = app[app.index("const SOC_FETCH_TIMEOUT_MS"):app.index("\nconst esc=")]
    assert "AbortController" in helper and "ctl.abort()" in helper and "clearTimeout" in helper
    delay = int(re.search(r"const SOC_FETCH_TIMEOUT_MS=(\d+);", app).group(1))
    assert 5000 <= delay <= 30000
    kpi = read("app-kpi.js")
    assert "AbortController" in kpi and "signal:" in kpi
    assert int(re.search(r"KPI_TIMEOUT_MS = (\d+)", kpi).group(1)) <= 30000


def test_stuck_loading_placeholders_are_replaced_by_an_error_state():
    v3 = read("app-v3.js")
    limits = re.search(r"var LOAD_MAX_MS=(\d+),BUSY_MAX_MS=(\d+)", v3)
    assert limits and int(limits.group(1)) <= 30000 and int(limits.group(2)) <= 45000
    guard = v3[v3.index("function loadGuard"):v3.index("window.socLoadGuard")]
    assert "errBox(" in guard and 'aria-busy","false"' in guard and 'classList.remove("spin")' in guard
    assert "if(!document.hidden)loadGuard()" in v3 and "LOAD_SCAN_MS" in v3
    # chaque texte de chargement de la console est reconnu par le garde-fou
    js_pattern = re.search(r"var LOAD_RE=/(.+)/;", v3).group(1)
    recognised = re.compile(js_pattern)
    texts = set()
    for path in list(SOC.glob("app*.js")) + [SOC / "index.html"]:
        for text in re.findall(r"(?:Chargement|Calcul|Loading)[^<>\"'`]{0,140}?(?:…|\.\.\.)", path.read_text(encoding="utf-8")):
            texts.add(text.strip())
    assert texts
    assert [t for t in texts if not recognised.match(t)] == []


def test_page_loads_with_a_placeholder_never_swallow_errors():
    app = read("app.js")
    for call in ('j("/attack-graph").then(d=>renderTwin(d))', 'j("/fortiems").then(d=>renderEms(d))',
                 'j("/network").then(d=>renderNetwork(d))', 'j("/deploy").then(d=>renderDeploy(d))'):
        assert call + ".catch(()=>{})" not in app
        assert call + ".catch(pageFail(" in app


def test_automatic_refresh_is_silent_and_the_spinner_is_bounded():
    app = read("app.js")
    assert "loadAll({quiet:true,page:socCurPage()})" in app
    spin = app[app.index("function setSpin("):app.index("function refreshNow(")]
    assert "setTimeout(" in spin and "SOC_FETCH_TIMEOUT_MS" in spin
    refresh = app[app.index("async function loadAll("):app.index("\nlet TOPE=")]
    assert "Promise.all([" not in refresh, "un point d'API lent ne doit plus bloquer toute la page"


def test_globe_has_no_endless_rings():
    assert "ringsData([])" in read("app.js")


def test_service_worker_shell_matches_the_page_scripts():
    page = read("index.html")
    sw = read("sw.js")
    referenced = set(re.findall(r'"(/soc/app[\w-]*\.(?:js|css)\?v=\d+)"', page))
    shell = set(re.findall(r'"(/soc/app[\w-]*\.(?:js|css)\?v=\d+)"', sw))
    assert referenced and referenced <= shell, sorted(referenced - shell)
