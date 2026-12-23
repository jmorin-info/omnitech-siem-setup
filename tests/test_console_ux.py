"""Console SOC : cohérence de la coquille hors ligne, contrastes, menu groupé et garde-fous front (statique)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
ASSET = re.compile(r"/soc/(app[\w-]*\.(?:js|css))\?v=(\d+)")


def read(name):
    return (SOC / name).read_text(encoding="utf-8")


def luminance(hex_color):
    channels = [int(hex_color.lstrip("#")[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a, b):
    la, lb = sorted((luminance(a), luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def test_service_worker_shell_matches_index_versions():
    index = dict(ASSET.findall(read("index.html")))
    shell = dict(ASSET.findall(read("sw.js")))
    assert index, "no versioned asset found in index.html"
    assert index == {k: v for k, v in shell.items() if k in index}, "index.html and sw.js disagree on ?v="
    assert set(shell) <= set(index) | {"app-cases.js", "app-boot.js", "app-theme.js", "app-csp.js", "app-loader.js"}, set(shell) - set(index)


def test_heavy_libraries_survive_a_shell_version_bump():
    sw = read("sw.js")
    assert 'LIBS_CACHE = "soc-libs-' in sw
    # the purge on activation only targets shell caches, never the libraries cache
    assert 'k.startsWith("soc-shell-")' in sw and "soc-libs" not in re.search(r"activate.*?clients\.claim", sw, re.S).group(0)
    regex = re.search(r"LIB_RE = /(.*)/;", sw).group(1)
    for path in ("/soc/globe.gl.min.js", "/soc/cytoscape.min.js", "/soc/earth-night.jpg", "/soc/earth-topology.png"):
        assert re.search(regex.replace("\\/", "/"), path), path
    assert not re.search(regex.replace("\\/", "/"), "/soc/app.js")


def test_light_theme_small_text_and_badge_meet_aa():
    html = read("app-base.css")  # the base stylesheet was moved out of index.html (refonte lot 0)
    light = re.search(r"html\[data-theme=light\]\{([^}]*)\}", html).group(1)
    dim = re.search(r"--dim:(#[0-9a-f]{6})", light).group(1)
    for bg in ("#f4f6fa", "#f7f9fc", "#ffffff"):
        assert contrast(dim, bg) >= 4.5, (dim, bg)
    badge = re.search(r"#bnav \.bbadge\{[^}]*background:(#[0-9a-f]{6})", html).group(1)
    assert contrast(badge, "#ffffff") >= 4.5


def test_menu_is_grouped_and_keeps_every_route():
    html = read("index.html")
    nav = re.search(r'<nav id="nav">(.*?)</nav>', html, re.S).group(1)
    # a single grouping mechanism: app-professional.js builds the group titles at runtime
    assert "navsec" not in nav and "navsec" not in html and "navsec" not in read("app-professional.css")
    assert "navsec" not in read("app.js")
    assert 'groups.forEach' in read("app-professional.js") and 'pro-nav-label' in read("app-professional.js")
    pages = re.findall(r'<a[^>]*data-p="([a-z0-9-]+)"', nav)
    assert len(pages) == 19 and len(set(pages)) == 19
    assert {"overview", "incidents", "entities", "soar", "ops", "globe", "modules", "kpi"} <= set(pages)
    assert 'data-i18n="nav_modules"' in nav


def test_local_storage_access_is_guarded_in_app_js():
    js = read("app.js")
    for line in js.splitlines():
        if "localStorage." in line:
            assert "try{" in line, line.strip()[:120]


def test_charts_are_updated_in_place_and_follow_the_theme():
    js = read("app.js")
    assert 'old.update("none")' in js and "old.canvas===cv" in js
    assert 'attributeFilter:["data-theme"]' in js and "socLight()" in js
    assert 'borderColor:"#22d3ee"' not in js


def test_globe_is_paused_off_page_and_respects_reduced_motion():
    js = read("app.js")
    assert "pauseAnimation" in js and "resumeAnimation" in js and "visibilitychange" in js
    assert "prefers-reduced-motion" in js


def test_false_positive_feedback_is_explicit():
    js = read("app.js")
    assert 'title:"FP"' not in js and 'toastInfo("FP' not in js
    assert "markFP.busy" in js and "socErrText(x2.status" in js


def test_login_distinguishes_lockout_and_disables_the_button():
    js = read("app.js")
    block = js[js.index("function login("):js.index("function logout(")]
    assert "r.status===429" in block and "r.status>=500" in block and "login.busy" in block and "fb.disabled=true" in block
    assert 'id="lerr" role="alert"' in read("index.html")


def test_entity_dossier_ignores_stale_responses():
    js = read("app.js")
    assert "const tok=++ENT_TOK" in js and js.count("if(tok!==ENT_TOK)return;") == 3  # dossier, sign-in panel error, investigation error


def test_background_timers_skip_hidden_tabs():
    assert 'if(!document.hidden&&$("#clock"))' in read("app.js")
    assert "if(!document.hidden)tickUpd()" in read("app.js")
    assert "if(!document.hidden)loadGuard()" in read("app-v3.js")


def test_error_text_hides_technical_codes():
    js = read("app.js")
    for code in ("forbidden", "rate_limited", "search_unavailable", "kpi_unavailable"):
        assert code in js[js.index("function socErrText"):js.index("window.socErrText")]
    assert "errText(e.message)" in read("app-admin.js") and "h(e.message)" not in read("app-admin.js")