"""Socle SOC : dashboards et console pilotés par les sources que le site active."""
import copy
import json
from pathlib import Path
import re

import pytest

from omni_integrations import socle

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile" / "soc"
# Site type : Windows (Sécurité, Sysmon, autres, inventaire) + pare-feu WatchGuard, rien d'autre.
SITE = {"schema_version": 1, "integrations": {"watchguard": {"source_input": "a" * 24, "dashboards": {}}},
        "site": {"sources": ["windows_security", "sysmon", "windows", "inventory"], "features": ["deploy_kit"],
                 "inputs": {"b" * 24: "Winlogbeat"}}}
STREAMS = {"OMNI - Windows Security": "1" * 24, "OMNI - Sysmon": "2" * 24, "OMNI - Windows autres": "3" * 24,
           "OMNI integration - WatchGuard Firebox": "4" * 24, "OMNI - FortiGate": "5" * 24}


def profile(tmp_path, data=SITE):
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return socle.load_site_profile(path)


def build(prof):
    caps, cat = socle.load_capabilities(), socle.load_socle()
    return socle.build_socle_dashboard(caps, cat, cat["dashboards"][0], prof["enabled"], STREAMS)


def test_catalog_contract_is_valid():
    result = socle.validate_socle()
    assert result["widgets"] > 40 and result["console_pages"] >= 19


@pytest.mark.parametrize("change,message", [
    (lambda w: w.update(field="m365_type"), "never produced"),
    (lambda w: w.update(requires=["unknown_source"]), "unknown capability"),
    (lambda w: w.update(type="script"), "unknown widget type"),
    (lambda w: (w.pop("requires"), w.pop("scope", None)), "must declare requires"),
    (lambda w: w.update(series=["count()", "eval(x)"]), "Unsupported widget series"),
    (lambda w: w.update(title="Messages reçus (7 j)"), "title announces 604800 s but the widget covers 86400 s"),
    (lambda w: w.update(sort_by="card(host)"), "sort_by must name one of the widget series"),
    (lambda w: w.update(sort_dir="up"), "sort_dir must be asc or desc"),
    (lambda w: w.update(trend="up"), "trend is for single numbers"),
    (lambda w: w.update(type="terms", field="host", query="_exists_:host", trend="lower"), "trend is for single numbers"),
    (lambda w: (w.update(type="terms", field="alert_tag"), w.pop("query", None)), "sparse field without a selective query"),
])
def test_contract_refuses_widgets_that_depend_on_absent_data(change, message):
    caps, cat = socle.load_capabilities(), copy.deepcopy(socle.load_socle())
    page = next(p for p in cat["dashboards"][0]["pages"] if p["title"] == "Direction · Synthèse")
    change(page["widgets"][1])
    problems = socle.check_socle(caps, cat)
    assert any(message in " ".join(p) for p in problems), problems


def test_site_without_source_list_keeps_legacy_behaviour(tmp_path):
    prof = profile(tmp_path, {"schema_version": 1})
    assert prof["legacy"] and "m365" in prof["enabled"] and "soar" in prof["enabled"]


@pytest.mark.parametrize("site", [{"sources": ["unknown"]}, {"features": ["teleport"]}, {"dashboards": {"soc": "bad"}},
                                  {"inputs": {"x": "y"}}, {"location": {"lat": 120, "lng": 0}}])
def test_invalid_site_configuration_is_refused(tmp_path, site):
    with pytest.raises(ValueError):
        profile(tmp_path, {"schema_version": 1, "site": site})


def test_only_pages_and_widgets_of_enabled_sources_are_published(tmp_path):
    prof = profile(tmp_path)
    assert "watchguard" in prof["enabled"]          # activée par son module d'intégration
    built = build(prof)
    tabs = [s["titles"]["tab"]["title"] for s in built["view"]["state"].values()]
    assert tabs == ["Direction · Synthèse", "SOC · Détections et alertes", "SOC · Identité AD", "SOC · Comptes à privilèges",
                    "SOC · Postes et serveurs Windows", "SOC · Réseau (pare-feu)", "SOC · VPN et exposition",
                    "SOC · Investigation", "Chasse · Pistes de chasse", "Exploitation · Collecte et santé",
                    "Exploitation · Comptes et conformité"]
    titles = {w["title"] for _, w, _, _ in built["widgets"]}
    assert "Blocages du pare-feu (24 h)" in titles and "Blocages du pare-feu FortiGate (24 h)" not in titles
    assert not any(w.get("requires") and set(w["requires"]) <= {"detections", "m365", "fortigate"} for _, w, _, _ in built["widgets"])
    allowed = {STREAMS[t] for t in ("OMNI - Windows Security", "OMNI - Sysmon", "OMNI - Windows autres",
                                    "OMNI integration - WatchGuard Firebox")}
    for state in built["view"]["state"].values():
        cells = set()
        for widget in state["widgets"]:
            title = state["titles"]["widget"][widget["id"]]
            spec = next(w for _, w, _, _ in built["widgets"] if w["title"] == title)
            # Jamais d'élargissement silencieux à tous les streams : seuls les widgets « all » le sont.
            assert widget["streams"] or spec.get("scope") == "all", title
            assert set(widget["streams"]) <= allowed
            pos = state["positions"][widget["id"]]
            for col in range(pos["col"], pos["col"] + pos["width"]):
                for row in range(pos["row"], pos["row"] + pos["height"]):
                    assert (col, row) not in cells, "chevauchement : " + title
                    cells.add((col, row))
            assert pos["col"] + pos["width"] - 1 <= 12


def test_every_received_input_has_a_collection_view(tmp_path):
    built = build(profile(tmp_path))
    collecte = [w for page, w, _, _ in built["widgets"] if page == "Exploitation · Collecte et santé"]
    assert any(w.get("field") == "gl2_source_input" and w.get("scope") == "all" for w in collecte)
    assert any(w["type"] == "messages" and w.get("scope") == "all" for w in collecte)


def test_source_without_its_stream_is_narrowed_by_event_source(tmp_path):
    caps, cat = socle.load_capabilities(), socle.load_socle()
    streams = {k: v for k, v in STREAMS.items() if k != "OMNI integration - WatchGuard Firebox"}
    built = socle.build_socle_dashboard(caps, cat, cat["dashboards"][0], profile(tmp_path)["enabled"], streams)
    state = next(iter(built["view"]["state"].values()))
    wg = [w for w in state["widgets"] if state["titles"]["widget"][w["id"]] == "Blocages du pare-feu (24 h)"][0]
    assert wg["streams"] == [] and "event_source:(watchguard)" in wg["query"]["query_string"]


def test_console_pages_cover_the_navigation_and_new_assets_are_published():
    caps = socle.load_capabilities()
    html = (SOC / "index.html").read_text(encoding="utf-8")
    nav = set(re.findall(r'<a[^>]*data-p="([a-z0-9-]+)"', html))
    assert nav and nav <= set(caps["console_pages"]), nav - set(caps["console_pages"])
    assert '/soc/app-site.js?v=' in html and "/soc/app-site.js?v=" in (SOC / "sw.js").read_text(encoding="utf-8")
    script = (SOC / "app-site.js").read_text(encoding="utf-8")
    assert "innerHTML" not in script and " on" not in re.sub(r"[^<]*", "", script)


@pytest.fixture
def site_api(api, tmp_path, monkeypatch):
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps(SITE), encoding="utf-8")
    monkeypatch.setattr(api, "SITE_CONFIG_FILE", str(path))
    api._SITE_CACHE.update(key=None, data=None)
    return api


def test_console_hides_pages_of_absent_sources_and_flags_missing_detections(site_api, monkeypatch):
    monkeypatch.setattr(site_api, "_alerts_seen", lambda days=30: False)
    site = site_api.get_site()
    assert not site["legacy"]
    hidden = {k for k, v in site["pages"].items() if not v["visible"]}
    assert hidden == {"graph", "twin", "ems", "network", "leaks", "soar"}
    assert site["pages"]["deploy"]["visible"] and site["pages"]["globe"]["visible"]
    assert site["pages"]["detections"]["notice"] and site["detections"]["configured"] is False
    assert set(site["kpis_unavailable"]) == {"incidents_critiques_7j", "hotes_risque_ueba", "kev_exposees", "correspondances_ti_24h"}


def test_alerts_produced_without_site_update_clear_the_detection_notice(site_api, monkeypatch):
    monkeypatch.setattr(site_api, "_alerts_seen", lambda days=30: True)
    assert site_api.get_site()["pages"]["detections"]["notice"] is None


def test_unconfigured_kpis_are_null_not_zero(site_api, monkeypatch):
    monkeypatch.setattr(site_api, "_kpis_raw", lambda: {"alertes_24h": 5, "incidents_critiques_7j": 0,
                                                        "hotes_risque_ueba": 0, "kev_exposees": 0})
    kpis = site_api.get_kpis()
    assert kpis == {"alertes_24h": 5, "incidents_critiques_7j": None, "hotes_risque_ueba": None, "kev_exposees": None}


def test_health_expects_site_sources_and_lists_every_input(site_api, monkeypatch):
    assert site_api._site_expected_sources()["watchguard"] == 15
    def search(index, body):
        bucket = {"key": "b" * 24, "doc_count": 7, "last": {"value_as_string": "2026-11-28T09:00:00Z"},
                  "raw": {"doc_count": 1},
                  "src": {"buckets": [{"key": "host1", "doc_count": 7}]}, "es": {"buckets": [{"key": "sysmon", "doc_count": 6}]},
                  "doc": {"hits": {"hits": [{"_source": {"message": "x", "gl2_source_input": "b" * 24, "user": "u", "host": "h"}}]}}}
        if "_request_cache" not in body:          # 23/12/2026 : le comptage des 24 h est une requête à part
            return {"hits": {"total": {"value": 3}, "hits": []},
                    "aggregations": {"inp": {"buckets": [{"key": "b" * 24, "doc_count": 3}]}}}
        return {"hits": {"total": {"value": 7}, "hits": []}, "aggregations": {"inp": {"buckets": [bucket]}}}
    monkeypatch.setattr(site_api, "os_search", search)
    row = site_api.get_inputs_collect()[0]
    assert row["label"] == "Winlogbeat" and row["n_24h"] == 3 and row["unnormalized_7d"] == 1
    assert row["fields"] == ["host", "user"]


def test_broken_site_configuration_keeps_everything_visible(api, tmp_path, monkeypatch):
    path = tmp_path / "integrations.json"
    path.write_text('{"schema_version": 1, "site": {"sources": ["nope"]}}', encoding="utf-8")
    monkeypatch.setattr(api, "SITE_CONFIG_FILE", str(path))
    api._SITE_CACHE.update(key=None, data=None)
    site = api.get_site()
    assert site["legacy"] and site["error"] and all(v["visible"] for v in site["pages"].values())


def test_discovery_maps_decorated_input_titles_and_counts_raw_messages(monkeypatch):
    class Client:
        def call(self, method, path, body=None):
            if path == "/system/inputs":
                return {"inputs": [{"id": "c" * 24, "title": "Pare-feu"}]}
            field = body["group_by"][0]["field"]
            rows = {"event_source": [["watchguard", 9], ["(Empty Value)", 4]],
                    "gl2_source_input": [["Pare-feu", 9], ["d" * 24, 4]]}[field]
            return {"datarows": rows}
    result = socle.discover_sources(Client())
    assert result["proposed_sources"] == ["watchguard"] and result["unnormalized_messages"] == 4
    assert result["inputs"] == [{"id": "c" * 24, "title": "Pare-feu", "messages": 9},
                                {"id": "d" * 24, "title": "(entrée supprimée)", "messages": 4}]


def test_console_check_reports_hidden_pages_and_fails_on_visible_errors(site_api, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("console_check", ROOT / "tools" / "omni-console-check.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    monkeypatch.setattr(site_api, "_alerts_seen", lambda days=30: False)
    monkeypatch.setattr(site_api, "_load_roles", lambda: {})
    monkeypatch.setattr(site_api, "SOC_ADMINS", set())
    for page, readers in tool.PAGES.items():
        for name in readers:
            monkeypatch.setattr(site_api, name, lambda *a, **k: {"total": 1})
    missing_admin = tool.check(site_api)
    assert missing_admin["failures"] == 1 and missing_admin["administrators_problem"]
    monkeypatch.setattr(site_api, "SOC_ADMINS", {"alice"})
    for page, readers in tool.PAGES.items():
        for name in readers:
            monkeypatch.setattr(site_api, name, lambda *a, **k: {"total": 1})
    result = tool.check(site_api)
    states = {p["page"]: p["status"] for p in result["pages"]}
    assert result["failures"] == 0 and states["ems"] == "hidden" and states["health"] == "ok"
    def broken(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(site_api, "get_health", broken)
    assert tool.check(site_api)["failures"] == 1


def test_detections_and_threat_intel_pages_follow_the_site_features(tmp_path):
    site = json.loads(json.dumps(SITE))
    site["site"]["features"] += ["detections", "threat_intel"]
    built = build(profile(tmp_path, site))
    tabs = [s["titles"]["tab"]["title"] for s in built["view"]["state"].values()]
    assert "Chasse · ATT&CK" in tabs and "Chasse · Menaces (threat intel)" in tabs
    titles = {w["title"] for _, w, _, _ in built["widgets"]}
    assert {"Détections du socle (24 h)", "Correspondances threat intel (24 h)", "Décisions du tri (rodage, mail, récapitulatif, 7 j)"} <= titles
    without = build(profile(tmp_path))
    assert not {w["title"] for _, w, _, _ in without["widgets"]} & {"Détections du socle (24 h)", "Correspondances threat intel (24 h)"}


def test_threat_intel_kpi_is_null_without_the_feature(site_api, monkeypatch):
    monkeypatch.setattr(site_api, "_kpis_raw", lambda: {"alertes_24h": 1, "correspondances_ti_24h": 0})
    assert site_api.get_kpis()["correspondances_ti_24h"] is None


def test_optional_complete_dashboard_is_published_only_when_bound(tmp_path):
    class Client:
        def call(self, method, path, body=None):
            if path.startswith("/views?"):
                return {"views": [{"id": "e" * 24, "title": "OMNI - SOC", "type": "DASHBOARD"}]}
            if path == "/streams":
                return {"streams": [{"id": v, "title": k} for k, v in STREAMS.items()]}
            raise AssertionError(path)
    plain = socle.plan_socle(Client(), profile(tmp_path))
    assert [d["key"] for d in plain["dashboards"]] == ["soc"]
    site = json.loads(json.dumps(SITE))
    site["site"]["dashboards"] = {"soc-complet": "e" * 24}
    bound = socle.plan_socle(Client(), profile(tmp_path, site))
    assert [(d["key"], d["view_id"]) for d in bound["dashboards"]] == [("soc-complet", "e" * 24)]


def test_complete_dashboard_keeps_historic_streams_positions_and_included_pages():
    caps, cat = socle.load_capabilities(), socle.load_socle()
    spec = next(s for s in cat["dashboards"] if s["key"] == "soc-complet")
    titles = [p["title"] for p in spec["pages"]]
    assert {"Exploitation · Collecte par source", "Chasse · Menaces (threat intel)"} <= set(titles) and len(titles) == len(set(titles))
    every = set(caps["sources"]) | set(caps["features"])
    streams = {t: "%024x" % i for i, t in enumerate(["OMNI - FortiGate", "OMNI - Windows Security", "OMNI - Sysmon", "OMNI - M365",
                                                      "OMNI - Windows autres", "OMNI - Interne SIEM", "OMNI - Aruba"])}
    built = socle.build_socle_dashboard(caps, cat, spec, every, streams)
    page = next(p for p in spec["pages"] if p.get("stream_titles"))
    state = next(s for s in built["view"]["state"].values() if s["titles"]["tab"]["title"] == page["title"])
    allowed = {streams[t] for t in page["stream_titles"] if t in streams}
    assert all(set(w["streams"]) <= allowed and w["streams"] for w in state["widgets"])


PATHS = ("Direction · ", "SOC · ", "Chasse · ", "Exploitation · ", "Intégration · ")


def test_tabs_follow_the_reading_paths_in_order():
    for spec in socle.load_socle()["dashboards"]:
        titles = [p["title"] for p in spec["pages"]]
        ranks = [next(i for i, prefix in enumerate(PATHS) if title.startswith(prefix)) for title in titles]
        assert ranks == sorted(ranks) and ranks[0] == 0, titles


def test_detail_widgets_are_message_lists_and_titles_tell_the_window():
    for spec in socle.load_socle()["dashboards"]:
        for page in spec["pages"]:
            for widget in page["widgets"]:
                if "détail" in widget["title"].lower():
                    assert widget["type"] == "messages", (page["title"], widget["title"])
                for announced in socle.title_ranges(widget["title"]):
                    assert announced == socle.effective_range(page, widget), widget["title"]


def test_console_palette_colours_tables_and_breakdowns():
    caps, cat = socle.load_capabilities(), socle.load_socle()
    spec = next(s for s in cat["dashboards"] if s["key"] == "soc-complet")
    streams = {t: "%024x" % i for i, t in enumerate(sorted({t for p in spec["pages"] for t in p.get("stream_titles", [])}))}
    built = socle.build_socle_dashboard(caps, cat, spec, set(caps["sources"]) | set(caps["features"]), streams)
    rules = [r for s in built["view"]["state"].values() for r in s["formatting"]["highlighting"]]
    palette = json.loads((ROOT / "integrations" / "palette.json").read_text(encoding="utf-8"))
    assert {"field": "severity", "value": "critical", "condition": "equal",
            "color": {"type": "static", "color": palette["colors"]["critical"]}} in rules
    assert all(re.fullmatch(r"#[0-9a-f]{6}", r["color"]["color"]) for r in rules)
    tables = [w for s in built["view"]["state"].values() for w in s["widgets"] if w["type"] == "aggregation"]
    sorted_asc = [w for w in tables if any(item.get("direction") == "Ascending" for item in w["config"].get("sort", []))]
    assert sorted_asc, "the silent-host table must list the oldest last message first"


def test_trend_numbers_use_the_native_previous_period_search_type():
    caps, cat = socle.load_capabilities(), socle.load_socle()
    spec = next(s for s in cat["dashboards"] if s["key"] == "soc-complet")
    streams = {t: "%024x" % i for i, t in enumerate(sorted({t for p in spec["pages"] for t in p.get("stream_titles", [])}))}
    built = socle.build_socle_dashboard(caps, cat, spec, set(caps["sources"]) | set(caps["features"]), streams)
    types = {t["id"]: t for q in built["search"]["queries"] for t in q["search_types"]}
    trended = [(w, s["widget_mapping"][w["id"]]) for s in built["view"]["state"].values() for w in s["widgets"]
               if (w.get("config") or {}).get("visualization_config", {}).get("trend")]
    assert trended
    for widget, mapping in trended:
        chart, trend = (types[i] for i in mapping)
        assert chart["name"] == "chart" and trend["name"] == "trend"
        assert trend["timerange"] == {"type": "offset", "source": "search_type", "id": chart["id"]}
        assert widget["config"]["visualization_config"]["trend_preference"] in ("LOWER", "HIGHER", "NEUTRAL")
    # Les autres parcours n'en portent pas : le coût reste limité aux synthèses et au SOC.
    for page in spec["pages"]:
        if not page["title"].startswith(("Direction · ", "SOC · ")):
            assert not any(w.get("trend") for w in page.get("widgets", [])), page["title"]


def test_complete_dashboard_tabs_stay_under_the_opensearch_timeout_budget():
    """Known costly patterns stay out of the catalog: leading wildcards on script text, unscoped 30-day scans."""
    spec = next(s for s in socle.load_socle()["dashboards"] if s["key"] == "soc-complet")
    for page in spec["pages"]:
        for widget in page["widgets"]:
            query = widget.get("query", "")
            assert "ScriptBlockText:*" not in query, widget["title"]
            if socle.effective_range(page, widget) > 14 * 86400 and widget["type"] in ("terms", "timeline"):
                assert query, widget["title"]
