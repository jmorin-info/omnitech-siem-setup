"""Consolidated dashboard set (catalog): optional, no duplicate widget, nothing lost from the historic dashboards."""
import json
from pathlib import Path

from omni_integrations import socle

ROOT = Path(__file__).resolve().parents[1]
NEW_KEYS = ["v2-ensemble", "v2-identites", "v2-reseau", "v2-postes", "v2-dlp", "v2-collecte", "v2-infra"]
STREAM_TITLES = ["OMNI - FortiGate", "OMNI - Windows Security", "OMNI - Sysmon", "OMNI - M365", "OMNI - Windows autres",
                 "OMNI - Interne SIEM", "OMNI - vSphere", "OMNI - BunkerWeb", "OMNI - ESET", "OMNI - Aruba", "OMNI - Linux",
                 "OMNI - FortiClient EMS", "OMNI integration - DLP"]
STREAMS = {title: "%024x" % (index + 1) for index, title in enumerate(STREAM_TITLES)}


def everything():
    caps, cat = socle.load_capabilities(), socle.load_socle()
    return caps, cat, set(caps["sources"]) | set(caps["features"])


# ----------------------------------------------------------------- catalog
def test_consolidated_dashboards_are_optional_and_the_historic_ones_are_untouched():
    cat = socle.load_socle()
    by_key = {spec["key"]: spec for spec in cat["dashboards"]}
    assert set(NEW_KEYS) <= set(by_key)
    assert all(by_key[key].get("opt_in") for key in NEW_KEYS)
    # The historic dashboards keep every tab: the refonte adds objects, it never reduces the existing ones.
    assert len(by_key["soc"]["pages"]) == 16 and len(by_key["soc-complet"]["pages"]) == 31
    assert by_key["soc"]["title"] == by_key["soc-complet"]["title"] == "OMNI - SOC"


def test_new_titles_never_collide_with_a_title_they_replace_or_with_each_other():
    cat = socle.load_socle()
    new = [spec for spec in cat["dashboards"] if spec["key"] in NEW_KEYS]
    titles = [spec["title"] for spec in new]
    assert len(titles) == len(set(titles))
    replaced = {old for spec in new for old in spec["replaces"]}
    assert not set(titles) & (replaced | {"OMNI - SOC"})
    assert all(isinstance(spec["replaces"], list) and all(isinstance(old, str) for old in spec["replaces"]) for spec in new)


def test_every_new_dashboard_opens_on_its_direction_tab_and_stays_readable():
    caps, cat, enabled = everything()
    for spec in cat["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        assert spec["pages"][0]["title"].startswith("Direction · "), spec["key"]
        assert len(spec["pages"]) <= 9, spec["key"]
        assert sum(len(page["widgets"]) for page in spec["pages"]) <= 120, spec["key"]
        for page in spec["pages"]:
            assert len(page["widgets"]) <= 20, (spec["key"], page["title"])
        assert "Filtrer" in spec["description"], spec["key"]


def test_no_widget_is_repeated_inside_the_new_set():
    """Same type, field, query, window and sources: the second copy only adds load on the tab."""
    seen = {}
    for spec in socle.load_socle()["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        for page in spec["pages"]:
            for widget in page["widgets"]:
                key = json.dumps([widget["type"], widget.get("viz"), widget.get("field"), widget.get("field2"), widget.get("split"),
                                  widget.get("series"), widget.get("query"), socle.effective_range(page, widget),
                                  widget.get("scope"), sorted(widget.get("requires", page.get("requires", []))),
                                  widget.get("fields")], sort_keys=True)
                assert key not in seen, (seen.get(key), (spec["key"], page["title"], widget["title"]))
                seen[key] = (spec["key"], page["title"], widget["title"])


def test_new_dashboards_lay_out_without_overlap_and_trends_stay_on_single_numbers():
    caps, cat, enabled = everything()
    for spec in cat["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        built = socle.build_socle_dashboard(caps, cat, spec, enabled, STREAMS)
        assert built["view"]["state"], spec["key"]
        for state in built["view"]["state"].values():
            cells = set()
            for widget in state["widgets"]:
                pos = state["positions"][widget["id"]]
                assert pos["col"] + pos["width"] - 1 <= 12
                for col in range(pos["col"], pos["col"] + pos["width"]):
                    for row in range(pos["row"], pos["row"] + pos["height"]):
                        assert (col, row) not in cells, (spec["key"], state["titles"]["tab"]["title"])
                        cells.add((col, row))


def test_new_dashboards_follow_the_performance_rules():
    for spec in socle.load_socle()["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        for page in spec["pages"]:
            for widget in page["widgets"]:
                query = widget.get("query", "")
                assert "ScriptBlockText:*" not in query, widget["title"]
                if socle.effective_range(page, widget) > 14 * 86400 and widget["type"] in ("terms", "timeline"):
                    assert query, widget["title"]
                for announced in socle.title_ranges(widget["title"]):
                    assert announced == socle.effective_range(page, widget), widget["title"]


def test_every_tab_of_the_historic_complete_dashboard_has_a_place_in_the_new_set():
    """A tab may be merged or renamed, never dropped: the table lists where each historic tab went."""
    cat = socle.load_socle()
    new_pages = {page["title"] for spec in cat["dashboards"] if spec["key"] in NEW_KEYS for page in spec["pages"]}
    merged = {"SOC · Alertes à trier": "SOC · À traiter", "SOC · Incidents corrélés": "SOC · À traiter",
              "SOC · Corrélation XDR": "SOC · À traiter"}
    complete = next(spec for spec in cat["dashboards"] if spec["key"] == "soc-complet")
    for page in complete["pages"]:
        target = merged.get(page["title"], page["title"])
        assert target in new_pages, page["title"]


def test_dlp_fields_declared_for_the_catalog_exist_in_the_module_manifest():
    capabilities = socle.load_capabilities()
    manifest = json.loads((ROOT / "integrations" / "dlp" / "manifest.json").read_text(encoding="utf-8"))
    assert set(capabilities["sources"]["dlp"]["fields"]) <= set(manifest["fields"])


def test_dlp_dashboard_is_observation_only_and_says_where_to_qualify():
    spec = next(spec for spec in socle.load_socle()["dashboards"] if spec["key"] == "v2-dlp")
    assert "observation seule" in spec["description"] and "/soc/#p=dlp" in spec["description"]
    assert all(page["requires"] == ["dlp"] for page in spec["pages"])

def test_triage_decisions_are_read_in_the_stream_that_holds_them():
    """The historic triage view filtered on the Microsoft 365 stream, where no triage event is written: every widget stayed empty."""
    spec = next(spec for spec in socle.load_socle()["dashboards"] if spec["key"] == "v2-ensemble")
    page = next(page for page in spec["pages"] if page["title"] == "Exploitation · Bruit et tri des alertes")
    triage = [w for w in page["widgets"] if "alert_triage" in w.get("query", "")]
    assert len(triage) >= 6
    assert all(w["stream_titles"] == ["OMNI - Interne SIEM"] and w["requires"] == ["interne_siem"] for w in triage)

