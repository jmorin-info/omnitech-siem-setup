"""Widget-by-widget proof of the consolidated dashboards: every historic widget has a row saying where it went."""
import copy
import json
import re
from pathlib import Path

import pytest

from omni_integrations import socle

ROOT = Path(__file__).resolve().parents[1]
NEW_KEYS = ["v2-ensemble", "v2-identites", "v2-reseau", "v2-postes", "v2-dlp", "v2-collecte", "v2-infra"]
ORDER = ["Direction", "SOC", "Chasse", "Exploitation", "Intégration"]
STREAMS = {title: "%024x" % (index + 1) for index, title in enumerate(
    ["OMNI - Windows Security", "OMNI - Sysmon", "OMNI - Windows autres", "OMNI - Interne SIEM", "OMNI integration - DLP"])}


def table():
    return socle.load_socle(), socle.load_migration()


def problems_after(change):
    cat, migration = copy.deepcopy(table())
    change(cat, migration)
    return socle.check_migration(cat, migration)


def spec_of(cat, key):
    return next(spec for spec in cat["dashboards"] if spec["key"] == key)


# ----------------------------------------------------------------- the table
def test_every_historic_widget_has_a_row_and_the_offline_contract_checks_it():
    cat, migration = table()
    assert socle.check_migration(cat, migration) == []
    assert socle.validate_socle()["dashboards"] == len(cat["dashboards"])
    for key, expected in (("soc", 130), ("soc-complet", 410)):
        assert sum(1 for row in migration["rows"] if row["from"] == key) == expected
    assert sum(view["widgets"] for view in migration["views"].values()) == 214


def test_a_historic_widget_without_a_row_fails_the_contract():
    def drop_a_row(cat, migration):
        migration["rows"] = [row for row in migration["rows"] if (row["from"], row["widget"]) != ("soc-complet", "Hôtes Windows")]
    assert any("historic widget without a row" in problem and "Hôtes Windows" in problem for problem in problems_after(drop_a_row))

    def add_a_widget(cat, migration):
        page = spec_of(cat, "soc-complet")["pages"][0]
        page["widgets"].append(dict(page["widgets"][0], title="Nouveau widget historique"))
    assert any("Nouveau widget historique: historic widget without a row" in problem for problem in problems_after(add_a_widget))

    def drop_a_view_row(cat, migration):
        migration["rows"] = [row for row in migration["rows"] if (row["from"], row["widget"]) != ("OMNI - DLP", "Partages")]
    assert any(problem.startswith("OMNI - DLP: 28 rows for 29 widgets") for problem in problems_after(drop_a_view_row))


def test_the_views_read_in_graylog_are_those_the_new_dashboards_replace():
    cat, migration = table()
    replaced = {old for spec in cat["dashboards"] for old in spec.get("replaces", [])}
    assert replaced == set(migration["views"])
    assert migration["same_as_catalog"]["OMNI - SOC"] == {"key": "soc-complet", "tabs": 31, "widgets": 410}


def test_nothing_of_the_displayed_dashboard_is_retired_and_every_retirement_says_why():
    _, migration = table()
    retired = [row for row in migration["rows"] if row["fate"] == "retired"]
    assert not [row for row in retired if row["from"] == "soc-complet"]
    assert all(len(row["note"]) > 30 and not row["to"] for row in retired)
    # Outside the generic dashboard (never displayed where the complete one is bound), four widgets are retired on purpose.
    assert sorted(row["widget"] for row in retired if row["from"] != "soc") == [
        "Contrôle : 27/32 non reconnus, par fournisseur", "Contrôle : coupures sans type de carte",
        "Vulnérabilités dev : failles exploitées (KEV)", "Vulnérabilités dev : priorité 1 (dernière veille)"]


def test_a_carried_widget_measures_the_same_thing_and_a_merged_one_points_at_real_widgets():
    def change_the_target(cat, migration):
        page = next(page for page in spec_of(cat, "v2-collecte")["pages"] if page["title"] == "Exploitation · Santé de la collecte")
        next(w for w in page["widgets"] if w["title"] == "Hôtes Windows qui remontent (24 h)")["query"] = "event_source:sysmon"
    assert any("carried but the target measures something else" in problem for problem in problems_after(change_the_target))

    def rename_a_target(cat, migration):
        page = next(page for page in spec_of(cat, "v2-ensemble")["pages"] if page["title"] == "SOC · À traiter")
        next(w for w in page["widgets"] if w["title"] == "Répartition par sévérité")["title"] = "Autre titre"
    assert any("target not in the consolidated set" in problem for problem in problems_after(rename_a_target))

    def pin_the_window(cat, migration):
        page = next(page for page in spec_of(cat, "v2-ensemble")["pages"] if page["title"] == "SOC · À traiter")
        next(w for w in page["widgets"] if w["title"] == "Répartition par sévérité")["range"] = 3600
    assert any("window=tab needs targets that follow the time selector" in problem for problem in problems_after(pin_the_window))


def test_restored_widgets_are_in_the_new_set_once():
    cat = socle.load_socle()
    titles = [(spec["key"], widget["title"]) for spec in cat["dashboards"] if spec["key"] in NEW_KEYS for page in spec["pages"] for widget in page["widgets"]]
    for wanted in [("v2-identites", "Échecs M365 par compte et cause (24 h)"), ("v2-collecte", "Hôtes Windows qui remontent (24 h)"),
                   ("v2-collecte", "Contrôles de santé en échec (24 h)"), ("v2-collecte", "Événements système de Graylog - détail (7 j)"),
                   ("v2-ensemble", "Incidents corrélés (24 h)"), ("v2-ensemble", "Scores UEBA : entité x heure (7 j)"),
                   ("v2-identites", "NTLM : machines sources, à réduire (24 h)"), ("v2-reseau", "Segmentation : refus entre zones internes (24 h)"),
                   ("v2-postes", "Deuxième processus le plus gourmand lors des alertes (7 j)")]:
        assert titles.count(wanted) == 1, wanted


# ----------------------------------------------------------------- covers
def test_covers_is_declared_by_the_dashboards_that_hold_the_widgets_and_only_for_a_fully_carried_dashboard():
    cat, migration = table()
    declared = {spec["key"]: spec.get("covers") for spec in cat["dashboards"] if spec["key"] in NEW_KEYS}
    assert declared == {"v2-ensemble": ["soc-complet"], "v2-identites": ["soc-complet"], "v2-reseau": ["soc-complet"], "v2-postes": ["soc-complet"],
                        "v2-collecte": ["soc-complet"], "v2-infra": ["soc-complet"], "v2-dlp": None}
    # Each tab of the covered dashboard lands, widget by widget, in a dashboard that declares it.
    holders = {key for key, covers in declared.items() if covers}
    for page in spec_of(cat, "soc-complet")["pages"]:
        rows = [row for row in migration["rows"] if row["from"] == "soc-complet" and row["tab"] == page["title"]]
        assert len(rows) == len(page["widgets"]) and all(row["to"] and {t["dashboard"] for t in row["to"]} <= holders for row in rows), page["title"]

    def claim_the_generic_one(cat, migration):
        spec_of(cat, "v2-ensemble")["covers"] = ["soc", "soc-complet"]
    assert any(problem.startswith("soc: declared as covered while") for problem in problems_after(claim_the_generic_one))

    def forget_one(cat, migration):
        spec_of(cat, "v2-infra")["covers"] = []
    assert any(problem.startswith("soc-complet: covers says") for problem in problems_after(forget_one))


class Graylog:
    """Simulated API (GET only): the view titled OMNI - SOC shows the given tabs."""

    def __init__(self, tabs, widgets=None):
        self.state = {"q%d" % i: {"titles": {"tab": {"title": tab}, "widget": {"w%d" % i: (widgets or {}).get(tab, "x")}},
                                  "widgets": [{"id": "w%d" % i}]} for i, tab in enumerate(tabs)}
        self.calls = []

    def call(self, method, path, body=None):
        self.calls.append(method)
        if path.startswith("/views?"):
            return {"views": [{"id": "a" * 24, "title": "OMNI - SOC", "type": "DASHBOARD"}]}
        if path == "/streams":
            return {"streams": [{"id": value, "title": key} for key, value in STREAMS.items()]}
        return {"id": "a" * 24, "title": "OMNI - SOC", "type": "DASHBOARD", "search_id": "s" * 24, "state": self.state}


def site(tmp_path, **settings):
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps({"schema_version": 1, "site": dict(
        {"sources": ["windows_security", "sysmon", "windows", "interne_siem"], "features": ["detections"], "modules": ["dlp"]}, **settings)}), encoding="utf-8")
    return socle.load_site_profile(path)


def test_the_generic_dashboard_cannot_be_set_aside_where_it_is_the_one_on_screen(tmp_path):
    cat = socle.load_socle()
    both = site(tmp_path, publish_dashboards=NEW_KEYS, retired_dashboards=["soc", "soc-complet"])
    generic = [page["title"] for page in socle.select_pages(spec_of(cat, "soc"), both["enabled"])]
    complete = [page["title"] for page in socle.select_pages(spec_of(cat, "soc-complet"), both["enabled"])]
    with pytest.raises(ValueError, match="soc but no published dashboard replaces its tabs, and it is the dashboard displayed"):
        socle.plan_socle(Graylog(generic), both)
    api = Graylog(complete)
    plan = socle.plan_socle(api, both)             # the complete one is on screen: the generic one is only kept unpublished
    assert [item["title"] for item in plan["renames"]] == ["OMNI - SOC"] and set(api.calls) == {"GET"}
    with pytest.raises(ValueError, match="soc but no published dashboard replaces its tabs: keep it"):
        socle.plan_socle(Graylog(complete), site(tmp_path, retired_dashboards=["soc"]))


def test_the_plan_lists_the_widgets_added_by_hand_since_the_table_was_written(tmp_path):
    cat = socle.load_socle()
    both = site(tmp_path, publish_dashboards=NEW_KEYS, retired_dashboards=["soc", "soc-complet"])
    complete = [page["title"] for page in socle.select_pages(spec_of(cat, "soc-complet"), both["enabled"])]
    known = {page["title"]: page["widgets"][0]["title"] for page in spec_of(cat, "soc-complet")["pages"]}
    assert socle.plan_socle(Graylog(complete, known), both)["unmapped_widgets"] == []
    plan = socle.plan_socle(Graylog(complete, dict(known, **{complete[0]: "Widget ajouté à la main"})), both)
    assert plan["unmapped_widgets"] == [{"view": "OMNI - SOC", "tab": complete[0], "widget": "Widget ajouté à la main"}]


# ----------------------------------------------------------------- empty widgets
def test_an_empty_widget_whose_field_was_never_indexed_is_reported_apart(tmp_path, monkeypatch):
    prof = site(tmp_path, publish_dashboards=["v2-postes"])
    cat, caps = socle.load_socle(), socle.load_capabilities()
    built = socle.build_socle_dashboard(caps, cat, spec_of(cat, "v2-postes"), prof["enabled"], STREAMS)
    fields = set().union(*(socle.widget_used_fields(widget) for _, widget, _, _ in built["widgets"])) - {"perf_commit_pct"}

    class Api:
        def call(self, method, path, body=None):
            assert method == "GET"
            if path.startswith("/views?"):
                return {"views": [{"id": "b" * 24, "title": "OMNI · Postes et serveurs", "type": "DASHBOARD"}]}
            if path == "/streams":
                return {"streams": [{"id": value, "title": key} for key, value in STREAMS.items()]}
            if path == "/system/fields":
                return {"fields": sorted(fields)}
            return dict(built["view"], id="b" * 24, search_id="s" * 24)

    def run(client, search_id, query_id, wait):
        types = {sid: {"total_results": 0, "rows": []} for _, _, qid, sid in built["widgets"] if qid == query_id}
        return {"results": {query_id: {"search_types": types}}, "errors": []}, 0.1
    monkeypatch.setattr(socle, "execute_tab", run)
    report = socle.check_socle_site(Api(), prof)
    by_title = {entry["widget"]: entry for entry in report["widgets"] if "widget" in entry}
    absent = by_title["Mémoire engagée moyenne du parc (24 h)"]
    assert absent["status"] == "field-absent" and absent["missing_fields"] == ["perf_commit_pct"]
    assert by_title["Écrans bleus (24 h)"]["status"] == "expected-empty"          # the field exists, no event: as announced
    assert by_title["Processus créés (24 h)"]["status"] == "empty"
    assert report["field_absent"] == sum(1 for entry in by_title.values() if entry["status"] == "field-absent") >= 3


def test_a_tolerated_empty_widget_sits_next_to_a_widget_that_proves_the_source_flows():
    """may_be_empty only where another widget of the tab, on a source the tolerated one reads, is expected to show data."""
    caps = socle.load_capabilities()
    raw = json.loads((ROOT / "integrations" / "socle" / "dashboards.json").read_text(encoding="utf-8"))
    shown_as_is = {(spec["key"], page.get("as", page["title"])) for spec in raw["dashboards"] for page in spec["pages"] if "include" in page}
    for spec in socle.load_socle()["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        for page in spec["pages"]:
            if (spec["key"], page["title"]) in shown_as_is:
                continue                           # historic tab shown as it is; soc-check tells an absent field from an empty result

            def reads(widget):
                if widget.get("scope") in ("all", "events", "system"):
                    return {widget["scope"]}
                titles = widget.get("stream_titles", page.get("stream_titles"))
                needs = widget.get("requires", page.get("requires", []))
                return set(titles) if titles else set().union(*(set(caps["sources"].get(c, {}).get("streams", [c])) for c in needs))
            witnesses = [reads(widget) for widget in page["widgets"] if not widget.get("may_be_empty")]
            for widget in page["widgets"]:
                if widget.get("may_be_empty"):
                    assert any(reads(widget) & witness or "all" in witness for witness in witnesses), (spec["key"], page["title"], widget["title"])


# ----------------------------------------------------------------- clarity
def test_tabs_follow_the_reading_order_and_links_point_at_tabs_that_exist():
    cat, caps = socle.load_socle(), socle.load_capabilities()
    for spec in cat["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        ranks = [ORDER.index(page["title"].split(" · ")[0]) for page in spec["pages"]]
        assert ranks == sorted(ranks) and ranks[0] == 0, spec["key"]
        tabs = {page["title"] for page in spec["pages"]}
        titles = {other["title"] for other in cat["dashboards"]}
        for page in spec["pages"]:
            for widget in page["widgets"]:
                text = widget.get("description", "")
                for tab in re.findall(r"onglet « ([^»]+) »", text):
                    assert tab in tabs, (spec["key"], widget["title"], tab)
                for board in re.findall(r"tableau « ([^»]+) »", text):
                    assert board in titles, (spec["key"], widget["title"], board)
                for console_page in re.findall(r"/soc/#p=([a-z0-9-]+)", text):
                    # The DLP page ships with the DLP module, not with the socle list of console pages.
                    assert console_page in set(caps["console_pages"]) | {"dlp"}, (spec["key"], widget["title"], console_page)


def test_titles_of_the_new_tabs_spell_out_what_they_show():
    """No shouting, no doubled query, no English jargon left in the tabs written for the new set."""
    banned = re.compile(r"\b(Top|GRAVITE|RANSOMWARE|PAYS|HÔTES|COMPTES|legacy|backdoor|Certs?|events|talkers|go-dark)\b")
    raw = json.loads((ROOT / "integrations" / "socle" / "dashboards.json").read_text(encoding="utf-8"))
    for spec in raw["dashboards"]:
        if spec["key"] not in NEW_KEYS:
            continue
        for page in spec["pages"]:
            if "include" in page:
                continue                           # historic tab shown as it is: its titles belong to the historic dashboard
            for widget in page["widgets"]:
                copied = any(widget["title"] == w["title"] for other in raw["dashboards"] if other["key"] == "soc-complet"
                             for p in other["pages"] if "include" not in p for w in p["widgets"])
                assert copied or not banned.search(widget["title"]), (spec["key"], page["title"], widget["title"])
                assert not re.fullmatch(r"\((.*)\) AND \(\1\)", widget.get("query", "")), widget["title"]


def test_system_events_are_read_in_the_system_stream():
    cat, caps = socle.load_socle(), socle.load_capabilities()
    page = next(page for page in spec_of(cat, "v2-collecte")["pages"] if page["title"] == "Exploitation · Santé du SIEM")
    widget = next(w for w in page["widgets"] if w["title"] == "Événements système de Graylog (24 h)")
    assert socle.resolve_scope(caps, page, widget, {"interne_siem"}, STREAMS) == ([socle.SYSTEM_STREAM], "")
