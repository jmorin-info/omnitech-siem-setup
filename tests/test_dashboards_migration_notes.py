"""Proof table of the consolidated dashboards: a note may say "same measure" only when the detections read are kept.

Third quality pass (25 December 2026): two rows said "même mesure" although the target widget does not read the same
detections (one detection tag dropped from a list; a widget of detections replaced by a list of raw events).
"""
import copy
import re

from omni_integrations import socle

TAGS = re.compile(r"alert_tag:(?:\(([^)]*)\)|([A-Za-z0-9_]+))")


def tags(query):
    found = set()
    for group, single in TAGS.findall(query or ""):
        found.update(t for t in re.split(r"\s+OR\s+", group.strip()) if t) if group else found.add(single)
    return found


def wrong_same_measure_rows(catalog, migration):
    specs = {spec["key"]: spec for spec in catalog["dashboards"]}
    widgets = {(spec["key"], page["title"], widget["title"]): widget
               for spec in catalog["dashboards"] for page in spec["pages"] for widget in page.get("widgets", [])}
    wrong = []
    for row in migration["rows"]:
        source = widgets.get((row["from"], row["tab"], row["widget"]))
        if row["from"] not in specs or source is None or not (row.get("note") or "").startswith("même mesure"):
            continue
        wanted = tags(source.get("query"))
        read = set()
        for target in row.get("to", []):
            read |= tags(widgets[(target["dashboard"], target["tab"], target["widget"])].get("query"))
        if wanted and not wanted <= read:
            wrong.append((row["widget"], sorted(wanted - read)))
    return wrong


def test_a_row_that_says_same_measure_keeps_every_detection_tag_of_the_historic_widget():
    assert wrong_same_measure_rows(socle.load_socle(), socle.load_migration()) == []


def test_the_two_corrected_rows_were_the_ones_the_rule_finds():
    catalog, migration = socle.load_socle(), copy.deepcopy(socle.load_migration())
    corrected = {"Détections des postes par type (7 j)": "même mesure, liste de détections élargie",
                 "Processus accédant à LSASS (Sysmon 10, 7 j)": "même mesure ; la fenêtre se choisit avec le sélecteur de période de l'onglet"}
    for row in migration["rows"]:
        if row["from"] == "soc" and row["widget"] in corrected:
            assert not row["note"].startswith("même mesure") and row["fate"] == "merged"
            row["note"] = corrected[row["widget"]]
    assert wrong_same_measure_rows(catalog, migration) == [("Détections des postes par type (7 j)", ["admin_share"]),
                                                           ("Processus accédant à LSASS (Sysmon 10, 7 j)", ["lsass_access"])]
    assert socle.check_migration(catalog, socle.load_migration()) == []
