"""Activation of the consolidated dashboards: site settings, plan (GET only), renames kept visible, rollback."""
import copy
import json
from pathlib import Path

import pytest

from omni_integrations import client as client_module
from omni_integrations import socle

STREAM_TITLES = ["OMNI - FortiGate", "OMNI - Windows Security", "OMNI - Sysmon", "OMNI - M365", "OMNI - Windows autres",
                 "OMNI - Interne SIEM", "OMNI - vSphere", "OMNI - BunkerWeb", "OMNI - ESET", "OMNI - Aruba", "OMNI - Linux",
                 "OMNI - FortiClient EMS", "OMNI integration - DLP"]
STREAMS = {title: "%024x" % (index + 1) for index, title in enumerate(STREAM_TITLES)}
SITE = {"schema_version": 1, "site": {"sources": ["windows_security", "sysmon", "windows", "inventory"], "features": ["deploy_kit"],
                    "modules": ["dlp"]}}


def profile(tmp_path, site_extra=None):
    data = copy.deepcopy(SITE)
    data["site"].update(site_extra or {})
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return socle.load_site_profile(path)

class Graylog:
    """Simulated Graylog API: records every call, serves views and streams."""

    def __init__(self, views):
        self.views = {item["id"]: dict(item, type="DASHBOARD", search_id="s" * 23 + item["id"][0]) for item in views}
        self.calls = []

    def call(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "GET" and path.startswith("/views?"):
            return {"views": [{key: value for key, value in view.items() if key in ("id", "title", "type")} for view in self.views.values()]}
        if method == "GET" and path == "/streams":
            return {"streams": [{"id": value, "title": key} for key, value in STREAMS.items()]}
        if method == "GET" and path.startswith("/views/search/"):
            return {"id": path.rsplit("/", 1)[1], "queries": []}
        if method == "GET" and path.startswith("/views/"):
            return dict(self.views[path.rsplit("/", 1)[1]], state={}, favorite=True)
        if method == "POST" and path == "/views":
            return {"id": "%024x" % (900 + len(self.calls))}
        return {}

    def writes(self):
        return [(method, path) for method, path, _ in self.calls if method != "GET"]


ALL_NEW = ["v2-ensemble", "v2-identites", "v2-reseau", "v2-postes", "v2-dlp", "v2-collecte", "v2-infra"]
OLD = [{"id": "a" * 24, "title": "OMNI - SOC"}, {"id": "b" * 24, "title": "OMNI - DLP"}, {"id": "c" * 24, "title": "OMNI - Identités et AD"},
       {"id": "d" * 24, "title": "OMNI - Santé du SIEM"}]


# ----------------------------------------------------------------- site settings
@pytest.mark.parametrize("site", [{"publish_dashboards": "v2-dlp"}, {"retired_dashboards": ["Bad Key"]},
                                  {"publish_dashboards": ["v2-dlp"], "retired_dashboards": ["v2-dlp"]},
                                  {"retired_dashboards": ["soc"], "dashboards": {"soc": "a" * 24}}])
def test_invalid_activation_settings_are_refused(tmp_path, site):
    with pytest.raises(ValueError):
        profile(tmp_path, site)


def test_without_activation_settings_only_the_default_dashboard_is_planned(tmp_path):
    plan = socle.plan_socle(Graylog(OLD), profile(tmp_path))
    assert [item["key"] for item in plan["dashboards"]] == ["soc"] and plan["renames"] == []


def test_unknown_activation_keys_are_refused(tmp_path):
    with pytest.raises(ValueError, match="Unknown socle dashboard keys"):
        socle.plan_socle(Graylog(OLD), profile(tmp_path, {"publish_dashboards": ["v2-nope"]}))


def test_activation_plan_creates_the_new_dashboards_and_keeps_every_old_one_visible(tmp_path):
    prof = profile(tmp_path, {"publish_dashboards": ALL_NEW, "retired_dashboards": ["soc", "soc-complet"]})
    api = Graylog(OLD)
    plan = socle.plan_socle(api, prof)
    assert [(item["key"], item["action"]) for item in plan["dashboards"]] == [(key, "create") for key in ALL_NEW]
    renames = {item["title"]: item["new_title"] for item in plan["renames"]}
    assert renames == {"OMNI - SOC": "OMNI - SOC (ancien)", "OMNI - DLP": "OMNI - DLP (ancien)",
                       "OMNI - Identités et AD": "OMNI - Identités et AD (ancien)", "OMNI - Santé du SIEM": "OMNI - Santé du SIEM (ancien)"}
    assert api.writes() == []                      # the plan only reads


def test_a_view_is_not_renamed_when_nothing_replaces_it(tmp_path):
    plan = socle.plan_socle(Graylog(OLD), profile(tmp_path, {"publish_dashboards": ["v2-dlp"]}))
    assert [item["title"] for item in plan["renames"]] == ["OMNI - DLP"]


def test_an_existing_ancien_title_is_reported_not_overwritten(tmp_path):
    api = Graylog(OLD + [{"id": "e" * 24, "title": "OMNI - DLP (ancien)"}])
    plan = socle.plan_socle(api, profile(tmp_path, {"publish_dashboards": ["v2-dlp"]}))
    assert [(item["title"], item["action"]) for item in plan["renames"]] == [("OMNI - DLP", "exists")]


def test_a_second_run_after_activation_changes_nothing_but_the_new_dashboards(tmp_path):
    api = Graylog([{"id": "f" * 24, "title": "OMNI · DLP"}, {"id": "b" * 24, "title": "OMNI - DLP (ancien)"}])
    plan = socle.plan_socle(api, profile(tmp_path, {"publish_dashboards": ALL_NEW, "retired_dashboards": ["soc", "soc-complet"]}))
    assert ("v2-dlp", "update") in [(item["key"], item["action"]) for item in plan["dashboards"]] and plan["renames"] == []


def test_two_views_with_the_same_old_title_stop_the_plan(tmp_path):
    api = Graylog(OLD + [{"id": "e" * 24, "title": "OMNI - DLP"}])
    with pytest.raises(ValueError, match="Several views"):
        socle.plan_socle(api, profile(tmp_path, {"publish_dashboards": ["v2-dlp"]}))


def test_apply_renames_after_the_creation_saves_each_view_and_restore_puts_it_back(tmp_path):
    prof = profile(tmp_path, {"publish_dashboards": ALL_NEW, "retired_dashboards": ["soc", "soc-complet"]})
    api = Graylog(OLD)
    backup = tmp_path / "avant"
    state = socle.deploy_socle(api, prof, apply=True, backup_dir=backup)
    writes = api.writes()
    created = writes.index(("POST", "/views"))
    renamed = [i for i, (method, path) in enumerate(writes) if method == "PUT"]
    assert renamed and min(renamed) > created
    puts = {path: body for method, path, body in api.calls if method == "PUT"}
    assert puts["/views/" + "a" * 24]["entity"]["title"] == "OMNI - SOC (ancien)"
    assert puts["/views/" + "b" * 24]["entity"]["title"] == "OMNI - DLP (ancien)"
    assert "favorite" not in puts["/views/" + "a" * 24]["entity"]
    assert (backup / ("view-" + "a" * 24 + ".json")).exists() and (backup / "state.json").exists()
    assert {"OMNI - DLP (ancien)", "OMNI - SOC (ancien)"} <= {item.get("renamed_to") for item in state["items"]}
    # Roll back: the renamed views get their saved title again, the created one is deleted.
    undo = Graylog(OLD)
    client_module.restore_dashboards(undo, backup, apply=True)
    restored = {path: body["entity"]["title"] for method, path, body in undo.calls if method == "PUT"}
    assert restored["/views/" + "a" * 24] == "OMNI - SOC" and restored["/views/" + "b" * 24] == "OMNI - DLP"
    assert any(method == "DELETE" for method, _ in undo.writes())


def test_apply_without_a_declared_site_is_still_refused(tmp_path):
    with pytest.raises(ValueError, match="Declare the site sources"):
        socle.deploy_socle(Graylog(OLD), socle.load_site_profile(tmp_path / "absent.json"), apply=True, backup_dir=tmp_path / "x")

def test_a_published_dashboard_without_any_tab_for_the_site_is_refused(tmp_path):
    # 24/12/2026 review: v2-dlp needs the dlp module; without it the plan would create an empty view and push the old DLP view aside.
    without = dict(SITE["site"], modules=[])
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps({"schema_version": 1, "site": dict(without, publish_dashboards=["v2-dlp"])}), encoding="utf-8")
    with pytest.raises(ValueError, match="v2-dlp has no tab for this site.*dlp"):
        socle.plan_socle(Graylog(OLD), socle.load_site_profile(path))
def test_an_unrequested_dashboard_with_no_tab_is_left_out_of_the_plan(tmp_path, monkeypatch):
    real = socle.build_socle_dashboard
    monkeypatch.setattr(socle, "build_socle_dashboard", lambda *args: dict(real(*args), widgets=[]))
    api = Graylog(OLD)
    plan = socle.plan_socle(api, profile(tmp_path))
    assert plan["dashboards"] == [] and plan["renames"] == [] and api.writes() == []
def test_retiring_a_dashboard_whose_tabs_have_no_published_replacement_is_refused(tmp_path):
    # 24/12/2026 review: the tabs of the complete dashboard that only exist in v2-infra would be left in the frozen old view.
    api = Graylog(OLD)
    without_infra = [key for key in ALL_NEW if key != "v2-infra"]
    with pytest.raises(ValueError, match="soc-complet.*v2-infra"):
        socle.plan_socle(api, profile(tmp_path, {"publish_dashboards": without_infra, "retired_dashboards": ["soc-complet"]}))
    with pytest.raises(ValueError, match="retired_dashboards"):
        socle.plan_socle(api, profile(tmp_path, {"retired_dashboards": ["soc"]}))
    assert api.writes() == []
    # Retiring nothing never needs a replacement, and v2-infra published makes the same retirement acceptable.
    socle.plan_socle(api, profile(tmp_path, {"publish_dashboards": ["v2-dlp"]}))
    plan = socle.plan_socle(api, profile(tmp_path, {"publish_dashboards": ALL_NEW, "retired_dashboards": ["soc-complet"]}))
    assert "v2-infra" in [item["key"] for item in plan["dashboards"]]
