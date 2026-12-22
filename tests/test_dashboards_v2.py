"""Vues de catalogue d'un module v2 sans analyseur (bitdefender) : chargement, contrôle des champs, plan, CLI."""
from __future__ import annotations
import copy
import importlib.util
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from omni_integrations.core import check_dashboard_fields, has_parser, load_module, validate_module  # noqa: E402
from omni_integrations.client import plan_dashboards  # noqa: E402

spec = importlib.util.spec_from_file_location("omni_integrations_cli", ROOT / "tools" / "omni-integrations.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class FakeGraylog:
    def __init__(self, title):
        self.title = title

    def call(self, method, path, body=None):
        assert method == "GET", "le plan ne doit rien écrire"
        if path == "/streams":
            return {"streams": [{"id": "000000000000000000000001", "title": self.title}]}
        if path.startswith("/views"):
            return {"views": []}
        raise AssertionError(path)


def test_module_without_parser_loads_and_validates():
    module = load_module("bitdefender")
    assert not has_parser(module) and module["dashboards"]
    validate_module(module)
    assert check_dashboard_fields(module) == []


def test_prefixed_fields_are_allowed_but_unknown_fields_are_reported():
    module = copy.deepcopy(load_module("bitdefender"))
    widgets = module["dashboards"][0]["pages"][0]["widgets"]
    widgets.append({"title": "préfixe", "type": "terms", "field": "bd_nouveau_champ", "pos": [1, 30, 4, 4]})
    assert check_dashboard_fields(module) == []
    widgets.append({"title": "inconnu", "type": "terms", "field": "champ_jamais_produit", "pos": [5, 30, 4, 4]})
    assert [p[2] for p in check_dashboard_fields(module)] == ["champ_jamais_produit"]


def test_dashboard_plan_uses_the_module_stream_and_writes_nothing():
    module = load_module("bitdefender")
    plan = plan_dashboards(FakeGraylog("OMNI integration - " + module["name"]), module, {})
    assert plan["stream_id"] == "000000000000000000000001"
    assert [(d["key"], d["action"]) for d in plan["dashboards"]] == [("edr", "create")]


def test_parser_only_commands_are_refused_for_a_module_without_parser():
    for argv in (["install", "bitdefender", "--api", "http://127.0.0.1:9000/api"],
                 ["adopt", "bitdefender", "--api", "http://127.0.0.1:9000/api"],
                 ["export", "bitdefender"]):
        with pytest.raises(SystemExit) as exc:
            cli.main(argv)
        assert exc.value.code == 2


def test_parser_modules_are_unchanged():
    assert has_parser(load_module("watchguard"))


def _site_file(tmp_path, module_id, parameters, **extra):
    import json
    path = tmp_path / f"{module_id}.json"
    path.write_text(json.dumps({"schema_version": 1, "site": {"modules": [module_id]},
                                "integrations": {module_id: dict({"parameters": parameters}, **extra)}}), encoding="utf-8")
    return path


def test_collector_parameters_do_not_block_the_dashboards(tmp_path):
    from omni_integrations.client import load_site_config
    # Configuration de site anonymisée d'un module à collecteur (forme réelle : URL, requête Lucene, booléens).
    parameters = {"deployment": "cloud", "api_enabled": False, "push_enabled": False, "correlate_enabled": True,
                  "api_url": "https://cloud.gravityzone.example/api", "firewall_query": "event_source:watchguard",
                  "coverage_exclusions": ["^imprimante-"]}
    site = load_site_config(_site_file(tmp_path, "bitdefender", parameters, inputs={"gelf": "0" * 24}), "bitdefender")
    assert site["parameters"]["firewall_query"] == "event_source:watchguard"


def test_view_parameters_are_still_checked(tmp_path):
    from omni_integrations.client import load_site_config
    from omni_integrations.core import site_parameters
    used = site_parameters(load_module("watchguard"))
    assert used, "watchguard doit garder au moins un paramètre de vue"
    name = sorted(used)[0]
    with pytest.raises(ValueError):
        load_site_config(_site_file(tmp_path, "watchguard", {name: ['Zone" OR *']}), "watchguard")
    site = load_site_config(_site_file(tmp_path, "watchguard", {name: ["Externe"], "note": "http://x/y?z=1"}), "watchguard")
    assert site["parameters"][name] == ["Externe"]
