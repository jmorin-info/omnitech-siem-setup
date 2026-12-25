"""Dashboard installers 14, 82 and 84 never delete a dashboard.

They used to delete the dashboard of the same title (and, for 14, six older ones) before creating the new one. Now:
no argument on a site that has the dashboard = stop, nothing changed; --plan = read only; --replace = the new one is
created first, then each previous one is renamed "<title> (ancien)" and stays visible.
Run in the sandbox of tests/installer_sandbox.py (shell and embedded Python both reach the same fake Graylog).
"""
from __future__ import annotations

import os
import re

import pytest

from installer_sandbox import ROOT, Sandbox, fresh_state, usable

pytestmark = pytest.mark.skipif(not usable() or os.geteuid() != 0,
                                reason="needs bash, jq and root (the installers refuse another account)")

TITLES = {"14-graylog-dashboards.sh": "OMNI - SOC", "82-graylog-analytics-dashboard.sh": "OMNI - Analytics",
          "84-dashboards-triage-site.sh": "OMNI - Triage & Multi-site"}
SCRIPTS = sorted(TITLES)
LEGACY = ["OMNI - Windows Securite", "OMNI - Endpoint", "OMNI - FortiGate", "OMNI - Detections",
          "OMNI - Authentification AD", "OMNI - Microsoft 365"]


def view(ident, title):
    return {"id": ident, "title": title, "type": "DASHBOARD", "search_id": "search-" + ident, "tabs": 3, "favorite": False}


def sandbox(tmp_path, script, views=()):
    state = fresh_state(views=[dict(item) for item in views])
    state["streams"] += [{"id": "st-interne", "title": "OMNI - Interne SIEM", "index_set_id": "ix-default"},
                         {"id": "st-forti", "title": "OMNI - FortiGate", "index_set_id": "ix-default"}]
    return Sandbox(tmp_path, script, state)


def titles(box):
    return sorted(item["title"] for item in box.state()["views"])


@pytest.mark.parametrize("script", SCRIPTS)
def test_no_installer_deletes_a_view_any_more(script):
    assert not re.search(r'api\(\s*"DELETE"', (ROOT / script).read_text(encoding="utf-8"))


@pytest.mark.parametrize("script", SCRIPTS)
def test_a_site_without_the_dashboard_gets_it_as_before(tmp_path, script):
    box = sandbox(tmp_path, script)
    result = box.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert titles(box) == [TITLES[script]]
    assert box.writes() == ["POST /views/search", "POST /views"]


@pytest.mark.parametrize("script", SCRIPTS)
def test_without_option_an_existing_dashboard_stops_the_run_and_nothing_changes(tmp_path, script):
    box = sandbox(tmp_path, script, [view("old-1", TITLES[script])])
    state = box.state()
    result = box.run()
    assert result.returncode == 3, result.stdout + result.stderr
    assert box.writes() == [] and box.state() == state
    assert "--replace" in result.stdout and "--plan" in result.stdout and "old-1" in result.stdout
    assert "termine" not in result.stdout                       # no line reads as a success


@pytest.mark.parametrize("script", SCRIPTS)
def test_plan_reads_only_and_says_what_would_be_created_and_renamed(tmp_path, script):
    box = sandbox(tmp_path, script, [view("old-1", TITLES[script])])
    state = box.state()
    result = box.run("--plan")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.writes() == [] and box.state() == state
    assert f"[plan] would create '{TITLES[script]}'" in result.stdout
    assert f"[plan] would rename '{TITLES[script]}' (old-1) -> '{TITLES[script]} (ancien)'" in result.stdout
    assert "nothing was written" in result.stdout and "termine" not in result.stdout


@pytest.mark.parametrize("script", SCRIPTS)
def test_replace_creates_the_new_one_first_then_keeps_the_old_one_visible(tmp_path, script):
    title = TITLES[script]
    box = sandbox(tmp_path, script, [view("old-1", title)])
    result = box.run("--replace")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.writes() == ["POST /views/search", "POST /views", "PUT /views/old-1"]      # creation before the renaming
    assert titles(box) == sorted([title, title + " (ancien)"])
    old = next(item for item in box.state()["views"] if item["id"] == "old-1")
    assert old["title"] == title + " (ancien)" and old["search_id"] == "search-old-1" and old["tabs"] == 3
    # A second replacement keeps both previous dashboards: the name already taken gets a date.
    box.forget_calls()
    again = box.run("--replace")
    assert again.returncode == 0, again.stdout + again.stderr
    names = titles(box)
    assert len(names) == 3 and title in names and title + " (ancien)" in names
    assert any(re.fullmatch(re.escape(title) + r" \(ancien \d{8}-\d{6}\)", name) for name in names)
    assert not any(call.startswith("DELETE") for call in box.calls())


@pytest.mark.parametrize("script", SCRIPTS)
def test_a_refused_creation_leaves_the_old_dashboard_under_its_title(tmp_path, script):
    state = fresh_state(views=[view("old-1", TITLES[script])], force={"POST /views": 500})
    state["streams"] += [{"id": "st-interne", "title": "OMNI - Interne SIEM", "index_set_id": "ix-default"},
                         {"id": "st-forti", "title": "OMNI - FortiGate", "index_set_id": "ix-default"}]
    box = Sandbox(tmp_path, script, state)
    result = box.run("--replace")
    assert result.returncode != 0
    assert titles(box) == [TITLES[script]]                      # not renamed, not deleted
    assert not any(call.startswith(("PUT", "DELETE")) for call in box.calls())
    assert "termine" not in result.stdout


@pytest.mark.parametrize("script", SCRIPTS)
def test_a_refused_renaming_is_reported_and_never_becomes_a_deletion(tmp_path, script):
    title = TITLES[script]
    state = fresh_state(views=[view("old-1", title)], force={"PUT /views/old-1": 403})
    state["streams"] += [{"id": "st-interne", "title": "OMNI - Interne SIEM", "index_set_id": "ix-default"},
                         {"id": "st-forti", "title": "OMNI - FortiGate", "index_set_id": "ix-default"}]
    box = Sandbox(tmp_path, script, state)
    result = box.run("--replace")
    assert result.returncode == 1
    assert "NON renomme (HTTP 403)" in result.stdout and "old-1" in result.stdout
    assert titles(box) == [title, title]                        # both still there
    assert not any(call.startswith("DELETE") for call in box.calls())


def test_the_six_older_dashboards_of_14_are_kept_too(tmp_path):
    views = [view(f"legacy-{n}", title) for n, title in enumerate(LEGACY)] + [view("other", "Sources")]
    box = sandbox(tmp_path, "14-graylog-dashboards.sh", views)
    stopped = box.run()
    assert stopped.returncode == 3 and box.writes() == []
    result = box.run("--replace")
    assert result.returncode == 0, result.stdout + result.stderr
    assert titles(box) == sorted(["OMNI - SOC", "Sources"] + [title + " (ancien)" for title in LEGACY])


def test_14_still_leaves_everything_to_the_catalog_on_a_site_that_declares_its_sources(tmp_path):
    box = sandbox(tmp_path, "14-graylog-dashboards.sh", [view("old-1", "OMNI - SOC")])
    site = tmp_path / "integrations.json"
    site.write_text('{"site": {"sources": []}}', encoding="utf-8")
    for arguments in ([], ["--replace"], ["--plan"]):
        result = box.run(*arguments, env={"OMNI_SITE_CONFIG": str(site)})
        assert result.returncode == 0 and "soc-dashboards" in result.stdout
    assert box.calls() == []


def test_more_than_one_page_of_views_is_read_before_deciding(tmp_path):
    views = [view(f"v-{n}", f"Other {n}") for n in range(130)] + [view("old-1", "OMNI - Analytics")]
    box = sandbox(tmp_path, "82-graylog-analytics-dashboard.sh", views)
    result = box.run()
    assert result.returncode == 3 and "old-1" in result.stdout       # the 131st view is seen: no second dashboard of that title


@pytest.mark.parametrize("script", SCRIPTS)
@pytest.mark.parametrize("arguments", [["--force"], ["--help"], ["replace"], ["--plan", "--replace"]])
def test_an_unknown_argument_is_refused_before_anything(tmp_path, script, arguments):
    box = sandbox(tmp_path, script, [view("old-1", TITLES[script])])
    result = box.run(*arguments)
    assert result.returncode == 2 and "usage:" in result.stderr
    assert box.calls() == []
