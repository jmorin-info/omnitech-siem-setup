"""--plan of the numbered installers: it announces the writes of a real run and writes nothing.

Each installer runs as a copy in a sandbox (tests/installer_sandbox.py): closed PATH, fake curl backed by a stateful
fake Graylog, fake install/chown/systemctl. Three facts are checked by experiment, not by reading:
  - the plan sends no write and changes no file;
  - the writes it announces are the writes a real first run sends;
  - a second real run sends no write (idempotence), and a plan after it announces none.
"""
from __future__ import annotations

import json
import os
import re

import pytest

from installer_sandbox import ROOT, Sandbox, fresh_state, usable

pytestmark = pytest.mark.skipif(not usable() or os.geteuid() != 0,
                                reason="needs bash, jq and root (the installers refuse another account)")

API_INSTALLERS = ["92-linux.sh", "92-linux-beats.sh", "73-detection-ad.sh", "52-new-sources.sh"]
PLAN_INSTALLERS = API_INSTALLERS + ["61-supervision-robots.sh"]
LINUX_STREAM = {"id": "st-linux", "title": "OMNI - Linux", "index_set_id": "ix-default"}


def sandbox(tmp_path, script):
    state = fresh_state()
    if script == "92-linux-beats.sh":       # its prerequisite, created by 92-linux.sh
        state["streams"].append(dict(LINUX_STREAM))
    return Sandbox(tmp_path, script, state)


def announced(output):
    return re.findall(r"\[plan\] withheld: (\S+ \S+)", output)


def anonymous(calls):
    """Same calls without the identifiers: the plan uses a placeholder where a real run gets a new id."""
    return sorted(re.sub(r"(plan-not-created|\b(?:inputs|index_sets|streams|rules|pipelines|adapters|caches|tables|event)-\d+)",
                         "<id>", call) for call in calls)


@pytest.mark.parametrize("script", API_INSTALLERS)
def test_plan_on_a_fresh_site_sends_no_write_and_changes_no_file(tmp_path, script):
    box = sandbox(tmp_path, script)
    files, state = box.files(), box.state()
    result = box.run("--plan")
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.calls() and box.writes() == []                 # Graylog was read, by GET only
    assert box.commands_run() == []                           # no install, chown, chmod, systemctl, sleep
    assert box.files() == files and box.state() == state      # the CSV of the repository and the site lists included
    assert announced(result.stdout)
    assert "nothing was written" in result.stdout
    assert "[+]" not in result.stdout                         # nothing reads as done


@pytest.mark.parametrize("script", API_INSTALLERS)
def test_plan_announces_exactly_the_writes_of_a_real_first_run(tmp_path, script):
    planned = sandbox(tmp_path / "plan", script).run("--plan")
    real = sandbox(tmp_path / "real", script)
    result = real.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert real.writes()
    assert anonymous(announced(planned.stdout)) == anonymous(real.writes())


@pytest.mark.parametrize("script", API_INSTALLERS)
def test_a_second_real_run_sends_no_write_and_a_plan_then_announces_none(tmp_path, script):
    box = sandbox(tmp_path, script)
    assert box.run().returncode == 0
    files = box.files()
    box.forget_calls()
    second = box.run()
    assert second.returncode == 0, second.stdout + second.stderr
    assert box.writes() == []
    assert box.files() == files                               # no line appended twice to the MITRE table
    # What a second run still does: it copies the lookup tables again (same content) and sets their owner.
    assert {line.split()[0] for line in box.commands_run()} <= {"install", "chown"}
    box.forget_calls()
    plan = box.run("--plan")
    assert plan.returncode == 0 and announced(plan.stdout) == [] and box.writes() == []


def test_plan_lists_the_csv_lines_and_the_site_lists_a_real_run_would_add(tmp_path):
    box = sandbox(tmp_path, "92-linux.sh")
    out = box.run("--plan").stdout
    assert "would append to lookups/mitre-attack.csv: linux_ssh_fail,T1110" in out
    assert out.count("would append to lookups/mitre-attack.csv") == 5
    assert f"would create {box.lookup}/fp-sudo-admin.csv" in out and f"would create {box.lookup}/admin-ssh-source.csv" in out
    assert f"would create {box.lookup}/mitre-attack.csv" in out
    assert not any(box.lookup.iterdir())
    assert "linux_ssh_fail" not in (box.dir / "lookups/mitre-attack.csv").read_text(encoding="utf-8")


def test_plan_never_overwrites_a_site_list_and_says_so(tmp_path):
    box = sandbox(tmp_path, "92-linux.sh")
    listed = box.lookup / "fp-sudo-admin.csv"
    listed.write_text("match_key,host\nadm-user,siem-host\n", encoding="utf-8")
    out = box.run("--plan").stdout
    assert "fp-sudo-admin.csv existe" in out and f"would create {listed}" not in out
    assert box.run().returncode == 0                           # and the real run keeps it too
    assert listed.read_text(encoding="utf-8") == "match_key,host\nadm-user,siem-host\n"


def test_plan_reports_a_rule_whose_source_differs_as_an_update(tmp_path):
    box = sandbox(tmp_path, "73-detection-ad.sh")
    assert box.run().returncode == 0
    state = box.state()
    rule = next(item for item in state["rules"] if item["title"] == "omni-winsec-kerberoast")
    rule["source"] += "\n// edited by hand"
    box.state_file.write_text(json.dumps(state), encoding="utf-8")
    box.forget_calls()
    out = box.run("--plan").stdout
    assert announced(out) == ["PUT /system/pipelines/rule/" + rule["id"]]
    assert "plan, not done: regle 'omni-winsec-kerberoast' mise a jour" in out
    assert box.writes() == []


@pytest.mark.parametrize("script", PLAN_INSTALLERS)
@pytest.mark.parametrize("arguments", [["--paln"], ["--help"], ["-h"], ["plan"], ["--plan", "extra"], ["--apply"]])
def test_an_unknown_argument_is_refused_before_anything_is_read_or_written(tmp_path, script, arguments):
    box = sandbox(tmp_path, script)
    files = box.files()
    result = box.run(*arguments)
    assert result.returncode == 2
    assert "usage:" in result.stderr and "--plan" in result.stderr
    assert box.calls() == [] and box.commands_run() == [] and box.files() == files


@pytest.mark.parametrize("script", PLAN_INSTALLERS)
def test_the_plan_option_is_the_only_addition_to_the_command_line(script):
    text = (ROOT / script).read_text(encoding="utf-8")
    assert '1:--plan) PLAN=1 ;;' in text and '0:) ;;' in text
    # The plan library is loaded only by --plan: a run without argument never sources it.
    if script != "61-supervision-robots.sh":
        assert "if (( PLAN )); then source ./lib-plan.sh; fi" in text
        assert text.count("lib-plan.sh") == 2                  # the comment and the guarded source


# ---- 61-supervision-robots.sh: no API, two robots written from here-documents ------------------------------------

def robots_box(tmp_path):
    return Sandbox(tmp_path, "61-supervision-robots.sh")


def test_robot_plan_compares_without_writing_and_tells_create_same_and_replace(tmp_path):
    box = robots_box(tmp_path)
    first = box.run("--plan")
    assert first.returncode == 0, first.stdout + first.stderr
    assert first.stdout.count("would create") == 2 and not any(box.sbin.iterdir())
    assert box.run().returncode == 0                           # real run, in the sandbox: both robots written
    installed = {path.name: path.read_bytes() for path in box.sbin.iterdir() if path.is_file()}
    assert set(installed) == {"omni-self-health", "omni-collect-health"}
    for name, content in installed.items():                     # the embedded copies are the published robots
        expected = (ROOT / "deploye/sbin" / name).read_text(encoding="utf-8")
        for real, fake in box.system.items():                   # same path rewriting as the sandbox copy
            expected = expected.replace(real, fake)
        assert content.decode("utf-8").rstrip("\n") == expected.rstrip("\n")    # as reconcile-installer-robot.py compares
    same = box.run("--plan")
    assert same.stdout.count("with the same content") == 2 and "would replace" not in same.stdout
    target = box.sbin / "omni-self-health"
    target.write_text(target.read_text(encoding="utf-8") + "# local edit\n", encoding="utf-8")
    edited = target.read_bytes()
    changed = box.run("--plan")
    assert changed.returncode == 0
    assert f"would replace {target}: 1 line(s) differ" in changed.stdout and "> # local edit" in changed.stdout
    assert target.read_bytes() == edited                        # the plan left the edited robot alone


def test_robot_installer_second_run_rewrites_the_same_bytes(tmp_path):
    box = robots_box(tmp_path)
    assert box.run().returncode == 0
    before = {path.name: path.read_bytes() for path in box.sbin.iterdir() if path.is_file()}
    assert box.run().returncode == 0
    assert {path.name: path.read_bytes() for path in box.sbin.iterdir() if path.is_file()} == before
