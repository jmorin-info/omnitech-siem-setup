"""40-purge-logs.sh: a refused deletion is a failure, and Graylog is never left stopped.

The script is manual and destructive. It runs here as a copy in the sandbox of tests/installer_sandbox.py: fake curl,
fake systemctl, fake mongosh, a stub in place of the backup script. Nothing of the host is reached.
"""
from __future__ import annotations

import pytest

from installer_sandbox import Sandbox, fresh_state, usable

pytestmark = pytest.mark.skipif(not usable(), reason="needs bash and jq")
PATTERNS = ["omni-fortigate_*", "omni-winsec_*", "omni-winother_*", "omni-sysmon_*", "omni-vsphere_*", "omni-m365_*",
            "gl-events_*", "gl-system-events_*"]


def purge(tmp_path, force=None, confirm="OUI", server_conf=True, env=None):
    box = Sandbox(tmp_path, "40-purge-logs.sh", fresh_state(force=force or {}))
    (box.dir / "30-backup-config.sh").write_text('echo "backup stub"\n', encoding="utf-8")
    if server_conf:
        conf = box.system["/etc/graylog/server/server.conf"]
        with open(conf, "w", encoding="utf-8") as handle:
            handle.write("mongodb_uri = mongodb://user:dummy-test-only@127.0.0.1:27017/graylog\n")
    environment = dict(env or {})
    if confirm is not None:
        environment["CONFIRM"] = confirm
    return box, box.run(env=environment)


def services(box):
    return [line for line in box.commands_run() if line.startswith("systemctl")]


@pytest.mark.parametrize("confirm", [None, "", "oui", "1", "YES"])
def test_nothing_happens_without_the_exact_confirmation(tmp_path, confirm):
    box, result = purge(tmp_path, confirm=confirm)
    assert result.returncode == 1 and "CONFIRM=OUI" in result.stdout
    assert box.calls() == [] and box.commands_run() == []


def test_opensearch_that_does_not_answer_stops_the_run_before_graylog_is_stopped(tmp_path):
    box, result = purge(tmp_path, force={"GET /": 503})
    assert result.returncode == 1
    assert "rien n'est arrete ni supprime" in result.stdout
    assert services(box) == [] and box.writes() == []


def test_a_clean_purge_follows_the_documented_order_and_succeeds(tmp_path):
    box, result = purge(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert box.writes() == ["DELETE /" + pattern for pattern in PATTERNS] + [
        "POST /graylog_*/_delete_by_query?conflicts=proceed&refresh=true", "POST /system/indices/ranges/rebuild"]
    assert services(box) == ["systemctl stop graylog-server", "systemctl start graylog-server"]
    assert any(line.startswith("mongosh ") for line in box.commands_run())
    assert "base de logs saine" in result.stdout and "[!]" not in result.stdout


@pytest.mark.parametrize("code", [403, 500])
def test_a_refused_deletion_is_reported_and_fails_the_run_with_graylog_restarted(tmp_path, code):
    box, result = purge(tmp_path, force={"DELETE /omni-winsec_*": code})
    assert result.returncode == 1
    assert f"[!] omni-winsec_* -> {code} : NON supprime" in result.stdout
    assert "AVEC 1 ECHEC(S)" in result.stdout and "base de logs saine" not in result.stdout
    assert [call for call in box.calls() if call.startswith("DELETE")] == ["DELETE /" + pattern for pattern in PATTERNS]
    assert services(box)[-1] == "systemctl start graylog-server"


def test_a_pattern_without_any_index_is_not_a_failure(tmp_path):
    box, result = purge(tmp_path, force={"DELETE /omni-vsphere_*": 404})
    assert result.returncode == 0, result.stdout
    assert "omni-vsphere_* -> 404 (aucun index de ce nom)" in result.stdout


def test_a_refused_emptying_of_the_default_index_is_a_failure(tmp_path):
    box, result = purge(tmp_path, force={"POST /graylog_*/_delete_by_query": 409})
    assert result.returncode == 1 and "graylog_* (vide) -> 409 : NON vide" in result.stdout


def test_a_missing_mongodb_uri_no_longer_leaves_graylog_stopped(tmp_path):
    box, result = purge(tmp_path, server_conf=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "historique non purge" in result.stdout
    assert services(box) == ["systemctl stop graylog-server", "systemctl start graylog-server"]
    assert not any(line.startswith("mongosh") for line in box.commands_run())


def test_a_failure_right_after_the_stop_still_restarts_graylog(tmp_path):
    box, result = purge(tmp_path, env={"FAKE_RC_systemctl": "1"})     # the stop itself reports an error
    assert result.returncode == 1
    assert services(box) == ["systemctl stop graylog-server", "systemctl start graylog-server"]
    assert "Graylog est relance" in result.stdout and "n'a PAS redemarre" in result.stdout
    assert not any(call.startswith("DELETE") for call in box.calls())


def test_graylog_that_does_not_come_back_is_said_and_the_ranges_are_not_rebuilt(tmp_path):
    box, result = purge(tmp_path, force={"GET /system/lbstatus": 503})
    assert result.returncode == 1
    assert "Graylog ne repond pas apres 5 minutes" in result.stdout
    assert "POST /system/indices/ranges/rebuild" not in box.calls()


def test_a_refused_range_rebuild_is_a_failure(tmp_path):
    box, result = purge(tmp_path, force={"POST /system/indices/ranges/rebuild": 500})
    assert result.returncode == 1 and "rebuild ranges -> 500" in result.stdout


def test_a_file_that_looks_like_a_pattern_does_not_change_what_is_deleted(tmp_path):
    box = Sandbox(tmp_path, "40-purge-logs.sh", fresh_state())
    (box.dir / "30-backup-config.sh").write_text('echo "backup stub"\n', encoding="utf-8")
    (box.dir / "omni-winsec_notes.txt").write_text("x", encoding="utf-8")
    result = box.run(env={"CONFIRM": "OUI"})
    assert result.returncode == 0, result.stdout
    assert "DELETE /omni-winsec_*" in box.calls() and "DELETE /omni-winsec_notes.txt" not in box.calls()
