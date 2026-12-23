"""Backup-job warnings: classification, volume simulation and the proposed definition (tools/alertes-v2/simuler-veeam-avertissements.py)."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFINITION = ROOT / "objets-graylog/definitions/veeam-avertissements-repetes.json"


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


VEEAM = load("simuler_veeam_avertissements", "tools/alertes-v2/simuler-veeam-avertissements.py")
BASE = VEEAM.SIM.parse_time("2026-12-01 00:00:00")


def stamp(offset_s):
    import datetime as dt
    return dt.datetime.fromtimestamp(BASE + offset_s, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000")


def job_doc(offset_s, job="JOB-A", detail="", eid="190"):
    text = f"Backup job '{job}' finished with Warning." + (f"\nJob details: {detail}" if detail else "")
    return {"_source": {"timestamp": stamp(offset_s), "message": text, "winlogbeat_winlog_event_id": eid, "veeam_job": job}}


def task_doc(offset_s, vm, detail):
    return {"_source": {"timestamp": stamp(offset_s), "message": f"VM {vm} task has finished with 'Warning' state.\nTask details: {detail}",
                        "winlogbeat_winlog_event_id": "150"}}


def test_causes_are_recognised():
    c = VEEAM.classify
    assert c("Job details: Backup location [S:\\Backups] is getting low on free disk space (593,4 GB free of 10,9 TB).") == "repository_space"
    assert c("Task details: Production datastore DS1 is getting low on free space (281,9 GB left)") == "datastore_space"
    assert c("Cannot use VMware Tools quiescence because VMware Tools are not running") == "vmware_tools"
    assert c("Failed to inventory guest system: Veeam Guest Agent is not started") == "guest_agent"
    assert c("Source restore point is locked by another job") == "locked_restore_point"
    assert c("Backup job 'X' finished with Warning.\nJob details: Processing VM-1") == "task_detail_missing"
    assert c("Backup job 'X' finished with Warning.") == "no_detail"


def test_free_space_is_read_with_decimal_commas_and_units():
    free, capacity = VEEAM.free_gb("(593,4 GB free of 10,9 TB)")
    assert free == 593.4 and round(capacity) == 11162
    assert VEEAM.free_gb("nothing to read") is None


def test_a_job_message_without_reason_takes_the_cause_of_its_vm_task():
    docs = [task_doc(0, "VM-1", "Failed to inventory guest system: Veeam Guest Agent is not started"),
            task_doc(0, "VM-9", "Cannot use VMware Tools quiescence"),
            job_doc(1800, detail="Processing VM-1"),
            job_doc(90000, detail="Processing VM-1")]        # a day later: the task event is out of the look-back
    jobs, tasks = VEEAM.build(docs)
    VEEAM.resolve_causes(jobs, tasks)
    assert [j["cause"] for j in jobs] == ["guest_agent", "task_detail_missing"]
    assert jobs[0]["vms"] == ["VM-1"]


def test_runs_of_warnings_are_counted_per_job():
    docs = [job_doc(h * 3600) for h in range(5)] + [job_doc(40 * 3600)] + [job_doc(h * 3600, job="JOB-B") for h in (0, 30)]
    jobs, _ = VEEAM.build(docs)
    runs = VEEAM.streaks(jobs)
    assert runs["JOB-A"] == [5, 1] and runs["JOB-B"] == [1, 1]


def test_repository_space_trend():
    text = "Job details: Backup location [S:\\Backups] is getting low on free disk space ({} GB free of 10,9 TB)."
    docs = [job_doc(0, detail=text.format("661,8")), job_doc(86400, detail=text.format("379,1")), job_doc(172800, detail=text.format("589,1"))]
    jobs, _ = VEEAM.build(docs)
    trend = VEEAM.space_trend(jobs)
    assert (trend["first"]["free_gb"], trend["lowest"]["free_gb"], trend["last"]["free_gb"]) == (661.8, 379.1, 589.1)
    assert trend["lowest"]["day"] == "2026-12-02"


def proposed(jobs):
    row = next(r for r in VEEAM.run_candidates(jobs, 30) if "(proposed)" in r["label"])
    return row["mails"]


def test_one_warning_never_mails_and_a_repeat_mails_once_per_quiet_period():
    single, _ = VEEAM.build([job_doc(0)])
    assert proposed(single) == []
    episode, _ = VEEAM.build([job_doc(h * 3600) for h in range(48)])        # two days of hourly warnings
    mails = proposed(episode)
    assert mails[0]["rule"] == "JOB-A" and mails[0]["t"] - BASE <= 3 * 3600, "the second warning is enough, no need to wait"
    # one mail per quiet period, never one per warning: the only other mail is the reminder three days later,
    # because the warnings that followed the first mail are still inside the 3 day window
    assert len(mails) == 2 and mails[1]["t"] - mails[0]["t"] == VEEAM.PROPOSED_DAYS_MIN * 60


def test_two_jobs_with_one_warning_each_do_not_mail():
    jobs, _ = VEEAM.build([job_doc(0, job="JOB-A"), job_doc(3600, job="JOB-B")])
    assert proposed(jobs) == []


def test_a_new_episode_after_the_quiet_period_mails_again():
    jobs, _ = VEEAM.build([job_doc(0), job_doc(3600), job_doc(10 * 86400), job_doc(10 * 86400 + 3600)])
    assert len(proposed(jobs)) == 2


def test_command_line_without_network(tmp_path, capsys):
    saved = tmp_path / "w.json"
    saved.write_text(json.dumps({"hits": {"hits": [job_doc(0), job_doc(3600)]}}))
    assert VEEAM.main(["--input", str(saved), "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["job_warnings"] == 2 and len(out["candidates"]) == 6
    assert VEEAM.main(["--input", str(tmp_path / "absent.json")]) == 3


def test_proposed_definition_matches_the_simulated_candidate():
    d = json.loads(DEFINITION.read_text(encoding="utf-8"))
    cfg = d["config"]
    minutes = cfg["search_within_ms"] // 60000
    assert minutes == VEEAM.PROPOSED_DAYS_MIN, "the simulated window is the defined one"
    assert d["notification_settings"]["grace_period_ms"] == cfg["search_within_ms"], "quiet period = window: no stale repeat"
    assert cfg["conditions"]["expression"]["right"]["value"] == 2
    assert cfg["group_by"] == ["veeam_job"] == d["key_spec"] == list(d["field_spec"])
    assert d["priority"] == 2 and d["flux_par_titre"] == ["OMNI - Windows autres"]
    assert d["notifications_par_titre"] == ["OMNI - Mail equipe IT"]
    assert d["config"]["streams"] == [] and "id" not in d and "notifications" not in d


def test_the_fields_the_definition_reads_are_produced_by_versioned_rules():
    pipelines = (ROOT / "12-graylog-pipelines.sh").read_text(encoding="utf-8")
    assert 'set_field("alert_tag", "veeam_job_warn")' in pipelines
    v3 = (ROOT / "tools/omni-v3/v3_build.py").read_text(encoding="utf-8")
    assert 'set_field("veeam_job"' in v3


def test_the_proposal_is_not_registered_for_creation_until_decided():
    assert "veeam-avertissements-repetes.json" not in (ROOT / "26-graylog-objets-manuels.sh").read_text(encoding="utf-8")

