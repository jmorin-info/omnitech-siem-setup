"""Error cases of tools/omni-update.py and tools/omni-deploy.py that had no test.

Everything runs in temporary directories (a throw-away Git checkout, a fake root): the tools are called in-process or
with an explicit command, never without argument.
"""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from test_deploy_engine import ROOT, DeployError, make, source  # noqa: F401  (source is a fixture)
from test_updater import installation, put, updater  # noqa: F401  (installation is a fixture)


# ------------------------------------------------------------------------------------------------ tools/omni-update.py
def test_a_staging_cut_before_the_candidate_is_in_place_can_simply_be_run_again(installation, monkeypatch):
    source_dir, state, _, target = installation
    real_replace = updater.os.replace

    def failing_replace(origin, destination):
        if str(destination).endswith(target):
            raise OSError(28, "No space left on device")
        return real_replace(origin, destination)

    monkeypatch.setattr(updater.os, "replace", failing_replace)
    with pytest.raises(OSError):
        updater.stage(source_dir, state, target)
    assert not (state / "releases" / target).exists()
    assert not list((state / "releases").glob("candidate-*"))            # nothing left behind
    monkeypatch.setattr(updater.os, "replace", real_replace)
    staged = updater.stage(source_dir, state, target)
    assert updater.verify_stage(state, target) == staged


def test_a_candidate_left_without_manifest_is_extracted_again_instead_of_a_dead_end(installation):
    source_dir, state, _, target = installation
    staged = updater.stage(source_dir, state, target)
    (state / "releases" / (target + ".json")).unlink()                   # what a cut between the two writes used to leave
    tampered = staged / "mobile/soc/app.js"
    tampered.chmod(0o644)
    tampered.write_text("not what the commit holds\n")
    again = updater.stage(source_dir, state, target)                     # used to raise "Candidate manifest missing" for ever
    assert again == staged and (staged / "mobile/soc/app.js").read_text() == "const version = 2;\n"
    assert updater.verify_stage(state, target) == staged
    assert updater.apply_code(source_dir, state, target)["transaction"]


def test_apply_without_staging_is_refused_and_copies_nothing(installation):
    source_dir, state, _, target = installation
    with pytest.raises(updater.UpdateError, match="Candidate manifest missing"):
        updater.apply_code(source_dir, state, target)
    assert (source_dir / "mobile/soc/app.js").read_text() == "const version = 1;\n"
    assert not (state / "update.lock").exists()


def test_an_unreadable_state_file_is_named_and_nothing_is_restored(installation):
    source_dir, state, _, target = installation
    updater.stage(source_dir, state, target)
    applied = updater.apply_code(source_dir, state, target)
    journal = state / "backups" / applied["transaction"] / "transaction.json"
    journal.write_text('{"status": "appl', encoding="utf-8")
    with pytest.raises(updater.UpdateError, match="transaction.json is unreadable"):
        updater.restore(source_dir, state, applied["transaction"])
    assert (source_dir / "mobile/soc/app.js").read_text() == "const version = 2;\n"


def test_rollback_of_an_unknown_transaction_is_refused(installation):
    source_dir, state, _, _ = installation
    with pytest.raises(updater.UpdateError, match="Unknown transaction"):
        updater.restore(source_dir, state, "0" * 32)


def test_a_transaction_of_another_installation_is_refused(installation, tmp_path):
    source_dir, state, _, target = installation
    updater.stage(source_dir, state, target)
    applied = updater.apply_code(source_dir, state, target)
    elsewhere = tmp_path / "another-installation"
    elsewhere.mkdir()
    with pytest.raises(updater.UpdateError, match="Unknown transaction"):
        updater.restore(elsewhere, state, applied["transaction"])
    assert (source_dir / "mobile/soc/app.js").read_text() == "const version = 2;\n"


def test_only_the_latest_applied_transaction_can_be_rolled_back(installation):
    source_dir, state, _, target = installation
    updater.stage(source_dir, state, target)
    applied = updater.apply_code(source_dir, state, target)
    current = updater.read_json(state / "current.json")
    updater.write_json(state / "current.json", dict(current, transaction="f" * 32))
    with pytest.raises(updater.UpdateError, match="Only the latest applied transaction"):
        updater.restore(source_dir, state, applied["transaction"])
    assert (source_dir / "mobile/soc/app.js").read_text() == "const version = 2;\n"


def test_recover_refuses_a_transaction_that_was_not_interrupted(installation):
    source_dir, state, _, target = installation
    updater.stage(source_dir, state, target)
    applied = updater.apply_code(source_dir, state, target)
    with pytest.raises(updater.UpdateError, match="recover requires an interrupted transaction"):
        updater.main(["recover", "--source", str(source_dir), "--state-dir", str(state), "--transaction", applied["transaction"]])
    assert (source_dir / "mobile/soc/app.js").read_text() == "const version = 2;\n"
    assert not (state / "update.lock").exists()                          # the refusal releases the lock


@pytest.mark.parametrize("inside", ["source/updater-state", "."])
def test_a_state_directory_inside_the_checkout_is_refused_before_anything(installation, inside):
    source_dir, _, _, target = installation
    state = (source_dir.parent / inside).resolve() if inside == "." else source_dir.parent / inside
    with pytest.raises(updater.UpdateError, match="must be separate"):
        updater.main(["stage", "--source", str(source_dir), "--state-dir", str(state), "--target", target])
    assert not (source_dir / "updater-state").exists()


@pytest.mark.parametrize("revision", ["--upload-pack=x", "-n", "main;id", "a b", "v1^{tree}", ""])
def test_a_revision_that_could_be_read_as_an_option_is_refused(installation, revision):
    source_dir, _, _, _ = installation
    with pytest.raises(updater.UpdateError, match="Invalid Git revision"):
        updater.resolve(source_dir, revision)


def test_stage_and_apply_refuse_a_target_that_is_not_a_pinned_commit(installation):
    source_dir, state, _, target = installation
    for moving in ("main", target[:12], target.upper()):
        with pytest.raises(updater.UpdateError, match="full pinned commit SHA"):
            updater.stage(source_dir, state, moving)
    assert not state.exists()


# ------------------------------------------------------------------------------------------------ tools/omni-deploy.py
def dead_pid():
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid


def test_one_unreadable_journal_no_longer_hides_the_other_transactions(source, tmp_path):
    deployer = make(source, tmp_path)
    transaction = deployer.apply(["robots"])["transaction"]
    broken = deployer.state / "transactions" / ("b" * 32)
    broken.mkdir(mode=0o700)
    (broken / "journal.json").write_text('{"id": "bbbb', encoding="utf-8")       # a write cut short
    empty = deployer.state / "transactions" / ("c" * 32)
    empty.mkdir(mode=0o700)
    (empty / "journal.json").write_text("[]", encoding="utf-8")                  # valid JSON, not a journal
    entries = {item["id"]: item for item in deployer.history()}                  # used to raise JSONDecodeError
    assert set(entries) == {transaction, "b" * 32, "c" * 32}
    assert entries["b" * 32]["status"] == entries["c" * 32]["status"] == "illisible"
    assert entries[transaction]["status"] == "appliquee" and entries[transaction]["files"] >= 2
    assert deployer.history()[0]["id"] == transaction                            # readable ones first


def test_an_orphan_lock_can_be_removed_even_with_an_unreadable_journal(source, tmp_path):
    deployer = make(source, tmp_path)
    deployer.apply(["robots"])
    broken = deployer.state / "transactions" / ("b" * 32)
    broken.mkdir(mode=0o700)
    (broken / "journal.json").write_text("", encoding="utf-8")
    pid = dead_pid()
    (deployer.state / "deploy.lock").write_text(str(pid))
    result = deployer.unlock()                                                   # used to fail on the journal
    assert result == {"removed": True, "pid": pid, "interrupted_transactions": []}
    assert not (deployer.state / "deploy.lock").exists()


def test_rollback_of_an_unreadable_journal_is_refused_with_its_path_and_changes_nothing(source, tmp_path):
    deployer = make(source, tmp_path)
    transaction = deployer.apply(["robots"])["transaction"]
    journal = deployer.state / "transactions" / transaction / "journal.json"
    journal.write_text(journal.read_text(encoding="utf-8")[:40], encoding="utf-8")
    installed = tmp_path / "root/usr/local/sbin/omni-demo"
    before = installed.read_bytes()
    for apply in (False, True):
        with pytest.raises(DeployError, match="journal illisible pour la transaction " + transaction):
            deployer.rollback(transaction, apply=apply)
    assert installed.read_bytes() == before
    assert not (deployer.state / "deploy.lock").exists()


@pytest.mark.parametrize("transaction", ["../../etc", "A" * 32, "abc", "", "0" * 31, "0" * 33])
def test_a_transaction_identifier_that_is_not_one_is_refused(source, tmp_path, transaction):
    with pytest.raises(DeployError, match="identifiant de transaction invalide"):
        make(source, tmp_path).rollback(transaction)


def test_rollback_of_a_transaction_that_does_not_exist_is_refused(source, tmp_path):
    with pytest.raises(DeployError, match="transaction introuvable"):
        make(source, tmp_path).rollback("0" * 32, apply=True)


def test_cli_history_lists_an_unreadable_journal_and_ends_normally(tmp_path):
    tool = [sys.executable, str(ROOT / "tools/omni-deploy.py"), "--root", str(tmp_path / "root"), "--home", str(ROOT)]
    applied = subprocess.run(tool + ["deploy", "robots", "--apply", "--json"], capture_output=True, text=True)
    assert applied.returncode == 0, applied.stderr
    transaction = json.loads(applied.stdout)["transaction"]
    state = next((tmp_path / "root").rglob("transactions"))
    (state / ("b" * 32)).mkdir(mode=0o700)
    (state / ("b" * 32) / "journal.json").write_text("{", encoding="utf-8")
    listed = subprocess.run(tool + ["history"], capture_output=True, text=True)
    assert listed.returncode == 0, listed.stderr
    assert transaction in listed.stdout and "illisible" in listed.stdout
    refused = subprocess.run(tool + ["rollback", "b" * 32], capture_output=True, text=True)
    assert refused.returncode != 0 and "journal illisible" in refused.stderr + refused.stdout
    assert "Traceback" not in refused.stderr
