"""A lock left by a crashed run must be recognised as orphan, and never removed while its process lives."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from omni_deploy import engine  # noqa: E402
SPEC = importlib.util.spec_from_file_location("omni_update_tool", ROOT / "tools/omni-update.py")
updater = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(updater)
needs_proc = pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="Linux /proc is required")
def dead_pid():
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    return process.pid
@pytest.fixture(params=["deploy", "update"])
def holder(request):
    return engine.lock_holder if request.param == "deploy" else updater.lock_holder
def test_live_lock_is_recognised(holder, tmp_path):
    path = tmp_path / "x.lock"
    path.write_text(str(os.getpid()))
    assert holder(path) == (os.getpid(), True)
def test_dead_process_is_an_orphan_lock(holder, tmp_path):
    path = tmp_path / "x.lock"
    pid = dead_pid()
    path.write_text(str(pid))
    assert holder(path) == (pid, False)
@pytest.mark.parametrize("content", ["", "not a pid", "-"])
def test_unreadable_lock_has_no_holder(holder, tmp_path, content):
    path = tmp_path / "x.lock"
    path.write_text(content)
    assert holder(path) == (None, False)
@needs_proc
def test_recycled_pid_is_not_the_holder(holder, tmp_path):
    path = tmp_path / "x.lock"
    path.write_text(str(os.getpid()))
    old = time.time() - 30 * 86400  # the lock predates this process: its pid was reused after a reboot
    os.utime(path, (old, old))
    assert holder(path) == (os.getpid(), False)
def make_deployer(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    return engine.Deployer(ROOT, home=ROOT, root=tmp_path / "root", state_dir=state)
def test_deploy_message_distinguishes_live_and_orphan_locks(tmp_path):
    deployer = make_deployer(tmp_path)
    path = deployer.state / "deploy.lock"
    path.write_text(str(os.getpid()))
    with pytest.raises(engine.DeployError, match=r"en cours \(processus %d\)" % os.getpid()):
        with deployer.lock():
            pass
    path.write_text(str(dead_pid()))
    with pytest.raises(engine.DeployError, match="verrou orphelin.*unlock"):
        with deployer.lock():
            pass
    assert path.exists(), "locking must never remove a lock by itself"
def test_unlock_refuses_a_live_lock_and_removes_an_orphan(tmp_path):
    deployer = make_deployer(tmp_path)
    assert deployer.unlock() == {"removed": False, "reason": "aucun verrou"}
    path = deployer.state / "deploy.lock"
    path.write_text(str(os.getpid()))
    with pytest.raises(engine.DeployError, match="toujours actif"):
        deployer.unlock()
    assert path.exists()
    journal = deployer.state / "transactions" / ("a" * 32)
    journal.mkdir(parents=True, mode=0o700)
    (journal / "journal.json").write_text(json.dumps({"id": "a" * 32, "created_at": "2026-01-01T00:00:00+00:00",
                                                       "status": "en_cours", "components": ["robots"], "files": [], "venvs": []}))
    path.write_text(str(dead_pid()))
    result = deployer.unlock()
    assert result["removed"] and result["interrupted_transactions"] == ["a" * 32]
    assert not path.exists()
def test_update_lock_messages_and_unlock(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    path = state / "update.lock"
    path.write_text(str(os.getpid()))
    with pytest.raises(updater.UpdateError, match="already locked by running process"):
        with updater.lock(state):
            pass
    path.write_text(str(dead_pid()))
    with pytest.raises(updater.UpdateError, match="orphan lock.*unlock"):
        with updater.lock(state):
            pass
    assert path.exists()
def test_update_unlock_command(tmp_path, capsys):
    source, state = tmp_path / "source", tmp_path / "state"
    source.mkdir()
    state.mkdir()
    path = state / "update.lock"
    path.write_text(str(os.getpid()))
    with pytest.raises(updater.UpdateError, match="running process"):
        updater.main(["unlock", "--source", str(source), "--state-dir", str(state)])
    path.write_text(str(dead_pid()))
    assert updater.main(["unlock", "--source", str(source), "--state-dir", str(state)]) == 0
    assert json.loads(capsys.readouterr().out)["removed"] is True and not path.exists()
def test_deploy_unlock_command(tmp_path, capsys):
    spec = importlib.util.spec_from_file_location("omni_deploy_tool", ROOT / "tools/omni-deploy.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    common = ["--home", str(ROOT), "--root", str(tmp_path / "root"), "--state-dir", str(state), "--json"]
    (state / "deploy.lock").write_text(str(dead_pid()))
    assert tool.main([*common, "unlock"]) == 0
    assert json.loads(capsys.readouterr().out)["removed"] is True and not (state / "deploy.lock").exists()
    assert tool.main([*common, "unlock"]) == 0
    assert json.loads(capsys.readouterr().out)["removed"] is False
def test_the_update_tool_chain_is_managed_code():
    for path in ("update.sh", "tools/omni-platform-update.py", "tools/omni-deploy.py", "omni_deploy/engine.py", "omni_update/hostplan.py"):
        assert updater.managed(path), path
    for path in ("deploye/sbin/oms-maj-siem", "manifeste-deploye.txt", "00-vars.env", "tools/ponctuel/x.sh"):
        assert not updater.managed(path), path

# --- an empty or unreadable lock is reported, never removed (the lock is created before its pid is written) ---
@pytest.mark.parametrize("content", ["", "not a pid", "-", "  \n"])
def test_deploy_unlock_never_removes_a_lock_without_a_readable_pid(tmp_path, content):
    deployer = make_deployer(tmp_path)
    path = deployer.state / "deploy.lock"
    path.write_text(content)
    with pytest.raises(engine.DeployError, match="vide ou illisible.*rien n'est supprimé"):
        deployer.unlock()
    assert path.exists() and path.read_text() == content
@pytest.mark.parametrize("content", ["", "not a pid"])
def test_update_unlock_never_removes_a_lock_without_a_readable_pid(tmp_path, content):
    source, state = tmp_path / "source", tmp_path / "state"
    source.mkdir()
    state.mkdir()
    path = state / "update.lock"
    path.write_text(content)
    with pytest.raises(updater.UpdateError, match="empty or unreadable.*nothing removed"):
        updater.main(["unlock", "--source", str(source), "--state-dir", str(state)])
    assert path.exists()
def test_deploy_unlock_removes_a_lock_once_its_pid_is_written_and_dead(tmp_path):
    deployer = make_deployer(tmp_path)
    path = deployer.state / "deploy.lock"
    path.write_text("")
    with pytest.raises(engine.DeployError):
        deployer.unlock()
    path.write_text(str(dead_pid()))  # the run that was starting died after writing its pid
    assert deployer.unlock()["removed"] is True and not path.exists()
def test_deploy_unlock_tolerates_a_lock_that_vanishes_during_the_check(tmp_path, monkeypatch):
    deployer = make_deployer(tmp_path)
    path = deployer.state / "deploy.lock"
    path.write_text(str(dead_pid()))
    real = engine.lock_holder
    def vanishing(p):
        result = real(p)
        p.unlink()  # its owner finished between our read and our removal
        return result
    monkeypatch.setattr(engine, "lock_holder", vanishing)
    result = deployer.unlock()
    assert result["removed"] is False and "disparu" in result["reason"]
def test_deploy_unlock_tolerates_an_empty_lock_that_vanishes_during_the_check(tmp_path, monkeypatch):
    deployer = make_deployer(tmp_path)
    path = deployer.state / "deploy.lock"
    path.write_text("")
    real = engine.lock_holder
    def vanishing(p):
        result = real(p)
        p.unlink()
        return result
    monkeypatch.setattr(engine, "lock_holder", vanishing)
    assert deployer.unlock() == {"removed": False, "reason": "aucun verrou"}
def test_update_unlock_tolerates_a_lock_that_vanishes_during_the_check(tmp_path, monkeypatch, capsys):
    source, state = tmp_path / "source", tmp_path / "state"
    source.mkdir()
    state.mkdir()
    path = state / "update.lock"
    path.write_text(str(dead_pid()))
    real = updater.lock_holder
    def vanishing(p):
        result = real(p)
        p.unlink()
        return result
    monkeypatch.setattr(updater, "lock_holder", vanishing)
    assert updater.main(["unlock", "--source", str(source), "--state-dir", str(state)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["removed"] is False and "vanished" in result["reason"]
