"""SIGTERM / SIGHUP during omni-deploy apply and omni-update apply-code run the rollback that already exists."""
from __future__ import annotations
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import sys
import pytest
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from omni_deploy.engine import Deployer, DeployError  # noqa: E402
def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module
deploy_tool = _load("omni_deploy_signal_tool", "tools/omni-deploy.py")
update_tool = _load("omni_update_signal_tool", "tools/omni-update.py")
@pytest.fixture
def handlers():
    saved = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
    yield
    for number, handler in saved.items():
        signal.signal(number, handler)
def write(path: Path, text: str, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path
@pytest.mark.parametrize("tool", [deploy_tool, update_tool], ids=["deploy", "update"])
@pytest.mark.parametrize("number", [signal.SIGTERM, signal.SIGHUP])
def test_termination_signal_becomes_a_normal_exit_once(handlers, tool, number):
    tool.exit_on_termination()
    with pytest.raises(SystemExit) as raised:
        os.kill(os.getpid(), number)
    assert raised.value.code == 128 + number
    # a second signal during the rollback is ignored, it must not cut the restoration
    os.kill(os.getpid(), signal.SIGTERM)
    os.kill(os.getpid(), signal.SIGHUP)
@pytest.mark.parametrize("tool", ["tools/omni-deploy.py", "tools/omni-update.py"])
def test_the_command_line_entry_installs_the_handler(tool):
    text = (ROOT / tool).read_text(encoding="utf-8")
    assert text.rstrip().split('if __name__ == "__main__":')[1].lstrip().startswith("exit_on_termination()")
def test_deploy_terminated_in_the_middle_of_apply_restores_the_previous_state(tmp_path, handlers):
    source = tmp_path / "repo"
    write(source / "deploye/sbin/omni-demo", "#!/bin/sh\necho new\n", 0o755)
    write(source / "deploye/nginx/omni-sec-headers.conf", "add_header X-Test 1;\n")
    write(source / "manifeste-deploye.txt", "/usr/local/sbin/omni-demo\tdeploye/sbin/omni-demo\n"
          "/etc/nginx/snippets/omni-sec-headers.conf\tdeploye/nginx/omni-sec-headers.conf\n")
    root = tmp_path / "root"
    robot = write(root / "usr/local/sbin/omni-demo", "#!/bin/sh\necho old\n", 0o755)
    snippet = write(root / "etc/nginx/snippets/omni-sec-headers.conf", "add_header X-Old 1;\n")
    def runner(argv, timeout=900):
        if argv[:2] == ["nginx", "-t"]:
            os.kill(os.getpid(), signal.SIGTERM)          # a stop request arrives after both files were replaced
        return 0, "active" if argv[:2] == ["systemctl", "is-active"] else ""
    deploy_tool.exit_on_termination()
    deployer = Deployer(source, home=source, root=root, runner=runner)
    with pytest.raises(DeployError, match="annulé"):
        deployer.apply(["robots", "nginx"])
    assert robot.read_text() == "#!/bin/sh\necho old\n"
    assert snippet.read_text() == "add_header X-Old 1;\n"
    assert not (deployer.state / "deploy.lock").exists()
    journals = list((deployer.state / "transactions").glob("*/journal.json"))
    assert len(journals) == 1 and '"annulee_automatiquement"' in journals[0].read_text(encoding="utf-8")
def test_update_terminated_in_the_middle_of_apply_code_restores_the_copied_files(tmp_path, handlers):
    def git(repo, *args):
        return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL).decode().strip()
    source, state = tmp_path / "source", tmp_path / "updater"
    source.mkdir()
    git(source, "init"); git(source, "config", "user.name", "Tests"); git(source, "config", "user.email", "tests@example.invalid")
    git(source, "config", "core.autocrlf", "false")
    write(source / "mobile/soc/app.js", "const version = 1;\n")
    write(source / "mobile/omni-mobile-api.py", "version = 1\n")
    git(source, "add", "."); git(source, "commit", "-m", "base")
    base = git(source, "rev-parse", "HEAD")
    write(source / "mobile/soc/app.js", "const version = 2;\n")
    write(source / "mobile/omni-mobile-api.py", "version = 2\n")
    git(source, "add", "."); git(source, "commit", "-m", "update")
    target = git(source, "rev-parse", "HEAD")
    git(source, "checkout", base)
    update_tool.stage(source, state, target)
    original, count = update_tool.atomic, {"n": 0}
    def atomic(path, data, mode):
        original(path, data, mode)
        if str(path).startswith(str(source)) and path.name in ("app.js", "omni-mobile-api.py"):
            count["n"] += 1
            if count["n"] == 1:
                os.kill(os.getpid(), signal.SIGTERM)       # stop request after the first file was replaced
    update_tool.atomic = atomic
    update_tool.exit_on_termination()
    try:
        with pytest.raises(SystemExit):
            update_tool.apply_code(source, state, target)
    finally:
        update_tool.atomic = original
    assert (source / "mobile/omni-mobile-api.py").read_text() == "version = 1\n"
    assert (source / "mobile/soc/app.js").read_text() == "const version = 1;\n"
    assert not (state / "current.json").exists()
@pytest.mark.parametrize("tool", [deploy_tool, update_tool], ids=["deploy", "update"])
def test_commands_started_after_the_first_signal_can_still_be_stopped(handlers, tool):
    # the signals used to be set to "ignored" for the rest of the process: every command the restoration
    # started inherited that and could no longer be stopped by SIGTERM
    tool.exit_on_termination()
    with pytest.raises(SystemExit):
        os.kill(os.getpid(), signal.SIGTERM)
    child = subprocess.run(["sh", "-c", "kill -TERM $$; sleep 0.2; echo survived"], capture_output=True, text=True, timeout=30)
    assert "survived" not in child.stdout and child.returncode == -signal.SIGTERM
@pytest.mark.parametrize("tool", [deploy_tool, update_tool], ids=["deploy", "update"])
def test_insisting_after_the_burst_interrupts_a_restoration_that_hangs(handlers, tool, capsys):
    now = {"t": 100.0}
    tool.exit_on_termination(clock=lambda: now["t"])
    with pytest.raises(SystemExit):
        os.kill(os.getpid(), signal.SIGHUP)
    now["t"] += tool.STOP_BURST_SECONDS - 1
    os.kill(os.getpid(), signal.SIGTERM)                   # same stop request (end of session, then kill): ignored
    os.kill(os.getpid(), signal.SIGHUP)
    assert capsys.readouterr().err == ""
    now["t"] += 60
    os.kill(os.getpid(), signal.SIGTERM)                   # later: ignored once, with a warning
    warning = capsys.readouterr().err.lower()
    assert "restor" in warning or "restaur" in warning
    with pytest.raises(SystemExit) as raised:
        os.kill(os.getpid(), signal.SIGTERM)               # the operator insists: the restoration is interrupted
    assert raised.value.code == 128 + signal.SIGTERM