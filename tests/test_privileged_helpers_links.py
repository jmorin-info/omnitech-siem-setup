"""Privileged helpers of the console (code audit, 23 December 2026).

omni-soc-actions and omni-soc-admin-exec run with full rights and work in directories the console service can
write to. They must never write, append or change ownership through a symbolic link planted there, and a name or
reason coming from a request file must never add a second line to the SOAR static exclusion list.
Offline: every absolute path is redirected into tmp_path and the unblock tool is a recording stub.
"""
import importlib.machinery
import importlib.util
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ACTIONS = ROOT / "deploye/sbin/omni-soc-actions"
UNBLOCK = ROOT / "deploye/sbin/omni-soar-debloquer"
EXECUTOR = ROOT / "mobile/omni-soc-admin-exec"
PUBLIC_IP = "9.9.9.9"
VICTIM_TEXT = "root-owned content that must stay as it is\n"


def _victim(tmp_path):
    victim = tmp_path / "outside" / "victim.conf"
    victim.parent.mkdir(exist_ok=True)
    victim.write_text(VICTIM_TEXT, encoding="utf-8")
    return victim


def _networks(path):
    """Entries of the exclusion list as omni-soar reads them (text before '#', one network per line)."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.split("#", 1)[0].strip()
        if value:
            out.append(str(ipaddress.ip_network(value, strict=False)))
    return out


# ------------------------------------------------------------------ omni-soc-actions
def _actions(tmp_path):
    base = tmp_path / "soc-requests"
    (base / "pending").mkdir(parents=True, exist_ok=True)
    (base / "done").mkdir(exist_ok=True)
    record = tmp_path / "tool-calls.jsonl"
    tool = tmp_path / "unblock-stub"
    tool.write_text("#!%s\nimport json, os, sys\nopen(%r, 'a').write(json.dumps({'argv': sys.argv[1:], "
                    "'sudo_user': os.environ.get('SUDO_USER', '')}) + '\\n')\n" % (sys.executable, str(record)), encoding="utf-8")
    tool.chmod(0o755)
    text = ACTIONS.read_text(encoding="utf-8")
    text = text.replace("/var/lib/omni-mobile/soc-requests", str(base))
    text = text.replace("/usr/local/sbin/omni-soar-debloquer", str(tool))
    text = text.replace("/var/log/omni-soc-actions.log", str(tmp_path / "actions.log"))
    text = text.replace("http://127.0.0.1:12201/gelf", "http://127.0.0.1:9/gelf")
    assert not re.findall(r"""["'](/(?:var|etc|usr)/[^"']*)""", text), "path left unredirected in omni-soc-actions"
    script = tmp_path / "x-omni-soc-actions"
    script.write_text(text, encoding="utf-8")
    return script, base, record


def _run(script, **env):
    return subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60,
                          env=dict(os.environ, **env))


def test_actions_result_is_never_written_through_a_planted_link(tmp_path):
    script, base, record = _actions(tmp_path)
    victim = _victim(tmp_path)
    (base / "pending" / "req1.json").write_text(json.dumps({"ip": PUBLIC_IP, "user": "analyst"}), encoding="utf-8")
    (base / "done" / ".req1.json").symlink_to(victim)          # temporary name the robot is about to use
    result = _run(script)
    assert result.returncode == 0, result.stderr
    assert victim.read_text(encoding="utf-8") == VICTIM_TEXT
    done = base / "done" / "req1.json"
    assert done.is_file() and not done.is_symlink()
    assert json.loads(done.read_text(encoding="utf-8"))["status"] == "faite"
    assert not (base / "pending" / "req1.json").exists()
    assert json.loads(record.read_text(encoding="utf-8"))["argv"] == [PUBLIC_IP]


def test_actions_requester_name_cannot_carry_a_second_line(tmp_path):
    script, base, record = _actions(tmp_path)
    (base / "pending" / "req2.json").write_text(json.dumps(
        {"ip": PUBLIC_IP, "user": "x\n0.0.0.0/0 #", "exclure": True, "motif": "home address\n0.0.0.0/0"}), encoding="utf-8")
    assert _run(script).returncode == 0
    call = json.loads(record.read_text(encoding="utf-8"))
    assert call["argv"][:2] == [PUBLIC_IP, "--exclure"]
    for value in call["argv"] + [call["sudo_user"]]:
        assert "\n" not in value and "\r" not in value and "#" not in value
    assert call["sudo_user"] == "soc:x 0.0.0.0/0"                       # one printable line, comment sign removed


def test_actions_keeps_accented_and_non_latin_requester_names(tmp_path):
    script, base, record = _actions(tmp_path)
    names = ["Hélène.Lefèvre", "Ωμέγα", "名前"]
    for i, name in enumerate(names):
        (base / "pending" / f"req{i}.json").write_text(json.dumps({"ip": PUBLIC_IP, "user": name}), encoding="utf-8")
    assert _run(script).returncode == 0
    calls = [json.loads(line) for line in record.read_text(encoding="utf-8").splitlines()]
    assert [c["sudo_user"] for c in calls] == ["soc:" + n for n in names]         # audit trail keeps the real name
    for i, name in enumerate(names):
        done = json.loads((base / "done" / f"req{i}.json").read_text(encoding="utf-8"))
        assert done["status"] == "faite"
    (base / "pending" / "req9.json").write_text(json.dumps({"ip": PUBLIC_IP, "user": "\n\t\x00#"}), encoding="utf-8")
    assert _run(script).returncode == 0
    assert json.loads((base / "done" / "req9.json").read_text(encoding="utf-8"))["resultat"] == "utilisateur absent"


def test_actions_refuses_a_linked_directory_and_a_linked_request(tmp_path):
    script, base, record = _actions(tmp_path)
    victim = _victim(tmp_path)
    (base / "pending" / "req3.json").symlink_to(victim)        # a request that is a link is not read as a request
    assert _run(script).returncode == 0
    assert victim.read_text(encoding="utf-8") == VICTIM_TEXT and not record.exists()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (base / "done").rename(base / "done-real")
    (base / "done").symlink_to(elsewhere)
    (base / "pending" / "req4.json").write_text(json.dumps({"ip": PUBLIC_IP, "user": "analyst"}), encoding="utf-8")
    result = _run(script)
    assert result.returncode != 0 and "lien symbolique" in result.stderr
    assert list(elsewhere.iterdir()) == [] and not record.exists()


# ------------------------------------------------------------------ omni-soar-debloquer
def test_unblock_tool_writes_one_exclusion_line_whatever_the_reason_or_user(tmp_path):
    for d in ("lib", "feed", "log", "etc"):
        (tmp_path / d).mkdir()
    text = UNBLOCK.read_text(encoding="utf-8")
    text = text.replace("http://127.0.0.1:12201/gelf", "http://127.0.0.1:9/gelf")
    text = text.replace("/opt/omni-siem/repository/00-vars.env", str(tmp_path / "vars.env"))
    text = text.replace("/etc/omni-soar", str(tmp_path / "etc")).replace("/var/lib/omni-soar", str(tmp_path / "lib"))
    text = text.replace("/var/www/siem-kit/soar", str(tmp_path / "feed")).replace("/var/log/omni-soar", str(tmp_path / "log"))
    assert "12201" not in text and "/var/lib/omni-soar" not in text and "/etc/omni-soar" not in text
    script = tmp_path / "x-omni-soar-debloquer"
    script.write_text(text, encoding="utf-8")
    result = subprocess.run([sys.executable, str(script), PUBLIC_IP, "--exclure", "home address\n0.0.0.0/0"],
                            capture_output=True, text=True, timeout=60,
                            env=dict(os.environ, SUDO_USER="soc:x\n0.0.0.0/0 #"))
    assert result.returncode == 0, result.stderr
    fixed = tmp_path / "etc" / "exclusions-statiques.txt"
    assert len([line for line in fixed.read_text(encoding="utf-8").splitlines() if line.strip()]) == 1
    assert _networks(fixed) == [PUBLIC_IP + "/32"]


# ------------------------------------------------------------------ omni-soc-admin-exec
def _executor_env(tmp_path):
    admin = tmp_path / "admin"
    for d in ("exec/pending", "exec/done", "requests"):
        (admin / d).mkdir(parents=True, exist_ok=True)
    (tmp_path / "site").mkdir(exist_ok=True)
    stub = tmp_path / "systemctl-stub"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o755)
    conf = tmp_path / "exec.conf"
    conf.write_text(f"SOC_ADMIN_DIR={admin}\nSOC_TRIAGE_ENV={tmp_path}/site/triage.env\nSOC_SOAR_ENV={tmp_path}/site/soar.env\n"
                    f"SOC_SOAR_FIX={tmp_path}/site/exclusions.txt\nSOC_SYSTEMCTL={stub}\n"
                    f"SOC_UPDATE_QUEUE={tmp_path}/site/queue\n", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("SOC_")}
    env.update(OMNI_SOC_EXEC_CONFIG=str(conf), OMNI_TEST_MODE="1")
    return admin, env


def _executor(env):
    return subprocess.run([sys.executable, str(EXECUTOR)], capture_output=True, text=True, timeout=60, env=env)


def test_executor_heartbeat_audit_and_result_never_follow_a_planted_link(tmp_path):
    admin, env = _executor_env(tmp_path)
    victims = {}
    for name in ("heartbeat", "audit", "result"):
        victims[name] = tmp_path / "outside" / (name + ".conf")
        victims[name].parent.mkdir(exist_ok=True)
        victims[name].write_text(VICTIM_TEXT, encoding="utf-8")
        os.chmod(victims[name], 0o600)
    job = "20261223-101010-deadbeef.json"
    (admin / "exec/pending" / job).write_text(json.dumps({"id": job[:-5], "kind": "service_restart"}), encoding="utf-8")
    (admin / "exec" / "executor-heartbeat").symlink_to(victims["heartbeat"])
    (admin / "exec" / "executor-heartbeat.tmp").symlink_to(victims["heartbeat"])
    (admin / "audit.jsonl").symlink_to(victims["audit"])
    (admin / "exec/done" / ("." + job + ".tmp")).symlink_to(victims["result"])
    result = _executor(env)
    assert result.returncode == 0, result.stderr
    for name, victim in victims.items():
        assert victim.read_text(encoding="utf-8") == VICTIM_TEXT, name
        assert victim.stat().st_mode & 0o777 == 0o600, name
    done = admin / "exec/done" / job
    assert done.is_file() and not done.is_symlink()
    assert json.loads(done.read_text(encoding="utf-8"))["status"] == "refusee"     # no approved request behind it
    heartbeat = admin / "exec" / "executor-heartbeat"
    assert heartbeat.is_file() and not heartbeat.is_symlink()
    assert "audit impossible" in result.stderr                                      # reported, not written elsewhere


def test_executor_refuses_to_run_in_a_linked_directory(tmp_path):
    admin, env = _executor_env(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (admin / "exec/done").rmdir()
    (admin / "exec/done").symlink_to(elsewhere)
    result = _executor(env)
    assert result.returncode != 0 and "lien symbolique" in result.stderr
    assert list(elsewhere.iterdir()) == []


def test_executor_exclusion_line_cannot_be_extended_by_the_approver_name(tmp_path, monkeypatch):
    admin, env = _executor_env(tmp_path)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    loader = importlib.machinery.SourceFileLoader("omni_soc_admin_exec_links", str(EXECUTOR))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    fixed = Path(module.SOAR_FIX)
    assert str(fixed).startswith(str(tmp_path))
    module.exclusion_add("9.9.9.0/24", "partner range\n0.0.0.0/0", "approver\n0.0.0.0/0 #")
    assert len([line for line in fixed.read_text(encoding="utf-8").splitlines() if line.strip()]) == 1
    assert _networks(fixed) == ["9.9.9.0/24"]
