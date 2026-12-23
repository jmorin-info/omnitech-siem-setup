"""41-retention-iso.sh must not replace the retention a site has set, nor write into the checkout.

Lowering "max_number_of_indices" makes Graylog delete the oldest indices at the next retention run; raising it
can fill the data volume. The function under test is taken from the installer itself and run against a
simulated API.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "41-retention-iso.sh"

FAKE_CURL = r'''#!/usr/bin/env python3
import json, os, sys, urllib.parse
state_file = os.environ["FAKE_GRAYLOG_STATE"]
state = json.load(open(state_file, encoding="utf-8"))
args = sys.argv[1:]
method, body, url = "GET", None, None
i = 0
while i < len(args):
    a = args[i]
    if a == "-X": method = args[i + 1]; i += 1
    elif a == "-d": body = sys.stdin.read() if args[i + 1] == "@-" else args[i + 1]; i += 1
    elif a in ("-u", "-H", "--cacert", "--connect-timeout", "--max-time"): i += 1
    elif a.startswith("http"): url = a
    i += 1
path = urllib.parse.urlsplit(url).path.removeprefix("/api")
base = "/system/indices/index_sets"
if method == "GET" and path == base:
    reply = {"index_sets": state["index_sets"]}
elif method == "GET" and path.startswith(base + "/"):
    reply = next(s for s in state["index_sets"] if s["id"] == path.rsplit("/", 1)[1])
elif method == "PUT" and path.startswith(base + "/"):
    reply = json.loads(body)
    state["index_sets"] = [reply if s["id"] == reply["id"] else s for s in state["index_sets"]]
    state.setdefault("writes", []).append([method, path])
else:
    sys.exit(22)
json.dump(state, open(state_file, "w", encoding="utf-8"))
sys.stdout.write(json.dumps(reply))
'''


def function_source():
    text = SCRIPT.read_text(encoding="utf-8")
    match = re.search(r"^set_retention\(\) \{\n.*?^\}\n", text, re.S | re.M)
    assert match, "set_retention not found in 41-retention-iso.sh"
    return match.group(0)


@pytest.fixture
def run(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(FAKE_CURL, encoding="utf-8")
    (bin_dir / "curl").chmod(0o755)
    vars_file = tmp_path / "vars.env"
    vars_file.write_text("GRAYLOG_API_URL=http://127.0.0.1:9000/api\nGRAYLOG_ADMIN_PASS=dummy-test-only\n", encoding="utf-8")
    state_file = tmp_path / "state.json"

    def call(current, wanted, force=None):
        state_file.write_text(json.dumps({"index_sets": [
            {"id": "s1", "index_prefix": "omni-fortigate", "retention_strategy": {"max_number_of_indices": current}}]}),
            encoding="utf-8")
        env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "FAKE_GRAYLOG_STATE": str(state_file)}
        env.pop("RETENTION_ISO_FORCE", None)
        if force is not None:
            env["RETENTION_ISO_FORCE"] = force
        result = subprocess.run(["bash", "-c", 'set -euo pipefail; source "$1"; source "$2"; eval "$3"; set_retention omni-fortigate "$4"',
                                 "_", str(vars_file), str(ROOT / "lib-graylog.sh"), function_source(), str(wanted)],
                                capture_output=True, text=True, timeout=60, env=env)
        state = json.loads(state_file.read_text(encoding="utf-8"))
        return result, state["index_sets"][0]["retention_strategy"]["max_number_of_indices"], state.get("writes", [])
    return call


@pytest.mark.parametrize("current,wanted", [(150, 90), (30, 365)])
def test_site_retention_is_reported_and_left_alone(run, current, wanted):
    result, value, writes = run(current, wanted)
    assert result.returncode == 0, result.stdout + result.stderr
    assert value == current and writes == []
    assert "NON modifiee" in result.stdout and "83-retention-consolidee.sh" in result.stdout


def test_retention_changes_only_on_explicit_request(run):
    result, value, writes = run(150, 90, force="1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert value == 90 and writes == [["PUT", "/system/indices/index_sets/s1"]]


def test_same_retention_writes_nothing(run):
    result, value, writes = run(90, 90, force="1")
    assert value == 90 and writes == [] and "deja a 90" in result.stdout


def test_no_numbered_installer_writes_into_the_documentation():
    """A tracked file changed by an installer makes the checkout dirty and blocks the next update."""
    offenders = []
    for script in sorted(ROOT.glob("[0-9][0-9]-*.sh")):
        for number, line in enumerate(script.read_text(encoding="utf-8").splitlines(), 1):
            if not line.lstrip().startswith("#") and re.search(r">>?\s*\"?(\./)?docs/", line):
                offenders.append(f"{script.name}:{number}")
    assert not offenders, "installer writing into docs/: " + ", ".join(offenders)
