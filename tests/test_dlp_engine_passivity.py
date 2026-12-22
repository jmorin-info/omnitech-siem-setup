"""Passive guarantee for the DLP engine code: no action path, no write outside its own state and its GELF input.

Complements tests/test_dlp_architecture.py (which scans the same files for action references and write verbs).
"""
from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "deploye" / "lib" / "omni-siem" / "omni_dlp"
ENTRY = ROOT / "deploye" / "sbin" / "omni-dlp-engine"
FORBIDDEN_IDENTIFIERS = re.compile(r"soar|teams|triage|notif|xdr|playbook|ad[-_]disable|quarantin|isolat|firewall|blocklist|"
                                   r"subprocess|(?<![A-Za-z])(?:system|remove|unlink)(?![A-Za-z])|popen|rmtree|smtp|sendmail", re.I)
WRITERS = {"engine.py"}          # the only files allowed to open a file for writing (state directory, simulation file)


def engine_files():
    return sorted(PACKAGE.glob("*.py")) + [ENTRY]


def _code_words(path):
    """Identifiers, attribute names and string constants of a file, docstrings excluded."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body and isinstance(node.body[0], ast.Expr) \
                and isinstance(getattr(node.body[0], "value", None), ast.Constant):
            docstrings.add(id(node.body[0].value))
    words = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            words.append((node.lineno, node.id))
        elif isinstance(node, ast.Attribute):
            words.append((node.lineno, node.attr))
        elif isinstance(node, ast.arg):
            words.append((node.lineno, node.arg))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            words.append((node.lineno, node.value))
    return words


def test_scanner_covers_the_engine_files():
    from test_dlp_architecture import dlp_code_files          # the architecture test's own file list
    scanned = {p.name for p in dlp_code_files()}
    assert {"omni-dlp-engine", "engine.py", "correlate.py", "transport.py", "normalize.py", "classify.py", "identity.py",
            "common.py", "correlate_ai.py", "destinations.py"} <= scanned


def test_engine_is_standard_library_only():
    stdlib = set(sys.stdlib_module_names)
    for path in engine_files():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [(node.module or "").split(".")[0]]
            for name in names:
                assert name in stdlib or name == "omni_dlp", f"{path.name}: {name} is not standard library"


def test_no_reference_to_any_action_notification_or_process_helper():
    problems = [f"{path.name}:{line}: {word!r}" for path in engine_files() for line, word in _code_words(path)
                if FORBIDDEN_IDENTIFIERS.search(word)]
    assert problems == [], "\n".join(problems)


def test_only_the_engine_opens_files_for_writing_and_only_the_transport_uses_the_network():
    for path in engine_files():
        text = path.read_text(encoding="utf-8")
        writes = re.search(r"open\([^)]*['\"][wa]\+?['\"]|os\.open\(|write_text|write_bytes", text)
        if path.name not in WRITERS and path.name != "omni-dlp-engine":
            assert not writes, f"{path.name} writes a file"
        uses_network = re.search(r"urlopen|HTTPConnection|socket\.", text)
        assert (path.name == "transport.py") == bool(uses_network), path.name


def test_the_state_directory_is_private_and_the_reader_never_deletes():
    text = (PACKAGE / "engine.py").read_text(encoding="utf-8")
    assert "0o700" in text and "0o600" in text
    transport = (PACKAGE / "transport.py").read_text(encoding="utf-8")
    assert 'method="GET"' in transport and not re.search(r"method=['\"](PUT|DELETE|PATCH)['\"]", transport)
    assert transport.count('"POST"') == 1 and "gelf" in transport.lower()


def test_the_ai_modules_open_no_file_and_the_only_extra_read_is_the_address_table():
    for name in ("destinations.py", "correlate_ai.py", "normalize.py", "identity.py", "correlate.py", "classify.py"):
        assert not re.search(r"\bopen\(", (PACKAGE / name).read_text(encoding="utf-8")), name
    transport = (PACKAGE / "transport.py").read_text(encoding="utf-8")
    opens = re.findall(r"\bopen\(([^)]*)\)", transport)
    assert len(opens) == 1 and "\"r\"" in opens[0] and "def read_dhcp_table" in transport     # read mode, one function


def test_the_reader_only_targets_platform_indices_and_never_the_engine_output():
    sys.path.insert(0, str(ROOT / "deploye" / "lib" / "omni-siem"))
    from omni_dlp.common import SOURCE_INDICES
    assert set(SOURCE_INDICES.values()) == {"omni-winsec_*", "omni-winother_*", "omni-m365_*", "omni-fortigate_*", "omni-sysmon_*"}
    assert not any(v.startswith("dlp") for v in SOURCE_INDICES.values())
    transport = (PACKAGE / "transport.py").read_text(encoding="utf-8")
    assert "match_all" not in transport and transport.count("\"POST\"") == 1       # no unbounded query, one write path (GELF)


def test_the_unit_stays_closed_and_declares_the_address_table_read_only():
    hardening = (ROOT / "deploye" / "systemd" / "omni-dlp-engine.service.d" / "hardening.conf").read_text(encoding="utf-8")
    assert "IPAddressDeny=any" in hardening and "IPAddressAllow=127.0.0.0/8 ::1" in hardening
    assert re.findall(r"^ReadWritePaths=(.*)$", hardening, re.M) == ["/var/lib/omni-dlp"]
    assert "-/etc/graylog/lookup/dhcp-attribution.csv" in re.search(r"^ReadOnlyPaths=(.*)$", hardening, re.M).group(1).split()
    assert "ProtectSystem=strict" in hardening and "NoNewPrivileges=true" in hardening
