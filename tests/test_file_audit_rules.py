"""59-file-audit.sh: removable-media 4663 events must not be tagged as sensitive server-side access.

The Graylog rule engine is not available offline, so the heredocs are rendered by bash exactly as the
installer does, then the simple `when` clauses (AND of comparisons) are evaluated by a tiny interpreter.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "59-file-audit.sh"
WD = "winlogbeat_winlog_event_data"
pytestmark = pytest.mark.skipif(os.name != "posix" or not shutil.which("bash"), reason="needs bash")


def render_rules() -> dict:
    """Return {rule name: rendered rule text}, rendering each unquoted heredoc through bash."""
    source = SCRIPT.read_text(encoding="utf-8")
    out = {}
    for name, body in re.findall(r'ensure_rule "([^"]+)" <<EOF\n(.*?)\nEOF\n', source, re.S):
        script = f'WD={WD}\nensure_rule() {{ cat; }}\nensure_rule "{name}" <<EOF\n{body}\nEOF\n'
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, done.stderr
        out[name] = done.stdout
    return out


RULES = render_rules()


def unescape(text: str) -> str:
    return text.replace("\\\\", "\\")


def _strip_strings(text: str) -> str:
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', text)
def _clauses(when: str) -> list:
    """Top-level AND-ed clauses; a parenthesised group spread over several lines is kept as one clause."""
    out, buf, depth = [], "", 0
    for raw in when.split("\n"):
        line = raw.strip()
        if not buf:
            line = re.sub(r"^AND\s+", "", line)
        buf = (buf + " " + line).strip()
        bare = _strip_strings(line)
        depth += bare.count("(") - bare.count(")")
        if depth == 0:
            out.append(buf)
            buf = ""
    assert not buf, f"unbalanced clause: {buf}"
    return out
def _predicate(clause: str, message: dict) -> bool:
    """One simple predicate, or a parenthesised OR of simple predicates."""
    clause = clause.strip()
    group = re.fullmatch(r"\(\s*(.*?)\s*\)", clause, re.S)
    if group and re.search(r"\sOR\s", _strip_strings(group.group(1))):
        return any(_predicate(part, message) for part in re.split(r"\s+OR\s+", group.group(1)))
    rx = re.fullmatch(r'\(? ?regex\("((?:[^"\\]|\\.)*)", to_string\(\$message\.(\w+)\)\)\.matches == true ?\)?', clause)
    if rx:
        pattern, field = rx.groups()
        return re.search(unescape(pattern), str(message.get(field, ""))) is not None
    m = re.fullmatch(r'(contains|starts_with|ends_with)\((lowercase\()?to_string\(\$message\.(\w+)\)\)?, '
                     r'"((?:[^"\\]|\\.)*)"(?:, (true|false))?\)', clause)
    if m:
        fn, lower, field, needle, ignore = m.groups()
        value = str(message.get(field, ""))
        needle = unescape(needle)
        if lower or ignore == "true":
            value, needle = value.lower(), needle.lower()
        return {"contains": needle in value, "starts_with": value.startswith(needle),
                "ends_with": value.endswith(needle)}[fn]
    m = re.fullmatch(r'to_string\(\$message\.(\w+)\) == "(.*)"', clause)
    if m:
        return str(message.get(m.group(1), "")) == m.group(2)
    m = re.fullmatch(r'to_long\(\$message\.(\w+), 0\) (==|>=|<=) (\d+)', clause)
    assert m, f"unsupported clause: {clause}"
    left, right = int(message.get(m.group(1), 0)), int(m.group(3))
    return {"==": left == right, ">=": left >= right, "<=": left <= right}[m.group(2)]
def evaluate(rule: str, message: dict) -> bool:
    """Evaluate the `when` clause of a rule: AND-ed simple predicates, NOT, and parenthesised OR groups."""
    when = re.search(r"\nwhen\n(.*?)\nthen\n", rule, re.S).group(1)
    for clause in _clauses(when):
        negate = clause.startswith("NOT ")
        if _predicate(clause[4:] if negate else clause, message) == negate:
            return False
    return True
def event(obj, user="alice", proc=r"C:\Windows\explorer.exe", eid=4663, **extra):
    return {"event_source": "windows_security", "event_id": eid, "user": user,
            f"{WD}_ObjectName": obj, f"{WD}_ProcessName": proc, **extra}


def test_rules_are_rendered_and_wired_into_the_pipeline():
    for name in ("omni-file-12-sensitive", "omni-file-12-removable", "omni-file-12-dfsr-noise", "omni-file-12-access-read",
                 "omni-file-12-access-delete", "omni-file-12-access-acl", "omni-file-12-perm-change"):
        assert name in RULES
        assert f'rule "{name}"\n' in SCRIPT.read_text(encoding="utf-8").split("stage 12 match either", 1)[1]


@pytest.mark.parametrize("path", [r"\Device\HarddiskVolume7\Docs\plan.docx", r"\device\harddiskvolume12\a.txt"])
def test_removable_media_is_not_a_sensitive_folder_access(path):
    message = event(path)
    assert not evaluate(RULES["omni-file-12-sensitive"], message)
    assert evaluate(RULES["omni-file-12-removable"], message)
    assert "file_removable" in RULES["omni-file-12-removable"]
    assert "file_sensitive_access" not in RULES["omni-file-12-removable"]


@pytest.mark.parametrize("path", [r"S:\Finance\budget.xlsx", r"\\fs01\finance\budget.xlsx", r"D:\Data\Clients\a.pdf"])
def test_file_server_paths_stay_tagged_and_are_not_removable(path):
    message = event(path)
    assert evaluate(RULES["omni-file-12-sensitive"], message)
    assert not evaluate(RULES["omni-file-12-removable"], message)


def test_existing_exclusions_are_unchanged():
    sensitive = RULES["omni-file-12-sensitive"]
    assert not evaluate(sensitive, event(r"S:\Finance\a.xlsx", user="fs01$"))
    assert not evaluate(sensitive, event(r"\Device\CdRom0\setup.exe"))
    assert not evaluate(sensitive, event(r"C:\Windows\Temp\x.tmp"))
    assert not evaluate(sensitive, event(r"C:\Users\alice\AppData\Local\x"))
    assert not evaluate(sensitive, event(r"S:\Finance\a.xlsx", eid=4656))


def test_delete_rule_also_ignores_numbered_device_volumes_only():
    """The delete rule has OR clauses the mini interpreter cannot run: evaluate its device-path clause alone."""
    clause = next(l for l in RULES["omni-file-12-delete"].split("\n") if "regex(" in l)
    assert clause.strip().startswith("AND NOT (")
    rule = "\nwhen\n" + clause + "\nthen\n"
    assert not evaluate(rule, event(r"\Device\HarddiskVolume7\Docs\a.docx", eid=4660))
    assert evaluate(rule, event(r"S:\Finance\a.xlsx", eid=4660))
    assert evaluate(rule, event(r"\Device\HarddiskVolumeShadowCopy3\Finance\a.xlsx", eid=4660))


@pytest.mark.parametrize("path", [r"\Device\HarddiskVolumeShadowCopy12\Windows\NTDS\ntds.dit",
                                  r"\device\harddiskvolumeshadowcopy3\Finance\a.xlsx",
                                  r"D:\Mounts\volume1\Finance\a.xlsx"])
def test_shadow_copies_and_mount_points_stay_sensitive_and_are_not_removable(path):
    message = event(path)
    assert evaluate(RULES["omni-file-12-sensitive"], message)
    assert not evaluate(RULES["omni-file-12-removable"], message)


@pytest.mark.parametrize("eid", [4660, 4663, 4670])
def test_dfsr_activity_is_dropped_only_for_the_service_binary_and_a_machine_account(eid):
    rule = RULES["omni-file-12-dfsr-noise"]
    dfsr = r"C:\Windows\System32\DFSRs.exe"
    assert evaluate(rule, event(r"S:\Finance\a.xlsx", user="fs01$", proc=dfsr, eid=eid))
    assert not evaluate(rule, event(r"S:\Finance\a.xlsx", user="alice", proc=dfsr, eid=eid))
    assert not evaluate(rule, event(r"S:\Finance\a.xlsx", user="fs01$", proc=r"C:\Temp\dfsrs.exe", eid=eid))
    assert not evaluate(rule, event(r"S:\Finance\a.xlsx", user="fs01$", proc=r"C:\Windows\explorer.exe", eid=eid))
    assert not evaluate(rule, event(r"S:\Finance\a.xlsx", user="fs01$", proc=dfsr, eid=4624))
    assert "drop_message();" in rule


@pytest.mark.parametrize("rule, code, field", [
    ("omni-file-12-access-read", "%%4416", "file_access_read"),
    ("omni-file-12-access-delete", "%%1537", "file_access_delete"),
    ("omni-file-12-access-acl", "%%1539", "file_access_acl")])
def test_access_kind_rules_follow_the_access_list(rule, code, field):
    hit = event(r"S:\Finance\a.xlsx", **{f"{WD}_AccessList": f"{code}\n\t\t\t\t"})
    miss = event(r"S:\Finance\a.xlsx", **{f"{WD}_AccessList": "%%4417"})
    assert evaluate(RULES[rule], hit) and not evaluate(RULES[rule], miss)
    assert field in RULES[rule]


def test_permission_change_4670_is_normalised_for_users_only():
    rule = RULES["omni-file-12-perm-change"]
    base = {f"{WD}_ObjectType": "File"}
    assert evaluate(rule, event(r"S:\Finance", eid=4670, **base))
    assert not evaluate(rule, event(r"S:\Finance", eid=4670, user="fs01$", **base))
    assert not evaluate(rule, event(r"S:\Finance", eid=4670, **{f"{WD}_ObjectType": "Key"}))
    for field in ("file_perm_changed", "file_sd_old", "file_sd_new", "file_path"):
        assert field in rule


def test_script_syntax():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
# 17/12/2026 : AccessList as rendered in production, codes or labels (French and English Windows).
@pytest.mark.parametrize("rule, value", [
    ("omni-file-12-access-read", "Lecture données (ou liste de répertoire)"),
    ("omni-file-12-access-read", "ReadData (or ListDirectory)"),
    ("omni-file-12-access-delete", "DELETE"),
    ("omni-file-12-access-acl", "WRITE_DAC"),
    ("omni-file-12-access-acl", "READ_CONTROL\n\t\t\t\tWRITE_DAC")])
def test_access_kind_rules_accept_rendered_labels(rule, value):
    assert evaluate(RULES[rule], event(r"S:\Finance\a.xlsx", **{f"{WD}_AccessList": value}))
@pytest.mark.parametrize("value", ["DeleteChild", "Écriture données (ou ajout fichier)", "%%4417", ""])
def test_delete_and_acl_labels_do_not_match_other_rights(value):
    msg = event(r"S:\Finance\a.xlsx", **{f"{WD}_AccessList": value})
    for rule in ("omni-file-12-access-delete", "omni-file-12-access-acl", "omni-file-12-delete"):
        assert not evaluate(RULES[rule], msg), (rule, value)
def test_delete_rule_counts_rendered_delete_label_and_4660():
    rule = RULES["omni-file-12-delete"]
    assert evaluate(rule, event(r"S:\Finance\a.xlsx", **{f"{WD}_AccessList": "DELETE"}))
    assert evaluate(rule, event(r"S:\Finance\a.xlsx", **{f"{WD}_AccessList": "%%1537"}))
    assert evaluate(rule, {"event_source": "windows_security", "event_id": 4660, "user": "alice"})
    assert not evaluate(rule, event(r"S:\Finance\a.xlsx", user="fs01$", **{f"{WD}_AccessList": "DELETE"}))
    assert not evaluate(rule, event(r"C:\Windows\Temp\a.tmp", **{f"{WD}_AccessList": "DELETE"}))
def test_mass_delete_alert_threshold_is_60():
    source = (SCRIPT.parent / "13-graylog-alerts.sh").read_text(encoding="utf-8")
    block = source[source.index('"OMNI - Suppressions massives de fichiers (ransomware?)"'):]
    assert "$(count_ge 60)" in block.split("ensure_event", 1)[0]
