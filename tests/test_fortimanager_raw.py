"""Module fortimanager : entrées brutes et en-tête RFC 5424 à date FortiManager invalide (hors ligne)."""
import re
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (ROOT / "63-fortimanager.sh").read_text(encoding="utf-8")
# Forme réelle émise par FortiManager 7.x (valeurs fictives) : deux-points avant les millisecondes.
SAMPLE = (
    '<189>1 2026-01-15T09:30:12:045Z fmg-exemple - - - - tz="+0100" devname=fmg-exemple '
    'device_id=FMG-VM0000000000 log_id=0021030002 type=event subtype=objcfg pri=notice '
    'desc="cdb event log for object changed" user="admin" userfrom="GUI(192.0.2.50)" msg="" '
    'operation="edit" changes="type=firewall_address,key=hote-exemple"'
)


def _rule(name):
    match = re.search(r'ensure_rule "%s" <<\'EOF\'\n(.*?)\nEOF\n' % re.escape(name), SCRIPT, re.S)
    assert match, name
    return match.group(1)


def _literals(rule):
    """Chaînes du langage de règles Graylog, échappements résolus."""
    return [s.encode().decode("unicode_escape") for s in re.findall(r'"((?:[^"\\]|\\.)*)"', rule)]


def _pattern(rule, prefix):
    found = [s for s in _literals(rule) if s.startswith(prefix)]
    assert len(found) == 1, prefix
    return found[0]


HEADER = _rule("omni-fmg-00-raw-header")
HEADER_RE = _pattern(HEADER, "^<(")
DATE_RE = _pattern(HEADER, "^(\\d{4}")


def _fix_date(value):
    return re.sub(DATE_RE, r"\1.\2", value)


def test_inputs_are_raw_not_syslog():
    assert "org.graylog2.inputs.raw.${PROTO}.Raw${PROTO^^}Input" in SCRIPT
    assert "SyslogTCPInput" not in SCRIPT and "SyslogUDPInput" not in SCRIPT


def test_legacy_syslog_input_is_reported_not_replaced():
    assert 'FMG_INPUT_LEGACY="FortiManager (Syslog ${FMG_PORT})"' in SCRIPT
    block = SCRIPT[SCRIPT.index("FMG_INPUT_LEGACY="):SCRIPT.index("[2/4]")]
    assert "warn " in block and "continue" in block
    assert "DELETE" not in block and "inputstates" not in block


def test_header_is_split_and_body_kept():
    match = re.match(HEADER_RE, SAMPLE)
    assert match
    pri, ts, host, body = match.group(1), match.group(2), match.group(3), match.group(8)
    assert (int(pri) % 8, int(pri) // 8) == (5, 23)
    assert host == "fmg-exemple"
    assert body.startswith('tz="+0100" devname=fmg-exemple ')
    assert ts == "2026-01-15T09:30:12:045Z"


def test_fortimanager_date_is_fixed_and_parses_as_utc():
    fixed = _fix_date("2026-01-15T09:30:12:045Z")
    assert fixed == "2026-01-15T09:30:12.045Z"
    parsed = datetime.strptime(fixed.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S.%f%z")
    assert parsed.utcoffset().total_seconds() == 0 and parsed.microsecond == 45000
    assert "yyyy-MM-dd'T'HH:mm:ss.SSSZZ" in HEADER and 'timezone: "UTC"' in HEADER


def test_valid_dates_are_left_alone():
    for value in ("2026-01-15T09:30:12.045Z", "2026-01-15T09:30:12.045+01:00"):
        assert _fix_date(value) == value


def test_non_rfc5424_messages_do_not_match():
    condition = HEADER.split("then", 1)[0]
    guard = [s for s in _literals(condition) if s.startswith("^<")][0]
    assert re.match(guard, SAMPLE)
    assert not re.match(guard, 'date=2026-01-15 time=09:30:12 devname=fmg-exemple')


def test_stage_minus_one_has_a_pass_guard():
    assert 'when\n  has_field("message")\nthen\n  let noop = true;' in _rule("omni-fmg-00-raw-pass")
    assert ('stage -1 match either\nrule "omni-fmg-00-raw-header"\nrule "omni-fmg-00-raw-pass"\n'
            'stage 0 match either\nrule "omni-fmg-00-parse"') in SCRIPT


def test_config_change_reads_operation_without_automatic_writes():
    rule = _rule("omni-fmg-10-config-change")
    verbs = _pattern(rule, "^(edit|")
    for op in ("edit", "add", "delete", "install", "import"):
        assert re.match(verbs, op)
    # FortiGuard et connecteurs : « Update Response », « Connector Auto-update » ne sont pas des changements.
    for op in ("update response", "connector auto-update"):
        assert not re.match(verbs, op)
    assert 'to_string($message.userfrom) != ""' in rule
    assert 'lowercase(to_string($message.userfrom)) != "system"' in rule


def test_login_rules_read_action_or_operation():
    for name in ("omni-fmg-10-login-fail", "omni-fmg-10-login-ok"):
        assert "to_string($message.action, to_string($message.operation))" in _rule(name)
