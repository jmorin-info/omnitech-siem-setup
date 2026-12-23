"""Linux pipeline (92-linux.sh): an administration account logging in over SSH from an unexpected address."""
from __future__ import annotations

import re
from pathlib import Path

from rule_eval import load_script_rule

ROOT = Path(__file__).resolve().parents[1]
RULE = load_script_rule("92-linux.sh", "omni-linux-20-ssh-admin-unexpected-source")
LOOKUPS = {"omni-admin-ssh-source": {"adm-user": "192.0.2.10"}}


def event(user="adm-user", src_ip="192.0.2.10", action="ssh_login_success"):
    ev = {"event_action": action, "message": f"Accepted publickey for {user} from {src_ip} port 50000 ssh2"}
    if user is not None:
        ev["user"] = user
    if src_ip is not None:
        ev["src_ip"] = src_ip
    return ev


def test_expected_address_is_not_tagged():
    assert not RULE.matches(event(), LOOKUPS)


def test_another_address_is_tagged_whatever_the_case_of_the_account():
    assert RULE.matches(event(src_ip="192.0.2.99"), LOOKUPS)
    assert RULE.matches(event(user="ADM-USER", src_ip="198.51.100.7"), LOOKUPS)


def test_unlisted_account_and_empty_table_tag_nothing():
    assert not RULE.matches(event(user="other-user", src_ip="192.0.2.99"), LOOKUPS)
    assert not RULE.matches(event(src_ip="192.0.2.99"), {"omni-admin-ssh-source": {}})
    assert not RULE.matches(event(src_ip="192.0.2.99"), {})


def test_only_successful_logins_with_parsed_fields_are_considered():
    assert not RULE.matches(event(src_ip="192.0.2.99", action="ssh_login_failed"), LOOKUPS)
    assert not RULE.matches(event(src_ip=None), LOOKUPS)
    assert not RULE.matches(event(user=None, src_ip="192.0.2.99"), LOOKUPS)


def test_rule_is_wired_in_the_pipeline_with_its_table_and_its_technique():
    script = (ROOT / "92-linux.sh").read_text(encoding="utf-8")
    stage = re.search(r"stage 20 match either\n((?:rule \"[^\"]+\"\n)+)", script).group(1)
    assert 'rule "omni-linux-20-ssh-admin-unexpected-source"' in stage
    assert 'ensure_lookup "admin-ssh-source"' in script and "printf 'match_key,src_ip\\n'" in script
    assert 'set_field("alert_tag", "linux_admin_ssh_unexpected_source")' in " ".join(RULE.actions)
    csv = (ROOT / "lookups" / "mitre-attack.csv").read_text(encoding="utf-8")
    assert "linux_admin_ssh_unexpected_source,T1021.004," in csv
