"""ESET remediation outcome (52-new-sources.sh, rules 06 and 07): audit events are not unremedied threats.

The two rules are evaluated here by a small interpreter of the subset of the Graylog rule language they use, so the
condition that ships is the condition that is tested (no copy of it in the test)."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "52-new-sources.sh").read_text(encoding="utf-8")


def rule_source(name):
    match = re.search(r'ensure_rule "%s" <<\'EOF\'\n(.*?)\nEOF\n' % re.escape(name), SOURCE, re.S)
    assert match, name
    return match.group(1)


def compile_rule(text):
    """(condition callable, [(field, value)]) of a rule made of one `when` expression and set_field actions."""
    when = re.search(r"\nwhen\n(.*?)\nthen\n", text, re.S).group(1)
    then = text.split("\nthen\n", 1)[1]
    expr = re.sub(r"to_string\(\$message\.(\w+)\)", r'S("\1")', when)
    expr = re.sub(r'has_field\("(\w+)"\)', r'H("\1")', expr)
    expr = re.sub(r"\blowercase\(", "lowercase(", expr)
    expr = re.sub(r"\bAND\b", " and ", expr)
    expr = re.sub(r"\bOR\b", " or ", expr)
    expr = "(" + " ".join(expr.split()) + ")"          # one logical line
    actions = []
    for field, value in re.findall(r'set_field\("(\w+)", ([^;]+)\);', then):
        actions.append((field, True if value == "true" else False if value == "false" else value.strip('"')))

    def condition(message):
        env = {"S": lambda f: str(message.get(f, "")), "H": lambda f: f in message and message[f] != "",
               "lowercase": lambda s: s.lower(), "contains": lambda s, sub: sub in s}
        return bool(eval(expr, {"__builtins__": {}}, env))   # noqa: S307 - expression taken from the repository itself
    return condition, actions


def run_stages(message):
    """Rule 06 (stage 6) then rule 07 (stage 7), as the pipeline orders them."""
    out = dict(message)
    for name in ("omni-eset-06-outcome-base", "omni-eset-07-outcome-ok"):
        condition, actions = compile_rule(rule_source(name))
        if condition(out):
            out.update(actions)
    return out


def msg(kind, action=None, taken=None):
    m = {"event_source": "eset", "eset_event_type": kind}
    if action is not None:
        m["eset_action"] = action
    if taken is not None:
        m["eset_action_taken"] = taken
    return m


def test_an_audit_event_carries_no_remediation_outcome():
    out = run_stages(msg("Audit_Event", action="Login"))
    assert "eset_outcome" not in out and "eset_non_remediee" not in out


def test_an_audit_event_whose_action_sounds_like_remediation_is_not_remediated_either():
    for action in ("Delete policy", "Clean up task", "Block user", "Quarantine settings"):
        out = run_stages(msg("Audit_Event", action=action))
        assert "eset_outcome" not in out, action


def test_a_threat_left_in_place_is_unremedied():
    out = run_stages(msg("Threat_Event", taken="Contained infected files"))
    assert out["eset_outcome"] == "non_remediee" and out["eset_non_remediee"] is True


def test_a_threat_that_was_cleaned_is_remediated():
    out = run_stages(msg("Threat_Event", taken="Cleaned by deleting"))
    assert out["eset_outcome"] == "remediee" and out["eset_non_remediee"] is False


@pytest.mark.parametrize("kind", ["HipsAggregated_Event", "FilteredWebsites_Event", "FirewallAggregated_Event"])
def test_other_event_types_that_carry_a_result_keep_their_outcome(kind):
    assert run_stages(msg(kind, action="Blocked"))["eset_outcome"] == "remediee"
    assert run_stages(msg(kind, action="Pending"))["eset_outcome"] == "non_remediee"


def test_event_without_action_or_from_another_source_is_untouched():
    assert "eset_outcome" not in run_stages(msg("Threat_Event"))
    other = {"event_source": "bunkerweb", "eset_event_type": "Threat_Event", "eset_action": "x"}
    assert "eset_outcome" not in run_stages(other)


def test_both_rules_share_one_list_of_event_types():
    lists = []
    for name in ("omni-eset-06-outcome-base", "omni-eset-07-outcome-ok"):
        lists.append(sorted(re.findall(r'eset_event_type\) == "(\w+)"', rule_source(name))))
    assert lists[0] == lists[1] and "Audit_Event" not in lists[0] and "Threat_Event" in lists[0]


def test_the_v3_definition_input_is_unchanged():
    """The critical definition reads eset_outcome on Threat_Event only: the fix must not alter that path."""
    v3 = (ROOT / "tools/omni-v3/v3_build.py").read_text(encoding="utf-8")
    assert 'to_string($message.eset_outcome) == "non_remediee"' in v3

