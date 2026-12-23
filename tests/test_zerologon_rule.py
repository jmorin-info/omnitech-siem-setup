"""The Zerologon marker needs an actual password change on the machine account."""
import pathlib
import re

SRC = (pathlib.Path(__file__).resolve().parents[1] / "73-detection-ad.sh").read_text(encoding="utf-8")


def _rule():
    m = re.search(r'rule "omni-winsec-zerologon"\nwhen\n(.*?)\nthen', SRC, re.S)
    assert m
    return m.group(1)


def test_requires_anonymous_subject_and_a_password_change():
    body = _rule()
    assert '== "4742"' in body and '== "S-1-5-7"' in body
    assert 'has_field("winlogbeat_winlog_event_data_PasswordLastSet")' in body
    assert 'PasswordLastSet) != "-"' in body and 'PasswordLastSet) != ""' in body


def test_no_account_name_exclusion_in_the_base_rule():
    assert "TargetUserName" not in _rule()
