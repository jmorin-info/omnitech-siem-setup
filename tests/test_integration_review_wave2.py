"""Integration review of the second wave (24 December 2026)."""
from pathlib import Path
import re
ROOT = Path(__file__).resolve().parents[1]
def test_the_signal_warning_cannot_interrupt_a_restore_when_the_terminal_is_gone():
    for name in ("tools/omni-deploy.py", "tools/omni-update.py"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert re.search(r"try:[^\n]*\n\s+print\(\"Signal [^\n]*\n\s+except OSError:\n\s+pass", text), name
def test_a_trailing_comment_does_not_turn_the_soar_authentication_mode_into_token():
    text = (ROOT / "deploye/sbin/omni-soar").read_text(encoding="utf-8")
    body = text[text.index("NON = ("):text.index("def jeton_valide")]
    ns = {}
    exec(body, ns)
    assert ns["auth_mode"]({"SOAR_AUTH": "observe   # test"}) == "observe"
    assert ns["auth_mode"]({"SOAR_AUTH": "off # later"}) == "off" and ns["auth_mode"]({}) == "off"
    assert ns["auth_mode"]({"SOAR_AUTH": "tokn"}) == "token"          # a misspelt value still closes
def test_a_cve_unknown_to_the_score_source_is_cached_as_without_score():
    text = (ROOT / "deploye/sbin/omni-vuln-scan").read_text(encoding="utf-8")
    assert 'vulns = d.get("vulnerabilities") or []' in text and 'if vulns else {}' in text
