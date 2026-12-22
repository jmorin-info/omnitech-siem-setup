"""read_simple_env : une valeur entre guillemets simples est litterale ($ et ` inclus)."""
from omni_update.system import read_simple_env

KEYS = {"GRAYLOG_ADMIN_PASS", "OTHER"}


def read(line):
    return read_simple_env(line + "\n", KEYS)


def test_single_quoted_dollar_and_backtick_are_literal():
    assert read("GRAYLOG_ADMIN_PASS='ab$cd'") == {"GRAYLOG_ADMIN_PASS": "ab$cd"}
    assert read("GRAYLOG_ADMIN_PASS='a`b'") == {"GRAYLOG_ADMIN_PASS": "a`b"}


def test_double_quoted_and_bare_values_with_shell_expansion_are_still_ignored():
    assert read('GRAYLOG_ADMIN_PASS="ab$cd"') == {}
    assert read("GRAYLOG_ADMIN_PASS=ab$cd") == {}
    assert read('GRAYLOG_ADMIN_PASS="a`b"') == {}


def test_plain_values_unchanged():
    assert read("GRAYLOG_ADMIN_PASS=plain") == {"GRAYLOG_ADMIN_PASS": "plain"}
    assert read('GRAYLOG_ADMIN_PASS="plain"') == {"GRAYLOG_ADMIN_PASS": "plain"}
    assert read("GRAYLOG_ADMIN_PASS='plain'  # note") == {"GRAYLOG_ADMIN_PASS": "plain"}
    assert read("export OTHER=x # c") == {"OTHER": "x"}
