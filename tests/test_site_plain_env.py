"""Settings files read by the robots (third quality pass, 25 December 2026).

One shared reader, `omni_site.read_plain_env` / `omni_site.plain_value`: a value followed by a comment
(`KEY='24'   # hours`, the form 00-vars.env.example uses) no longer keeps the comment, and a value without a
trailing comment is read exactly as before. Offline: every file lives in tmp_path.
"""
from __future__ import annotations

import inspect
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SBIN = ROOT / "deploye" / "sbin"
sys.path.insert(0, str(ROOT / "deploye/lib/omni-siem"))
sys.path.insert(0, str(ROOT))
import omni_site  # noqa: E402

from test_soar_blocklist_lock import _site, _soar_module  # noqa: E402

CASES = [
    ("'0'   # site without a firewall to query", "0"),
    ('"35"\t# days', "35"),
    ("35   # days", "35"),
    ("'plain'", "plain"), ('"plain"', "plain"), ("plain", "plain"), ("", ""),
    ("'a #b'", "a #b"),
    ("'a' # b' # c", "a"),
    ("https://host.example/#/page", "https://host.example/#/page"),
    ("'192.0.2.1,192.0.2.2'   # partners", "192.0.2.1,192.0.2.2"),
    ("  spaced  ", "spaced"),
    ("# only a comment", "# only a comment"),          # historical reading, kept
    ("'p#ss w#rd'", "p#ss w#rd"),
]


def historical(raw):
    """What every robot did before the shared reader."""
    return raw.strip().strip("'").strip('"')


@pytest.mark.parametrize("raw,expected", CASES)
def test_plain_value(raw, expected):
    assert omni_site.plain_value(raw) == expected


@pytest.mark.parametrize("raw", ["'x'", '"x"', "x", "", "'a #b'", "a#b", "'it''s'", "\"a 'b' c\"", "1,2,3", "(?i)-LT\\d*$",
                                 "'abc", "abc'", "a b c", "'a' 'b'", "#", "' # '"])
def test_a_value_without_a_trailing_comment_is_read_as_before(raw):
    assert omni_site.plain_value(raw) == historical(raw)


@pytest.mark.parametrize("robot", ["omni-fortidhcp-fetch", "omni-weekly-report", "omni-monthly-report", "omni-vuln-scan"])
def test_the_shared_reader_agrees_with_the_four_robots_corrected_first(robot):
    source = (SBIN / robot).read_text(encoding="utf-8")
    body = re.search(r"^def env_value\(raw\):\n(?:[ \t]+.*\n)+", source, re.M)
    namespace = {"re": re}
    exec(body.group(0), namespace)
    for raw, _ in CASES:
        assert namespace["env_value"](raw) == omni_site.plain_value(raw), raw


def test_read_plain_env_names_files_and_errors(tmp_path):
    first, second = tmp_path / "a.env", tmp_path / "b.env"
    first.write_text("# header\nALPHA='1'   # note\n  BETA=two\nexport GAMMA=3\nlower=4\nV5_KEY=5\nBAD LINE\nALPHA_B=\n", encoding="utf-8")
    second.write_bytes(b"BETA='override'\nDELTA=caf\xe9\n")          # not UTF-8: read anyway, never an exception
    values = omni_site.read_plain_env(str(first))
    assert values == {"ALPHA": "1", "BETA": "two", "ALPHA_B": ""}        # names with digits were never seen by [A-Z_]+
    assert omni_site.read_plain_env(str(first), key="[A-Z][A-Z0-9_]*")["V5_KEY"] == "5"
    merged = omni_site.read_plain_env(str(second), into=values)
    assert merged is values and values["BETA"] == "override" and values["DELTA"].startswith("caf")
    assert omni_site.read_plain_env(str(tmp_path / "missing.env")) == {}
    assert omni_site.read_plain_env(str(tmp_path), into={"KEPT": "1"}) == {"KEPT": "1"}   # a directory: OSError swallowed


# ------------------------------------------------------------------ every converted robot
STANDARD = ["omni-collect-health", "omni-geo-flux", "omni-incident-correlate", "omni-ldap-recon", "omni-ndr-beacon",
            "omni-ndr-dns", "omni-ndr-exfil", "omni-ndr-lateral", "omni-ndr-scan", "omni-ueba-geo",
            "omni-ueba-geo-newcountry", "omni-ueba-score", "omni-ueba-volume"]
CONVERTED = [(SBIN / r, "load_env") for r in STANDARD] + [
    (SBIN / "omni-drift-check", "load_env"), (SBIN / "omni-soar", "env"), (SBIN / "omni-soar-exclusions", "env"),
    (SBIN / "omni-soar-rapport", "env"), (ROOT / "triage/omni-alert-triage", "env"),
    (ROOT / "triage/omni-alert-digest", "load_env"), (SBIN / "omni-alert-lot", "load_env")]
OLD_READER = re.compile(r"""m\.group\(2\)\.(?:split\("#", 1\)\[0\]\.)?strip\(\)\.strip\(|v\.strip\(\)\.strip\(""")


def _reader(path, name, tmp_path):
    source = path.read_text(encoding="utf-8")
    body = re.search(r"^def " + name + r"\(.*\):\n(?:[ \t]+.*\n)+", source, re.M)
    assert body, f"{path.name}: {name}() expected"
    target = tmp_path / "settings.env"
    namespace = {"re": re, "os": os, "omni_site": omni_site, "ENVFILE": str(target), "SOARENV": str(target),
                 "ENVF": str(target), "REPO": str(tmp_path)}
    exec(body.group(0), namespace)
    return namespace[name], target


@pytest.mark.parametrize("path,name", CONVERTED, ids=lambda v: v.name if isinstance(v, Path) else v)
def test_every_robot_reads_its_settings_through_the_shared_reader(path, name, tmp_path):
    source = path.read_text(encoding="utf-8")
    assert not OLD_READER.search(source), f"{path.name}: a private copy of the old parsing is back"
    assert "import omni_site" in source
    reader, target = _reader(path, name, tmp_path)
    target.write_text("SOAR_TTL_HOURS='24'   # hours\nSOAR_WHITELIST='192.0.2.1,192.0.2.9'   # partners\n"
                      "PLAIN='kept as before'\nHASH='a#b'\n", encoding="utf-8")
    (tmp_path / "00-vars.env").write_text(target.read_text(encoding="utf-8"), encoding="utf-8")
    values = reader(str(target)) if inspect.signature(reader).parameters else reader()
    assert values["SOAR_TTL_HOURS"] == "24" and int(values["SOAR_TTL_HOURS"]) == 24
    assert values["SOAR_WHITELIST"].split(",")[-1] == "192.0.2.9"
    assert values["PLAIN"] == "kept as before" and values["HASH"] == "a#b"


BLOCK = re.compile(r"# --- BEGIN lecture-site .*?# --- END lecture-site ---\n", re.S)


def test_the_import_block_is_the_same_everywhere():
    blocks = {}
    for path, _ in CONVERTED:
        found = BLOCK.findall(path.read_text(encoding="utf-8"))
        if path.name == "omni-drift-check":
            assert not found                                     # it already imported the library its own way
            continue
        assert len(found) == 1, path.name
        blocks.setdefault(found[0], []).append(path.name)
    assert len(blocks) == 1, {k[:60]: v for k, v in blocks.items()}


def test_the_library_is_deployed_with_the_robots_and_before_them():
    sys.path.insert(0, str(ROOT))
    from omni_deploy.engine import COMPONENTS, component_of
    lib, robot = "/usr/local/lib/omni-siem/omni_site.py", "/usr/local/sbin/omni-soar"
    manifest = (ROOT / "manifeste-deploye.txt").read_text(encoding="utf-8")
    assert lib + "\tdeploye/lib/omni-siem/omni_site.py" in manifest
    assert component_of(lib) == component_of(robot) == "robots" and "robots" in COMPONENTS
    assert lib < robot                                           # same transaction, sorted by target: the library first


# ------------------------------------------------------------------ the case the report named: SOAR
def test_soar_settings_followed_by_a_comment(tmp_path):
    site = _site(tmp_path)
    (tmp_path / "vars.env").write_text("SOAR_TTL_HOURS='24'   # block duration (hours)\nSOAR_MAX='500'   # list size\n"
                                       "SOAR_WHITELIST='192.0.2.1,192.0.2.9'   # never blocked\n", encoding="utf-8")
    (tmp_path / "etc" / "soar.env").write_text("SOAR_MIN_HITS=5   # per window\n", encoding="utf-8")
    mod = _soar_module(tmp_path)
    e = mod.env()
    assert int(e["SOAR_TTL_HOURS"]) == 24 and int(e["SOAR_MAX"]) == 500 and int(e["SOAR_MIN_HITS"]) == 5
    assert {x.strip() for x in e["SOAR_WHITELIST"].split(",")} == {"192.0.2.1", "192.0.2.9"}
    assert site["state"].parent.is_dir()


def test_soar_settings_without_a_comment_are_read_as_before(tmp_path):
    _site(tmp_path)
    (tmp_path / "vars.env").write_text("SOAR_TTL_HOURS='12'\nSOAR_WHITELIST=\"192.0.2.1\"\nIGNORED_V5=1\n", encoding="utf-8")
    (tmp_path / "etc" / "soar.env").write_text("SOAR_TTL_HOURS=6\nSOAR_AUTH=off\n", encoding="utf-8")
    e = _soar_module(tmp_path).env()
    assert e == {"SOAR_TTL_HOURS": "6", "SOAR_WHITELIST": "192.0.2.1", "SOAR_AUTH": "off"}   # soar.env wins, as before
