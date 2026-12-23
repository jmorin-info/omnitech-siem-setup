"""omni-v5-ti-fetch: hashes of genuine system binaries are kept out of the enrichment tables, only on signed evidence.

Background: a threat-intelligence entry once named the SHA-256 of a genuine Windows executable (regsvr32.exe) and every
workstation that ran it raised a critical alert. The exception list holds only hashes whose signature was verified
(status Valid, signer of the operating system), so the source stays fully used for everything else."""
from __future__ import annotations

import datetime as dt
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = "a" * 63 + "1"
OTHER = "b" * 63 + "2"
HEADER = "# sha256;fichier;editeur;signature;verifie_le;preuve\n"


@pytest.fixture
def fetch(tmp_path, monkeypatch):
    csv = tmp_path / "exclusions-systeme.csv"
    env = {"OMNI_V5_TI_LOOKUP": str(tmp_path / "lk"), "OMNI_V5_TI_STATE": str(tmp_path / "st"),
           "OMNI_V5_TI_LOG": str(tmp_path / "log" / "f.log"), "OMNI_V5_TI_KEYFILE": str(tmp_path / "absente.key"),
           "OMNI_V5_TI_EXCL_SYSTEME": str(csv)}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    loader = importlib.machinery.SourceFileLoader("omni_v5_ti_fetch_sys", str(ROOT / "deploye/sbin/omni-v5-ti-fetch"))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    monkeypatch.setattr(mod, "SIMULER", True)           # no log file, no state written
    mod.csv_file = csv
    return mod


def write(mod, *lines):
    mod.csv_file.write_text(HEADER + "\n".join(lines) + "\n", encoding="utf-8")


def good(sha=SYSTEM, name="regsvr32.exe"):
    return f"{sha};{name};Microsoft Windows;Valid;2026-12-23;Get-AuthenticodeSignature on a clean reference host"


def test_missing_file_is_not_an_error(fetch):
    fetch.charge_exclusions_systeme()
    assert fetch.EXCLUS_SYS == {} and fetch.SYS_REFUS == []


def test_a_verified_system_binary_is_accepted_and_case_is_ignored(fetch):
    write(fetch, good(SYSTEM.upper()))
    fetch.charge_exclusions_systeme()
    assert fetch.EXCLUS_SYS == {SYSTEM: "regsvr32.exe"} and fetch.SYS_REFUS == []


@pytest.mark.parametrize("line,reason", [
    ("short;regsvr32.exe;Microsoft Windows;Valid;2026-12-23", "sha256"),
    (f"{SYSTEM};regsvr32.exe;Microsoft Windows;Valid", "5 champs"),
    (f"{SYSTEM};..\\evil.exe;Microsoft Windows;Valid;2026-12-23", "nom"),
    (f"{SYSTEM};notes.txt;Microsoft Windows;Valid;2026-12-23", "nom"),
    (f"{SYSTEM};regsvr32.exe;Some Vendor Ltd;Valid;2026-12-23", "editeur"),
    (f"{SYSTEM};regsvr32.exe;Microsoft Windows;NotSigned;2026-12-23", "signature"),
    (f"{SYSTEM};regsvr32.exe;Microsoft Windows;HashMismatch;2026-12-23", "signature"),
    (f"{SYSTEM};regsvr32.exe;Microsoft Windows;Valid;23/12/2026", "date"),
])
def test_a_line_without_signed_evidence_is_refused(fetch, line, reason):
    write(fetch, line, good(OTHER, "cmd.exe"))
    fetch.charge_exclusions_systeme()
    assert SYSTEM not in fetch.EXCLUS_SYS
    assert OTHER in fetch.EXCLUS_SYS, "a bad line must not stop the good ones"
    assert len(fetch.SYS_REFUS) == 1 and reason in fetch.SYS_REFUS[0]


def test_comments_and_blank_lines_are_ignored(fetch):
    write(fetch, "", "   # a comment", good() + "  # trailing comment")
    fetch.charge_exclusions_systeme()
    assert list(fetch.EXCLUS_SYS) == [SYSTEM] and fetch.SYS_REFUS == []


def test_excepted_hash_is_removed_from_the_table_but_other_hashes_stay(fetch, monkeypatch):
    write(fetch, good())
    fetch.charge_exclusions_systeme()
    first = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    rows = [{"first": first, "id": "1", "ioc": SYSTEM.upper(), "type": "sha256_hash", "threat": "payload",
             "malware": "Family", "last": "", "conf": "75"},
            {"first": first, "id": "2", "ioc": OTHER, "type": "sha256_hash", "threat": "payload",
             "malware": "Family", "last": "", "conf": "75"}]
    monkeypatch.setattr(fetch, "charge", lambda src: {"rows": rows} if src == "threatfox" else None)
    tables, _soar = fetch.construit()
    assert list(tables["hachage"]) == [OTHER]
    assert fetch.SYS_APPLIQUEES == {SYSTEM: 1}


def test_the_exception_applies_to_every_source_that_carries_the_hash(fetch):
    write(fetch, good())
    fetch.charge_exclusions_systeme()
    table = {}
    fetch.ajoute(table, SYSTEM, "malwarebazaar|sha256|Family|haute|;|2026-12-21|x", 0)
    fetch.ajoute(table, OTHER, "malwarebazaar|sha256|Family|haute|;|2026-12-21|x", 0)
    assert list(table) == [OTHER]


def test_without_the_file_nothing_changes(fetch):
    table = {}
    fetch.ajoute(table, SYSTEM, "threatfox|sha256|Family|moyenne|;|2026-12-21|1", 1)
    assert list(table) == [SYSTEM] and fetch.SYS_APPLIQUEES == {}


def test_example_file_is_documented_and_loads_nothing():
    example = (ROOT / "tools/omni-v5-ti/exclusions-systeme.exemple.csv").read_text(encoding="utf-8")
    assert "Get-AuthenticodeSignature" in example
    assert all(l.startswith("#") or not l.strip() for l in example.splitlines()), "the example must not carry a live entry"

