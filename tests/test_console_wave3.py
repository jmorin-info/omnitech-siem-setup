"""Console, third quality pass (25 December 2026): unreadable qualification register, end of session, offline cache,
duplicate read of the site capabilities, labels and touch targets.

The real functions of the console are cut out of their file and run in Node with small stand-ins for the page."""
from pathlib import Path
import re
import shutil
import pytest

from test_console_wave2_ergonomics import cut, read, run_node
from test_console_wave2_hooks import DOM, dlp_list

ROOT = Path(__file__).resolve().parents[1]
SOC = ROOT / "mobile/soc"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(not NODE, reason="Node is required to run the console functions")


# ---------------------------------------------------------------- qualification register that cannot be read
@needs_node
def test_an_unreadable_register_is_said_in_the_signal_list_and_only_when_the_server_says_so(tmp_path):
    broken = dlp_list(tmp_path, {"case_register_error": True})
    assert broken["on"] is False and broken["filter"] is None                      # the server sends no case field: no column, no filter
    for mode in ("epure", "classic"):
        assert "Dossier" not in broken[mode]["head"]
        assert len(broken[mode]["banner"]) == 1 and "ne peut pas être lu" in broken[mode]["banner"][0]
    for answer in ({}, {"case_register_error": False}, {"case_register_error": "yes"}):
        quiet = dlp_list(tmp_path, answer)
        assert quiet["epure"]["banner"] == [] and quiet["classic"]["banner"] == [], answer


@needs_node
def test_the_register_notice_is_a_status_message_in_both_languages(tmp_path):
    script = DOM + r'''
require(process.argv[2]);
const out = {};
for (const lang of ["fr", "en"]) {
  document.documentElement.lang = lang;
  const p = window.dlpCases.registerError({ case_register_error: true });
  out[lang] = { tag: p.tag, cls: p.className, role: p.getAttribute("role"), text: p.textContent };
}
out.none = [window.dlpCases.registerError({}), window.dlpCases.registerError(null), window.dlpCases.registerError({ case_register_error: 1 })];
console.log(JSON.stringify(out));
'''
    out = run_node(script, tmp_path, SOC / "app-dlp-cases.js")
    assert out["none"] == [None, None, None]
    assert out["fr"]["role"] == "status" and "ui-note--warn" in out["fr"]["cls"] and "Prévenez un administrateur" in out["fr"]["text"]
    assert out["en"]["role"] == "status" and "cannot be read" in out["en"]["text"] and not re.search(r"[éèàç]", out["en"]["text"])


def test_the_signal_sheet_keeps_its_qualification_section_to_say_why_it_is_empty():
    page = read("app-dlp.js")
    sheet = cut(page, "    if (d.case && window.dlpCases && typeof window.dlpCases.mount", '    var who = section(T("Qui", "Who"));')
    assert "!d.case && d.case_register_error && window.dlpCases" in sheet and "window.dlpCases.registerError(d)" in sheet
    assert 'section(T("Qualification", "Qualification"))' in sheet and "bodyEl.appendChild(caseSec)" in sheet
    # every call of the notice sits behind the server field
    for line in page.splitlines():
        if "window.dlpCases.registerError(" in line:
            assert "case_register_error &&" in line


