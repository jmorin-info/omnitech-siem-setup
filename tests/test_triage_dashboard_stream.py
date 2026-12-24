"""Historic triage dashboard installer: its triage tab reads the stream where the triage decisions are written."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def test_the_historic_triage_installer_reads_the_stream_that_holds_the_decisions():
    script = (ROOT / "84-dashboards-triage-site.sh").read_text(encoding="utf-8")
    line = next(line for line in script.splitlines() if line.startswith("TRIAGE_STREAM="))
    assert "OMNI - Interne SIEM" in line and "OMNI - M365" not in line
    assert not re.search(r'TRIAGE_STREAM="[0-9a-f]{24}"', script)       # no identifier of one site as a fallback
