"""Graylog catalogues must be read page by page: a fixed page silently truncates them and makes installers
create duplicate alert definitions once the catalogue outgrows the page."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
ROOT = Path(__file__).resolve().parents[1]
FIXED_PAGE = re.compile(r"events/definitions\?per_page=(?!1\b)\d+")  # per_page=1 only reads the total
def tracked(*suffixes):
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    return [ROOT / n for n in names if n.endswith(suffixes) or n.startswith(("deploye/sbin/", "triage/"))]
def test_numbered_installers_use_the_paginated_helper():
    offenders = []
    for path in sorted(ROOT.glob("[0-9][0-9]-*.sh")):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "events/definitions?per_page=300" in text:
            offenders.append(path.name)
    assert offenders == [], "use all_event_defs (lib-graylog.sh) instead of a fixed page: " + ", ".join(offenders)
def test_weekly_report_pages_through_the_definitions():
    for relative in ("34-weekly-report.sh", "deploye/sbin/omni-weekly-report"):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert "events/definitions?per_page=300" not in text
        assert 'events/definitions?per_page=100&page=%d' in text, relative
def test_no_robot_or_installer_reads_a_fixed_page_of_definitions():
    offenders = []
    for path in tracked(".sh"):
        if "tools/ponctuel/" in path.as_posix() or "tests/" in path.as_posix() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if FIXED_PAGE.search(line) and "&page" not in line:
                offenders.append(f"{path.relative_to(ROOT)}:{number}")
    assert offenders == [], offenders

# --- a failed read is not an empty page ---------------------------------------------------------------------
needs_bash = pytest.mark.skipif(not (shutil.which("bash") and shutil.which("jq")), reason="bash and jq are required")
def definitions(count, offset=0):
    return [{"id": f"id{n}", "title": f"OMNI - rule {n}"} for n in range(offset, offset + count)]
def serve(pages):
    """pages: {page number: (HTTP status, body)}; a page that is not listed answers 404."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            page = int(re.search(r"[?&]page=(\d+)", self.path).group(1))
            status, body = pages.get(page, (404, {"message": "not found"}))
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
def run_lib(pages, body):
    server = serve(pages)
    try:
        script = f'set -euo pipefail; source "$1"; API="http://127.0.0.1:{server.server_port}/api"\n' + body
        return subprocess.run(["bash", "-c", script, "test", str(ROOT / "lib-graylog.sh")],
                              env={**os.environ, "GRAYLOG_API_URL": "http://127.0.0.1:9000/api",
                                   "GRAYLOG_ADMIN_PASS": "dummy-test-only-password"},
                              capture_output=True, text=True, timeout=30)
    finally:
        server.shutdown()
        server.server_close()
LISTING = "all_event_defs | jq -r '.event_definitions | length'"
@needs_bash
def test_all_event_defs_reads_every_page():
    pages = {1: (200, {"total": 130, "event_definitions": definitions(100)}),
             2: (200, {"total": 130, "event_definitions": definitions(30, 100)})}
    result = run_lib(pages, LISTING)
    assert result.returncode == 0 and result.stdout.strip() == "130", result.stderr
@needs_bash
def test_all_event_defs_keeps_reading_when_the_total_is_missing():
    pages = {1: (200, {"event_definitions": definitions(100)}), 2: (200, {"event_definitions": definitions(5, 100)}),
             3: (200, {"event_definitions": []})}
    result = run_lib(pages, LISTING)
    assert result.returncode == 0 and result.stdout.strip() == "105", result.stderr
@needs_bash
def test_an_empty_catalogue_is_not_an_error():
    result = run_lib({1: (200, {"total": 0, "event_definitions": []})}, LISTING)
    assert result.returncode == 0 and result.stdout.strip() == "0", result.stderr
@needs_bash
@pytest.mark.parametrize("page2", [
    (500, {"message": "boom"}),                       # HTTP failure
    (200, {"type": "ApiError", "message": "denied"}),  # JSON error body: no list at all
    (200, b"<html>login</html>"),                      # not JSON
    (200, {"event_definitions": None}),                # list missing
])
def test_a_failed_page_is_an_error_not_a_short_list(page2):
    pages = {1: (200, {"total": 250, "event_definitions": definitions(100)}), 2: page2}
    result = run_lib(pages, "all_event_defs")
    assert result.returncode != 0
    assert result.stdout.strip() == "", "a truncated list must never be printed"
    assert "all_event_defs:" in result.stderr
@needs_bash
def test_a_failed_first_page_is_an_error():
    result = run_lib({1: (503, {"message": "down"})}, "all_event_defs")
    assert result.returncode != 0 and result.stdout.strip() == ""
@needs_bash
def test_the_existence_guard_stops_the_installer_instead_of_answering_absent():
    # same idiom as the installers: the creation after the guard must not run when the catalogue cannot be listed
    failing = {1: (200, {"total": 250, "event_definitions": definitions(100)}), 2: (500, {})}
    body = 'event_def_exists "OMNI - rule 150" && { echo SKIP; exit 0; }\necho CREATE'
    result = run_lib(failing, body)
    assert result.returncode != 0 and "CREATE" not in result.stdout and "could not be listed" in result.stderr
    complete = {1: (200, {"total": 120, "event_definitions": definitions(100)}), 2: (200, {"total": 120, "event_definitions": definitions(20, 100)})}
    assert run_lib(complete, body.replace("rule 150", "rule 110")).stdout.split() == ["SKIP"], "rule 110 is on page 2"
    absent = run_lib(complete, 'event_def_exists "OMNI - nothing" && echo SKIP; echo CREATE')
    assert absent.returncode == 0 and absent.stdout.split() == ["CREATE"]
@needs_bash
def test_event_def_id_reports_a_listing_error_with_its_own_code():
    failing = {1: (500, {})}
    result = run_lib(failing, 'ID="$(event_def_id "OMNI - rule 1")" || die_defs\necho CREATE')
    assert result.returncode == 1 and "CREATE" not in result.stdout and "could not be listed" in result.stderr
    result = run_lib(failing, 'set +e; ID="$(event_def_id x)"; echo "rc=$?"')
    assert "rc=2" in result.stdout
    pages = {1: (200, {"total": 3, "event_definitions": definitions(3)})}
    assert run_lib(pages, 'event_def_id "OMNI - rule 2"').stdout.strip() == "id2"
    assert run_lib(pages, 'event_def_id "OMNI - absent"').stdout.strip() == ""
def test_no_installer_ignores_the_return_code_of_all_event_defs():
    offenders = []
    for path in sorted(ROOT.glob("[0-9][0-9]-*.sh")) + [ROOT / "tools/ponctuel/seal-alert-tri.sh"]:
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("#", 1)[0] if line.lstrip().startswith("#") is False else ""
            if "all_event_defs" in code and "|| die_defs" not in code:
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert offenders == [], "all_event_defs must be followed by || die_defs (or go through event_def_exists / event_def_id): " + "; ".join(offenders)
WEEKLY = ("34-weekly-report.sh", "deploye/sbin/omni-weekly-report")
def read_definitions(source, responses):
    start = source.index("defmap = {}")
    block = source[start:source.index("# alertes declenchees", start)]
    scope = {"sys": __import__("sys"), "gl": lambda path: responses.pop(0) if not isinstance(responses[0], Exception) else (_ for _ in ()).throw(responses.pop(0))}
    exec(block, scope)
    return scope["defmap"], scope["defs_error"]
@pytest.mark.parametrize("relative", WEEKLY)
def test_weekly_report_flags_an_unreadable_catalogue_without_failing(relative, capsys):
    source = (ROOT / relative).read_text(encoding="utf-8")
    page1 = {"total": 150, "event_definitions": [{"id": f"i{n}", "title": f"t{n}", "priority": 3} for n in range(100)]}
    defmap, error = read_definitions(source, [page1, {"total": 150, "event_definitions": [{"id": "z", "title": "t", "priority": 1}]}])
    assert len(defmap) == 101 and error == ""
    defmap, error = read_definitions(source, [page1, OSError("HTTP 500")])
    assert len(defmap) == 100 and error.startswith("OSError") and "incomplete" in capsys.readouterr().err
    defmap, error = read_definitions(source, [{"type": "ApiError", "message": "denied"}])
    assert defmap == {} and error.startswith("ValueError")
    defmap, error = read_definitions(source, [{"total": 0, "event_definitions": []}])
    assert defmap == {} and error == "", "an empty catalogue is not an error"
@pytest.mark.parametrize("relative", WEEKLY)
def test_weekly_report_shows_the_warning_in_the_mail(relative):
    source = (ROOT / relative).read_text(encoding="utf-8")
    assert "{warn_html}" in source and "if defs_error else" in source
    assert source.index("warn_html = (") < source.index('html = f"""')
