"""Known defects of the robots, third quality pass (25 December 2026), offline."""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SBIN = ROOT / "deploye" / "sbin"
sys.path.insert(0, str(ROOT / "tests"))
from test_robots_second_pass import FakeSMTP, Response, _report  # noqa: E402


# ------------------------------------------------------------------ omni-monthly-report: mail not sent
def _monthly(tmp_path, monkeypatch, fail, setting=None, environ=None):
    ns = _report(tmp_path, monkeypatch, "omni-monthly-report", fail=fail)
    if setting is not None:
        ns["ENV"]["REPORT_FAIL_ON_MAIL_ERROR"] = setting
    if environ is not None:
        monkeypatch.setenv("REPORT_FAIL_ON_MAIL_ERROR", environ)
    else:
        monkeypatch.delenv("REPORT_FAIL_ON_MAIL_ERROR", raising=False)
    status, real = [], urllib.request.urlopen

    def urlopen(request, timeout=0, context=None):
        if not isinstance(request, str) and ":12201" in request.full_url:
            status.append(json.loads(request.data))
            return Response(b"")
        return real(request, timeout=timeout, context=context)
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return ns, status


@pytest.mark.parametrize("setting", [None, "0", "", "non"])
def test_monthly_report_mail_failure_is_only_logged_by_default(tmp_path, monkeypatch, capsys, setting):
    ns, status = _monthly(tmp_path, monkeypatch, ("smtp",), setting)
    assert ns["main"]() == 0 and FakeSMTP.sent == [] and status == []          # exit code and trace of before
    saved = list((tmp_path / "archive").glob("rapport-*.html"))
    assert len(saved) == 1 and f"mail KO: relay unreachable - rapport conserve dans {saved[0]}" in capsys.readouterr().err


@pytest.mark.parametrize("setting,environ", [("1", None), ("true", None), (None, "1"), ("0", "1")])
def test_monthly_report_mail_failure_fails_the_run_when_the_site_asks_for_it(tmp_path, monkeypatch, setting, environ):
    ns, status = _monthly(tmp_path, monkeypatch, ("smtp",), setting, environ)
    assert ns["main"]() == 1
    assert len(status) == 1 and status[0]["_event_source"] == "siem_report" and status[0]["_event_action"] == "report_echec"
    assert "relay unreachable" in status[0]["short_message"] and status[0]["host"]
    assert len(list((tmp_path / "archive").glob("rapport-*.html"))) == 1         # the report is kept either way


def test_monthly_report_sent_returns_zero_whatever_the_setting(tmp_path, monkeypatch):
    ns, status = _monthly(tmp_path, monkeypatch, (), "1")
    assert ns["main"]() == 0 and len(FakeSMTP.sent) == 1 and status == []


def test_monthly_report_exit_code_is_the_one_of_main():
    source = (SBIN / "omni-monthly-report").read_text(encoding="utf-8")
    assert "        sys.exit(main())\n" in source
