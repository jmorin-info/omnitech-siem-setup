"""Known defects of the robots, third quality pass (25 December 2026), offline."""
from __future__ import annotations

import base64
import hashlib
import json
import runpy
import sys
import urllib.request
from datetime import datetime, timezone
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


# ------------------------------------------------------------------ helpers: a robot with its files in tmp_path
def _robot(tmp_path, monkeypatch, name, settings="", answers=None):
    """Namespace of a robot (its main() is not run), every path in tmp_path, OpenSearch and GELF replaced.
    `answers(url, body)` gives the OpenSearch reply; the GELF messages go to the returned list."""
    site = tmp_path / "site.env"
    site.write_text(settings, encoding="utf-8")
    text = (SBIN / name).read_text(encoding="utf-8")
    for old, new in (("/opt/omni-siem/repository/00-vars.env", str(site)), ("/etc/omni-soar/soar.env", str(site)),
                     ("/var/lib/omni-soar/exclusions.json", str(tmp_path / "exclusions.json"))):
        text = text.replace(old, new)
    script = tmp_path / ("x-" + name)
    script.write_text(text, encoding="utf-8")
    for variable in ("UEBA_DRY", "EXFIL_DRY"):
        monkeypatch.delenv(variable, raising=False)
    sent = []

    def urlopen(request, timeout=0, context=None):
        if ":12201" in request.full_url:
            sent.append(json.loads(request.data))
            return Response(b"")
        return Response(json.dumps(answers(request.full_url, json.loads(request.data))).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return runpy.run_path(str(script), run_name="omni_robot_third_pass"), sent


def _label(i):
    return base64.b32encode(hashlib.sha256(str(i).encode()).digest()).decode().lower()[:40]


# ------------------------------------------------------------------ omni-ndr-dns: allow list compared label by label
def _dns_answers(url, body):
    if "q" in body["aggs"]:
        names = [f"{_label(i)}.{domain}" for domain in ("badoffice.com", "cdn.office.com", "tunnel.example") for i in range(60)]
        return {"aggregations": {"q": {"buckets": [{"key": n, "doc_count": 1} for n in names]}}}
    return {"aggregations": {"h": {"buckets": [{"key": "host-test", "doc_count": 60}]}}}


def test_dns_tunnel_through_a_domain_whose_name_ends_like_an_allowed_one_is_reported(tmp_path, monkeypatch):
    # "badoffice.com" ends with "office.com": it was skipped with the allow list, so tunnelling through it was never seen
    ns, sent = _robot(tmp_path, monkeypatch, "omni-ndr-dns", answers=_dns_answers)
    ns["main"]()
    assert sorted(m["_dns_domain"] for m in sent) == ["badoffice.com", "tunnel.example"]   # office.com itself stays allowed
    assert all(m["_alert_tag"] == "dns_tunneling" and m["_dns_distinct_sub"] == 60 for m in sent)


def test_dns_allow_list_matches_whole_labels_and_tolerates_how_a_site_writes_it(tmp_path, monkeypatch):
    ns, _ = _robot(tmp_path, monkeypatch, "omni-ndr-dns", "NDR_DNS_ALLOW='.Example.org, example.net,,in-addr.arpa'\n", _dns_answers)
    allowed = ns["allowed"]
    assert all(allowed(d) for d in ("example.org", "example.net", "in-addr.arpa", "sub.example.net"))
    assert not any(allowed(d) for d in ("badexample.org", "example.org.evil.test", "office.com", "xample.net"))


# ------------------------------------------------------------------ omni-ueba-volume: a source gone silent
def _volume_answers(silent_hours):
    def answers(url, body):
        if "s" in body["aggs"]:
            return {"aggregations": {"s": {"buckets": [{"key": "source-test", "doc_count": 1}]}}}
        floor = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0).timestamp()
        first, last = floor - 6 * 86400, floor - 3600 * (silent_hours + 1)      # last hour that still received events
        buckets = [{"key": int(t * 1000), "doc_count": 100 + 5 * (i % 7)} for i, t in enumerate(range(int(first), int(last) + 1, 3600))]
        return {"aggregations": {"t": {"buckets": buckets}}}
    return answers


@pytest.mark.parametrize("settings", ["", "UEBA_VOL_SILENCE='0'\n"])
def test_volume_robot_ignores_a_silent_source_by_default_as_before(tmp_path, monkeypatch, settings):
    ns, sent = _robot(tmp_path, monkeypatch, "omni-ueba-volume", settings, _volume_answers(silent_hours=3))
    ns["main"]()
    assert sent == []


def test_volume_robot_reports_a_source_gone_silent_when_the_site_asks_for_it(tmp_path, monkeypatch):
    ns, sent = _robot(tmp_path, monkeypatch, "omni-ueba-volume", "UEBA_VOL_SILENCE='1'   # silence counts as zero\n", _volume_answers(silent_hours=3))
    ns["main"]()
    assert len(sent) == 1 and sent[0]["_alert_tag"] == "volume_drop" and sent[0]["_vol_observed"] == 0
    assert sent[0]["_anomaly_entity"] == "source-test"


def test_volume_robot_with_the_setting_stays_quiet_for_a_source_that_still_sends(tmp_path, monkeypatch):
    ns, sent = _robot(tmp_path, monkeypatch, "omni-ueba-volume", "UEBA_VOL_SILENCE='1'\n", _volume_answers(silent_hours=0))
    ns["main"]()
    assert sent == []


# ------------------------------------------------------------------ omni-soar-exclusions: partial answer
def _exclusions_answers(shards):
    def answers(url, body):
        field = body["aggs"]["ip"]["terms"]["field"]
        key = "93.184.216.34" if field == "remip" else "93.184.216.35"
        return {"timed_out": False, "_shards": shards, "aggregations": {"ip": {"buckets": [{"key": key, "doc_count": 4, "u": {"buckets": [{"key": "user.test"}]}}]}}}
    return answers


def test_soar_exclusions_are_written_from_a_complete_answer(tmp_path, monkeypatch):
    ns, _ = _robot(tmp_path, monkeypatch, "omni-soar-exclusions", answers=_exclusions_answers({"total": 5, "successful": 5, "failed": 0}))
    ns["main"]()
    assert sorted(json.loads((tmp_path / "exclusions.json").read_text(encoding="utf-8"))["ips"]) == ["93.184.216.34", "93.184.216.35"]


@pytest.mark.parametrize("reply", [{"_shards": {"total": 5, "successful": 3, "failed": 2}}, {"timed_out": True}])
def test_soar_exclusions_keep_the_previous_list_when_the_answer_is_partial(tmp_path, monkeypatch, reply):
    # a partial answer gave a shorter list, written over the previous one with exit code 0: legitimate remote-access
    # addresses could be blocked again until the next complete pass
    previous = json.dumps({"ips": {"93.184.216.40": "VPN reussi (9x)"}})
    (tmp_path / "exclusions.json").write_text(previous, encoding="utf-8")
    complete = _exclusions_answers({"total": 5, "successful": 5, "failed": 0})
    ns, _ = _robot(tmp_path, monkeypatch, "omni-soar-exclusions", answers=lambda url, body: dict(complete(url, body), **reply))
    with pytest.raises(RuntimeError, match="reponse partielle"):
        ns["main"]()
    assert (tmp_path / "exclusions.json").read_text(encoding="utf-8") == previous
    assert not (tmp_path / "exclusions.json.tmp").exists()
