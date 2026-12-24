"""Robots and libraries not reviewed by the first quality pass (24 December 2026, second pass), offline."""
from __future__ import annotations

import io
import json
import runpy
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SBIN = ROOT / "deploye" / "sbin"


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


# ------------------------------------------------------------------ text files end with a newline
def test_every_robot_ends_with_a_newline():
    # a robot without a final newline cannot be embedded in an installer here-document as is, and an
    # appended line would be glued to its last statement
    robots = sorted(p for p in list(SBIN.iterdir()) + list((ROOT / "triage").glob("omni-*")) if p.is_file())
    missing = [p.name for p in robots if not p.read_bytes().endswith(b"\n")]
    assert not missing, f"no final newline: {missing}"

# ------------------------------------------------------------------ omni-m365-fetch: one family down
def _m365(tmp_path, monkeypatch, graph, state):
    env = tmp_path / "omni-m365"
    env.write_text("M365_CLIENT_ID=c\nM365_CLIENT_SECRET=s\nM365_TENANT_ID=t\nGELF_URL=http://gelf.invalid/gelf\nBACKFILL_HOURS=24\n", encoding="utf-8")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "state.json").write_text(json.dumps(state), encoding="utf-8")
    text = (SBIN / "omni-m365-fetch").read_text(encoding="utf-8")
    text = text.replace("/etc/default/omni-m365", str(env)).replace("/var/lib/omni-m365", str(state_dir))
    script = tmp_path / "x-omni-m365-fetch"
    script.write_text(text, encoding="utf-8")
    sent, calls = [], []

    def urlopen(request, timeout=0):
        url = request.full_url
        if "oauth2" in url:
            return Response(json.dumps({"access_token": "x"}).encode())
        if url.startswith("http://gelf.invalid"):
            sent.append(json.loads(request.data))
            return Response(b"")
        calls.append(url)
        answer = graph(url)
        if isinstance(answer, BaseException):
            raise answer
        return Response(json.dumps(answer).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    return runpy.run_path(str(script), run_name="omni_m365_second_pass"), sent, state_dir, calls


START = {"signins": "2026-12-01T09:00:00Z", "audits": "2026-12-01T09:00:00Z", "risks": "2026-12-01T09:00:00Z"}
AUDIT = {"id": "a1", "activityDateTime": "2026-12-01T11:00:00Z", "activityDisplayName": "Add member",
         "initiatedBy": {"user": {"userPrincipalName": "admin@example.test"}}, "targetResources": [{"displayName": "grp"}]}
RISK = {"id": "r1", "detectedDateTime": "2026-12-01T12:00:00Z", "riskEventType": "leakedCredentials",
        "userPrincipalName": "user1@example.test", "ipAddress": "192.0.2.7"}


def test_m365_family_refused_by_graph_does_not_block_the_next_ones(tmp_path, monkeypatch, capsys):
    # 17 December: the sign-in query answered 504 for more than three hours; audits and risk detections
    # were not collected either, although Graph served them
    def graph(url):
        if "signIns" in url:
            return urllib.error.HTTPError(url, 504, "Gateway Timeout", {}, None)
        return {"value": [AUDIT]} if "directoryAudits" in url else {"value": [RISK]}
    ns, sent, state_dir, calls = _m365(tmp_path, monkeypatch, graph, START)
    with pytest.raises(urllib.error.HTTPError) as error:                 # the pass still ends in error (exit 1)
        ns["main"]()
    assert error.value.code == 504
    assert [m["_m365_type"] for m in sent] == ["audit", "risk"]
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["signins"] == START["signins"]                           # the failed family is asked again next time
    assert saved["audits"] == "2026-12-01T11:00:00Z" and saved["risks"] == "2026-12-01T12:00:00Z"
    out = capsys.readouterr().out
    assert "PARTIEL - 2 message(s)" in out and "famille(s) en erreur : signins" in out
    assert "_ids" not in out.split("PARTIEL", 1)[1]                       # the summary shows cursors, not id lists


def test_m365_transport_failure_or_throttling_stops_at_once(tmp_path, monkeypatch):
    # no network or tenant-wide throttling hits every family: no point in waiting three times
    ns, sent, _, calls = _m365(tmp_path, monkeypatch, lambda url: urllib.error.URLError("Name or service not known"), START)
    with pytest.raises(urllib.error.URLError):
        ns["main"]()
    assert all("signIns" in url for url in calls) and sent == []
    other = tmp_path / "throttled"
    other.mkdir()
    ns, sent, _, calls = _m365(other, monkeypatch, lambda url: urllib.error.HTTPError(url, 429, "slow down", {"Retry-After": "1"}, None), START)
    with pytest.raises(urllib.error.HTTPError):
        ns["main"]()
    assert all("signIns" in url for url in calls)


def test_m365_success_summary_lists_the_three_cursors_only(tmp_path, monkeypatch, capsys):
    ns, sent, _, _ = _m365(tmp_path, monkeypatch, lambda url: {"value": [AUDIT]} if "directoryAudits" in url else {"value": []}, START)
    ns["main"]()
    line = [l for l in capsys.readouterr().out.splitlines() if " OK - " in l][0]
    assert "OK - 1 message(s)" in line and "'audits': '2026-12-01T11:00:00Z'" in line and "_ids" not in line

# ------------------------------------------------------------------ 00-vars.env: value followed by a comment
ENV_READERS = ["omni-fortidhcp-fetch", "omni-weekly-report", "omni-monthly-report", "omni-vuln-scan"]


def _env_value(robot):
    import re
    source = (SBIN / robot).read_text(encoding="utf-8")
    body = re.search(r"^def env_value\(raw\):\n(?:[ \t]+.*\n)+", source, re.M)
    assert body, f"{robot}: env_value() expected"
    assert 'm.group(2).strip().strip("\'").strip(\'"\')' not in source, f"{robot}: old parsing still used"
    namespace = {"re": re}
    exec(body.group(0), namespace)
    return namespace["env_value"]


@pytest.mark.parametrize("robot", ENV_READERS)
@pytest.mark.parametrize("raw,expected", [
    ("'0'   # site without a firewall to query", "0"),          # the form 00-vars.env.example uses
    ('"35"\t# days', "35"),
    ("35   # days", "35"),
    ("'plain'", "plain"), ('"plain"', "plain"), ("plain", "plain"), ("", ""),
    ("'a #b'", "a #b"),                                          # a hash inside the quotes is part of the value
    ("'a' # b' # c", "a"),                                        # the value ends at the first closing quote
    ("https://host.example/#/page", "https://host.example/#/page"),
])
def test_site_value_followed_by_a_comment(robot, raw, expected):
    assert _env_value(robot)(raw) == expected


def test_fortidhcp_disabled_with_a_trailing_comment_stays_disabled(tmp_path, monkeypatch, capsys):
    env = tmp_path / "vars.env"
    env.write_text("FORTI_DHCP_HOST='192.0.2.1'\nFORTI_DHCP_TOKEN='test-token'\n"
                   "FORTI_DHCP_ENABLED='0'   # this site has no firewall lease table\n", encoding="utf-8")
    called = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: called.append(a) or Response(b"{}"))
    monkeypatch.setenv("OMNI_VARS", str(env))
    runpy.run_path(str(SBIN / "omni-fortidhcp-fetch"), run_name="omni_fortidhcp_second_pass")["main"]()
    assert called == [], "the robot queried the firewall although the site disabled it"
    assert "desactive par la configuration du site" in capsys.readouterr().out

# ------------------------------------------------------------------ omni-vuln-scan: caches
KEV = {"vulnerabilities": [{"cveID": "CVE-2026-0001", "product": "Examplesoft Gateway", "vulnerabilityName": "x",
                            "knownRansomwareCampaignUse": "Unknown", "dateAdded": "2026-12-01"}]}


def _vuln_functions(tmp_path):
    """The functions of the scan without its top-level run (which needs OpenSearch and the Internet)."""
    source = (SBIN / "omni-vuln-scan").read_text(encoding="utf-8")
    head = source.split("# --- collecte de l'inventaire", 1)[0]
    assert "def nvd_cvss" in head and "def load_kev" in head
    head = head.replace('"/var/lib/omni-siem"', repr(str(tmp_path))).replace('"/opt/omni-siem/repository/00-vars.env"', repr(str(tmp_path / "none.env")))
    namespace = {"__name__": "omni_vuln_second_pass"}
    exec(compile(head, "omni-vuln-scan", "exec"), namespace)
    return namespace


class CutShort(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, *args):
        raise ConnectionResetError("connection reset while reading")


@pytest.mark.parametrize("answer", ["cut", "error-page", "empty"])
def test_kev_download_failure_keeps_the_previous_catalogue(tmp_path, monkeypatch, answer):
    import os
    import time
    cache = tmp_path / "kev.json"
    cache.write_text(json.dumps(KEV), encoding="utf-8")
    old = time.time() - 8 * 86400
    os.utime(cache, (old, old))                                           # older than 7 days: a download is attempted
    bodies = {"cut": CutShort(), "error-page": Response(b"<html>Access denied</html>"), "empty": Response(b'{"vulnerabilities": []}')}
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: bodies[answer])
    ns = _vuln_functions(tmp_path)
    assert [v["cveID"] for v in ns["load_kev"]()] == ["CVE-2026-0001"]
    assert json.loads(cache.read_text(encoding="utf-8")) == KEV            # not emptied, not replaced by an error page
    assert cache.stat().st_mtime < time.time() - 7 * 86400                 # still stale: retried at the next run
    assert not (tmp_path / "kev.json.tmp").exists() or answer == "cut"


def test_kev_download_replaces_the_catalogue_when_complete(tmp_path, monkeypatch):
    newer = {"vulnerabilities": KEV["vulnerabilities"] + [dict(KEV["vulnerabilities"][0], cveID="CVE-2026-0002")]}
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: Response(json.dumps(newer).encode()))
    ns = _vuln_functions(tmp_path)
    assert len(ns["load_kev"]()) == 2 and json.loads((tmp_path / "kev.json").read_text(encoding="utf-8")) == newer


def test_nvd_failure_is_not_remembered_for_ever(tmp_path, monkeypatch):
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    state = {"down": True}

    def urlopen(request, timeout=0):
        if state["down"]:
            raise urllib.error.HTTPError(request.full_url, 403, "rate limit", {}, None)
        return Response(json.dumps({"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]}}}]}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    ns = _vuln_functions(tmp_path)
    cache = ns["load_cvss_cache"]()
    assert ns["nvd_cvss"]("CVE-2026-0001", cache, [5]) is None
    assert ns["nvd_cvss"]("CVE-2026-0001", cache, [0]) is None             # not asked twice in the same run
    ns["save_cvss_cache"](cache)
    state["down"] = False
    ns = _vuln_functions(tmp_path)                                         # next daily run
    cache = ns["load_cvss_cache"]()
    assert ns["nvd_cvss"]("CVE-2026-0001", cache, [5]) == 9.8, "a failed lookup was cached as 'no score' for ever"
    ns["save_cvss_cache"](cache)
    assert json.loads((tmp_path / "nvd-cvss.json").read_text(encoding="utf-8")) == {"CVE-2026-0001": 9.8}

# ------------------------------------------------------------------ omni-ti-feeds: a source that is down
FEODO = "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n2026-11-01,192.0.2.10,443,online,2026-11-21,Emotet\n"
THREATFOX = {"query_status": "ok", "data": [{"ioc_type": "ip:port", "ioc": "198.51.100.20:8080", "malware_printable": "Cobalt"}]}
URLHAUS = {"query_status": "ok", "urls": [{"url": "http://bad.example.test/x"}]}


def _ti_run(tmp_path, monkeypatch, feodo=FEODO, threatfox=THREATFOX, urlhaus=URLHAUS, strict=None):
    """Run the robot the way systemd does (as __main__); returns its exit code."""
    def urlopen(request, timeout=0):
        url = request.full_url
        answer = feodo if "feodotracker" in url else threatfox if "threatfox" in url else urlhaus
        if isinstance(answer, BaseException):
            raise answer
        return Response(answer.encode() if isinstance(answer, str) else json.dumps(answer).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("OMNI_TI_LOOKUP_DIR", str(tmp_path))
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    monkeypatch.delenv("OMNI_TI_FAIL_ON_ERROR", raising=False)
    if strict is not None:
        monkeypatch.setenv("OMNI_TI_FAIL_ON_ERROR", strict)
    try:
        runpy.run_path(str(SBIN / "omni-ti-feeds"), run_name="__main__")
    except SystemExit as stop:
        return stop.code or 0
    return 0


def test_ti_feeds_names_the_sources_that_are_down_and_keeps_exit_0_by_default(tmp_path, monkeypatch, capsys):
    (tmp_path / "ti-mal-domain.csv").write_text("domain,source\nold.example.test,urlhaus\n", encoding="utf-8")
    code = _ti_run(tmp_path, monkeypatch, feodo=urllib.error.URLError("timed out"), urlhaus=urllib.error.URLError("refused"))
    out = capsys.readouterr().out
    assert code == 0                                                       # default behaviour unchanged
    assert "2 source(s) en panne (feodo, urlhaus)" in out and "code de sortie 0" in out and "test-key" not in out
    assert "old.example.test" in (tmp_path / "ti-mal-domain.csv").read_text(encoding="utf-8")   # previous domains kept


@pytest.mark.parametrize("down", ["feodo", "threatfox", "urlhaus", "urlhaus-refusal"])
def test_ti_feeds_exits_1_on_a_source_failure_when_the_site_asks_for_it(tmp_path, monkeypatch, capsys, down):
    broken = urllib.error.URLError("timed out")
    kwargs = {"urlhaus": {"query_status": "unknown_auth_key"}} if down == "urlhaus-refusal" else {down: broken}
    assert _ti_run(tmp_path, monkeypatch, strict="1", **kwargs) == 1
    assert f"1 source(s) en panne ({down.split('-')[0]})" in capsys.readouterr().out


def test_ti_feeds_exits_0_when_every_source_answers_even_with_no_result(tmp_path, monkeypatch, capsys):
    assert _ti_run(tmp_path, monkeypatch, strict="1") == 0
    assert _ti_run(tmp_path, monkeypatch, strict="1", urlhaus={"query_status": "no_results"},
                   threatfox={"query_status": "no_result", "data": []}) == 0
    assert "en panne" not in capsys.readouterr().out

# ------------------------------------------------------------------ omni-integrity: missing or shortened register
@pytest.fixture
def integrity(tmp_path):
    key = tmp_path / "integrity.key"
    key.write_text("test-integrity-key\n", encoding="utf-8")
    text = (SBIN / "omni-integrity").read_text(encoding="utf-8")
    text = text.replace("/etc/graylog/omni-integrity.key", str(key))
    text = text.replace("/var/lib/omni-integrity/chain.jsonl", str(tmp_path / "chain" / "chain.jsonl"))
    script = tmp_path / "x-omni-integrity"
    script.write_text(text, encoding="utf-8")
    module = runpy.run_path(str(script), run_name="omni_integrity_second_pass")
    events = []
    module["gelf"].__globals__["gelf"] = lambda fields: events.append(dict(fields))
    module["append_link"].__globals__["indices"] = lambda: [{"index": "omni-test_0", "uuid": "u", "docs": 10, "bytes": 100}]
    return module, tmp_path / "chain" / "chain.jsonl", events


def _integrity_states(events):
    return [e["integrity_state"] for e in events if e.get("event_action") == "verification"]


@pytest.mark.parametrize("damage", ["deleted", "emptied", "last-link-removed", "all-but-first-removed"])
def test_register_deleted_or_shortened_is_a_compromised_chain(integrity, capsys, damage):
    module, chain, events = integrity
    for day in ("2026-12-22", "2026-12-23", "2026-12-24"):
        module["append_link"](day + "T00:00:00+00:00")
    assert module["verify"]() == 0                                         # intact: three links
    lines = chain.read_text(encoding="utf-8").splitlines(keepends=True)
    if damage == "deleted":
        chain.unlink()
    else:
        chain.write_text("".join({"emptied": [], "last-link-removed": lines[:2], "all-but-first-removed": lines[:1]}[damage]), encoding="utf-8")
    capsys.readouterr()
    assert module["verify"]() == 2, "a register that was deleted or cut verified as OK"
    assert _integrity_states(events) == ["ok", "compromis"]
    out = capsys.readouterr().out
    assert ("registre ABSENT" if damage in ("deleted", "emptied") else "registre RACCOURCI") in out and "maillon #3" in out


def test_register_never_written_is_still_reported_ok_and_says_it_is_empty(integrity, capsys):
    module, chain, events = integrity
    assert module["verify"]() == 0 and _integrity_states(events) == ["ok"]   # fresh installation: unchanged
    assert "chaine OK (0 maillons) - registre vide" in capsys.readouterr().out


def test_register_without_witness_or_with_a_damaged_one_verifies_as_before(integrity, capsys):
    module, chain, events = integrity
    module["append_link"]("2026-12-23T00:00:00+00:00")
    module["append_link"]("2026-12-24T00:00:00+00:00")
    witness = chain.with_name(chain.name + ".head")
    assert json.loads(witness.read_text(encoding="utf-8"))["seq"] == 2
    witness.write_text("not json", encoding="utf-8")
    assert module["verify"]() == 0                                         # an unreadable witness raises no false alarm
    witness.unlink()                                                       # register written by the previous version
    assert module["verify"]() == 0 and _integrity_states(events) == ["ok", "ok"]
    module["append_link"]("2026-12-25T00:00:00+00:00")                      # the next link writes it again
    assert json.loads(witness.read_text(encoding="utf-8"))["seq"] == 3

# ------------------------------------------------------------------ weekly and monthly reports
EVIL = '<a href="http://phish.example.test">re-validate your account</a>'
LIB = ROOT / "deploye" / "lib" / "omni-siem"


class FakeSMTP:
    sent: list = []
    fail = False

    def __init__(self, host, port=25, timeout=30):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def ehlo(self):
        pass

    def has_extn(self, name):
        return False

    def send_message(self, message, from_addr=None, to_addrs=None):
        if FakeSMTP.fail:
            raise OSError("relay unreachable")
        FakeSMTP.sent.append(message)


def _html_part(message):
    for part in message.walk():
        if part.get_content_type() == "text/html":
            return part.get_payload(decode=True).decode("utf-8")
    raise AssertionError("no HTML part")


def _report(tmp_path, monkeypatch, robot, fail=()):
    """Run a report against a fake OpenSearch / Graylog whose every text value is EVIL; returns the namespace."""
    import smtplib
    site = tmp_path / "00-vars.env"
    site.write_text("SITE_LABEL='Test'\nSMTP_RELAY='smtp.example.test'\nSMTP_FROM='siem@example.test'\nALERT_EMAIL='soc@example.test'\n"
                    "GRAYLOG_API_URL='http://graylog.invalid:9000'\nGRAYLOG_ADMIN_PASS='x'\n", encoding="utf-8")
    text = (SBIN / robot).read_text(encoding="utf-8")
    for old, new in (("/opt/omni-siem/repository/00-vars.env", str(site)), ("/var/backups/siem/", str(tmp_path) + "/"),
                     ("/var/www/siem-kit/rapports", str(tmp_path / "archive")), ("/var/www/siem-kit/carte-world.geojson", str(tmp_path / "no-map.json")),
                     ("/opt/omni-venv/bin/weasyprint", str(tmp_path / "no-weasyprint"))):
        text = text.replace(old, new)
    script = tmp_path / ("x-" + robot)
    script.write_text(text, encoding="utf-8")
    monkeypatch.setenv("OMNI_SITE_VARS", str(site))
    monkeypatch.setenv("OMNI_MAIL_LIB", str(LIB))
    monkeypatch.delenv("REPORT_NOMAIL", raising=False)
    FakeSMTP.sent, FakeSMTP.fail = [], "smtp" in fail
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    source = {k: EVIL for k in ("severity", "source", "rule_id", "tactic", "mitre", "message", "ueba_entity", "ueba_top_factor", "sla_go_dark")}
    source.update({"ueba_score": 91, "sla_coverage_pct": 97})

    def urlopen(request, timeout=0, context=None):
        url = request if isinstance(request, str) else request.full_url
        data = None if isinstance(request, str) else request.data
        if any(marker in url + (data or b"").decode() for marker in fail):
            raise urllib.error.URLError("timed out")
        if ":12201" in url:
            return Response(b"")
        if "/events/definitions" in url:
            return Response(json.dumps({"total": 1, "event_definitions": [{"id": "d1", "title": "OMNI - " + EVIL, "priority": 3}]}).encode())
        if "indexer/failures" in url:
            return Response(b'{"total": 0}')
        if "_cat/indices" in url:
            return Response(b'[{"index": "omni-test_0", "store.size": "1000", "docs.count": "5"}]' if "format=json" in url else b"omni-test_0 1000 5\n")
        if url.endswith("/_count"):
            return Response(b'{"count": 3}')
        body = json.loads(data)
        field = next(iter(body.get("aggs", {}).values()), {}).get("terms", {}).get("field", "")
        bucket = {"key": "d1" if field == "event_definition_id" else EVIL, "doc_count": 2, "s": {"value": 7}}
        return Response(json.dumps({"hits": {"hits": [{"_source": source}]},
                                    "aggregations": {"a": {"buckets": [bucket]}, "t": {"buckets": [bucket]}, "c": {"value": 2}}}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    for name in ("omni_site", "omni_smtp"):
        monkeypatch.delitem(__import__("sys").modules, name, raising=False)
    return runpy.run_path(str(script), run_name="omni_report_second_pass")


@pytest.mark.parametrize("robot", ["omni-weekly-report", "omni-monthly-report"])
def test_report_escapes_every_text_taken_from_the_logs(tmp_path, monkeypatch, robot):
    # an account or host name is chosen by whoever produces the log line (a failed logon is enough): written as is,
    # it put a working link in a mail that the IT team trusts
    from html import escape
    ns = _report(tmp_path, monkeypatch, robot)
    if robot == "omni-monthly-report":
        ns["main"]()
    assert len(FakeSMTP.sent) == 1
    html = _html_part(FakeSMTP.sent[0])
    assert EVIL not in html and "<a href" not in html.replace('<a href="https://', "")
    assert escape(EVIL) in html                                            # the value is still shown, as text
    saved = list(tmp_path.glob("rapport-hebdo_*.html")) + list((tmp_path / "archive").glob("rapport-*.html"))
    assert len(saved) == 1 and EVIL not in saved[0].read_text(encoding="utf-8")

def test_weekly_report_says_which_searches_did_not_answer(tmp_path, monkeypatch, capsys):
    # "0 failed backup job" in green although the search timed out: the report must say the figure was not measured
    _report(tmp_path, monkeypatch, "omni-weekly-report", fail=("omni-winother_*/",))
    assert len(FakeSMTP.sent) == 1                                         # the report still goes out
    html = _html_part(FakeSMTP.sent[0])
    assert "recherche(s) n ont pas abouti" in html and "omni-winother_*" in html and "veeam_job_echec" in html
    assert "recherche(s) sans reponse" in capsys.readouterr().err


@pytest.mark.parametrize("robot", ["omni-weekly-report", "omni-monthly-report"])
def test_report_has_no_warning_when_every_search_answers(tmp_path, monkeypatch, robot):
    ns = _report(tmp_path, monkeypatch, robot)
    if robot == "omni-monthly-report":
        ns["main"]()
    assert "pas abouti" not in _html_part(FakeSMTP.sent[0])


@pytest.mark.parametrize("down", ["xdr_incident", "ueba_score", "collecte_sla"])
def test_monthly_report_goes_out_when_one_search_fails(tmp_path, monkeypatch, capsys, down):
    # these three searches were not guarded: one OpenSearch timeout on the 1st of the month meant no report at all
    ns = _report(tmp_path, monkeypatch, "omni-monthly-report", fail=(down,))
    ns["main"]()
    assert len(FakeSMTP.sent) == 1 and len(list((tmp_path / "archive").glob("rapport-*.html"))) == 1
    html = _html_part(FakeSMTP.sent[0])
    expected = {"xdr_incident": "incidents", "ueba_score": "UEBA host", "collecte_sla": "couverture de collecte"}[down]
    assert "recherche(s) n'ont pas abouti" in html and expected in html
    assert "recherche sans reponse" in capsys.readouterr().err

def test_nvd_entries_frozen_by_the_previous_version_are_asked_again_once(tmp_path, monkeypatch):
    # the cache in service holds "null" entries: some are CVE without a score, some are lookups that failed
    monkeypatch.setattr("time.sleep", lambda seconds: None)
    (tmp_path / "nvd-cvss.json").write_text(json.dumps({"CVE-2026-0001": None, "CVE-2026-0002": None, "CVE-2026-0003": 7.5}), encoding="utf-8")
    asked = []

    def urlopen(request, timeout=0):
        asked.append(request.full_url.rsplit("=", 1)[1])
        metrics = {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}]} if asked[-1].endswith("0001") else {}
        return Response(json.dumps({"vulnerabilities": [{"cve": {"metrics": metrics}}]}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    ns = _vuln_functions(tmp_path)
    cache = ns["load_cvss_cache"]()
    assert [ns["nvd_cvss"](c, cache, [5]) for c in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")] == [9.1, None, 7.5]
    assert asked == ["CVE-2026-0001", "CVE-2026-0002"]
    ns["save_cvss_cache"](cache)
    asked.clear()
    ns = _vuln_functions(tmp_path)                                         # next run: a CVE without score is not asked again
    cache = ns["load_cvss_cache"]()
    assert [ns["nvd_cvss"](c, cache, [5]) for c in ("CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")] == [9.1, None, 7.5]
    assert asked == []

# ------------------------------------------------------------------ omni-alert-triage: context given to the judge
@pytest.mark.parametrize("address,expected", [("172.67.10.20", "(externe)"), ("172.16.5.4", "(interne)"), ("172.31.255.1", "(interne)"),
                                               ("172.32.0.1", "(externe)"), ("10.1.2.3", "(interne)"), ("192.168.1.1", "(interne)"),
                                               ("8.8.8.8", "(externe)")])
def test_judge_context_tells_internal_from_external_addresses(address, expected):
    # only 172.16.0.0/12 is private: a public 172.x address was announced to the judge as internal
    import ipaddress
    import re
    source = (ROOT / "triage" / "omni-alert-triage").read_text(encoding="utf-8")
    parts = [source[source.index("def is_public_ip("):source.index("def quick_block_link(")],
             source[source.index("def _redact("):source.index("def llm_relevant(")]]
    namespace = {"re": re, "json": json, "ipaddress": ipaddress}
    exec("\n".join(parts), namespace)
    entity = namespace["redact_ctx"]({"entite": "src_ip=" + address, "titre": "t"})["entite"]
    assert entity == "src_ip=x.x.x.x " + expected                          # the value itself is still masked