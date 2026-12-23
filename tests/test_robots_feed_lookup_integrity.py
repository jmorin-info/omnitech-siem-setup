"""Collection robots (code audit, 23 December 2026), offline.

- omni-ti-feeds: one failing source must not shrink the C2 lookup to the other source alone.
- omni-fortidhcp-fetch: a client-chosen DHCP host name must not add a row to the attribution lookup.
- omni-integrity --verify: an unreadable link is a compromised chain, not a robot failure.
"""
from __future__ import annotations

import csv
import io
import json
import re
import runpy
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SBIN = ROOT / "deploye" / "sbin"

FEODO = "first_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n2026-11-01,192.0.2.10,443,online,2026-11-21,Emotet\n"
THREATFOX = {"query_status": "ok", "data": [{"ioc_type": "ip:port", "ioc": "198.51.100.20:8080", "malware_printable": "Cobalt"}]}


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


# ------------------------------------------------------------------ omni-ti-feeds
def _feeds(tmp_path, monkeypatch, feodo, threatfox):
    def urlopen(request, timeout=0):
        url = request.full_url
        answer = feodo if "feodotracker" in url else threatfox if "threatfox" in url else {"query_status": "no_results"}
        if isinstance(answer, BaseException):
            raise answer
        return Response(answer.encode() if isinstance(answer, str) else json.dumps(answer).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("OMNI_TI_LOOKUP_DIR", str(tmp_path))
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    monkeypatch.delenv("THREATFOX_AUTH_KEY", raising=False)
    runpy.run_path(str(SBIN / "omni-ti-feeds"), run_name="omni_ti_feeds_audit")["main"]()
    with open(tmp_path / "ti-c2-ip.csv", newline="") as handle:
        return {row[0]: row[1] for row in list(csv.reader(handle))[1:]}


def _previous(tmp_path):
    (tmp_path / "ti-c2-ip.csv").write_text("ip,malware\n203.0.113.5,OldThreatFoxFamily\n192.0.2.10,Emotet\n", encoding="utf-8")


def test_both_sources_up_replace_the_lookup(tmp_path, monkeypatch):
    _previous(tmp_path)
    assert _feeds(tmp_path, monkeypatch, FEODO, THREATFOX) == {"192.0.2.10": "Emotet", "198.51.100.20": "Cobalt"}


def test_threatfox_outage_keeps_the_previous_entries(tmp_path, monkeypatch, capsys):
    _previous(tmp_path)
    rows = _feeds(tmp_path, monkeypatch, FEODO, urllib.error.URLError("timed out"))
    assert rows == {"192.0.2.10": "Emotet", "203.0.113.5": "OldThreatFoxFamily"}
    out = capsys.readouterr().out
    assert "source en panne (threatfox)" in out and "test-key" not in out


def test_threatfox_refusal_is_an_outage_but_no_result_is_not(tmp_path, monkeypatch):
    _previous(tmp_path)
    assert "203.0.113.5" in _feeds(tmp_path, monkeypatch, FEODO, {"query_status": "unknown_auth_key"})
    assert _feeds(tmp_path, monkeypatch, FEODO, {"query_status": "no_result", "data": []}) == {"192.0.2.10": "Emotet"}


def test_feodo_outage_keeps_the_previous_entries(tmp_path, monkeypatch):
    _previous(tmp_path)
    rows = _feeds(tmp_path, monkeypatch, urllib.error.URLError("refused"), THREATFOX)
    assert rows == {"192.0.2.10": "Emotet", "203.0.113.5": "OldThreatFoxFamily", "198.51.100.20": "Cobalt"}


@pytest.mark.parametrize("previous", [b"ip,malware\n203.0.113.5,Fam\xe9ly\xff\n", b"ip,malware\n203.0.113.5,\"a\x00b\n" + b"x" * 200000])
def test_unreadable_previous_lookup_does_not_stop_the_run(tmp_path, monkeypatch, capsys, previous):
    (tmp_path / "ti-c2-ip.csv").write_bytes(previous)
    rows = _feeds(tmp_path, monkeypatch, FEODO, urllib.error.URLError("timed out"))
    assert rows == {"192.0.2.10": "Emotet"}                       # the source that answers is still written
    assert "lookup precedent illisible (ti-c2-ip.csv" in capsys.readouterr().out


# ------------------------------------------------------------------ installers embed the deployed robots
@pytest.mark.parametrize("installer,robot", [("66-threatintel.sh", "omni-ti-feeds"),
                                             ("56-fortidhcp.sh", "omni-fortidhcp-fetch"),
                                             ("60-integrity.sh", "omni-integrity")])
def test_installer_embeds_the_deployed_robot(installer, robot):
    # 56 and 60 write through "$SBIN": the generic pair guard, which looks for a literal path, does not see them
    text = (ROOT / installer).read_text(encoding="utf-8")
    assert f"/usr/local/sbin/{robot}" in text
    bodies = re.findall(r"cat > (?:\"\$SBIN\"|/usr/local/sbin/%s) <<'(\w+)'\n(.*?)\n\1\n" % re.escape(robot), text, re.S)
    assert len(bodies) == 1, f"{installer}: one embedded copy of {robot} expected, found {len(bodies)}"
    assert bodies[0][1] + "\n" == (SBIN / robot).read_text(encoding="utf-8"), \
        f"{installer} embeds a copy of {robot} that differs from deploye/sbin: a reinstallation would bring it back"


# ------------------------------------------------------------------ omni-fortidhcp-fetch
def test_dhcp_host_name_cannot_add_a_row_to_the_lookup(tmp_path, monkeypatch):
    lookup = tmp_path / "lookup" / "dhcp-attribution.csv"
    env = tmp_path / "vars.env"
    env.write_text("FORTI_DHCP_HOST='192.0.2.1'\nFORTI_DHCP_TOKEN='test-token'\n", encoding="utf-8")
    text = (SBIN / "omni-fortidhcp-fetch").read_text(encoding="utf-8")
    text = text.replace("/etc/graylog/lookup/dhcp-attribution.csv", str(lookup))
    script = tmp_path / "x-omni-fortidhcp-fetch"
    script.write_text(text, encoding="utf-8")
    leases = {"results": [
        {"ip": "192.0.2.50", "mac": "00:00:5e:00:53:01", "hostname": 'pc"\n192.0.2.250,"domain-controller","00:00:5e:00:53:ff'},
        {"ip": "192.0.2.51", "mac": "00:00:5e:00:53:02", "hostname": "laptop-02"},
        {"ip": '192.0.2.52\n192.0.2.251,"x","y"', "mac": "00:00:5e:00:53:03", "hostname": "bad-address"}]}
    sent = []

    def urlopen(request, timeout=0, context=None):
        if "/api/v2/monitor/system/dhcp" in request.full_url:
            return Response(json.dumps(leases).encode())
        sent.append(json.loads(request.data))
        return Response(b"")
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setenv("OMNI_VARS", str(env))
    runpy.run_path(str(script), run_name="omni_fortidhcp_audit")["main"]()
    with open(lookup, newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == ["ip", "hostname", "mac"]
    assert [row[0] for row in rows[1:]] == ["192.0.2.50", "192.0.2.51"]          # no injected address, no invalid one
    assert rows[2] == ["192.0.2.51", "laptop-02", "00:00:5e:00:53:02"]
    assert all(len(row) == 3 for row in rows)
    assert len(lookup.read_text(encoding="utf-8").splitlines()) == 3
    assert not (tmp_path / "lookup" / "dhcp-attribution.csv.tmp").exists()
    assert len(sent) == 3 and "\n" in sent[0]["_dhcp_hostname"]                   # the SIEM event keeps the raw value


# ------------------------------------------------------------------ omni-integrity
@pytest.fixture
def integrity(tmp_path, monkeypatch):
    key = tmp_path / "integrity.key"
    key.write_text("test-integrity-key\n", encoding="utf-8")
    text = (SBIN / "omni-integrity").read_text(encoding="utf-8")
    text = text.replace("/etc/graylog/omni-integrity.key", str(key))
    text = text.replace("/var/lib/omni-integrity/chain.jsonl", str(tmp_path / "chain" / "chain.jsonl"))
    script = tmp_path / "x-omni-integrity"
    script.write_text(text, encoding="utf-8")
    module = runpy.run_path(str(script), run_name="omni_integrity_audit")
    events = []
    module["gelf"].__globals__["gelf"] = lambda fields: events.append(dict(fields))
    module["append_link"].__globals__["indices"] = lambda: [{"index": "omni-test_0", "uuid": "u", "docs": 10, "bytes": 100}]
    return module, tmp_path / "chain" / "chain.jsonl", events


def _state(events):
    return [e["integrity_state"] for e in events if e.get("event_action") == "verification"]


def test_intact_chain_verifies(integrity):
    module, chain, events = integrity
    module["append_link"]("2026-12-23T00:00:00+00:00")
    module["append_link"]("2026-12-24T00:00:00+00:00")
    assert module["verify"]() == 0 and _state(events) == ["ok"]


@pytest.mark.parametrize("damage", ["truncated", "not-json", "missing-key", "not-an-object", "edited", "not-utf8"])
def test_damaged_link_is_reported_as_a_compromised_chain(integrity, damage, capsys):
    module, chain, events = integrity
    module["append_link"]("2026-12-23T00:00:00+00:00")
    module["append_link"]("2026-12-24T00:00:00+00:00")
    lines = chain.read_text(encoding="utf-8").splitlines()
    if damage == "not-utf8":
        chain.write_bytes(chain.read_bytes().replace(b'"seq"', b'"s\xe9\xffq"', 1))
        assert module["verify"]() == 2 and _state(events) == ["compromis"]
        assert "MAILLON ILLISIBLE (UnicodeDecodeError)" in capsys.readouterr().out
        return
    if damage == "truncated":
        lines[1] = lines[1][: len(lines[1]) // 2]
    elif damage == "not-json":
        lines[0] = "garbage"
    elif damage == "missing-key":
        record = json.loads(lines[0]); del record["hmac"]; lines[0] = json.dumps(record)
    elif damage == "not-an-object":
        lines[0] = "[1, 2, 3]"
    else:
        record = json.loads(lines[0]); record["total_docs"] = 1; lines[0] = json.dumps(record)
    chain.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert module["verify"]() == 2
    assert _state(events) == ["compromis"]
    assert "CHAINE COMPROMISE" in capsys.readouterr().out
