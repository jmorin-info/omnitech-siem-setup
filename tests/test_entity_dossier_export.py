"""Entity dossier export (Markdown): inactive by default, same data as the entity page, escaped, audited."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
import json
import re
import threading
import urllib.error
import urllib.request
import pytest
ENTITY = {"name": "carol.test", "kind": "user", "total": 3, "linked": ["carol.test", "adm-carol.test"], "watched": True,
          "risk": {"score": 72, "label": "high", "main": "detection"}, "scores": {"ml": {"score": 40}, "ueba": {"score": 10}},
          "techniques": [{"k": "T1110", "n": 2}], "tactics": [{"k": "credential-access", "n": 2}],
          "events": [{"ts": "2026-12-01T10:00:00Z", "tag": "Password spraying", "tech": "T1110", "msg": "line one\nline two | [click](http://evil.example) <script>alert(1)</script> `x`"}]}
INVESTIGATION = {"entity": "carol.test", "detections": [{"tag": "Password spraying", "n": 2, "source": "m365", "last": "2026-12-01T10:00:00"}],
                 "sources": [{"k": "m365", "n": 12}]}
TIMELINE = {"items": [{"ts": "2026-12-01T10:00:00Z", "kind": "m365", "ok": False, "label": "M365 sign-in", "ip": "198.51.100.7", "detail": "bad password"},
                      {"ts": "2026-12-01T10:05:00Z", "kind": "detection", "label": "Password spraying", "detail": "# heading | pipe"}], "linked": []}
@contextmanager
def serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
def get(api, base, query, user="alice"):
    request = urllib.request.Request(base + "/m/api/entity-dossier" + query, headers={"Cookie": "oms_session=" + api.sign_session(user)} if user else {})
    try:
        with urllib.request.urlopen(request) as response:
            return response.status, response.read().decode("utf-8"), response.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8"), error.headers
@pytest.fixture
def dossier(api, monkeypatch):
    monkeypatch.setattr(api, "SOC_DOSSIER_EXPORT", True)
    monkeypatch.setattr(api, "SOC_DEFAULT_ROLE", "lecteur")
    monkeypatch.setattr(api, "REDACT", False)
    monkeypatch.setattr(api, "get_entity", lambda name, size, frm, kind: json.loads(json.dumps(ENTITY)))
    monkeypatch.setattr(api, "get_investigation", lambda name, days, kind: INVESTIGATION)
    monkeypatch.setattr(api, "get_entity_timeline", lambda name, days, limit, kind: TIMELINE)
    return api
def test_without_the_site_setting_the_route_does_not_exist(api, monkeypatch):
    assert api.SOC_DOSSIER_EXPORT is False
    with serve(api.H) as base:
        assert get(api, base, "?u=carol.test")[0] == 404
def test_the_export_is_a_markdown_attachment_with_the_facts_of_the_entity_page(dossier):
    with serve(dossier.H) as base:
        code, text, headers = get(dossier, base, "?u=carol.test&days=7")
    assert code == 200 and headers["Content-Type"] == "text/markdown; charset=utf-8" and headers["Cache-Control"] == "no-store"
    assert headers["Content-Disposition"].startswith('attachment; filename="dossier-carol.test-') and headers["Content-Disposition"].endswith('.md"')
    for expected in ("# Dossier de l'entité : carol.test", "7 jours", "par alice", "Score fusionné : 72 (high)", "sous surveillance : oui", "T1110 (2)",
                     "| Password spraying | 2 | m365 |", "adm-carol.test", "M365 sign-in", "n'établit pas un enchaînement d'attaque"):
        assert expected in text, expected
    assert "198.51.100.7" in text
def test_english_labels_on_request(dossier):
    with serve(dossier.H) as base:
        text = get(dossier, base, "?u=carol.test&lang=en")[1]
    assert "# Entity dossier : carol.test" in text and "Fused score" in text and "does not establish an attack sequence" in text
def test_text_written_by_whoever_fills_the_logs_cannot_forge_markup_or_rows(dossier):
    with serve(dossier.H) as base:
        text = get(dossier, base, "?u=carol.test")[1]
    assert not re.search(r"(?<!\\)[<>\[\]`]", text.split("Dernières détections")[1].split("## Chronologie")[0])
    assert "\\<script\\>" in text and "\\[click\\]" in text
    rows = [line for line in text.splitlines() if line.startswith("| ") and "Password spraying" in line and "line one" in line]
    assert len(rows) == 1 and rows[0].count(" | ") == 3 + 0 and "\\|" in rows[0]                 # newline folded, pipe escaped, still one row
    assert not any(line.startswith("# heading") for line in text.splitlines()) and "\\# heading" in text
def test_every_export_is_written_to_the_audit_journal_and_a_journal_failure_refuses_it(dossier, monkeypatch):
    with serve(dossier.H) as base:
        assert get(dossier, base, "?u=carol.test&kind=user&days=3")[0] == 200
        entry = dossier.audit_read(5)["entries"][0]
        assert (entry["event"], entry["action"], entry["actor"], entry["target"]) == ("export", "entity_dossier", "alice", "user:carol.test")
        def broken(*a, **k):
            raise OSError("disk")
        monkeypatch.setattr(dossier, "audit_append", broken)
        code, text, _ = get(dossier, base, "?u=carol.test")
    assert code == 503 and "Export impossible" in text and "Dossier" not in text
def test_parameters_session_and_rate_are_checked(dossier, monkeypatch):
    with serve(dossier.H) as base:
        assert get(dossier, base, "?u=carol.test", user=None)[0] == 401
        for query in ("", "?u=", "?u=" + "x" * 201, "?u=a%00b", "?u=carol.test&kind=file", "?u=carol.test&lang=de"):
            assert get(dossier, base, query)[0] == 400, query
        monkeypatch.setattr(dossier, "SEARCH_RATE_MAX", 1)
        dossier._SEARCH_RATE.clear()
        assert get(dossier, base, "?u=carol.test")[0] == 200 and get(dossier, base, "?u=carol.test")[0] == 429
def test_the_redaction_mode_of_the_console_applies_to_the_file(api, monkeypatch):
    monkeypatch.setattr(api, "SOC_DOSSIER_EXPORT", True)
    monkeypatch.setattr(api, "get_entity", lambda name, size, frm, kind: json.loads(json.dumps(ENTITY)))
    monkeypatch.setattr(api, "get_investigation", lambda name, days, kind: INVESTIGATION)
    monkeypatch.setattr(api, "get_entity_timeline", lambda name, days, limit, kind: {"items": [dict(TIMELINE["items"][0], detail="from 203.0.113.9")], "linked": []})
    assert api.REDACT is True
    with serve(api.H) as base:
        text = get(api, base, "?u=carol.test")[1]
    assert "203.0.113.9" not in text
