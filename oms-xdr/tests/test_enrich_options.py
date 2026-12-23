"""The narration request carries the site options and only sends ``think`` when the site sets it."""
from types import SimpleNamespace

from oms_xdr import enrich as mod


def _call(monkeypatch, ollama):
    seen = {}

    def post(url, json=None, timeout=None):
        seen.update(url=url, body=json, timeout=timeout)
        return SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {"response": "ok"})

    monkeypatch.setattr(mod.requests, "post", post)
    incident = SimpleNamespace(rule_id="R", title="t", severity="high", entities={"user": "e"}, signals=[], mitre=[], tactic=[], evidence={"counts": {}})
    mod.enrich(incident, {"ollama": ollama})
    return seen


def test_think_is_sent_only_when_configured(monkeypatch):
    base = {"enabled": True, "url": "http://127.0.0.1:11434", "model": "m"}
    seen = _call(monkeypatch, dict(base))
    assert "think" not in seen["body"]
    seen = _call(monkeypatch, dict(base, think=False, keep_alive="5m", num_predict=120, timeout=180))
    assert seen["body"]["think"] is False
    assert seen["body"]["keep_alive"] == "5m"
    assert seen["body"]["options"]["num_predict"] == 120
    assert seen["timeout"] == (5, 180)


def test_source_sends_think_conditionally():
    import inspect
    src = inspect.getsource(mod.enrich)
    assert 'if "think" in oc' in src and '"keep_alive"' in src and '"num_predict"' in src
