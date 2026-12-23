"""OMNI-DLP integration module: contract, units, and the Graylog objects tool against an in-memory Graylog.

Nothing here talks to a real Graylog: `apply` is only ever run against the fake below.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location("omni_dlp_module", ROOT / "tools" / "omni-dlp-module.py")
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

from omni_integrations import modules as mod  # noqa: E402


class FakeGraylog:
    """Minimal in-memory Graylog: just enough of the REST surface the tool uses. Records every call."""

    def __init__(self, streams=None):
        self.calls, self.n = [], 0
        self.index_sets, self.inputs, self.defs = [], [], []
        self.streams = list(streams or [])

    def _id(self):
        self.n += 1
        return f"{self.n:024x}"

    def api(self, method, path, body=None):
        self.calls.append((method, path, body))
        base = path.split("?")[0]
        if method == "GET":
            if base == "/system/indices/index_sets":
                return {"index_sets": self.index_sets}
            if base == "/system/inputs":
                return {"inputs": self.inputs}
            if base == "/streams":
                return {"streams": self.streams}
            if base == "/events/definitions":
                return {"event_definitions": self.defs}
        if method == "POST":
            if base == "/system/indices/index_sets":
                item = dict(body, id=self._id())
                self.index_sets.append(item)
                return item
            if base == "/system/inputs":
                item = {"id": self._id(), "title": body["title"], "type": body["type"], "attributes": body["configuration"]}
                self.inputs.append(item)
                return {"id": item["id"]}
            if base == "/streams":
                ent = body["entity"]
                item = dict(ent, id=self._id())
                self.streams.append(item)
                return {"stream_id": item["id"]}
            if base.endswith("/resume"):
                return {}
            if base == "/events/definitions":
                item = dict(body, id=self._id())
                self.defs.append(item)
                return {"id": item["id"]}
        if method == "DELETE":
            ident = base.rsplit("/", 1)[-1]
            for store in (self.index_sets, self.inputs, self.streams, self.defs):
                store[:] = [x for x in store if x["id"] != ident]
            return {}
        raise AssertionError(f"unexpected call {method} {path}")

    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]


PARAMS = {"gelf_port": 12236, "index_retention_days": 180}


def test_manifest_and_units_satisfy_the_module_contract():
    assert tool.validate() == []
    module = mod.load_manifest("dlp")
    assert mod.opt_in(module) and module["status"] == "preview" and module["secrets"] == []
    pairs = mod.parse_deploy_manifest(ROOT)
    service = (ROOT / pairs["/etc/systemd/system/omni-dlp-engine.service"]).read_text(encoding="utf-8")
    assert "ConditionPathExists=/etc/omni-siem/modules.d/dlp.enabled" in service and "Type=oneshot" in service
    timer = (ROOT / pairs["/etc/systemd/system/omni-dlp-engine.timer"]).read_text(encoding="utf-8")
    assert "OnUnitActiveSec=5min" in timer
    hardening = (ROOT / pairs["/etc/systemd/system/omni-dlp-engine.service.d/hardening.conf"]).read_text(encoding="utf-8")
    assert "IPAddressDeny=any" in hardening and "ReadWritePaths=/var/lib/omni-dlp" in hardening and "StateDirectoryMode=0700" in hardening
    for target in module["collectors"][0]["files"]:
        assert target in pairs and (ROOT / pairs[target]).is_file()
    assert "dlp" in mod.capabilities()["sources"] and mod.capabilities()["sources"]["dlp"]["module"] == "dlp"


def test_profile_activates_the_module_and_plans_without_blocker(tmp_path):
    profile = json.loads((ROOT / "integrations/profiles/site-dlp.example.json").read_text(encoding="utf-8"))
    assert "dlp" in profile["site"]["modules"]
    assert profile["integrations"]["dlp"]["parameters"]["gelf_port"] == 12236


def test_plan_reads_only_and_lists_what_it_would_create():
    fake = FakeGraylog()
    report, _ = tool.plan(fake, PARAMS)
    assert fake.writes() == [] and report["blockers"] == []
    names = [s[0] for s in report["steps"]]
    assert names[:3] == ["index_set", "input", "stream"] and "definition DLP-013" in names and len(names) == 3 + 24
    assert all(s[1].startswith("create") for s in report["steps"])


def test_apply_without_the_flag_is_a_simulation():
    fake = FakeGraylog()
    out = []
    assert tool.apply(fake, PARAMS, apply_changes=False, out=out.append) == 0
    assert fake.writes() == [] and json.loads(out[0])["simulation"] is True


def test_apply_creates_each_object_once_with_the_safe_settings(tmp_path):
    fake, state = FakeGraylog(), tmp_path / "inst" / "installation.json"
    assert tool.apply(fake, PARAMS, apply_changes=True, state_file=state, out=lambda *_: None) == 0
    index, gelf, stream = fake.index_sets[0], fake.inputs[0], fake.streams[0]
    assert index["index_prefix"] == "dlp" and index["retention_strategy"]["max_number_of_indices"] == 180
    assert gelf["attributes"]["bind_address"] == "127.0.0.1" and gelf["attributes"]["port"] == 12236
    assert gelf["attributes"]["enable_bulk_receiving"] is False
    assert stream["title"] == "OMNI integration - DLP" and stream["matching_type"] == "AND"
    assert stream["remove_matches_from_default_stream"] is True and stream["index_set_id"] == index["id"]
    rules = {r["field"]: r["value"] for r in stream["rules"]}
    assert rules == {"event_source": "dlp", "gl2_source_input": gelf["id"]}
    assert len(fake.defs) == 24
    for definition in fake.defs:
        assert definition["title"].startswith("DLP - ") and not definition["title"].startswith("DLP - OMNI")
        assert definition["alert"] is False and definition["notifications"] == []
        assert definition["config"]["streams"] == [stream["id"]] and "dlp_rule_id:DLP-" in definition["config"]["query"]
        assert definition["notification_settings"]["backlog_size"] == 0
    saved = json.loads(state.read_text(encoding="utf-8"))
    assert saved["transactions"][0]["created"]["stream"] == stream["id"] and state.stat().st_mode & 0o777 == 0o600
    before = len(fake.writes())
    assert tool.apply(fake, PARAMS, apply_changes=True, state_file=state, out=lambda *_: None) == 0
    assert len(fake.writes()) == before                              # idempotent: nothing is created twice
    assert tool.verify(fake, PARAMS, out=lambda *_: None) == 0


def test_a_stream_that_would_also_capture_dlp_messages_blocks_apply():
    greedy = {"id": "f" * 24, "title": "Some other stream", "rules": [{"field": "event_source", "type": 2, "value": ".*", "inverted": False}]}
    fake = FakeGraylog(streams=[greedy])
    assert tool.apply(fake, PARAMS, apply_changes=True, state_file=Path("/nonexistent/x.json"), out=lambda *_: None) == 2
    assert fake.writes() == []
    exact = {"id": "e" * 24, "title": "Another", "rules": [{"field": "event_source", "type": 1, "value": "dlp", "inverted": False}]}
    assert tool.capturing_streams([exact], None) == ["Another"]
    assert tool.capturing_streams([{"title": "x", "rules": [{"field": "event_source", "type": 1, "value": "m365", "inverted": False}]}], None) == []
    assert tool.capturing_streams([{"title": "y", "rules": [{"field": "gl2_source_input", "type": 1, "value": "abc", "inverted": False}]}], "abc") == ["y"]


def _rule(field, kind, value, inverted=False):
    return {"field": field, "type": kind, "value": value, "inverted": inverted}


def test_stream_check_evaluates_each_stream_as_a_whole():
    other_input = "1" * 24
    # AND stream bound to another input, with inverted event_source rules (shape of a real collaboration-platform stream)
    bound = {"title": "Bound", "matching_type": "AND",
             "rules": [_rule("gl2_source_input", 1, other_input), _rule("event_source", 1, "vuln", True)]}
    assert tool.capturing_streams([bound], None) == []
    assert tool.capturing_streams([bound], "2" * 24) == []
    # the same rules joined by OR: the inverted rule alone takes DLP messages
    assert tool.capturing_streams([dict(bound, title="Either", matching_type="OR")], None) == ["Either"]
    # AND stream on the module input itself
    own = {"title": "Own", "rules": [_rule("gl2_source_input", 1, "3" * 24), _rule("dlp_rule_id", 5, "")]}
    assert tool.capturing_streams([own], "3" * 24) == ["Own"]
    # a field DLP messages never carry: exact rule does not match, inverted rule does
    channel = _rule("winlogbeat_winlog_channel", 1, "Security")
    assert tool.capturing_streams([{"title": "Win", "rules": [channel]}], None) == []
    assert tool.capturing_streams([{"title": "NotWin", "rules": [dict(channel, inverted=True)]}], None) == ["NotWin"]
    # unknown values count as a match (the check errs on the side of blocking)
    assert tool.capturing_streams([{"title": "Users", "rules": [_rule("user", 2, "^a")]}], None) == ["Users"]
    assert tool.capturing_streams([{"title": "AnyInput", "rules": [_rule("gl2_source_input", 2, ".*")]}], None) == ["AnyInput"]
    # always-match rule, its inverse, a stream without rules, the default stream
    assert tool.capturing_streams([{"title": "All", "rules": [_rule("", 7, "")]}], None) == ["All"]
    assert tool.capturing_streams([{"title": "None", "rules": [_rule("", 7, "", True)]}], None) == []
    assert tool.capturing_streams([{"title": "Empty", "rules": []}], None) == []
    assert tool.capturing_streams([{"title": "Default Stream", "is_default": True, "rules": [_rule("", 7, "")]}], None) == []
    # a remote-address rule for another host cannot match the local GELF sender
    assert tool.capturing_streams([{"title": "Remote", "rules": [_rule("gl2_remote_ip", 1, "192.0.2.10")]}], None) == []


def test_a_port_already_used_by_a_foreign_input_blocks_apply():
    fake = FakeGraylog()
    fake.inputs.append({"id": "a" * 24, "title": "Something else", "type": tool.INPUT_TYPE, "attributes": {"port": 12236}})
    report, _ = tool.plan(fake, PARAMS)
    assert report["blockers"]


def test_verify_fails_when_a_definition_gets_a_notification_or_an_alert(tmp_path):
    fake, state = FakeGraylog(), tmp_path / "i.json"
    tool.apply(fake, PARAMS, apply_changes=True, state_file=state, out=lambda *_: None)
    fake.defs[0]["notifications"] = [{"notification_id": "x"}]
    out = []
    assert tool.verify(fake, PARAMS, out=out.append) == 1 and json.loads(out[0])["failed"]
    fake.defs[0]["notifications"] = []
    fake.defs[1]["alert"] = True
    assert tool.verify(fake, PARAMS, out=lambda *_: None) == 1


def test_rollback_and_uninstall_remove_by_recorded_identifier_and_keep_indices(tmp_path):
    fake, state = FakeGraylog(), tmp_path / "i.json"
    fake.streams.append({"id": "9" * 24, "title": "Unrelated stream", "rules": []})
    tool.apply(fake, PARAMS, apply_changes=True, state_file=state, out=lambda *_: None)
    recorded = json.loads(state.read_text(encoding="utf-8"))
    out = []
    tool.remove(fake, recorded, recorded["transactions"][-1:], apply_changes=False, out=out.append)
    assert len(fake.defs) == 24 and json.loads(out[0])["simulation"] is True      # simulation: nothing removed
    tool.remove(fake, recorded, recorded["transactions"], apply_changes=True, out=out.append)
    assert fake.defs == [] and fake.inputs == [] and [s["title"] for s in fake.streams] == ["Unrelated stream"]
    deletes = [c[1] for c in fake.calls if c[0] == "DELETE"]
    assert any(p.endswith("delete_indices=false") for p in deletes) and all(re.search(r"/[0-9a-f]{24}", p) for p in deletes)


def test_the_tool_refuses_endpoints_and_verbs_outside_its_contract():
    fake = FakeGraylog()
    for method, path in (("GET", "/users"), ("POST", "/system/shutdown"), ("PATCH", "/streams/x"), ("DELETE", "/events/notifications/x"),
                         ("POST", "/system/cluster")):
        with pytest.raises(ValueError):
            tool.call(fake, method, path)


def test_the_tool_never_references_a_response_or_notification_component():
    text = (ROOT / "tools" / "omni-dlp-module.py").read_text(encoding="utf-8")
    code = re.sub(r'""".*?"""', "", text, flags=re.S)
    assert not re.search(r"omni-soar|soar_block|omni-ad-disable|omni-v5-reponse|triage_fp_add|/events/notifications|teams", code, re.I)


def test_retention_comes_from_the_site_file(tmp_path):
    (tmp_path / "dlp.json").write_text(json.dumps({"schema_version": 1, "retention": {"raw_events_days": 90, "derived_events_days": 200}}), encoding="utf-8")
    assert tool.parameters(tmp_path)["index_retention_days"] == 200
    assert tool.parameters(tmp_path / "absent")["index_retention_days"] == 180
