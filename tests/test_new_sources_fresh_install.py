"""52-new-sources.sh on a site that has none of its objects yet.

The stream rule of 'OMNI - BunkerWeb' was passed to `jq --argjson` with unquoted keys, which jq refuses: the request
left with an empty body, Graylog refused it and the stream was never created (nor moved to its index set, nor wired to
the pipeline). Sites where the stream already existed never saw it. Run in the sandbox of tests/installer_sandbox.py.
"""
from __future__ import annotations

import os

import pytest

from installer_sandbox import Sandbox, usable

pytestmark = pytest.mark.skipif(not usable() or os.geteuid() != 0,
                                reason="needs bash, jq and root (the installers refuse another account)")


def test_a_fresh_site_gets_both_streams_with_their_rule_index_set_and_pipeline(tmp_path):
    box = Sandbox(tmp_path, "52-new-sources.sh")
    result = box.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "invalid JSON" not in result.stderr and "refuse" not in result.stdout + result.stderr
    state = box.state()
    streams = {stream.get("title"): stream for stream in state["streams"]}
    assert streams["OMNI - BunkerWeb"]["rules"] == [
        {"field": "filebeat_event_source", "type": 1, "value": "bunkerweb", "inverted": False}]
    assert streams["OMNI - ESET"]["rules"][0]["field"] == "gl2_source_input"
    index_sets = {item["index_prefix"]: item["id"] for item in state["index_sets"]}
    assert streams["OMNI - BunkerWeb"]["index_set_id"] == index_sets["omni-bunkerweb"]
    assert streams["OMNI - ESET"]["index_set_id"] == index_sets["omni-eset"]
    pipeline = next(item["id"] for item in state["pipelines"] if item["title"] == "OMNI - Sources externes")
    for title in ("OMNI - BunkerWeb", "OMNI - ESET"):
        assert state["connections"][streams[title]["id"]] == [pipeline]


def test_the_fake_graylog_refuses_an_empty_creation_like_the_real_one(tmp_path):
    """Guard of the sandbox itself: the defect above stayed invisible as long as the fake accepted an empty body."""
    box = Sandbox(tmp_path, "52-new-sources.sh")
    script = box.dir / "52-new-sources.sh"
    text = script.read_text(encoding="utf-8")
    good = '\'[{"field":"filebeat_event_source","type":1,"value":"bunkerweb","inverted":false}]\''
    assert good in text
    script.write_text(text.replace(good, "'[{field:\"filebeat_event_source\"}]'"), encoding="utf-8")
    result = box.run()
    assert "stream 'OMNI - BunkerWeb' refuse" in result.stderr
    assert "OMNI - BunkerWeb" not in {stream.get("title") for stream in box.state()["streams"]}
