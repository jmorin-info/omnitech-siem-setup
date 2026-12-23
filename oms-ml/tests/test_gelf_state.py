"""State-change tagging of the anomaly detections (23/12/2026): the score documents keep flowing every run, the
alert tag is set on entry, on a score band change, and as a periodic reminder."""
import json

from oms_ml.gelf import Gelf

HOUR = 3600.0


def make(tmp_path, **cfg):
    g = Gelf(cfg)
    g.state_path = str(tmp_path / "anomaly-tagged.json")
    sent = []
    g.send = lambda payload: sent.append(payload) or True
    return g, sent


def item(entity, score):
    return {"entity": entity, "ml_score": score, "ml_reason": "r", "features": {}}


def tags(sent):
    return [p["_entity"] for p in sent if p.get("_alert_tag") == "ml_anomaly"]


def test_first_pass_tags_then_repeats_keep_the_score_but_drop_the_tag(tmp_path):
    g, sent = make(tmp_path)
    g.push_anomaly("host", item("h1", 75), 70)
    g.end_run("host")
    g2, sent2 = make(tmp_path)
    g2.push_anomaly("host", item("h1", 76), 70)
    assert tags(sent) == ["h1"] and tags(sent2) == []
    assert len(sent2) == 1 and sent2[0]["_ml_score"] == 76 and sent2[0]["_alert_repeat"] == "1"


def test_band_change_and_reminder_tag_again(tmp_path):
    g, sent = make(tmp_path)
    g.push_anomaly("host", item("h1", 75), 70)
    g.end_run("host")
    g2, sent2 = make(tmp_path)
    g2.push_anomaly("host", item("h1", 85), 70)           # 70s -> 80s
    g2.end_run("host")
    assert tags(sent2) == ["h1"]
    state = json.loads((tmp_path / "anomaly-tagged.json").read_text())
    state["host|h1"]["at"] -= 21 * HOUR
    (tmp_path / "anomaly-tagged.json").write_text(json.dumps(state))
    g3, sent3 = make(tmp_path)
    g3.push_anomaly("host", item("h1", 86), 70)
    assert tags(sent3) == ["h1"], "reminder after 20 h"


def test_below_threshold_never_tags_and_an_entity_that_leaves_is_tagged_again_on_return(tmp_path):
    g, sent = make(tmp_path)
    g.push_anomaly("host", item("h1", 75), 70)
    g.push_anomaly("host", item("low", 40), 70)
    g.end_run("host")
    assert tags(sent) == ["h1"] and "_alert_tag" not in sent[1]
    g2, _ = make(tmp_path)
    g2.push_anomaly("host", item("h1", 50), 70)           # drops under the threshold
    g2.end_run("host")
    g3, sent3 = make(tmp_path)
    g3.push_anomaly("host", item("h1", 75), 70)
    assert tags(sent3) == ["h1"]


def test_entity_types_are_independent_and_account_pruning_keeps_hosts(tmp_path):
    g, sent = make(tmp_path)
    g.push_anomaly("host", item("x", 75), 70)
    g.push_anomaly("account", item("x", 75), 70)
    g.end_run("host")
    g.end_run("account")
    assert tags(sent) == ["x", "x"]
    g2, sent2 = make(tmp_path)
    g2.push_anomaly("host", item("x", 75), 70)
    g2.end_run("host")
    assert tags(sent2) == []
    assert set(json.loads((tmp_path / "anomaly-tagged.json").read_text())) == {"host|x", "account|x"}


def test_failed_send_does_not_record_the_tag(tmp_path):
    g, _ = make(tmp_path)
    g.send = lambda payload: False
    g.push_anomaly("host", item("h1", 75), 70)
    g.end_run("host")
    g2, sent2 = make(tmp_path)
    g2.push_anomaly("host", item("h1", 75), 70)
    assert tags(sent2) == ["h1"]


def test_hourly_mode_and_missing_state_path_keep_the_old_behaviour(tmp_path):
    g, sent = make(tmp_path, emit_mode="hourly")
    g.push_anomaly("host", item("h1", 75), 70)
    g.push_anomaly("host", item("h1", 75), 70)
    assert tags(sent) == ["h1", "h1"] and not (tmp_path / "anomaly-tagged.json").exists()
    bare = Gelf({})
    out = []
    bare.send = lambda payload: out.append(payload) or True
    bare.push_anomaly("host", item("h1", 75), 70)
    bare.push_anomaly("host", item("h1", 75), 70)
    assert tags(out) == ["h1", "h1"]


def test_corrupt_state_is_ignored(tmp_path):
    (tmp_path / "anomaly-tagged.json").write_text("{oops")
    g, sent = make(tmp_path)
    g.push_anomaly("host", item("h1", 75), 70)
    assert tags(sent) == ["h1"]

