"""Measured optimisation of the console API (25 December 2026): cacheable window bound, feed freshness in two steps,
shared overview counts, warm-up kept awake by signed-in requests only, list of warmed pages."""
import json


# ---------------------------------------------------------------------------------------------- cacheable window bound
def test_hour_floor_is_the_instant_of_a_rounded_relative_bound(api):
    now = 1766650000.0                                   # any instant inside an hour
    bound = api._hour_floor_ms(7, now)
    assert bound % 3600000 == 0
    assert bound <= (now - 7 * 86400) * 1000 < bound + 3600000
    assert api._hour_floor_ms(7, bound / 1000 + 7 * 86400) == bound          # exactly on the hour: unchanged


def test_inputs_overview_request_is_identical_within_the_hour_and_changes_after(api, monkeypatch):
    bodies = []

    def search(index, body):
        bodies.append(json.dumps(body, sort_keys=True))
        return {"aggregations": {"inp": {"buckets": []}}}
    clock = {"t": 1766649600.0 + 60}                     # one minute after the top of an hour
    monkeypatch.setattr(api, "os_search", search)
    monkeypatch.setattr(api, "_graylog_input_states", lambda: {})
    monkeypatch.setattr(api, "site_profile", lambda: {"profile": None})
    monkeypatch.setattr(api.time, "time", lambda: clock["t"])
    api.get_inputs_collect()
    clock["t"] += 3000                                   # 50 minutes later, same hour
    api.get_inputs_collect()
    clock["t"] += 600                                    # next hour
    api.get_inputs_collect()
    heavy = [b for b in bodies if "_request_cache" in b]
    assert len(heavy) == 3 and heavy[0] == heavy[1] != heavy[2]
    assert all("now" not in b for b in heavy)
