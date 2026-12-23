"""Console state files (cases, subscriptions, watchlist): a damaged file is set aside, never replaced by an empty one.
Review of 8 December 2026, finding 10."""
import json
import threading
import pytest
FILES = [("load_cases", "save_cases", "CASES_FILE", dict, {"k": {"status": "open"}}),
         ("load_watch", "save_watch", "WATCH_FILE", dict, {"alice": {"since": 1}}),
         ("load_subs", "save_subs", "SUBS_FILE", list, [{"endpoint": "e"}])]


@pytest.mark.parametrize("load,save,attr,kind,sample", FILES)
def test_missing_file_is_the_first_run(api, load, save, attr, kind, sample, tmp_path):
    setattr(api, attr, str(tmp_path / "absent" / "x.json"))
    assert getattr(api, load)() == kind()


@pytest.mark.parametrize("load,save,attr,kind,sample", FILES)
def test_round_trip(api, load, save, attr, kind, sample, tmp_path):
    setattr(api, attr, str(tmp_path / "x.json"))
    getattr(api, save)(sample)
    assert getattr(api, load)() == sample
    assert not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("content", ["{truncated", "", "null", "7", "WRONGTYPE"])
@pytest.mark.parametrize("load,save,attr,kind,sample", FILES)
def test_damaged_file_is_kept_aside_not_overwritten(api, load, save, attr, kind, sample, content, tmp_path):
    if content == "WRONGTYPE":
        content = "[1]" if kind is dict else "{}"
    p = tmp_path / "x.json"
    p.write_text(content, encoding="utf-8")
    setattr(api, attr, str(p))
    assert getattr(api, load)() == kind()
    kept = list(tmp_path.glob("x.json.corrupt-*"))
    assert len(kept) == 1 and kept[0].read_text(encoding="utf-8") == content
    assert not p.exists()


def test_unreadable_file_raises_and_is_left_alone(api, tmp_path, monkeypatch):
    p = tmp_path / "x.json"
    p.write_text(json.dumps({"k": 1}), encoding="utf-8")
    api.CASES_FILE = str(p)
    real_open = open

    def deny(path, *a, **k):
        if str(path) == str(p):
            raise PermissionError(13, "denied")
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", deny)
    with pytest.raises(PermissionError):
        api.load_cases()
    monkeypatch.undo()
    assert json.loads(p.read_text(encoding="utf-8")) == {"k": 1} and not list(tmp_path.glob("*.corrupt-*"))


def test_concurrent_saves_never_share_a_temporary_file(api, tmp_path):
    api.SUBS_FILE = str(tmp_path / "s.json")
    errors = []

    def work(n):
        try:
            for i in range(30):
                api.save_subs([{"endpoint": f"{n}-{i}"}])
        except Exception as ex:
            errors.append(ex)
    threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert errors == [] and len(api.load_subs()) == 1 and not list(tmp_path.glob("*.tmp"))
