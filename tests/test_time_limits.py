"""Time limits: every one-shot unit has a start timeout, and the disk guard cannot wait forever (24 December 2026)."""
from __future__ import annotations
import os
from pathlib import Path
import re
import subprocess
import pytest
ROOT = Path(__file__).resolve().parents[1]
# One unit keeps no limit on purpose: a backup of unbounded duration (08-backup.sh writes TimeoutStartSec=0).
UNBOUNDED_ON_PURPOSE = {"siem-backup.service"}
UNIT_HEREDOC = re.compile(r"cat\s*>\s*/etc/systemd/system/([A-Za-z0-9@._-]+\.service)\s*<<\s*'(\w+)'[^\n]*\n(.*?)\n\2\n", re.S)
def _oneshot_without_limit(text):
    return "Type=oneshot" in text and "TimeoutStartSec" not in text
def test_every_shipped_oneshot_unit_has_a_start_timeout():
    # Type=oneshot has no start timeout by default: a robot that hangs (a socket that accepts and never answers)
    # leaves the unit "activating" forever, its timer never fires again, and self-health counts it as healthy.
    missing = [p.name for p in sorted((ROOT / "deploye/systemd").glob("*.service"))
               if p.name not in UNBOUNDED_ON_PURPOSE and _oneshot_without_limit(p.read_text(encoding="utf-8"))]
    assert missing == []
def test_installer_copies_of_the_units_have_the_timeout_too():
    shipped = {p.name for p in (ROOT / "deploye/systemd").glob("*.service")}
    missing = []
    for script in sorted(ROOT.glob("[0-9][0-9]-*.sh")):
        for match in UNIT_HEREDOC.finditer(script.read_text(encoding="utf-8")):
            if match.group(1) in shipped and match.group(1) not in UNBOUNDED_ON_PURPOSE and _oneshot_without_limit(match.group(3)):
                missing.append(f"{script.name}:{match.group(1)}")
    assert missing == [], "a re-run of the installer would bring the unit back without a time limit"
# ------------------------------------------------------------------ 32-disk-guard.sh
CURL = r'''#!/bin/bash
args="$*"
case "$args" in
  *"-m "*) ;;
  *) case "$args" in *127.0.0.1:9200*) echo "curl without a time limit: $args" >> "$STUB_DIR/no-limit.log";; esac;;
esac
case "$args" in
  *"_cat/indices/omni-*"*) cat "$STUB_DIR/indices.txt";;
  *"_cat/indices/"*) pfx="${args##*_cat/indices/}"; pfx="${pfx%%_*}"; grep -c "^${pfx}_" "$STUB_DIR/indices.txt" | head -1 | awk '{for(i=0;i<$1;i++)print "x"}';;
esac
exit 0
'''
DF = r'''#!/bin/bash
echo "Use%"; echo " $(cat "$STUB_DIR/pct")%"
'''
LIB = r'''api_del() {
  idx="${1##*/}"
  echo "$idx" >> "$STUB_DIR/deleted.log"
  grep -v "^$idx " "$STUB_DIR/indices.txt" > "$STUB_DIR/indices.new"; mv "$STUB_DIR/indices.new" "$STUB_DIR/indices.txt"
  echo $(( $(cat "$STUB_DIR/pct") - 3 )) > "$STUB_DIR/pct"
}
'''
def _run_guard(tmp_path, indices, pct, extra_env=None):
    stub = tmp_path / "stub"; stub.mkdir()
    bins = tmp_path / "bin"; bins.mkdir()
    for name, body in (("curl", CURL), ("df", DF), ("sleep", "#!/bin/bash\nexit 0\n")):
        (bins / name).write_text(body, encoding="utf-8"); (bins / name).chmod(0o755)
    (stub / "indices.txt").write_text("".join(f"{name} {n}\n" for n, name in enumerate(indices)), encoding="utf-8")
    (stub / "pct").write_text(str(pct), encoding="utf-8")
    work = tmp_path / "work"; work.mkdir()
    (work / "32-disk-guard.sh").write_text((ROOT / "32-disk-guard.sh").read_text(encoding="utf-8"), encoding="utf-8")
    (work / "00-vars.env").write_text("", encoding="utf-8")
    (work / "lib-graylog.sh").write_text(LIB, encoding="utf-8")
    env = dict(os.environ, PATH=f"{bins}:{os.environ['PATH']}", STUB_DIR=str(stub), **(extra_env or {}))
    done = subprocess.run(["bash", str(work / "32-disk-guard.sh")], capture_output=True, text=True, env=env, timeout=60)
    deleted = (stub / "deleted.log").read_text(encoding="utf-8").split() if (stub / "deleted.log").exists() else []
    limits = (stub / "no-limit.log").read_text(encoding="utf-8") if (stub / "no-limit.log").exists() else ""
    return done, deleted, limits
def test_emergency_purge_stops_at_a_single_index_stream_by_default(tmp_path):
    # the oldest index belongs to a stream with one index only: the purge stops there, as it always did, and does not
    # start deleting the indices of other streams that it never touched in that case
    done, deleted, limits = _run_guard(tmp_path, ["omni-solo_0", "omni-busy_0", "omni-busy_1", "omni-busy_2"], pct=91)
    assert done.returncode == 0, done.stderr
    assert deleted == []
    assert "PURGE : 0 index supprimes" in done.stdout
    assert limits == "", limits
def test_emergency_purge_skips_a_single_index_stream_when_the_site_asks_for_it(tmp_path):
    done, deleted, limits = _run_guard(tmp_path, ["omni-solo_0", "omni-busy_0", "omni-busy_1", "omni-busy_2"], pct=91,
                                       extra_env={"DISK_GUARD_SKIP_SINGLE": "1"})
    assert done.returncode == 0, done.stderr
    assert deleted == ["omni-busy_0", "omni-busy_1"]               # 91 -> 88 -> 85 -> 82: stops at the target, keeps the last one
    assert "omni-solo_0" not in deleted
    assert "PURGE : 2 index supprimes" in done.stdout
    assert limits == "", limits
@pytest.mark.parametrize("skip_single", ["0", "1"])
def test_emergency_purge_never_touches_a_protected_stream(tmp_path, skip_single):
    # a protected stream (retention owed to someone) is never deleted from, in either mode, even when it is the oldest
    done, deleted, _ = _run_guard(tmp_path, ["omni-keep_0", "omni-keep_1", "omni-keep_2", "omni-busy_0", "omni-busy_1", "omni-busy_2"],
                                  pct=91, extra_env={"DISK_GUARD_PROTECT": "omni-keep", "DISK_GUARD_SKIP_SINGLE": skip_single})
    assert done.returncode == 0, done.stderr
    assert not [name for name in deleted if name.startswith("omni-keep")]
    assert deleted == ["omni-busy_0", "omni-busy_1"]
def test_emergency_purge_never_deletes_the_only_index_of_a_stream(tmp_path):
    done, deleted, _ = _run_guard(tmp_path, ["omni-solo_0", "omni-other_0"], pct=95)
    assert done.returncode == 0 and deleted == []
    assert "PURGE : 0 index supprimes" in done.stdout
def test_below_the_emergency_threshold_nothing_is_deleted(tmp_path):
    done, deleted, _ = _run_guard(tmp_path, ["omni-a_0", "omni-a_1"], pct=85)
    assert done.returncode == 0 and deleted == [] and "WARN" in done.stdout