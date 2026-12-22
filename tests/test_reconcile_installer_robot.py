import importlib.util
from pathlib import Path
import pytest
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("reconcile_tool", ROOT / "tools/reconcile-installer-robot.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)
INSTALLER = """#!/bin/bash
echo before
cat > /usr/local/sbin/omni-demo <<'EOF'
#!/bin/sh
echo old version
EOF
chmod +x /usr/local/sbin/omni-demo
cat > /usr/local/sbin/omni-var <<EOF
echo $HOME
EOF
echo after
"""
@pytest.fixture
def tree(tmp_path):
    (tmp_path / "deploye/sbin").mkdir(parents=True)
    (tmp_path / "deploye/sbin/omni-demo").write_text("#!/bin/sh\necho new version\necho more\n", encoding="utf-8")
    (tmp_path / "deploye/sbin/omni-var").write_text("echo changed\n", encoding="utf-8")
    (tmp_path / "20-demo.sh").write_text(INSTALLER, encoding="utf-8")
    return tmp_path
def test_plan_changes_nothing(tree):
    report = tool.reconcile("omni-demo", False, tree)
    item = report["installers"][0]
    assert item["action"] == "would rewrite" and item["installer_only_lines"] == 1 and item["published_only_lines"] == 2
    assert (tree / "20-demo.sh").read_text(encoding="utf-8") == INSTALLER
    assert not (tree / "20-demo.sh.avant-reconcile").exists()
def test_apply_rewrites_only_the_body_and_keeps_a_copy(tree):
    assert tool.reconcile("omni-demo", True, tree)["installers"][0]["action"] == "rewritten"
    text = (tree / "20-demo.sh").read_text(encoding="utf-8")
    assert "echo new version\necho more\nEOF\nchmod +x" in text and "old version" not in text
    assert text.startswith("#!/bin/bash\necho before\n") and text.endswith("echo after\n")
    assert (tree / "20-demo.sh.avant-reconcile").read_text(encoding="utf-8") == INSTALLER
    assert tool.reconcile("omni-demo", True, tree)["installers"][0]["action"] == "already identical"
def test_unquoted_here_document_is_refused(tree):
    assert tool.reconcile("omni-var", True, tree)["installers"][0]["action"].startswith("refused: unquoted")
    assert (tree / "20-demo.sh").read_text(encoding="utf-8") == INSTALLER
def test_syntax_failure_restores_the_installer(tree, monkeypatch):
    class Failed:
        returncode = 2
        stderr = "boom"
    monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: Failed())
    assert tool.reconcile("omni-demo", True, tree)["installers"][0]["action"].startswith("restored")
    assert (tree / "20-demo.sh").read_text(encoding="utf-8") == INSTALLER
def test_robot_that_contains_its_terminator_is_refused(tree):
    (tree / "deploye/sbin/omni-demo").write_text("echo a\nEOF\necho b\n", encoding="utf-8")
    assert tool.reconcile("omni-demo", True, tree)["installers"][0]["action"].startswith("refused: the robot")
    assert (tree / "20-demo.sh").read_text(encoding="utf-8") == INSTALLER
def test_unknown_robot_is_an_error(tree):
    with pytest.raises(ValueError):
        tool.reconcile("omni-absent", False, tree)