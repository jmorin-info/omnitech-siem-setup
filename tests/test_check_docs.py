"""Documentation quality gate (tools/check-docs.py): synthetic trees, then the repository itself."""
import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "check-docs.py"
FOOTER = '<p align="center"><a href="README.md">Documentation hub</a></p>\n'
CLASSES = "\n".join(f"  classDef {c} fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB"
                    for c in ("src", "ingest", "proc", "store", "detect", "respond", "ui"))


def load_tool():
    spec = importlib.util.spec_from_file_location("check_docs", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tree(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def base_files():
    return {
        "README.md": "# Project\n\nSee the [guide](docs/guide.md#operating-it) and the [hub](docs/README.md).\n",
        "docs/README.md": "# Hub\n\n- [Guide](guide.md)\n- [Console](soc-console.md)\n",
        "docs/guide.md": ("# Guide\n\n## Operating it\n\nRun the check on `dc01` (192.0.2.10) and mail alice@example.com.\n\n"
                          "```bash\necho ok\n```\n\n```mermaid\nflowchart LR\n  A --> B\n" + CLASSES + "\n```\n\n---\n" + FOOTER),
    }


def run(tool, tmp_path, monkeypatch, denylist=""):
    deny = tmp_path.parent / (tmp_path.name + "-deny.txt")
    deny.write_text(denylist, encoding="utf-8")
    monkeypatch.setenv("OMNI_DOCS_DENYLIST", str(deny))
    return tool.check(tmp_path)


def test_clean_tree_passes_and_planned_pages_are_warnings(tmp_path, monkeypatch):
    tool = load_tool()
    monkeypatch.setattr(tool.links, "PLANNED", {"docs/soc-console.md"})
    errors, warnings = run(tool, tree(tmp_path, base_files()), monkeypatch)
    assert errors == []
    assert any("soc-console.md" in w for w in warnings)


def test_broken_anchor_footer_fence_and_mermaid_are_errors(tmp_path, monkeypatch):
    files = base_files()
    files["README.md"] = "# Project\n\n[guide](docs/guide.md#missing-section)\n"
    files["docs/other.md"] = "# Other\n\n```\nno language\n```\n\n```mermaid\nflowchart TB\n  A --> B\n```\n"
    tool = load_tool()
    errors, _ = run(tool, tree(tmp_path, files), monkeypatch)
    text = "\n".join(errors)
    assert "anchor not found: docs/guide.md#missing-section" in text
    assert "docs/other.md: navigation footer missing" in text
    assert "code block without a language" in text
    assert "flowchart without the shared classDefs" in text


def test_internal_data_is_reported_masked(tmp_path, monkeypatch):
    files = base_files()
    files["docs/guide.md"] = files["docs/guide.md"].replace(
        "Run the check", "Ask bob@acme-corp.fr on acmecorp-dc01 (10.66.1.2, 8.26.56.26). Run the check")
    tool = load_tool()
    errors, _ = run(tool, tree(tmp_path, files), monkeypatch, denylist="# site terms\nacmecorp\n10.66.\n")
    text = "\n".join(errors)
    assert "e-mail address outside documentation domains" in text
    assert "public IPv4 address" in text
    assert "denied word or host prefix" in text and "local deny-list term" in text
    assert "acmecorp" not in text and "acme-corp" not in text and "8.26.56.26" not in text


def test_french_prose_is_rejected_except_in_the_french_overview(tmp_path, monkeypatch):
    french = ("Ce document décrit la mise en service et les contrôles. Les journaux sont envoyés dans le SIEM "
              "pour que les analystes puissent les lire avec la console, sans perte et dans les délais. ") * 3
    files = base_files()
    files["docs/guide.md"] = files["docs/guide.md"].replace("## Operating it\n", "## Operating it\n\n" + french + "\n")
    files["README.fr.md"] = "# Présentation\n\n" + french
    tool = load_tool()
    errors, _ = run(tool, tree(tmp_path, files), monkeypatch)
    assert any(e.startswith("docs/guide.md: French prose detected") for e in errors)
    assert not any(e.startswith("README.fr.md") for e in errors)


def test_legacy_documents_only_produce_warnings(tmp_path, monkeypatch):
    files = base_files()
    files["docs/detection/OLD.md"] = "# Ancien\n\nLes règles sont dans le dépôt et pour les analystes. " * 20 + "\n```\nx\n```\n"
    tool = load_tool()
    monkeypatch.setattr(tool, "LEGACY", ("docs/detection/*",))
    errors, warnings = run(tool, tree(tmp_path, files), monkeypatch, denylist="ancien\n")
    assert errors == [] and any("docs/detection/OLD.md" in w for w in warnings)


def test_unplanned_missing_page_is_not_a_warning(tmp_path, monkeypatch):
    tool = load_tool()
    monkeypatch.setattr(tool.links, "PLANNED", set())
    _, warnings = run(tool, tree(tmp_path, base_files()), monkeypatch)
    assert not any("soc-console.md" in w for w in warnings)


def test_cli_exit_code(tmp_path, monkeypatch):
    files = base_files()
    files["docs/guide.md"] = files["docs/guide.md"].replace(FOOTER, "")
    tree(tmp_path, files)
    monkeypatch.setenv("OMNI_DOCS_DENYLIST", str(tmp_path / "none.txt"))
    proc = subprocess.run([sys.executable, str(TOOL), "--root", str(tmp_path), "--quiet"], capture_output=True, text=True)
    assert proc.returncode == 1 and "navigation footer missing" in proc.stdout


def test_repository_documentation_passes():
    errors, _ = load_tool().check(ROOT)
    assert errors == [], "\n".join(errors)


def test_repository_has_no_legacy_document_or_pending_page():
    tool = load_tool()
    assert tool.LEGACY == () and not tool.links.PLANNED and not tool.links.PLANNED_PREFIXES
    _, warnings = tool.check(ROOT)
    assert warnings == [], "\n".join(warnings)
