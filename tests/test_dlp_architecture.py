"""OMNI-DLP architecture: rule catalogue, schemas, examples and the detection-only guarantee.

Offline, standard library only. The catalogue and the schemas are data files under docs/dlp; nothing
here executes them. The last tests scan any DLP code that later work adds and fail the build if it
references an action path or issues a write verb.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DLP = ROOT / "docs" / "dlp"
SCHEMA = DLP / "schema"

LEVELS = ["PUBLIC", "INTERNE", "CONFIDENTIEL", "STRICTEMENT_CONFIDENTIEL"]
EVIDENCE = ["n1_connection", "n2_transfer", "n3_file_associated", "n4_content_observed"]
AVAILABILITY = {"now", "after-collection-change", "needs-extension", "not-feasible-v1"}
CATEGORIES = {"usb", "file_access", "archive", "download", "sync", "share", "cloud_upload", "ai_usage",
              "ai_transfer", "tamper", "unknown_destination", "delete", "permission_change"}
CORE_FIELDS = {"event_source", "timestamp", "message", "source", "user", "host_name", "src_ip", "file_path",
               "file_name", "file_hash", "process_name", "url_domain"}
FORBIDDEN_WORDS = re.compile("|".join(("clau" + "de", "anthro" + "pic", "chat" + "gpt", "open" + "ai", "copi" + "lot", "co" + "dex")), re.I)
CONTENT_FIELD_WORDS = ("prompt", "content", "keystroke", "screenshot", "capture", "body", "url_full", "query_string")


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def catalogue():
    return load(DLP / "rules-catalogue.json")["rules"]


def test_catalogue_has_the_38_rules_once():
    ids = [r["id"] for r in catalogue()]
    assert ids == [f"DLP-{n:03d}" for n in range(1, 39)]


def test_catalogue_rules_are_well_formed_and_detection_only():
    for r in catalogue():
        rid = r["id"]
        assert r["title"].startswith("DLP - "), rid
        assert not r["title"].startswith("DLP - OMNI"), rid
        assert r["category"] in CATEGORIES, rid
        assert r["severity"]["default"] in {"INFO", "ELEVE"}, rid
        assert r["severity"]["max"] in {"INFO", "ELEVE"}, rid
        assert not (r["severity"]["default"] == "ELEVE" and r["severity"]["max"] == "INFO"), rid
        assert r["max_evidence_level"] in EVIDENCE[:3], f"{rid}: content observation is not reachable in V1"
        assert r["max_observation"] in {"observed", "correlated", "probable"}, rid
        assert r["availability"] in AVAILABILITY, rid
        assert r["default_state"] == "burn_in", rid
        assert r["mitre"] and all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in r["mitre"]), rid
        assert r["sources_required"] and r["signals"] and r["window"]["size_minutes"] >= 1, rid
        names = [t["name"] for t in r["thresholds"]]
        assert len(names) == len(set(names)), f"{rid}: duplicate threshold name"
        adaptive = r["adaptive_threshold"]
        if adaptive["enabled"]:
            assert adaptive["method"] == "zscore" and adaptive["reference_days"] == 21, rid
        # no key that could describe an action
        assert not {"action", "actions", "response", "playbook", "notify", "notification"} & set(r), rid


def test_ai_provider_slots_are_parameterized_by_identifier():
    slots = {r["id"]: r for r in catalogue() if r["id"] in {"DLP-023", "DLP-024", "DLP-025"}}
    assert sorted(slots) == ["DLP-023", "DLP-024", "DLP-025"]
    assert {r["catalogue_slot"] for r in slots.values()} == {"A", "B", "C"}
    for r in slots.values():
        assert r["title"].endswith("(catalogue slot) " + r["catalogue_slot"])
        provider = next(t for t in r["thresholds"] if t["name"] == "provider_id")
        assert provider["default"] == ""


def test_adaptive_threshold_is_mandatory_for_high_volume_sources():
    by_id = {r["id"]: r for r in catalogue()}
    for rid in ("DLP-013", "DLP-015", "DLP-022"):
        assert by_id[rid]["adaptive_threshold"].get("mandatory") is True, rid


def test_availability_matches_the_audit_for_known_rules():
    by_id = {r["id"]: r["availability"] for r in catalogue()}
    for rid in ("DLP-001", "DLP-003", "DLP-009", "DLP-010", "DLP-014", "DLP-017", "DLP-028"):
        assert by_id[rid] == "now", rid
    for rid in ("DLP-002", "DLP-007", "DLP-013", "DLP-015", "DLP-018"):
        assert by_id[rid] == "after-collection-change", rid
    assert by_id["DLP-026"] == "needs-extension"


def test_schemas_and_examples_are_valid_json_and_the_event_schema_is_closed():
    for path in sorted(SCHEMA.glob("*.json")) + [DLP / "rules-catalogue.json"]:
        load(path)
    event = load(SCHEMA / "event.schema.json")
    assert event["additionalProperties"] is False
    props = event["properties"]
    for name in props:
        assert name.startswith("dlp_") or name in CORE_FIELDS, name
        assert not any(word in name for word in CONTENT_FIELD_WORDS), f"{name}: a content-bearing field must not exist"
    assert props["dlp_action"]["const"] == "observed_only"
    assert props["dlp_severity"]["enum"] == ["INFO", "ELEVE"]
    assert props["dlp_evidence_level"]["enum"] == EVIDENCE
    assert props["dlp_file_classification"]["enum"] == LEVELS
    assert load(DLP / "rules-catalogue.json")["classification_levels"] == LEVELS


def test_event_schema_source_address_is_internal_only():
    pattern = re.compile(load(SCHEMA / "event.schema.json")["properties"]["src_ip"]["pattern"])
    for ok in ("10.1.2.3", "192.168.1.5", "172.16.0.9", "172.31.255.1", "192.0.2.10", "198.51.100.7", "203.0.113.200"):
        assert pattern.fullmatch(ok), ok
    for bad in ("8.8.8.8", "1.1.1.1", "172.32.0.1", "11.0.0.1", "203.0.114.1"):
        assert not pattern.fullmatch(bad), bad


def test_destination_example_is_generic_and_never_authorizes_by_default():
    example = load(SCHEMA / "destinations.example.json")
    assert example["defaults"]["unlisted_status"] == "unknown"
    ids = set()
    for service in example["services"]:
        assert service["id"] not in ids
        ids.add(service["id"])
        assert service["status"] in {"authorized", "conditional", "personal", "unauthorized", "unknown"}
        if service["status"] == "conditional":
            assert service["conditions"]["max_classification"] in LEVELS
        for domain in service["domains"]:
            assert domain["pattern"].endswith(".example"), domain
            assert domain.get("channel", "web_ui") in {"web_ui", "api", "app", "mixed"}
    assert not [s for s in example["services"] if s["status"] == "authorized" and s["type"] == "ai"]


def test_exception_examples_all_expire():
    example = load(SCHEMA / "exceptions.example.json")
    assert example["exceptions"]
    for item in example["exceptions"]:
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", item["expires"]) and item["reason"] and item["owner"]


def test_classification_example_uses_known_levels_and_justifies_each_rule():
    example = load(SCHEMA / "classification.example.json")
    assert example["default_level"] in LEVELS
    for rule in example["rules"]:
        assert rule["level"] in LEVELS and rule["justification"] and rule["match"]


def test_dlp_documents_are_public_safe():
    files = [p for p in DLP.rglob("*") if p.is_file()]
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert not FORBIDDEN_WORDS.search(text), f"{path.relative_to(ROOT)}: forbidden word"
        assert not re.search(r"\b(10\.(33|94|13)\.\d+\.\d+)\b", text), path
    for name in ("OMNI-DLP-TECHNICAL-DESIGN.md", "OMNI-DLP-ADMINISTRATION.md"):
        text = (DLP / name).read_text(encoding="utf-8")
        assert "Documentation hub" in text.splitlines()[-1]


def test_design_document_lists_every_rule():
    text = (DLP / "OMNI-DLP-TECHNICAL-DESIGN.md").read_text(encoding="utf-8")
    for n in range(1, 39):
        assert f"| DLP-{n:03d} |" in text, n


# --- detection-only guarantee for the code that later work adds ---------------------------------------------
ACTION_REFERENCES = re.compile(
    r"omni-soar|/block\b|omni-ad-disable|omni-v5-reponse|soar_block|triage_fp_add|_x_exec|_systemctl|"
    r"\.(put|delete|patch)\(|method\s*=\s*['\"](PUT|DELETE|PATCH)['\"]|-X\s+(PUT|DELETE|PATCH)\b", re.I)
POST_VERB = re.compile(r"\.post\(|method\s*=\s*['\"]POST['\"]|-X\s+POST\b", re.I)


# Real DLP artifacts of the repository (collector, file-server rules, auditd tooling) plus the paths of the
# planned module: the guard must never scan an empty list.
DLP_CODE_PATTERNS = ["deploye/sbin/omni-m365-activity", "59-file-audit.sh", "tools/omni-v5-collecte/auditd/*",
                     "deploye/sbin/omni-dlp-*", "deploye/lib/**/omni_dlp*", "integrations/dlp/**/*", "omni_dlp/**/*.py",
                     "deploye/lib/omni-siem/omni_dlp/**/*.py"]
def dlp_code_files():
    found = set()
    for pattern in DLP_CODE_PATTERNS:
        found.update(p for p in ROOT.glob(pattern) if p.is_file() and p.suffix not in {".md", ".json", ".example"})
    return sorted(found)
def test_passivity_scanner_covers_the_real_dlp_artifacts():
    names = {p.name for p in dlp_code_files()}
    assert {"omni-m365-activity", "59-file-audit.sh", "Deployer-auditd-omni-dlp.sh"} <= names
def test_dlp_code_has_no_action_path_and_no_write_verb():
    problems = []
    for path in dlp_code_files():
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if ACTION_REFERENCES.search(line):
                problems.append(f"{path.relative_to(ROOT)}:{number}: action path or write verb")
            if POST_VERB.search(line) and not re.search(r"gelf|12201", line, re.I):
                problems.append(f"{path.relative_to(ROOT)}:{number}: POST outside the log forwarder")
    assert problems == [], "\n".join(problems)


def test_passivity_scanner_detects_violations():
    assert ACTION_REFERENCES.search("curl http://host/block")
    assert ACTION_REFERENCES.search("session.delete(url)")
    assert ACTION_REFERENCES.search("run omni-soar now")
    assert not ACTION_REFERENCES.search("session.get(url)")
    assert POST_VERB.search("requests.post(url)")


def test_deletion_sharing_and_rights_rules_and_fields_exist():
    by_id = {r['id']: r for r in catalogue()}
    assert by_id['DLP-033']['category'] == 'delete' and by_id['DLP-034']['category'] == 'delete'
    assert by_id['DLP-035']['category'] == 'permission_change' and by_id['DLP-037']['category'] == 'permission_change'
    assert by_id['DLP-036']['category'] == 'share'
    for rid in ('DLP-033', 'DLP-035'):
        assert by_id[rid]['adaptive_threshold'].get('mandatory') is True, rid
    props = load(SCHEMA / 'event.schema.json')['properties']
    for field in ('dlp_target_account', 'dlp_target_type', 'dlp_share_id', 'dlp_identity_key', 'dlp_operation'):
        assert field in props, field
    assert props['dlp_target_type']['enum'] == ['member', 'guest', 'group', 'anyone_link', 'org_link']
def test_rule_titles_are_unique():
    """Event definitions are told apart (console, Graylog list, SOAR simulation list) by their title."""
    titles = [r["title"] for r in catalogue()]
    assert len(titles) == len(set(titles))
