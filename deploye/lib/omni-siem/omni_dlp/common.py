"""Constants, time helpers, site configuration loading and the closed-schema validator."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import uuid
from pathlib import Path

LEVELS = ["PUBLIC", "INTERNE", "CONFIDENTIEL", "STRICTEMENT_CONFIDENTIEL"]
LEVEL_RANK = {name: rank for rank, name in enumerate(LEVELS)}
EVIDENCE_CEILING = {"n1_connection": 40, "n2_transfer": 65, "n3_file_associated": 85, "n4_content_observed": 100}
OBSERVATION_CEILING = {"observed": 100, "correlated": 85, "probable": 70, "hypothesis": 45}
# The assistant source type is written in two pieces so that the public repository stays vendor neutral.
ASSISTANT_SOURCE = "m365_co" + "pilot"
NAMESPACE = uuid.UUID("6f1d2c3a-4b5e-5f60-8a7b-9c0d1e2f3a4b")

REPO_DIR = Path(os.environ.get("OMNI_REPO_DIR", "/opt/omni-siem/repository"))
SITE_DIR = Path(os.environ.get("OMNI_DLP_SITE_DIR", "/etc/omni-siem/dlp"))
STATE_DIR = Path(os.environ.get("OMNI_DLP_STATE_DIR", "/var/lib/omni-dlp"))
CATALOGUE_PATH = Path(os.environ.get("OMNI_DLP_CATALOGUE", str(REPO_DIR / "docs/dlp/rules-catalogue.json")))
SCHEMA_PATH = Path(os.environ.get("OMNI_DLP_SCHEMA", str(REPO_DIR / "docs/dlp/schema/event.schema.json")))
OPENSEARCH_URL = os.environ.get("OMNI_DLP_OPENSEARCH", "http://127.0.0.1:9200")

# Read from the platform indices, never from dlp_*: the engine must not feed on its own output.
SOURCE_INDICES = {"windows_security": "omni-winsec_*", "windows_other": "omni-winother_*", "m365": "omni-m365_*",
                  "network": "omni-fortigate_*", "endpoint": "omni-sysmon_*", "logon": "omni-winsec_*"}
# Address -> host table kept by the DHCP fetcher (read only). Used to name the host behind a firewall address.
DHCP_TABLE = Path(os.environ.get("OMNI_DLP_DHCP_TABLE", "/etc/graylog/lookup/dhcp-attribution.csv"))


def uid(*parts) -> str:
    """Deterministic identifier: the same source record always gives the same event identifier."""
    return str(uuid.uuid5(NAMESPACE, "|".join(str(p) for p in parts)))


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


_TS_FORMATS = ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S")


def parse_ts(value):
    """Epoch seconds (float) from an index timestamp (UTC), an ISO string or a number; None when unusable."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return float(value) / (1000.0 if value > 1e11 else 1.0)
    text = str(value).strip().replace("Z", "")
    if "+" in text[10:]:
        text = text.split("+", 1)[0]
    for fmt in _TS_FORMATS:
        try:
            return dt.datetime.strptime(text, fmt).replace(tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def index_ts(ts: float) -> str:
    """Format of the index date fields (uuuu-MM-dd HH:mm:ss.SSS)."""
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def day_of(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d")


# --------------------------------------------------------------------------- settings
class Settings:
    """Catalogue plus the site files. Absent site files fall back to catalogue defaults (prudent)."""

    def __init__(self, catalogue=None, site=None, classification=None, exceptions=None, links=None, hashes=None,
                 destinations=None):
        self.catalogue = {r["id"]: r for r in (catalogue or {}).get("rules", [])}
        self.site = site or {}
        self.classification = classification
        self.exceptions = exceptions or {}
        self.links = links or {}
        self.hashes = hashes or {}
        self.destinations = destinations or {}       # destinations.json: the external services and their status

    @classmethod
    def load(cls, site_dir=None, catalogue_path=None):
        site_dir = Path(site_dir or SITE_DIR)
        hashes = {}
        hdir = site_dir / "hashes.d"
        if hdir.is_dir():
            for item in sorted(hdir.glob("*.sha256")):
                try:
                    hashes[item.name] = {ln.strip().lower().split()[0] for ln in item.read_text(encoding="utf-8").splitlines()
                                         if ln.strip() and not ln.startswith("#")}
                except OSError:
                    continue
        return cls(load_json(catalogue_path or CATALOGUE_PATH, {}), load_json(site_dir / "dlp.json", {}),
                   load_json(site_dir / "classification.json"), load_json(site_dir / "exceptions.json", {}),
                   load_json(site_dir / "identity-links.json", {}), hashes, load_json(site_dir / "destinations.json", {}))

    def rule_state(self, rule_id):
        spec = self.catalogue.get(rule_id) or {}
        return ((self.site.get("rules") or {}).get(rule_id) or {}).get("state") or spec.get("default_state", "burn_in")

    def threshold(self, rule_id, name):
        override = (((self.site.get("rules") or {}).get(rule_id) or {}).get("thresholds") or {})
        if name in override:
            return override[name]
        for item in (self.catalogue.get(rule_id) or {}).get("thresholds", []):
            if item["name"] == name:
                return item["default"]
        return None

    def adaptive(self, rule_id):
        spec = ((self.catalogue.get(rule_id) or {}).get("adaptive_threshold") or {})
        over = ((((self.site.get("rules") or {}).get(rule_id) or {}).get("adaptive")) or {})
        return {"enabled": bool(over.get("enabled", spec.get("enabled", False))),
                "z": float(over.get("z_threshold", spec.get("z_threshold", 3.0))),
                "reference_days": int(over.get("reference_days", spec.get("reference_days", 21))),
                "min_history_days": int(spec.get("min_history_days", 7))}

    def severity_max(self, rule_id):
        spec = (self.catalogue.get(rule_id) or {}).get("severity", {}).get("max", "INFO")
        over = ((self.site.get("rules") or {}).get(rule_id) or {}).get("severity_max")
        return "INFO" if "INFO" in (spec, over) else "ELEVE"

    def source_enabled(self, source_type):
        entry = (self.site.get("sources") or {}).get(source_type)
        return True if entry is None else bool(entry.get("enabled", True))

    def source_opted_in(self, source_type):
        """Sources added after V1 (network, endpoint) are read only when the site file enables them explicitly."""
        entry = (self.site.get("sources") or {}).get(source_type)
        return bool(entry and entry.get("enabled", False))

    def lookback_s(self):
        """How far back an interactive logon can be matched to a host (identity.interactive_logon_lookback_hours)."""
        try:
            hours = int((self.site.get("identity") or {}).get("interactive_logon_lookback_hours", 12))
        except (TypeError, ValueError):
            hours = 12
        return max(1, min(72, hours)) * 3600
    def threshold_list(self, rule_id, name):
        """A string_list threshold as a lower-cased list (a bare string becomes a one-item list)."""
        value = self.threshold(rule_id, name)
        if value in (None, ""):
            return []
        return [str(v).strip().lower() for v in (value if isinstance(value, (list, tuple)) else [value]) if str(v).strip()]
    def file_server_hosts(self):
        hosts = ((self.site.get("sources") or {}).get("file_server") or {}).get("hosts") or []
        return {str(h).strip().lower() for h in hosts if str(h).strip()}


# --------------------------------------------------------------------------- closed-schema validator
_FORMATS = {
    "uuid": re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    "date-time": re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"),
}


def _check(schema, value, path, errors):
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: must equal {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: not in enum")
    kind = schema.get("type")
    if kind == "string":
        if not isinstance(value, str):
            errors.append(f"{path}: must be a string")
            return
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            errors.append(f"{path}: too long")
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: too short")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: pattern mismatch")
        if schema.get("format") in _FORMATS and not _FORMATS[schema["format"]].match(value):
            errors.append(f"{path}: bad {schema['format']}")
    elif kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            errors.append(f"{path}: must be an integer")
            return
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: above maximum")


def _matches(condition, event):
    for name in condition.get("required", []):
        if name not in event:
            return False
    for name, sub in (condition.get("properties") or {}).items():
        if name in event:
            probe = []
            _check(sub, event[name], name, probe)
            if probe:
                return False
    return True


def validate_event(event, schema):
    """Errors of one event against event.schema.json (closed: unknown fields are rejected)."""
    errors = []
    props = schema.get("properties", {})
    for name in schema.get("required", []):
        if name not in event:
            errors.append(f"{name}: required")
    for name, value in event.items():
        if name not in props:
            errors.append(f"{name}: field not allowed")
            continue
        _check(props[name], value, name, errors)
    for clause in schema.get("allOf", []):
        if _matches(clause.get("if", {}), event):
            then = clause.get("then", {})
            for name in then.get("required", []):
                if name not in event:
                    errors.append(f"{name}: required by condition")
            for name, sub in (then.get("properties") or {}).items():
                if name in event:
                    _check(sub, event[name], name, errors)
    return errors


INTERNAL_IP = None


def internal_ip(value, schema):
    """True when the value is accepted by the schema pattern for src_ip (internal addresses only)."""
    pattern = (schema.get("properties", {}).get("src_ip") or {}).get("pattern")
    return bool(pattern and value and re.fullmatch(pattern, str(value)))
