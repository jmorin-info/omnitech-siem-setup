"""omni-dlp-classify: classification level of a file from rules only (path, name, extension, known hash).

The highest level among the matching rules wins; with no match the configured default applies and the basis says
`default`. The component never opens a file and never computes a hash. Paths are normalized the way the schema says:
lower case and `\\` -> `/`, so a local server path such as `S:\\Dir\\Sub\\file.xlsx` is matched by the prefix `s:/dir/`.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from .common import LEVEL_RANK

# When several rules at the same level match, the most specific basis is reported.
BASIS_ORDER = ["hash", "path", "name", "extension"]


def norm_path(value, case_insensitive=True, backslash=True):
    text = str(value or "")
    if backslash:
        text = text.replace("\\", "/")
    return text.lower() if case_insensitive else text


def _prefix_hit(path, prefix):
    if not prefix:
        return False
    if prefix.endswith("/"):
        return path.startswith(prefix) or path + "/" == prefix
    return path == prefix or path.startswith(prefix + "/")


class Classifier:
    def __init__(self, config=None, hashes=None):
        self.config = config
        self.hashes = hashes or {}
        cfg = config or {}
        norm = cfg.get("path_normalization") or {}
        self.ci = bool(norm.get("case_insensitive", True))
        self.bs = bool(norm.get("backslash_to_slash", True))
        self.default = cfg.get("default_level") if cfg.get("default_level") in LEVEL_RANK else "INTERNE"
        self.rules = []
        for rule in cfg.get("rules", []):
            if rule.get("level") not in LEVEL_RANK:
                continue
            match = rule.get("match") or {}
            prefixes = match.get("path_prefix") or []
            prefixes = [prefixes] if isinstance(prefixes, str) else list(prefixes)
            name_re = None
            if match.get("name_regex"):
                try:
                    name_re = re.compile(match["name_regex"])
                except re.error:
                    continue   # an invalid expression never matches (and never crashes the engine)
            self.rules.append({
                "id": rule.get("id", ""), "level": rule["level"], "applies": set(rule.get("applies_to") or []),
                "prefixes": [norm_path(p, self.ci, self.bs) for p in prefixes],
                "contains": norm_path(match["path_contains"], self.ci, self.bs) if match.get("path_contains") else "",
                "name_re": name_re, "ext": {e.lower() for e in match.get("extension_in", [])},
                "hash_list": match.get("hash_list", ""),
                "site": norm_path(match["site_url_prefix"], True, True).rstrip("/") if match.get("site_url_prefix") else ""})

    def classify(self, source_type, path="", name="", site_url="", file_hash=""):
        """(level, basis). Without any rule file the default level is INTERNE with basis `default` (prudent)."""
        npath = norm_path(path, self.ci, self.bs)
        site = norm_path(site_url, True, True).rstrip("/")
        parts = urlsplit(site) if site else None
        origin = f"{parts.scheme}://{parts.netloc}" if parts and parts.netloc else ""
        full = (origin + "/" + npath.lstrip("/")) if origin and npath else ""
        lname = (name or "").lower()
        ext = ("." + lname.rsplit(".", 1)[1]) if "." in lname else ""
        best_rank, best_basis = -1, "default"
        for rule in self.rules:
            if rule["applies"] and source_type not in rule["applies"]:
                continue
            basis = self._match(rule, npath, full, site, name, ext, file_hash)
            if not basis:
                continue
            rank = LEVEL_RANK[rule["level"]]
            if rank > best_rank or (rank == best_rank and BASIS_ORDER.index(basis) < BASIS_ORDER.index(best_basis)):
                best_rank, best_basis = rank, basis
        if best_rank < 0:
            return self.default, "default"
        return [k for k, v in LEVEL_RANK.items() if v == best_rank][0], best_basis

    def _match(self, rule, npath, full, site, name, ext, file_hash):
        """Basis of the match when every criterion of the rule holds, else ''. Criteria of one rule are ANDed."""
        basis = []
        if rule["prefixes"]:
            if not any(_prefix_hit(npath, p) or (full and _prefix_hit(full, p)) for p in rule["prefixes"]):
                return ""
            basis.append("path")
        if rule["contains"]:
            if rule["contains"] not in npath:
                return ""
            basis.append("path")
        if rule["site"]:
            if not (site and (_prefix_hit(site, rule["site"]) or _prefix_hit(site + "/", rule["site"] + "/")
                              or (full and _prefix_hit(full, rule["site"])))):
                return ""
            basis.append("path")
        if rule["name_re"] is not None:
            if not name or not rule["name_re"].search(name):
                return ""
            basis.append("name")

        if rule["ext"]:
            if ext not in rule["ext"]:
                return ""
            basis.append("extension")
        if rule["hash_list"]:
            if not file_hash or file_hash.lower() not in self.hashes.get(rule["hash_list"], set()):
                return ""
            basis.append("hash")
        if not basis:
            return ""
        for candidate in BASIS_ORDER:
            if candidate in basis:
                return candidate
        return basis[0]
