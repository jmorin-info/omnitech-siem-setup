#!/usr/bin/env python3
"""Documentation quality gate: anchors, public-repository hygiene, language, footers and code fences.

Complements tools/check-doc-links.py, which checks that relative link targets exist. Offline,
standard library only, run by run-tests.sh.

Rules (errors fail the run, warnings do not):
  anchors   a #fragment pointing to a Markdown file must match a heading slug (GitHub rules)
            or an explicit id/name attribute of that file;
  hygiene   no internal data: e-mail addresses outside documentation domains, public IPv4
            addresses outside RFC 5737, words or address prefixes of the hashed deny-list
            (DENY_SHA256), terms of the optional local deny-list named by OMNI_DOCS_DENYLIST
            (default /etc/omni-siem/docs-denylist.txt, one term per line, never committed);
  language  English only (README.fr.md excepted): heuristic on French function words;
  footer    pages docs/*.md and docs/modules/*.md (the hub docs/README.md excepted) end with the
            navigation footer linking the documentation hub;
  fences    every fenced code block declares a language; Mermaid blocks start with a diagram type
            and flowcharts declare the shared classDefs (src ingest proc store detect respond ui).
Pages delivered by parallel work streams (PLANNED in check-doc-links.py) may be missing: links to
them are warnings. Files matching LEGACY are documents awaiting migration or translation: anchors
are errors there, every other finding is a warning. Matched values are masked in the output.

Usage: python3 tools/check-docs.py [--root DIR] [--quiet]
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import importlib.util
import ipaddress
import os
import re
import sys
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_doc_links", HERE / "check-doc-links.py")
links = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(links)

# SHA-256 of lowercase words, host-name prefixes ("xx-") and IPv4 prefixes ("a.b", "a.b.c" or full
# address) that must never appear in public documentation. Hashes only: the list itself leaks nothing.
DENY_SHA256 = {
    "39d0a1bc05195062e8f75eadcd3071c35a66ed2d49964f12c09ce419bc324ea1",
    "61c30202817db757f855153b5867e2bd07a203543aa0acaba9e3b566ef4552e3",
    "19e59cc71c30f82c203c0b0805c2b91e5c11a3ad63d44ae34d0aa9c0775df49c",
    "31ca88c2b4a22d2fa2f36b664a436412b6de0afd9bfb6c18ac22c2a933fba0f3",
    "e23c3d7ff76f6e6235ce091f2fcd5fd35748677799d1637acf5ba2bca350e258",
    "02306135386b6e1c62534c065242be51c03fb223ad7a4a4e217cedbd688e9990",
    "6c814855568600a93be14115655a21f61ab936e9b4036ea45c8898bcab02dc80",
    "463fa8ca4907aa2d34d5198a66701d154f49dc1b460e39c809b53f4d78cac91f",
    "7ffee4dbe5f60a24310226641c915634f923d3b3212b0bd11adad7ebc1b5ca76",
    "69f668bed4d4aacd99850ae132ec839124bac892e8356e1e2434a52f418e8998",
    "8db3600b816a267782a2c383266d9c96a24e5d005c2c3b1861a7852b061cf403",
    "0eeb4fd483678454d1c03d90401f7305a96bd3ea77d6dc5852d7a83732e56605",
    "5d8c932142f519f431d6467c9dbcd67532ad768dbae0ebe2d6391825e28240ea",
    "c6071425a4275acbcdb2bd7084ae79f5606f15194de2674ca79b21763ba419bd",
    "fb816cbb0c9b2a5c5c2afe9cda4dd44b67b495809c54ef1262980ae0b82162dc",
    "6551b7d06e1ccc4c65db5844fe33c5fa21a45f36258ec55eeeb1a210fc8fc2b7",
    "e7ebb9b4907caa58b2b3bc435af4c7babd8a75d7deec20d7c3eb5ce4aec482fa",
    "863e1a936fc3cd123744175ee054a96d7cb75129b672c1aaee6ffa96a393e104",
    "0788799377fe8f49388af6ef786f1a6d0f393d33b3fc2417d96f46af7e8f6801",
    "946d4c3ecc5861c571a2580af2ecfa8a6614522fc02cc02c543d000e226f0b5f",
    "61a2ae127afbec0f1ef13230e16688f3ad8386e49790f377e82ed822f822366a",
    "426bb0843556663ea8f46118f180761cb374c9ec165106857d84b411a9cd6b9c",
}
# The repository's own location is the only allowed occurrence of its owner and name.
ALLOWED_TEXT = re.compile(r"github\.com/jmorin-info/omnitech-siem-setup(?:\.git)?", re.I)
DOC_MAIL_DOMAINS = ("example.com", "example.org", "example.net", "users.noreply.github.com", "github.com")
DOC_MAIL_SUFFIXES = (".example", ".example.com", ".example.org", ".example.net", ".test", ".invalid")
PUBLIC_IP_ALLOWED = {"1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"}
FRENCH_WORDS = {
    "le", "la", "les", "des", "du", "une", "est", "sont", "et", "pour", "dans", "avec", "qui", "que",
    "sur", "aux", "ces", "cette", "être", "pas", "ne", "au", "nous", "vous", "où", "ou", "mais", "donc",
    "leur", "leurs", "comme", "sans", "sous", "chez", "entre", "depuis", "après", "avant", "tous",
    "toutes", "ainsi", "alors", "lors", "dont", "très", "il", "elle", "ils", "elles",
}
LEGACY = (
    # Documents of parallel work streams, migrated then deleted by their owners.
    "docs/ALERTING-AND-TRIAGE.md", "docs/CONSOLE-*.md", "docs/OPERATIONS.md", "docs/QUALIFICATION-UBUNTU2604.md",
    "docs/demarrage/*", "docs/detection/*", "docs/exploitation/*",
    # Sub-project documents not translated yet, and the production mirror.
    "seal/*", "oms-xdr/*", "oms-ml/*", "oms-graph/*", "docker/*", "windows/archive/*", "deploye/*",
)
FRENCH_ALLOWED = {"README.fr.md"}
MERMAID_TYPES = ("flowchart", "graph", "sequenceDiagram", "stateDiagram", "classDiagram", "erDiagram", "gantt",
                 "pie", "journey", "mindmap", "timeline", "quadrantChart", "gitGraph", "block-beta",
                 "architecture-beta", "sankey-beta", "xychart-beta", "requirementDiagram", "C4Context")
SHARED_CLASSES = {"src", "ingest", "proc", "store", "detect", "respond", "ui"}
FOOTER = re.compile(r'^<p align="center">.*Documentation hub.*</p>\s*$')
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
EXPLICIT_ID = re.compile(r"""<[^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.I)
FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})(.*)$")
MAIL = re.compile(r"[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})")
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.]*\d)")
WORD = re.compile(r"[a-z0-9][a-z0-9._-]*")


def sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def mask(value: str) -> str:
    return value[:1] + "*" * max(len(value) - 1, 1) + f" ({len(value)})"


def slugify(text: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text).replace("`", "").strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def code_mask(text: str) -> str:
    return links.strip_code(text)


def anchors_of(path: Path, cache: dict) -> set:
    if path in cache:
        return cache[path]
    result, counts = set(), {}
    text = path.read_text(encoding="utf-8", errors="replace")
    for line in code_mask(text).split("\n"):
        m = HEADING.match(line)
        if m:
            base = slugify(m.group(2))
            n = counts.get(base, 0)
            counts[base] = n + 1
            result.add(base if n == 0 else f"{base}-{n}")
    result.update(a.lower() for a in EXPLICIT_ID.findall(code_mask(text)))
    cache[path] = result
    return result


def is_legacy(rel: str) -> bool:
    return any(fnmatch.fnmatch(rel, pattern) for pattern in LEGACY)


def planned(rel: str) -> bool:
    return rel in getattr(links, "PLANNED", set()) or rel.startswith(getattr(links, "PLANNED_PREFIXES", ()))


def local_denylist() -> list[str]:
    path = Path(os.environ.get("OMNI_DOCS_DENYLIST", "/etc/omni-siem/docs-denylist.txt"))
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    return sorted({t.strip().lower() for t in lines if len(t.strip()) >= 3 and not t.lstrip().startswith("#")})


def word_candidates(word: str) -> set:
    word = word.strip("._-")
    parts = {word} | set(word.split(".")) | set(word.split("_")) | set(re.split(r"[-._]", word))
    if "-" in word:
        parts.add(word.split("-")[0] + "-")
    return {p for p in parts if p}


def hygiene(text: str, extra: list[str]):
    """(line, rule, masked value) for every internal-data finding."""
    findings = []
    clean = ALLOWED_TEXT.sub("", text)
    lower = clean.lower()
    extra_words = {t for t in extra if re.fullmatch(r"[a-z0-9]+", t)}
    extra_substrings = [t for t in extra if t not in extra_words]
    for number, line in enumerate(lower.split("\n"), 1):
        for m in MAIL.finditer(line):
            domain = m.group(1).lower()
            if domain not in DOC_MAIL_DOMAINS and not domain.endswith(DOC_MAIL_SUFFIXES):
                findings.append((number, "e-mail address outside documentation domains", mask(m.group(0))))
        for m in IPV4.finditer(line):
            octets = m.groups()
            if any(int(o) > 255 for o in octets):
                continue
            address = ".".join(octets)
            prefixes = {".".join(octets[:2]), ".".join(octets[:3]), address}
            if any(sha(p) in DENY_SHA256 for p in prefixes):
                findings.append((number, "internal address", mask(address)))
            elif ipaddress.ip_address(address).is_global and address not in PUBLIC_IP_ALLOWED:
                findings.append((number, "public IPv4 address (use RFC 5737 examples)", mask(address)))
        seen = set()
        for word in WORD.findall(line):
            for candidate in word_candidates(word):
                if candidate in seen:
                    continue
                seen.add(candidate)
                if sha(candidate) in DENY_SHA256 or candidate in extra_words:
                    findings.append((number, "denied word or host prefix", mask(candidate)))
        for term in extra_substrings:
            if term in line:
                findings.append((number, "local deny-list term", mask(term)))
    return findings


def french_ratio(text: str):
    prose = code_mask(text)
    prose = re.sub(r"<[^>]+>", " ", prose)
    prose = re.sub(r"\]\([^)]*\)", "]", prose)
    prose = re.sub(r"https?://\S+", " ", prose)
    words = re.findall(r"[a-zàâçéèêëîïôûùüÿœ']+", prose.lower())
    french = sum(1 for w in words if w in FRENCH_WORDS)
    return french, len(words)


def fence_problems(text: str):
    problems, inside, marker, lang, block, start = [], False, "", "", [], 0
    for number, line in enumerate(text.split("\n"), 1):
        m = FENCE.match(line)
        if not inside and m:
            inside, marker, lang, block, start = True, m.group(2)[0] * 3, m.group(3).strip().split(" ")[0], [], number
            if not lang:
                problems.append((number, "code block without a language"))
            continue
        if inside and m and m.group(2).startswith(marker) and not m.group(3).strip():
            inside = False
            if lang == "mermaid":
                body = [b.strip() for b in block if b.strip() and not b.strip().startswith("%%")]
                first = body[0] if body else ""
                if not first.startswith(MERMAID_TYPES):
                    problems.append((start, "mermaid block without a diagram type"))
                elif first.startswith(("flowchart", "graph")):
                    declared = set(re.findall(r"classDef\s+(\w+)", "\n".join(body)))
                    missing = sorted(SHARED_CLASSES - declared)
                    if missing:
                        problems.append((start, "flowchart without the shared classDefs: " + ", ".join(missing)))
            continue
        if inside:
            block.append(line)
    if inside:
        problems.append((start, "unclosed code block"))
    return problems


def check(root: Path):
    errors, warnings, cache = [], [], {}
    extra = local_denylist()
    for md in links.markdown_files(root):
        rel = md.relative_to(root).as_posix()
        legacy = is_legacy(rel)
        text = md.read_text(encoding="utf-8", errors="replace")
        report = warnings if legacy else errors
        # 1. anchors (and pending pages)
        for number, raw in links.targets(text):
            target = raw.strip()
            if not target or links.EXTERNAL.match(target):
                continue
            path_part, _, fragment = target.partition("#")
            path_part = unquote(path_part.split("?", 1)[0])
            resolved = md if not path_part else ((root / path_part.lstrip("/")) if path_part.startswith("/")
                                                else (md.parent / path_part)).resolve()
            try:
                target_rel = resolved.relative_to(root.resolve()).as_posix()
            except ValueError:
                continue
            if not resolved.exists():
                if planned(target_rel):
                    warnings.append(f"{rel}:{number}: page delivered by another work stream, pending: {target_rel}")
                continue
            if fragment and resolved.suffix.lower() == ".md":
                if unquote(fragment).lower() not in anchors_of(resolved, cache):
                    errors.append(f"{rel}:{number}: anchor not found: {target}")
        # 2. hygiene
        for number, rule, value in hygiene(text, extra):
            report.append(f"{rel}:{number}: {rule}: {value}")
        if legacy:
            continue
        # 3. language
        if rel not in FRENCH_ALLOWED:
            french, total = french_ratio(text)
            if total >= 40 and french >= 8 and french / total >= 0.03:
                errors.append(f"{rel}: French prose detected ({french} French function words out of {total})")
        # 4. footer
        if re.fullmatch(r"docs/(modules/)?[^/]+\.md", rel) and rel != "docs/README.md":
            last = next((line for line in reversed(text.splitlines()) if line.strip()), "")
            if not FOOTER.match(last.strip()):
                errors.append(f"{rel}: navigation footer missing (last line must link the Documentation hub)")
        # 5. fences and Mermaid
        for number, problem in fence_problems(text):
            errors.append(f"{rel}:{number}: {problem}")
    return errors, warnings


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(HERE.parent))
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    errors, warnings = check(root)
    if not args.quiet:
        for warning in warnings:
            print("WARN  " + warning)
    for error in errors:
        print("ERROR " + error)
    legacy = sum(1 for md in links.markdown_files(root) if is_legacy(md.relative_to(root).as_posix()))
    print(f"docs check: {len(errors)} error(s), {len(warnings)} warning(s), "
          f"{legacy} legacy file(s) awaiting migration or translation.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
