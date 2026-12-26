"""Alert triage, KEV map (`omni_v5_tri.kev_map`): Linux packages count, unfinished runs do not, a repaired host leaves the map.

Background: the map only read `vuln_type:constat`, so a Linux server whose package carried a known-exploited vulnerability was
never raised. It also read runs still being sent, where a host can appear without its vulnerabilities for a minute or two.
The searches run here against a small in-memory index that applies the filters and aggregations the module sends."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUN1, RUN2, RUN3 = 202601011200, 202601021200, 202601031200


def matches(doc, clause):
    kind, body = next(iter(clause.items()))
    if kind == "bool":
        should = body.get("should", [])
        return (all(matches(doc, c) for c in body.get("filter", []))
                and not any(matches(doc, c) for c in body.get("must_not", []))
                and (not should or any(matches(doc, c) for c in should)))
    field, value = next(iter(body.items()))
    if kind == "term":
        return doc.get(field) == value
    if kind == "terms":
        return doc.get(field) in value
    if kind == "prefix":
        return str(doc.get(field, "")).startswith(value)
    if kind == "range":
        return True                                     # every document of the tests is recent
    raise AssertionError(f"clause not handled by the test index: {kind}")


def aggregate(docs, aggs):
    out = {}
    for name, spec in aggs.items():
        if "max" in spec:
            out[name] = {"value": max(d[spec["max"]["field"]] for d in docs)}
            continue
        field = spec["terms"]["field"]
        keys = sorted({d[field] for d in docs if d.get(field) is not None})
        out[name] = {"buckets": [{"key": k, "doc_count": len(g), **aggregate(g, spec.get("aggs", {}))}
                                 for k in keys for g in [[d for d in docs if d.get(field) == k]]]}
    return out


@pytest.fixture
def triage(monkeypatch):
    spec = importlib.util.spec_from_file_location("omni_v5_tri_kev", ROOT / "deploye/lib/omni-siem/omni_v5_tri.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.docs = []

    def post(_url, body, _timeout=None):
        found = [d for d in mod.docs if matches(d, body["query"])]
        return {"hits": {"total": {"value": len(found)}}, "aggregations": aggregate(found, body["aggs"])}
    monkeypatch.setattr(mod, "_post", post)
    return mod


def run(num, *docs, complete=True):
    end = [{"vuln_type": "passage"}] if complete else []
    return [{"vuln_passage_num": num, "vuln_passage": str(num), **d} for d in [*docs, *end]]


def package(host, name, cve=""):
    return {"vuln_type": "paquet", "vuln_machine": host, "vuln_paquet": name, "vuln_kev_present": int(bool(cve)), **({"vuln_kev": cve} if cve else {})}


def finding(host, product, cve=""):
    return {"vuln_type": "constat", "vuln_machine": host, "vuln_produit": product, "vuln_kev_present": int(bool(cve)), **({"vuln_kev": cve} if cve else {})}


def host_read(host, read=1):
    return {"vuln_type": "machine", "vuln_machine": host, "vuln_couverte": read}


def test_linux_package_and_workstation_finding_are_both_in_the_map(triage):
    triage.docs = run(RUN1, package("LINUX01", "openssh", "CVE-2020-0001, CVE-2020-0002"), finding("PC01", "Browser", "CVE-2020-0003"), finding("PC02", "Editor"))
    kev = triage.kev_map({}, force=True)
    assert set(kev) == {"LINUX01", "PC01"}
    assert kev["LINUX01"] == {"cves": ["CVE-2020-0001", "CVE-2020-0002"], "produits": ["paquet openssh"]}
    assert kev["PC01"] == {"cves": ["CVE-2020-0003"], "produits": ["Browser"]}


def test_a_run_still_being_sent_does_not_hide_a_host(triage):
    triage.docs = run(RUN1, finding("PC01", "Browser", "CVE-2020-0003")) + run(RUN2, finding("PC01", "Editor"), complete=False)
    assert set(triage.kev_map({}, force=True)) == {"PC01"}


def test_a_repaired_linux_host_leaves_the_map(triage):
    """No package message is sent for a host without any vulnerable package: its `machine` message proves it was read."""
    triage.docs = run(RUN1, package("LINUX01", "openssh", "CVE-2020-0001"), host_read("LINUX01")) + run(RUN2, host_read("LINUX01"))
    assert triage.kev_map({}, force=True) == {}


def test_a_host_that_was_not_read_keeps_its_last_known_state(triage):
    triage.docs = run(RUN1, package("LINUX01", "openssh", "CVE-2020-0001"), host_read("LINUX01")) + run(RUN2, host_read("LINUX01", 0)) + run(RUN3, host_read("LINUX01", 0))
    assert set(triage.kev_map({}, force=True)) == {"LINUX01"}


def test_without_any_complete_run_the_previous_map_is_kept(triage):
    triage.docs = run(RUN1, finding("PC01", "Browser", "CVE-2020-0003"))
    before = triage.kev_map({}, force=True)
    triage.docs = run(RUN2, finding("PC01", "Editor"), complete=False)
    assert triage.kev_map({}, force=True) == before and set(before) == {"PC01"}
    assert triage._KEV["ok"] is False


def test_test_runs_are_ignored(triage):
    triage.docs = [{**d, "vuln_passage": "TEST-1"} for d in run(RUN2, finding("PC09", "Browser", "CVE-2020-0009"))] + run(RUN1, finding("PC01", "Browser", "CVE-2020-0003"))
    assert set(triage.kev_map({}, force=True)) == {"PC01"}
