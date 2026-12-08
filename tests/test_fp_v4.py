"""Signatures exactes de faux positifs du tri (deploye/lib/omni-siem/omni_fp_v4.py), données synthétiques."""
import importlib.util
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "deploye/lib/omni-siem/omni_fp_v4.py"
EXAMPLE = ROOT / "triage/fp-signatures.example.json"
W = "winlogbeat_winlog_event_data_"


def load(monkeypatch, path):
    monkeypatch.setenv("OMNI_FP_V4_FICHIER", str(path))
    spec = importlib.util.spec_from_file_location(f"omni_fp_v4_{abs(hash(str(path)))}", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write(tmp_path, data):
    path = tmp_path / "fp-signatures.json"
    path.write_text(json.dumps(data) if not isinstance(data, str) else data, encoding="utf-8")
    return path


def dns(ip="192.0.2.10", qname="example.com"):
    return {"alert_tag": "malware_domain", "qname": qname, "src_ip": ip}


def jvm(host="ws-dev-042", user="CORP\\alice", image="C:\\Users\\alice\\.jdks\\jbr-21\\bin\\java.exe", target=None):
    return {"alert_tag": "sysmon_injection", "winlogbeat_winlog_event_id": "8", "host": host + ".corp.example",
            W + "SourceImage": image, W + "TargetImage": target or image, W + "SourceUser": user}


def pdf24(host="ws-fin-042", pid="1234-1", subject=None, extra=""):
    args = f'registerUser -log "C:\\Users\\Public\\pdf24-explorermenu-{pid}.log"'
    content = ("<Task><Actions Context=\"Author\"><Exec><Command>C:\\Program Files\\PDF24\\pdf24-ExplorerMenu.exe"
               f"</Command><Arguments>{args}{extra}</Arguments></Exec></Actions></Task>")
    return {"alert_tag": "schtask_payload", "host": host, W + "TaskName": f"\\PDF24 Explorer menu {pid}",
            W + "SubjectUserName": subject or host.upper() + "$", W + "TaskContent": content}


def test_without_site_file_no_signature_is_active(monkeypatch, tmp_path):
    fp = load(monkeypatch, tmp_path / "absent.json")
    assert fp.SIGNATURES == [] and fp.LIBELLES == {}
    assert fp.signature_alerte([dns()], 1, True) is None


def test_example_file_is_valid_and_matches_only_exact_cases(monkeypatch):
    fp = load(monkeypatch, EXAMPLE)
    assert [s["id"] for s in fp.SIGNATURES] == ["dns_reserved_domain_probe", "jvm_attach_build_agent",
                                                "schtask_pdf24_explorermenu"]
    assert fp.signature_message(dns())["id"] == "dns_reserved_domain_probe"
    assert fp.signature_message(dns(ip="192.0.2.11")) is None
    assert fp.signature_message(dns(qname="evil.example.net.attacker.test.com")) is None
    assert fp.signature_message(jvm())["id"] == "jvm_attach_build_agent"
    assert fp.signature_message(jvm(user="CORP\\bob")) is None
    assert fp.signature_message(jvm(target="C:\\Windows\\System32\\lsass.exe")) is None
    assert fp.signature_message(jvm(host="ws-fin-042")) is None
    assert fp.signature_message(pdf24())["id"] == "schtask_pdf24_explorermenu"
    assert fp.signature_message(pdf24(subject="alice")) is None
    assert fp.signature_message(pdf24(extra=" & powershell -enc AAA")) is None
    assert fp.signature_message(pdf24(pid="1234-1") | {W + "TaskName": "\\PDF24 Explorer menu 9999-9"}) is None


def test_alert_is_dropped_only_when_every_event_matches_the_same_signature(monkeypatch):
    fp = load(monkeypatch, EXAMPLE)
    assert fp.signature_alerte([dns(), dns()], 2, True)["id"] == "dns_reserved_domain_probe"
    assert fp.signature_alerte([dns(), dns(ip="192.0.2.99")], 2, True) is None      # un événement inconnu
    assert fp.signature_alerte([dns(), jvm()], 2, True) is None                      # deux signatures
    assert fp.signature_alerte([dns()], 3, True) is None                             # volume réel non couvert
    assert fp.signature_alerte([dns()], 1, False) is None                            # volume réel inconnu
    assert fp.signature_alerte([], 0, True) is None


def test_invalid_or_unsafe_file_disables_every_signature(monkeypatch, tmp_path, capsys):
    unsafe = {"signatures": [{"id": "real_domain", "type": "dns_requete_hotes", "tag": "malware_domain",
                              "domaines": ["login.attacker.com"], "ip_sources": ["192.0.2.10"]}]}
    fp = load(monkeypatch, write(tmp_path, unsafe))
    assert fp.SIGNATURES == [] and "domaines réservés" in capsys.readouterr().err
    fp = load(monkeypatch, write(tmp_path, "{not json"))
    assert fp.SIGNATURES == []
    dup = {"signatures": [{"id": "x_pdf", "type": "tache_pdf24_menu", "tag": "schtask_payload"}] * 2}
    fp = load(monkeypatch, write(tmp_path, dup))
    assert fp.SIGNATURES == []


def test_site_file_is_reloaded_when_it_changes(monkeypatch, tmp_path):
    path = write(tmp_path, {"signatures": []})
    fp = load(monkeypatch, path)
    assert fp.signature_alerte([pdf24()], 1, True) is None
    write(tmp_path, {"signatures": [{"id": "pdf", "type": "tache_pdf24_menu", "tag": "schtask_payload"}]})
    os.utime(path, ns=(os.stat(path).st_atime_ns, os.stat(path).st_mtime_ns + 10**9))
    assert fp.signature_alerte([pdf24()], 1, True)["id"] == "pdf"
    assert fp.LIBELLES == {"pdf": "pdf"}
