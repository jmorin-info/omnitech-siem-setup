"""Module bitdefender (GravityZone) : normalisation, API en lecture, récepteur push, corrélations, activation par site.

Hors ligne : réponses d'API et événements fictifs, aucun appel réseau sortant, aucune écriture vers GravityZone.
"""
from __future__ import annotations
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from omni_integrations import modules as mod  # noqa: E402

SBIN = ROOT / "deploye" / "sbin" / "omni-bitdefender"
MANIFEST = ROOT / "integrations" / "bitdefender" / "manifest.json"
PROFILE = ROOT / "integrations" / "profiles" / "site-pme-bitdefender.example.json"
SHA256 = "AB" * 32  # hachage fictif construit à l'exécution


def _load():
    loader = importlib.machinery.SourceFileLoader("omni_bitdefender", str(SBIN))
    spec = importlib.util.spec_from_loader("omni_bitdefender", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


bd = _load()


class Collect:
    def __init__(self):
        self.messages, self.sent = [], 0

    def __call__(self, fields):
        self.messages.append(fields)
        self.sent += 1


def _site(tmp_path, parameters=None, modules=("bitdefender",)):
    doc = {"schema_version": 1, "site": {"name": "test", "modules": list(modules)},
           "integrations": {"bitdefender": {"parameters": parameters or {}}}}
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path, doc


@pytest.fixture(autouse=True)
def _isolated_state(tmp_path, monkeypatch):
    monkeypatch.setattr(bd, "STATE_DIR", tmp_path / "etat")
    monkeypatch.setattr(bd, "MODULES_DIR", tmp_path / "absent-modules.d")
    monkeypatch.setenv("OMNI_BD_LOOKUP", str(tmp_path / "lookup" / "incidents.csv"))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)


# ----------------------------------------------------------------------------- manifeste et unités
def test_manifest_defaults_match_the_collector():
    schema = json.loads(MANIFEST.read_text(encoding="utf-8"))["site_config"]["schema"]
    assert set(schema) == set(bd.DEFAULTS)
    for name, spec in schema.items():
        if name in bd.BUILTIN_LISTS:
            assert spec["default"] == [] and bd.DEFAULTS[name], name
        else:
            assert spec["default"] == bd.DEFAULTS[name], name


def test_stream_title_matches_the_manifest_name():
    # omni-integrations dashboards cherche le stream « OMNI integration - <name> ».
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    assert "OMNI integration - " + manifest["name"] == bd.STREAM_TITLE
    assert manifest["graylog"]["streams"] == [bd.STREAM_TITLE]


def test_manifest_is_valid_and_units_use_credentials():
    module = mod.load_manifest("bitdefender")
    assert mod.validate_manifest(module) == []
    pairs = mod.parse_deploy_manifest(ROOT)
    push = (ROOT / pairs["/etc/systemd/system/omni-bitdefender-push.service"]).read_text(encoding="utf-8")
    fetch = (ROOT / pairs["/etc/systemd/system/omni-bitdefender-fetch.service"]).read_text(encoding="utf-8")
    assert "DynamicUser=yes" in push and "LoadCredential=push_entete:" in push and "Environment=" not in push
    assert "LoadCredential=api:" in fetch and "ExecStart=/usr/local/sbin/omni-bitdefender fetch" in fetch
    for unit in ("fetch", "correlate"):
        assert f"/etc/systemd/system/omni-bitdefender-{unit}.service.d/hardening.conf" in pairs


def test_site_profile_activates_bitdefender_alone_and_needs_its_api_secret(tmp_path):
    root = tmp_path / "root"
    blocked = mod.plan(PROFILE, root=root)
    assert any("api" in b for b in blocked["blockers"])
    secret = root / "etc/omni-siem/secrets/bitdefender/api"
    secret.parent.mkdir(parents=True)
    secret.write_text("cle-fictive\n", encoding="utf-8")
    os.chmod(secret, 0o600)
    report = mod.plan(PROFILE, root=root)
    actions = {m["id"]: m for m in report["modules"]}
    assert report["blockers"] == [] and report["enabled"] == ["bitdefender", "watchguard"]
    assert actions["eset"]["action"] == "inactif"  # coexistence : un site n'active que son EDR
    assert sorted(actions["bitdefender"]["timers_enable"]) == ["omni-bitdefender-correlate.timer",
                                                                "omni-bitdefender-fetch.timer"]
    assert "bitdefender" in report["effective_sources"] and "eset" not in report["effective_sources"]


# ----------------------------------------------------------------------------- normalisation (Event Push)
def _push_body():
    events = [
        {"module": "av", "computer_name": "PC-Compta01.exemple.local", "computer_ip": "192.0.2.10",
         "malware_name": "Trojan.Exemple.1", "malware_type": "file", "file_path": "C:\\Users\\a\\x.exe",
         "hash": SHA256, "final_status": "still present", "user": {"name": "EXEMPLE\\A.Martin", "userSid": "S-1-5-21-1"},
         "timestamp": "2026-11-29T08:00:00.000Z"},
        {"module": "avc", "computer_name": "pc-02", "exploit_path": "C:\\Temp\\outil.exe", "detection_action": "blocked",
         "att_ck_id": "T1055", "process_pid": 4242, "timestamp": 1764403200},
        {"module": "ransomware-mitigation", "computer_name": "PC-03", "action": "1", "attack_source": "192.0.2.50"},
        {"module": "modules", "computer_name": "pc-04", "malware_status": 0, "avc_status": 1},
        {"module": "new-extended-incident", "incident_id": "inc-1", "incident_number": 17, "severity_score": 92,
         "killchain_phases": ["T1059.001 Execution"], "nodes": [{"type": "endpoint", "name": "PC-05.exemple.local"}]},
        {"module": "incident-status-changed", "incident_id": "inc-1", "status": "closed_mdr_reviewed",
         "user_name": "Bitdefender MDR"},
    ]
    return json.dumps({"jsonrpc": "2.0", "method": "addEvents", "id": "lot-1", "params": {"events": events}}).encode()


def test_push_events_are_normalized():
    ident, events = bd.parse_push_body(_push_body())
    out = {e["module"] + str(i): bd.normalize_push(e) for i, e in enumerate(events)}
    av, avc, rw, modules, inc, status = out.values()
    assert ident == "lot-1"
    assert av["host_name"] == "pc-compta01" and av["user"] == "a.martin" and av["user_sid"] == "S-1-5-21-1"
    assert av["file_hash_sha256"] == SHA256.lower() and av["bd_non_remediee"] == "true" and av["severity"] == "elevee"
    assert av["event_category"] == "malware" and av["_timestamp"]
    assert avc["bd_remediated"] == "true" and avc["mitre_technique"] == "T1055" and avc["process_path"].endswith("outil.exe")
    assert rw["severity"] == "critique" and rw["event_category"] == "ransomware"
    assert modules["bd_protection_off"] == "true" and modules["bd_modules_off"] == "malware_status"
    assert inc["severity"] == "critique" and inc["host_name"] == "pc-05" and inc["bd_incident_status"] == "open"
    assert inc["mitre_technique"] == "T1059.001" and inc["bd_incident_kind"] == "xdr"
    assert status["bd_mdr"] == "true" and status["bd_incident_status"] == "closed_mdr_reviewed" and "user" not in status


def test_push_body_rejects_unknown_documents():
    with pytest.raises(ValueError):
        bd.parse_push_body(b'{"method": "autre"}')


# ----------------------------------------------------------------------------- API JSON-RPC en lecture
def _fixtures(directory):
    directory.mkdir()
    files = {
        "network.getEndpointsList.1.json": {"result": {"pagesCount": 1, "items": [
            {"id": "ep1", "name": "PC-01", "fqdn": "pc-01.exemple.local", "isManaged": True},
            {"id": "ep2", "name": "PC-02", "fqdn": "pc-02.exemple.local", "isManaged": True}]}},
        "network.getManagedEndpointDetails.ep1.json": {"result": {"name": "PC-01", "operatingSystem": "Windows 11",
            "agent": {"productVersion": "7.9", "productOutdated": False, "signatureOutdated": False},
            "policy": {"id": "p1", "name": "Postes", "applied": True},
            "modules": {"antimalware": True, "advancedThreatControl": True}, "malwareStatus": {"infected": False}}},
        "network.getManagedEndpointDetails.ep2.json": {"result": {"name": "PC-02", "operatingSystem": "Windows 10",
            "agent": {"productVersion": "7.1", "productOutdated": True},
            "modules": {"antimalware": False}, "malwareStatus": {"infected": True}}},
        "quarantine_computers.getQuarantineItemsList.1.json": {"result": {"pagesCount": 1, "items": [
            {"id": "q1", "endpointName": "PC-01", "threatName": "EICAR", "quarantinedOn": "2026-11-29T07:00:00",
             "details": {"filePath": "C:\\eicar.com"}}]}},
        "incidents.getIncidentsList.1.json": {"result": {"pagesCount": 1, "items": [
            {"incidentId": "inc-9", "incidentNumber": 9, "severityScore": 80, "status": "open",
             "incidentType": "incident", "details": {"computerName": "PC-02"}}]}},
    }
    for name, doc in files.items():
        (directory / name).write_text(json.dumps(doc), encoding="utf-8")
    return directory


def test_fetch_reads_inventory_quarantine_incidents_with_a_cursor(tmp_path):
    _, doc = _site(tmp_path, {"api_enabled": True, "api_url": "https://cloud.gravityzone.example/api"})
    params = bd.parameters(doc)
    transport = bd.fixture_transport(_fixtures(tmp_path / "rep"))
    first = Collect()
    assert bd.fetch(doc, params, transport=transport, sender=first, sleep=lambda s: None, out=lambda s: None) == 0
    kinds = [m["bd_event_type"] for m in first.messages]
    assert kinds.count("inventaire") == 2 and "quarantaine" in kinds
    pc02 = next(m for m in first.messages if m["bd_event_type"] == "inventaire" and m["host_name"] == "pc-02")
    assert pc02["bd_outdated"] == "true" and pc02["bd_protection_off"] == "true" and pc02["severity"] == "elevee"
    incident = next(m for m in first.messages if m.get("bd_incident_id") == "inc-9")
    assert incident["bd_channel"] == "api" and incident["host_name"] == "pc-02"
    postes = json.loads((bd.STATE_DIR / "postes.json").read_text(encoding="utf-8"))["postes"]
    assert set(postes) == {"pc-01", "pc-02"}
    second = Collect()
    bd.fetch(doc, params, transport=transport, sender=second, sleep=lambda s: None, out=lambda s: None)
    assert [m["bd_event_type"] for m in second.messages] == ["inventaire", "inventaire"]  # rien de neuf


def test_client_refuses_any_method_outside_the_read_list():
    calls = []
    client = bd.GravityZone("https://cloud.gravityzone.example/api", "k", transport=lambda u, b: calls.append(u))
    for service, method in (("network", "deleteEndpoint"), ("incidents", "addToBlocklist"),
                            ("push", "setPushEventSettings"), ("quarantine/computers", "createRemoveQuarantineItemTask")):
        with pytest.raises(bd.ApiError):
            client.call(service, method)
    assert calls == []


def test_client_waits_on_rate_limit_and_uses_basic_auth():
    answers = [(429, "2", {}), (200, None, {"result": {"items": []}})]
    waits = []
    client = bd.GravityZone("https://cloud.gravityzone.example/api", "cle", transport=lambda u, b: answers.pop(0),
                            sleep=waits.append, min_interval=0)
    assert client.call("network", "getEndpointsList") == {"items": []}
    assert 2.0 in waits and client.headers()["Authorization"].startswith("Basic ")
    with pytest.raises(bd.ApiError):
        bd.GravityZone("http://non-chiffre.example/api", "cle")


def test_secret_with_open_permissions_is_refused(tmp_path):
    secret = tmp_path / "api"
    secret.write_text("cle\n", encoding="utf-8")
    doc = {"integrations": {"bitdefender": {"secrets": {"api": str(secret)}}}}
    os.chmod(secret, 0o644)
    with pytest.raises(SystemExit):
        bd.read_secret(doc, "api")
    os.chmod(secret, 0o600)
    assert bd.read_secret(doc, "api") == "cle"


# ----------------------------------------------------------------------------- récepteur Event Push
def _serve(params, sender):
    from http.server import ThreadingHTTPServer
    stats = {"evenements": 0, "refus_jeton": 0, "refus_source": 0, "corps_invalides": 0, "echecs_gelf": 0}
    server = ThreadingHTTPServer(("127.0.0.1", 0), bd.make_handler("Bearer jeton-fictif", params, sender, stats))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, stats


def _post(server, body, token):
    request = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/api", data=body, method="POST",
                                     headers={"Authorization": token, "Content-Type": "application/json"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def test_push_receiver_checks_source_and_token_then_forwards():
    params = dict(bd.DEFAULTS, push_allowed_sources=["127.0.0.0/8"])
    sender = Collect()
    server, stats = _serve(params, sender)
    try:
        assert _post(server, _push_body(), "Bearer faux")[0] == 401
        code, answer = _post(server, _push_body(), "Bearer jeton-fictif")
        assert code == 200 and answer == {"jsonrpc": "2.0", "id": "lot-1", "result": True}
        assert sender.sent == 6 and stats["refus_jeton"] == 1
        assert _post(server, b"pas du json", "Bearer jeton-fictif")[0] == 400
    finally:
        server.shutdown()
    closed, _ = _serve(dict(bd.DEFAULTS, push_allowed_sources=["192.0.2.0/24"]), Collect())
    try:
        assert _post(closed, _push_body(), "Bearer jeton-fictif")[0] == 403
    finally:
        closed.shutdown()


def test_push_receiver_is_not_blocked_by_a_client_that_never_negotiates_tls(tmp_path, monkeypatch):
    # the TLS handshake ran in the accept loop: one connection that sent nothing stopped every later event
    import shutil
    import socket
    import ssl
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is needed to make a throwaway certificate")
    cred = tmp_path / "cred"
    cred.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(cred / "tls_key"),
                    "-out", str(cred / "tls_cert"), "-subj", "/CN=localhost", "-days", "2"], check=True, capture_output=True)
    (cred / "push_entete").write_text("Bearer jeton-fictif", encoding="utf-8")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(cred))
    params = dict(bd.DEFAULTS, push_allowed_sources=["127.0.0.0/8"], push_bind="127.0.0.1", push_port=0)
    sender, box = Collect(), {}
    threading.Thread(target=bd.serve_push, args=({}, params), daemon=True,
                     kwargs={"sender": sender, "ready": lambda server: box.setdefault("server", server)}).start()
    for _ in range(100):
        if "server" in box:
            break
        time.sleep(0.05)
    port = box["server"].server_address[1]
    silent = socket.create_connection(("127.0.0.1", port), timeout=5)      # connects and never starts TLS
    try:
        time.sleep(0.3)
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE   # throwaway self-signed certificate
        request = urllib.request.Request(f"https://127.0.0.1:{port}/api", data=_push_body(), method="POST",
                                         headers={"Authorization": "Bearer jeton-fictif", "Content-Type": "application/json"})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=5) as response:
            assert response.status == 200
        assert sender.sent == 6
    finally:
        silent.close()
        box["server"].shutdown()

def test_push_receiver_answers_503_when_the_siem_is_down():
    def down(fields):
        raise OSError("GELF indisponible")
    server, stats = _serve(dict(bd.DEFAULTS, push_allowed_sources=["127.0.0.1"]), down)
    try:
        assert _post(server, _push_body(), "Bearer jeton-fictif")[0] == 503 and stats["echecs_gelf"] == 1
    finally:
        server.shutdown()


def test_empty_site_lists_fall_back_to_builtin_values():
    params = bd.parameters({"integrations": {"bitdefender": {"parameters": {"push_allowed_sources": []}}}})
    assert params["push_allowed_sources"] == bd.PUSH_SOURCES and params["killchain_signals"]


# ----------------------------------------------------------------------------- corrélations
def _fake_search(now):
    det_time = time.strftime("%Y-%m-%d %H:%M:%S.000", time.gmtime(now - 600))

    def search(query, gte, lte, size=500, indices=None, aggs=None):
        def answer(rows):
            return {"hits": {"hits": [{"_source": r} for r in rows]}}
        if aggs:
            if "ninjaone" in query:
                keys = ["PC-01", "pc-03"]
            elif "windows_security" in query:
                keys = ["pc-01.exemple.local"]
            else:
                keys = []
            return {"aggregations": {"t": {"buckets": [{"key": k} for k in keys]}}}
        if query.startswith("event_source:bitdefender AND event_category:(malware"):
            return answer([{"host_name": "pc-01", "threat_name": "Trojan.Exemple.1", "timestamp": det_time,
                            "dest_ip": "9.9.9.9", "event_category": "malware"}])
        if "4672" in query and '"pc-01"' in query:
            return answer([{"winlogbeat_winlog_event_data_SubjectUserName": "adm-exemple"}])
        if "lsass" in query and '"pc-01"' in query:
            return answer([{"winlogbeat_winlog_event_data_SourceImage": "C:\\Temp\\outil.exe"}])
        if "watchguard" in query and "9.9.9.9" in query:
            return answer([{"event_action": "allow", "dest_ip": "9.9.9.9"}])
        if "incident OR incident_suivi" in query:
            return answer([{"bd_incident_id": "inc-1", "bd_incident_number": "17", "host_name": "pc-01",
                            "bd_severity": "high", "bd_incident_status": "open", "bd_mdr": "true", "timestamp": det_time}])
        if "triage_decision" in query:
            return answer([{"alert_title": "OMNI v5 - Sysmon Lecture LSASS sur pc-01", "triage_decision": "rodage"}])
        return answer([])
    return search


def test_correlations_killchain_firewall_mdr_link_and_coverage(tmp_path):
    now = time.time()
    bd.save_state("postes.json", {"postes": {"pc-01": {"bd_os": "Windows 11"}, "pc-02": {"bd_os": "Windows 10"}}})
    params = dict(bd.DEFAULTS, coverage_hour=0)
    sender = Collect()
    assert bd.correlate({}, params, search=_fake_search(now), sender=sender, now=now, out=lambda s: None) == 0
    by_kind = {}
    for message in sender.messages:
        by_kind.setdefault(message["bd_correlation"], []).append(message)
    killchain = by_kind["killchain"][0]
    assert killchain["host_name"] == "pc-01" and killchain["severity"] == "critique"
    assert killchain["mitre_technique"] == "T1003.001" and "lecture_lsass" in killchain["bd_signaux"]
    assert by_kind["pare_feu"][0]["bd_fw_allowed"] == 1 and by_kind["pare_feu"][0]["severity"] == "elevee"
    assert "#17" in by_kind["mdr_lien"][0]["bd_incidents"] and "mdr" in by_kind["mdr_lien"][0]["bd_incidents"]
    assert [m["host_name"] for m in by_kind["couverture_sans_edr"]] == ["pc-03"]
    assert [m["host_name"] for m in by_kind["couverture_muette"]] == ["pc-02"]
    lookup = Path(os.environ["OMNI_BD_LOOKUP"]).read_text(encoding="utf-8")
    assert lookup.startswith("host_name,incidents\n") and "pc-01" in lookup
    again = Collect()
    bd.correlate({}, params, search=_fake_search(now), sender=again, now=now + 60, out=lambda s: None)
    assert again.messages == []  # chaque corrélation n'est émise qu'une fois


# ----------------------------------------------------------------------------- objets Graylog
def test_graylog_url_comes_from_the_site_configuration(monkeypatch):
    monkeypatch.delenv("OMNI_GRAYLOG_URL", raising=False)
    never = lambda base: pytest.fail("aucune sonde attendue")  # noqa: E731
    assert bd.graylog_url({"GRAYLOG_API_URL": "http://127.0.0.1:9000/api/"}, never) == "http://127.0.0.1:9000/api"
    assert bd.graylog_url({"GRAYLOG_API_URL": "http://127.0.0.1:9000"}, never) == "http://127.0.0.1:9000/api"
    assert bd.graylog_url({}, lambda base: base.startswith("http:")) == "http://127.0.0.1:9000/api"
    monkeypatch.setenv("OMNI_GRAYLOG_URL", "https://graylog.example:9000/api")
    assert bd.graylog_url({"GRAYLOG_API_URL": "http://127.0.0.1:9000/api"}, never) == "https://graylog.example:9000/api"


class FakeGraylog:
    """Graylog 7 simulé : l'entrée et l'index set existent déjà (installation interrompue), le stream manque."""

    def __init__(self):
        self.posts = []

    def api(self, method, path, body=None):
        if method == "GET":
            return {"/system/indices/index_sets?skip=0&limit=0": {"index_sets": [
                        {"id": "is1", "title": "OMNI - Bitdefender GravityZone", "index_prefix": "omni-bitdefender"}]},
                    "/system/inputs": {"inputs": [{"id": "in1", "title": "OMNI integration - Bitdefender (GELF local 12215)",
                                                   "type": "org.graylog2.inputs.gelf.http.GELFHttpInput",
                                                   "attributes": {"port": 12215}}]},
                    "/streams": {"streams": []}, "/system/lookup/tables?per_page=500": {"lookup_tables": [
                        {"id": "lt1", "name": "omni-bitdefender-incidents"}]}}[path]
        self.posts.append((path, body))
        if path == "/streams":
            assert set(body) == {"entity"} and body["entity"]["index_set_id"] == "is1"
            assert body["entity"]["rules"][0]["value"] == "in1"
            return {"stream_id": "st1"}
        return {}


def test_install_resumes_and_creates_the_stream_with_the_graylog7_envelope():
    client = FakeGraylog()
    assert bd.install({}, dict(bd.DEFAULTS), apply=True, client=client, out=lambda s: None) == 0
    assert [p for p, _ in client.posts] == ["/streams", "/streams/st1/resume"]
    state = bd.load_state("installation.json")
    assert state == {"index_set": "is1", "entree": "in1", "stream": "st1", "table": "lt1"}


# ----------------------------------------------------------------------------- ligne de commande
def test_cli_does_nothing_when_the_site_does_not_enable_the_module(tmp_path, capsys):
    path, _ = _site(tmp_path, {"api_enabled": True}, modules=("watchguard",))
    assert bd.main(["--site-config", str(path), "fetch"]) == 0
    assert "non configuré" in capsys.readouterr().out
    broken = tmp_path / "casse.json"
    broken.write_text("{", encoding="utf-8")
    assert bd.main(["--site-config", str(broken), "correlate", "--simuler"]) == 1


def test_module_is_never_implicit_on_a_legacy_site(tmp_path, capsys):
    legacy = {"schema_version": 1, "site": {"name": "historique"},
              "integrations": {"bitdefender": {"parameters": {"api_enabled": True, "push_enabled": True}}}}
    assert bd.module_active(legacy) is False and bd.module_active({"schema_version": 1}) is False
    path = tmp_path / "historique.json"
    path.write_text(json.dumps(legacy), encoding="utf-8")
    assert bd.main(["--site-config", str(path), "push"]) == 0
    assert "non configuré" in capsys.readouterr().out
    for unit in ("fetch", "correlate", "push"):
        text = (ROOT / "deploye" / "systemd" / f"omni-bitdefender-{unit}.service").read_text(encoding="utf-8")
        assert "ConditionPathExists=/etc/omni-siem/modules.d/bitdefender.enabled" in text
        assert "ConditionPathExists=|" not in text


def test_cli_simulation_with_recorded_answers_sends_nothing(tmp_path, capsys):
    path, _ = _site(tmp_path, {"api_enabled": True, "api_url": "https://cloud.gravityzone.example/api"})
    assert bd.main(["--site-config", str(path), "fetch", "--reponses", str(_fixtures(tmp_path / "rep"))]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["simulation"] is True and report["envoyes"] == 4 and not (bd.STATE_DIR / "collecte.json").exists()


def test_partially_enabled_module_never_disables_its_active_timers(tmp_path):
    """Relevé API éteint (pas de clé) : la corrélation reste active, seul le relevé est désactivé."""
    import json
    site = json.loads(Path(PROFILE).read_text(encoding="utf-8"))
    site.setdefault("integrations", {}).setdefault("bitdefender", {}).setdefault("parameters", {})["api_enabled"] = False
    cfg = tmp_path / "site.json"
    cfg.write_text(json.dumps(site), encoding="utf-8")
    report = mod.plan(cfg, root=tmp_path / "root")
    bd = {m["id"]: m for m in report["modules"]}["bitdefender"]
    assert "omni-bitdefender-correlate.timer" in bd["timers_enable"]
    assert "omni-bitdefender-correlate.timer" not in bd["timers_disable"]
    assert "omni-bitdefender-fetch.timer" in bd["timers_disable"]
    assert not set(bd["timers_enable"]) & set(bd["timers_disable"])
