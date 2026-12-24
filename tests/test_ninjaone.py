"""Module ninjaone : collecteur API NinjaOne v2 en lecture seule, hors ligne (réponses fictives)."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from omni_integrations import modules as mod  # noqa: E402

SCRIPT = ROOT / "deploye" / "sbin" / "omni-ninjaone-fetch"
EXEMPLES = ROOT / "integrations" / "ninjaone" / "exemples-api.json"
PROFILE = ROOT / "integrations" / "profiles" / "site-ninjaone.example.json"
SECRET_VALUE = "valeur-secrete-fictive-0123456789"
NOW = 1_800_000_000.0
ACCES_FICTIF = "jeton-acces-fictif"


@pytest.fixture()
def nj(tmp_path, monkeypatch):
    monkeypatch.setenv("OMNI_NINJAONE_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("OMNI_NINJAONE_LOOKUPS", str(tmp_path / "lookup"))
    loader = importlib.machinery.SourceFileLoader("omni_ninjaone_fetch", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _site(tmp_path, **params):
    secret = tmp_path / "secrets" / "api"
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_text(json.dumps({"client_id": "id-fictif", "client_secret": SECRET_VALUE}), encoding="utf-8")
    os.chmod(secret, 0o600)
    token = tmp_path / "secrets" / "graylog"
    token.write_text("jeton-graylog-fictif\n", encoding="utf-8")
    os.chmod(token, 0o600)
    doc = {"schema_version": 1, "site": {"name": "Test", "modules": ["ninjaone"]},
           "integrations": {"ninjaone": {"parameters": dict({"instance": "eu.ninjarmm.com"}, **params),
                                         "secrets": {"api": str(secret), "graylog": str(token)}}}}
    path = tmp_path / "integrations.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class FakeNinjaOpener:
    """Répond comme l'API NinjaOne à partir des exemples ; enregistre chaque requête."""

    def __init__(self, now, fail_first_429=False):
        self.doc = json.loads(EXEMPLES.read_text(encoding="utf-8"))
        self.now, self.requests, self.fail = now, [], fail_first_429

    def _fix(self, value):
        if isinstance(value, list):
            return [self._fix(v) for v in value]
        if isinstance(value, dict):
            return {k: (self.now + v if isinstance(v, (int, float)) and v < 0 and k[0].islower() and k not in ("delta",)
                        else self._fix(v)) for k, v in value.items()}
        return value

    def open(self, req, timeout=None):
        url = req.full_url
        self.requests.append((req.get_method(), url, req.data))
        if self.fail:
            self.fail = False
            raise urllib.error.HTTPError(url, 429, "Too Many Requests", {"Retry-After": "1"}, None)
        path = url.split("ninjarmm.com", 1)[1].split("?", 1)[0]
        if path == "/ws/oauth/token":
            body = {"access_token": ACCES_FICTIF, "token_type": "bearer", "expires_in": 3600}
        elif path == "/v2/activities":
            body = {"lastActivityId": 5004, "activities": self._fix(self.doc["/v2/activities"])}
            if "olderThan=" in url:
                body["activities"] = []
        elif path.startswith("/v2/queries/"):
            body = {"cursor": {"name": "c1", "offset": 0, "count": 1}, "results": self._fix(self.doc.get(path, []))}
            if "cursor=c1" in url:
                body["results"] = []
        else:
            body = self._fix(self.doc.get(path, []))
        return FakeResponse(json.dumps(body).encode())


class FakeGelf:
    def __init__(self):
        self.messages = []

    def open(self, req, timeout=None):
        self.messages.append(json.loads(req.data))
        return FakeResponse(b"")


def _client(nj, opener):
    return nj.NinjaClient("eu.ninjarmm.com", "id-fictif", SECRET_VALUE, opener=opener, pause_ms=0, sleep=lambda s: None)


def test_collecte_lecture_seule_normalisee_et_incrementale(nj, tmp_path, capsys):
    site = _site(tmp_path)
    opener, gelf = FakeNinjaOpener(NOW), FakeGelf()
    assert nj.run(["collecter", "--site-config", str(site)], ninja=_client(nj, opener), gelf_opener=gelf, now=NOW) == 0
    methods = {(m, u.split("ninjarmm.com")[1].split("?")[0]) for m, u, _ in opener.requests}
    # Une seule requête qui n'est pas un GET : l'obtention du jeton (client credentials, scope monitoring).
    assert {m for m, _ in methods} == {"GET", "POST"} and [p for m, p in methods if m == "POST"] == ["/ws/oauth/token"]
    token_body = next(d for m, u, d in opener.requests if m == "POST").decode()
    assert "grant_type=client_credentials" in token_body and "scope=monitoring" in token_body
    msgs = gelf.messages
    assert all(m["_event_source"] == "ninjaone" for m in msgs)
    devices = {m["_host_name"]: m for m in msgs if m.get("_ninja_record_type") == "device"}
    assert set(devices) == {"srv-exemple01", "pc-exemple02", "pc-exemple03"}  # moniteur cloud exclu
    assert devices["pc-exemple02"]["_ninja_hors_ligne_long"] == "true"
    assert devices["srv-exemple01"]["_ninja_hors_ligne_long"] == "false"
    acts = [m for m in msgs if m.get("_ninja_record_type") == "activity"]
    assert {a["_ninja_activity_id"] for a in acts} == {5001, 5002, 5003, 5004}
    script = next(a for a in acts if a["_ninja_activity_id"] == 5001)
    assert script["_ninja_activity_category"] == "script" and script["_ninja_user"] == "technicien.exemple"
    assert script["host"] == "srv-exemple01"
    assert next(a for a in acts if a["_ninja_activity_id"] == 5002)["_ninja_activity_category"] == "installation"
    assert any(m.get("_ninja_av_degrade") == "true" for m in msgs if m.get("_ninja_record_type") == "av_status")
    assert any(m.get("_ninja_record_type") == "patch" and m.get("_ninja_patch_kb") == "KB0000001" for m in msgs)
    status = msgs[-1]
    assert status["_ninja_record_type"] == "collecte" and status["_ninja_statut"] == "ok"
    lookup = (tmp_path / "lookup" / "omni-ninjaone-activites.csv").read_text(encoding="utf-8")
    assert lookup.startswith("cle,valeur\n") and "srv-exemple01," in lookup
    assert "pc-exemple02," in (tmp_path / "lookup" / "omni-ninjaone-appareils.csv").read_text(encoding="utf-8")
    state = json.loads((tmp_path / "state" / "etat.json").read_text(encoding="utf-8"))
    assert state["activite_id"] == 5004
    assert oct((tmp_path / "state" / "etat.json").stat().st_mode & 0o777) == "0o600"
    # Second passage : aucune activité ni alerte réémise, inventaire pas encore dû.
    gelf2 = FakeGelf()
    assert nj.run(["collecter", "--site-config", str(site)], ninja=_client(nj, FakeNinjaOpener(NOW)),
                  gelf_opener=gelf2, now=NOW + 60) == 0
    kinds = [m.get("_ninja_record_type") for m in gelf2.messages]
    assert kinds == ["collecte"], kinds
    # Jamais de secret dans les journaux ni dans les messages.
    out = capsys.readouterr()
    blob = out.out + out.err + json.dumps(msgs)
    assert SECRET_VALUE not in blob and ACCES_FICTIF not in blob


def test_429_respecte_retry_after(nj):
    waits = []
    opener = FakeNinjaOpener(NOW, fail_first_429=True)
    client = nj.NinjaClient("eu.ninjarmm.com", "id", SECRET_VALUE, opener=opener, pause_ms=0, sleep=waits.append)
    assert client.get("/v2/organizations")[0]["name"] == "Organisation exemple"
    assert waits == [1.0]


def test_verbes_et_chemins_hors_lecture_refuses(nj):
    client = _client(nj, FakeNinjaOpener(NOW))
    with pytest.raises(ValueError):
        client.get("/ws/oauth/token")
    with pytest.raises(ValueError):
        nj.NinjaClient("eu.ninjarmm.com/../x", "a", "b")
    source = SCRIPT.read_text(encoding="utf-8")
    ninja_part = source.split("class NinjaClient", 1)[1].split("class SampleNinja", 1)[0]
    assert 'method="GET"' in ninja_part and "PUT" not in ninja_part and "DELETE" not in ninja_part
    assert ninja_part.count('method="POST"') == 1 and "/ws/oauth/token" in ninja_part


def test_non_configure_ne_casse_rien(nj, tmp_path, capsys):
    site = tmp_path / "vide.json"
    site.write_text(json.dumps({"site": {"modules": ["watchguard"]}}), encoding="utf-8")
    assert nj.run(["collecter", "--site-config", str(site)]) == 0
    assert "inactif" in capsys.readouterr().out
    site.write_text(json.dumps({"site": {"modules": ["ninjaone"]}}), encoding="utf-8")
    assert nj.run(["collecter", "--site-config", str(site)]) == 0
    assert "instance non configuré" in capsys.readouterr().out
    assert nj.run(["correler", "--site-config", str(site)]) == 0
    assert "corrélations désactivées" in capsys.readouterr().out
    assert not (tmp_path / "state" / "etat.json").exists()


def test_site_historique_sans_configuration_ni_installe_ni_demarre(nj, tmp_path, capsys):
    """Module opt-in : sur un site historique (pas de site.modules), ninjaone reste inactif."""
    for unit in ("omni-ninjaone-fetch.service", "omni-ninjaone-correl.service"):
        lines = [line.strip() for line in (ROOT / "deploye/systemd" / unit).read_text(encoding="utf-8").splitlines()]
        assert "ConditionPathExists=/etc/omni-siem/modules.d/ninjaone.enabled" in lines
        assert not [line for line in lines if line.startswith("ConditionPathExists=|")], unit
    for doc in (None, {"schema_version": 1, "site": {"name": "Historique"}}):
        site = tmp_path / "historique.json"
        if doc is None:
            site.unlink(missing_ok=True)
        else:
            site.write_text(json.dumps(doc), encoding="utf-8")
        assert nj.run(["collecter", "--site-config", str(site)]) == 0
        assert nj.run(["correler", "--site-config", str(site)]) == 0
        assert capsys.readouterr().out.count("module inactif") == 2
    assert not (tmp_path / "state").exists() and not (tmp_path / "lookup").exists()


@pytest.mark.skipif(not hasattr(mod, "opt_in"), reason="règle opt-in du contrat pas encore dans main")
def test_plan_site_historique_n_active_pas_ninjaone(tmp_path):
    site = tmp_path / "historique.json"
    site.write_text(json.dumps({"schema_version": 1, "site": {"name": "Historique"}}), encoding="utf-8")
    report = mod.plan(site, root=tmp_path / "root")
    assert "ninjaone" not in report["enabled"]
    entry = next(m for m in report["modules"] if m["id"] == "ninjaone")
    assert entry["timers_enable"] == [] and "/usr/local/sbin/omni-ninjaone-fetch" in entry["files_skipped"]


def test_secret_trop_ouvert_refuse(nj, tmp_path):
    site = _site(tmp_path)
    os.chmod(tmp_path / "secrets" / "api", 0o644)
    cfg = nj.Config(str(site))
    with pytest.raises(PermissionError):
        nj.ninja_credentials(cfg)


def test_correlations_hors_ligne(nj, tmp_path):
    site = _site(tmp_path, correlation_enabled=True)
    gelf = FakeGelf()
    assert nj.run(["collecter", "--site-config", str(site)], ninja=_client(nj, FakeNinjaOpener(NOW)),
                  gelf_opener=gelf, now=NOW) == 0
    doc = json.loads(EXEMPLES.read_text(encoding="utf-8"))
    queries = []

    class FakeReader(nj.SampleGraylog):
        def terms(self, query, fields, **kw):
            queries.append((query, fields, kw))
            return super().terms(query, fields, **kw)

    cfg_doc = json.loads(site.read_text(encoding="utf-8"))
    cfg_doc["integrations"]["ninjaone"]["parameters"]["edr"] = doc["parameters"]["edr"]
    site.write_text(json.dumps(cfg_doc), encoding="utf-8")
    out = FakeGelf()
    assert nj.run(["correler", "--site-config", str(site)], graylog=FakeReader(doc), gelf_opener=out, now=NOW + 120) == 0
    corr = {}
    for m in out.messages:
        if m.get("_ninja_record_type") == "correlation":
            corr.setdefault(m["_ninja_correl"], set()).add(m["_host_name"])
    assert corr["siem_sans_ninja"] == {"srv-inconnu09"}
    assert corr["activite_admin_connue"] == {"srv-exemple01", "pc-exemple03"}
    assert corr["correctif_kev"] == {"srv-exemple01", "pc-exemple03"}
    assert corr["av_degrade"] == {"pc-exemple03"}
    assert "pc-exemple03" in corr["sans_edr"] and "srv-exemple01" not in corr["sans_edr"]
    srv = next(m for m in out.messages if m.get("_ninja_correl") == "siem_sans_ninja")
    assert srv["_ninja_serveur"] == "true"
    kev = next(m for m in out.messages if m.get("_ninja_correl") == "correctif_kev" and m["_host_name"] == "srv-exemple01")
    assert kev["_ninja_kev_correctif_disponible"] == "true"
    admin = next(m for m in out.messages if m.get("_ninja_correl") == "activite_admin_connue")
    assert admin["_ninja_admin_connu"] == "true" and "Admin connu" in admin["_ninja_explication"]
    # La recherche d'activité cible les noms exacts reçus par le SIEM, dans la fenêtre de l'activité.
    q = next(q for q in queries if "winlogbeat_winlog_event_id" in q[0])
    assert 'source:("SRV-EXEMPLE01")' in q[0] and q[2]["end"] - q[2]["start"] == 300 + 20 * 60
    # Un second passage dans les 24 h ne réémet rien.
    again = FakeGelf()
    nj.run(["correler", "--site-config", str(site)], graylog=FakeReader(doc), gelf_opener=again, now=NOW + 600)
    assert not [m for m in again.messages if m.get("_ninja_record_type") == "correlation"]


def test_simulation_cli_sans_reseau_ni_ecriture(tmp_path):
    env = dict(os.environ, OMNI_NINJAONE_STATE=str(tmp_path / "s"), OMNI_NINJAONE_LOOKUPS=str(tmp_path / "l"),
               OMNI_REPO=str(ROOT))
    for command in ("collecter", "correler"):
        r = subprocess.run([sys.executable, str(SCRIPT), command, "--simuler", "--site-config", str(tmp_path / "absent.json")],
                           capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        lines = [json.loads(line) for line in r.stdout.splitlines() if line.startswith("{")]
        assert lines and all(m["_event_source"] == "ninjaone" for m in lines)
    assert not (tmp_path / "s").exists() and not (tmp_path / "l").exists()


def test_profil_exemple_bloque_sans_secret_puis_active(tmp_path):
    root = tmp_path / "root"
    report = mod.plan(PROFILE, root=root)
    assert any("api" in b for b in report["blockers"])
    secret = root / "etc/omni-siem/secrets/ninjaone/api"
    secret.parent.mkdir(parents=True)
    secret.write_text("{}", encoding="utf-8")
    os.chmod(secret, 0o600)
    report = mod.plan(PROFILE, root=root)
    assert report["blockers"] == [] and "ninjaone" in report["enabled"]
    entry = next(m for m in report["modules"] if m["id"] == "ninjaone")
    assert entry["timers_enable"] == ["omni-ninjaone-fetch.timer"]
    assert "ninjaone" in report["effective_sources"]


def test_instance_obligatoire_bloque_le_plan(tmp_path):
    doc = json.loads(PROFILE.read_text(encoding="utf-8"))
    del doc["integrations"]["ninjaone"]["parameters"]["instance"]
    path = tmp_path / "site.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    assert any("instance" in b for b in mod.plan(path, root=tmp_path / "root")["blockers"])


def test_aucune_valeur_client_dans_le_module():
    texts = [p.read_text(encoding="utf-8") for p in (SCRIPT, EXEMPLES, PROFILE, ROOT / "integrations/ninjaone/manifest.json")]
    for forbidden in ("omnitech", "sfpi", "groupesfpi", "10.33.", "192.1.75"):
        assert all(forbidden not in t.lower() for t in texts), forbidden


class DownGelf:
    """GELF input that refuses every message (Graylog restarting)."""

    def __init__(self):
        self.tried = 0

    def open(self, req, timeout=None):
        self.tried += 1
        raise ConnectionRefusedError("connection refused")


def test_gelf_input_down_keeps_the_cursors_for_the_next_pass(nj, tmp_path):
    # every message was refused, the pass said "ok" and the cursors moved on: nothing was ever sent again
    site = _site(tmp_path)
    down = DownGelf()
    assert nj.run(["collecter", "--site-config", str(site)], ninja=_client(nj, FakeNinjaOpener(NOW)), gelf_opener=down, now=NOW) == 1
    assert down.tried > 4
    state = json.loads((tmp_path / "state" / "etat.json").read_text(encoding="utf-8"))
    assert not state.get("activite_id") and not state.get("alertes") and not state.get("inventaire")
    assert state["dernier_collecter"]["statut"] == "erreur"
    gelf = FakeGelf()
    assert nj.run(["collecter", "--site-config", str(site)], ninja=_client(nj, FakeNinjaOpener(NOW)), gelf_opener=gelf, now=NOW + 300) == 0
    kinds = [m.get("_ninja_record_type") for m in gelf.messages]
    assert {m["_ninja_activity_id"] for m in gelf.messages if m.get("_ninja_record_type") == "activity"} == {5001, 5002, 5003, 5004}
    assert "device" in kinds and "alert" in kinds and kinds[-1] == "collecte"
    assert json.loads((tmp_path / "state" / "etat.json").read_text(encoding="utf-8"))["activite_id"] == 5004