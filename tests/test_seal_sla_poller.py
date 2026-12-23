"""Poller SLA SEAL : une lecture OpenSearch en echec n'efface rien, l'etat n'est ecrit que si l'envoi a reussi.

Revue de code du 22/12/2026, constats 4 et 5. Sans reseau : OpenSearch et GELF sont simules.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "seal/sla/seal_sla_poller.py"
DEPLOYED = ROOT / "deploye/opt/oms-seal-sla/seal_sla_poller.py"


def _load(path=SRC):
    spec = importlib.util.spec_from_file_location("seal_sla_poller_test", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


@pytest.fixture()
def poller():
    return _load()


def _bucket(gid, code="SEM218", site="bx-seal-omega", age_min=120):
    import time
    start = time.time() * 1000.0 - age_min * 60000.0
    return {"key": gid, "start": {"value": start, "value_as_string": "x"}, "acked": {"doc_count": 0},
            "last": {"hits": {"hits": [{"_source": {"EVEN_LIFESTATUS": "LIV", "REEV_CODE": code,
                                                    "seal_site": site, "event_action": "a",
                                                    "target_object_label": "porte"}}]}}}


class _Resp:
    def __init__(self, data, status=200):
        self._d, self.status_code = data, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        if isinstance(self._d, Exception):
            raise self._d
        return self._d


def _cfg(poller, tmp_path):
    c = poller.load_config()
    c["state_file"] = str(tmp_path / "state.json")
    return c


def _etat(tmp_path, contenu):
    (tmp_path / "state.json").write_text(json.dumps(contenu), encoding="utf-8")


def _lu(tmp_path):
    return json.loads((tmp_path / "state.json").read_text(encoding="utf-8"))


SUIVI = {"bx-seal-omega:111": {"first_seen": "2026-12-20T00:00:00+00:00", "code": "SEM218",
                               "site": "bx-seal-omega", "escalation": 1, "last_emit": "2026-12-20T00:00:00+00:00"}}


@pytest.mark.parametrize("panne", ["connexion", "http500", "json", "delai", "shards", "erreur", "sans_agregation"])
def test_lecture_en_echec_ne_purge_pas_l_etat(poller, tmp_path, monkeypatch, panne):
    _etat(tmp_path, SUIVI)

    def fake_post(url, json=None, timeout=None):
        if panne == "connexion":
            raise requests.ConnectionError("refuse")
        if panne == "http500":
            return _Resp({}, 500)
        if panne == "json":
            return _Resp(ValueError("pas du json"))
        if panne == "delai":
            return _Resp({"timed_out": True, "aggregations": {"g": {"buckets": []}}})
        if panne == "shards":
            return _Resp({"_shards": {"failed": 2}, "aggregations": {"g": {"buckets": []}}})
        if panne == "erreur":
            return _Resp({"error": {"type": "search_phase_execution_exception"}})
        return _Resp({"hits": {"total": {"value": 7}}})            # des evenements mais pas d'agregation

    envoyes = []
    monkeypatch.setattr(poller.requests, "post", fake_post)
    monkeypatch.setattr(poller, "send_gelf", lambda cfg, p: envoyes.append(p) or True)
    with pytest.raises(poller.OpenSearchError):
        poller.run(_cfg(poller, tmp_path), apply=True)
    assert _lu(tmp_path) == SUIVI and not envoyes


def test_main_renvoie_1_et_garde_l_etat(poller, tmp_path, monkeypatch):
    _etat(tmp_path, SUIVI)
    monkeypatch.setenv("SEAL_SLA_STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(poller.requests, "post", lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError("x")))
    monkeypatch.setattr("sys.argv", ["seal_sla_poller.py"])
    assert poller.main() == 1
    assert _lu(tmp_path) == SUIVI


def test_lecture_vide_valide_purge_les_breches_resolues(poller, tmp_path, monkeypatch):
    _etat(tmp_path, SUIVI)
    monkeypatch.setattr(poller.requests, "post", lambda *a, **k: _Resp({"aggregations": {"g": {"buckets": []}}}))
    poller.run(_cfg(poller, tmp_path), apply=True)
    assert _lu(tmp_path) == {}


def test_index_sans_evenement_sans_agregation_reste_valide(poller, tmp_path, monkeypatch):
    _etat(tmp_path, SUIVI)
    monkeypatch.setattr(poller.requests, "post", lambda *a, **k: _Resp({"hits": {"total": {"value": 0}}}))
    poller.run(_cfg(poller, tmp_path), apply=True)
    assert _lu(tmp_path) == {}


def test_envoi_en_echec_n_enregistre_pas_l_etat_puis_reessaie(poller, tmp_path, monkeypatch):
    monkeypatch.setattr(poller.requests, "post",
                        lambda *a, **k: _Resp({"aggregations": {"g": {"buckets": [_bucket(222)]}}}))
    envoyes = []
    monkeypatch.setattr(poller, "send_gelf", lambda cfg, p: False)
    cfg = _cfg(poller, tmp_path)
    poller.run(cfg, apply=True)
    assert _lu(tmp_path) == {}                                    # rien de memorise : l'alerte n'est pas "envoyee"
    monkeypatch.setattr(poller, "send_gelf", lambda cfg, p: envoyes.append(p) or True)
    poller.run(cfg, apply=True)
    assert len(envoyes) == 1 and "bx-seal-omega:222" in _lu(tmp_path)
    poller.run(cfg, apply=True)
    assert len(envoyes) == 1                                      # puis plus de doublon


def test_escalade_non_enregistree_si_envoi_en_echec(poller, tmp_path, monkeypatch):
    # 15 min * 4 = 60 min -> palier 2 apres 60 min ; groupe ouvert depuis 130 min
    _etat(tmp_path, {"bx-seal-omega:333": {"first_seen": "x", "code": "SEM218", "site": "bx-seal-omega",
                                           "escalation": 1, "last_emit": "x"}})
    monkeypatch.setattr(poller.requests, "post",
                        lambda *a, **k: _Resp({"aggregations": {"g": {"buckets": [_bucket(333, age_min=130)]}}}))
    monkeypatch.setattr(poller, "send_gelf", lambda cfg, p: False)
    poller.run(_cfg(poller, tmp_path), apply=True)
    assert _lu(tmp_path)["bx-seal-omega:333"]["escalation"] == 1
    envoyes = []
    monkeypatch.setattr(poller, "send_gelf", lambda cfg, p: envoyes.append(p) or True)
    poller.run(_cfg(poller, tmp_path), apply=True)
    assert len(envoyes) == 1 and envoyes[0]["_escalation"] >= 2
    assert _lu(tmp_path)["bx-seal-omega:333"]["escalation"] >= 2


def test_deux_copies_identiques():
    assert SRC.read_bytes() == DEPLOYED.read_bytes()


# --- revue 23/12/2026 : un etat illisible n'est plus lu comme vide puis ecrase -------------------------------
def test_etat_absent_est_vide(poller, tmp_path):
    assert poller.load_state(str(tmp_path / "state.json")) == {}


@pytest.mark.parametrize("contenu", ["{pas du json", "[1, 2]", "", "null"])
def test_etat_corrompu_est_garde_a_cote(poller, tmp_path, contenu):
    (tmp_path / "state.json").write_text(contenu, encoding="utf-8")
    assert poller.load_state(str(tmp_path / "state.json")) == {}
    kept = list(tmp_path.glob("state.json.corrupt-*"))
    assert len(kept) == 1 and kept[0].read_text(encoding="utf-8") == contenu
    assert not (tmp_path / "state.json").exists()


def test_etat_illisible_par_droits_n_est_pas_touche(poller, tmp_path, monkeypatch):
    (tmp_path / "state.json").write_text(json.dumps(SUIVI), encoding="utf-8")
    def refuse(*a, **k):
        raise PermissionError(13, "refuse")
    monkeypatch.setattr("builtins.open", refuse)
    with pytest.raises(poller.StateError):
        poller.load_state(str(tmp_path / "state.json"))
    monkeypatch.undo()
    assert _lu(tmp_path) == SUIVI and not list(tmp_path.glob("*.corrupt-*"))


def test_main_renvoie_1_si_etat_non_lisible(poller, tmp_path, monkeypatch):
    monkeypatch.setenv("SEAL_SLA_STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setattr(poller, "scan_groups", lambda cfg: [])
    def boom(path):
        raise poller.StateError("x")
    monkeypatch.setattr(poller, "load_state", boom)
    monkeypatch.setattr("sys.argv", ["seal_sla_poller.py"])
    assert poller.main() == 1


def test_simulation_ne_met_pas_de_cote_un_etat_corrompu(poller, tmp_path, monkeypatch):
    # audit 23/12/2026 : un passage sans --apply ne modifie rien, pas meme un etat corrompu
    (tmp_path / "state.json").write_text("{pas du json", encoding="utf-8")
    monkeypatch.setattr(poller.requests, "post", lambda *a, **k: _Resp({"aggregations": {"g": {"buckets": []}}}))
    poller.run(_cfg(poller, tmp_path), apply=False)
    assert (tmp_path / "state.json").read_text(encoding="utf-8") == "{pas du json"
    assert not list(tmp_path.glob("state.json.corrupt-*"))
    poller.run(_cfg(poller, tmp_path), apply=True)                # le passage reel, lui, le met de cote
    assert len(list(tmp_path.glob("state.json.corrupt-*"))) == 1 and _lu(tmp_path) == {}


def test_entree_d_etat_de_mauvaise_forme_ne_bloque_pas_le_passage(poller, tmp_path, monkeypatch):
    # audit 23/12/2026 : une valeur qui n'est pas un objet faisait echouer chaque passage (prev.get)
    _etat(tmp_path, {"bx-seal-omega:222": "2026-12-20T00:00:00+00:00"})
    monkeypatch.setattr(poller.requests, "post",
                        lambda *a, **k: _Resp({"aggregations": {"g": {"buckets": [_bucket(222)]}}}))
    envoyes = []
    monkeypatch.setattr(poller, "send_gelf", lambda cfg, p: envoyes.append(p) or True)
    poller.run(_cfg(poller, tmp_path), apply=True)
    assert len(envoyes) == 1 and _lu(tmp_path)["bx-seal-omega:222"]["escalation"] >= 1