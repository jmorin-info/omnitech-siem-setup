"""Réinjection des scores ML dans le SIEM via l'input GELF existant.

Même mécanisme que oms-xdr : POST /gelf (HTTP) ou trame \\0 (TCP).
Chaque score anormal devient un événement event_source=ml_anomaly, consommable
par les pipelines / la console / les alertes (champ ml_score, ml_reason).
"""
from __future__ import annotations

import json
import logging
import os
import socket
import time
from typing import Any

import requests

log = logging.getLogger("oms-ml.gelf")


class Gelf:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.host = cfg.get("host", "127.0.0.1")
        self.port = int(cfg.get("port", 12201))
        self.proto = cfg.get("proto", "http")
        # 23/12/2026 : balise d'alerte posee seulement au changement d'etat (entree au-dessus du seuil, saut de
        # tranche de 10 points) puis en rappel ; les documents de score restent emis a chaque passage.
        # emit_mode "hourly" = ancien comportement (une balise par passage et par entite).
        self.emit_mode = str(cfg.get("emit_mode", "change"))
        self.reminder_s = float(cfg.get("reminder_hours", 20)) * 3600.0
        self.state_path: str | None = None          # fixe par run.py (dossier d'etat) ; sans chemin : ancien comportement
        self._state: dict[str, Any] | None = None
        self._tagged: set[str] = set()

    def _load(self) -> dict[str, Any]:
        if self._state is None:
            try:
                with open(self.state_path, encoding="utf-8") as f:       # type: ignore[arg-type]
                    d = json.load(f)
                self._state = d if isinstance(d, dict) else {}
            except FileNotFoundError:
                self._state = {}
            except (OSError, ValueError) as exc:
                log.warning("etat des balises illisible (%s) : on repart de zero", exc)
                self._state = {}
        return self._state

    def _save(self) -> None:
        try:
            tmp = f"{self.state_path}.tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._state or {}, f)
            os.replace(tmp, str(self.state_path))
        except OSError as exc:
            log.warning("etat des balises non enregistre (%s) : tout sera re-balise au prochain passage", exc)

    def tag_due(self, entity_type: str, entity: str, score: float, now: float | None = None) -> bool:
        """Vrai si la balise doit etre posee : nouvelle entite, tranche de score changee, ou rappel echu."""
        if self.emit_mode == "hourly" or not self.state_path:
            return True
        now = time.time() if now is None else now
        key = f"{entity_type}|{entity}"
        band = int(score // 10)
        old = self._load().get(key)
        return (not isinstance(old, dict) or old.get("band") != band
                or now - float(old.get("at", 0)) >= self.reminder_s)

    def _mark(self, entity_type: str, entity: str, score: float, now: float | None = None) -> None:
        if self.emit_mode == "hourly" or not self.state_path:
            return
        key = f"{entity_type}|{entity}"
        self._load()[key] = {"band": int(score // 10), "at": time.time() if now is None else now}

    def end_run(self, entity_type: str) -> None:
        """Oublie les entites de ce type qui ne sont plus au-dessus du seuil : un retour sera de nouveau balise."""
        if self.emit_mode == "hourly" or not self.state_path:
            return
        self._load()
        prefix = f"{entity_type}|"
        for key in [k for k in self._state if k.startswith(prefix) and k not in self._tagged]:
            del self._state[key]
        self._save()

    def send(self, payload: dict[str, Any]) -> bool:
        payload.setdefault("version", "1.1")
        payload.setdefault("host", "oms-ml")
        payload.setdefault("timestamp", time.time())
        if self.proto == "http":
            try:
                r = requests.post(f"http://{self.host}:{self.port}/gelf", json=payload, timeout=10)
                r.raise_for_status()
                return True
            except requests.RequestException as exc:
                log.error("GELF HTTP %s:%s échoué — %s", self.host, self.port, exc)
                return False
        data = (json.dumps(payload) + "\0").encode("utf-8")
        try:
            with socket.create_connection((self.host, self.port), 10) as s:
                s.sendall(data)
            return True
        except OSError as exc:
            log.error("GELF TCP %s:%s échoué — %s", self.host, self.port, exc)
            return False

    def push_anomaly(self, entity_type: str, item: dict[str, Any], threshold: float) -> bool:
        """Réinjecte une entité anormale. alert_tag posé si score >= seuil."""
        msg = (f"ML anomalie {entity_type} {item['entity']} "
               f"(score {item['ml_score']}) — {item['ml_reason']}")
        payload: dict[str, Any] = {
            "short_message": msg,
            "event_source": "ml_anomaly",
            "_entity": item["entity"],
            "_entity_type": entity_type,
            "_ml_score": item["ml_score"],
            "_ml_reason": item["ml_reason"],
            "_ml_model": "isolation_forest",
        }
        for k, v in item.get("features", {}).items():
            payload[f"_feat_{k}"] = v
        tagged = False
        if item["ml_score"] >= threshold:
            key = f"{entity_type}|{item['entity']}"
            self._tagged.add(key)                      # au-dessus du seuil : son etat est conserve meme sans balise
            if self.tag_due(entity_type, item["entity"], item["ml_score"]):
                payload["_alert_tag"] = "ml_anomaly"
                tagged = True
            else:
                payload["_alert_repeat"] = "1"         # meme etat qu'au passage precedent : score emis, pas de balise
        ok = self.send(payload)
        if ok and tagged:
            self._mark(entity_type, item["entity"], item["ml_score"])
        return ok

