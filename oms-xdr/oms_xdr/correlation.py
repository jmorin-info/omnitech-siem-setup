"""Moteur de corrélation OMS-XDR.

1. Évalue chaque SIGNAL (requête Graylog) -> ensemble d'entités déclenchantes
2. Évalue chaque RÈGLE (combinaison de signaux) -> incidents corrélés
3. Chaque incident porte : sévérité, techniques MITRE, entités, signaux sources
"""
from __future__ import annotations

import logging
import hashlib
import json
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .graylog_client import GraylogClient

log = logging.getLogger("oms-xdr.correlation")

_SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Incident:
    rule_id: str
    title: str
    severity: str
    entities: list[str]
    signals: list[str]
    mitre: list[str]
    tactic: list[str]
    evidence: dict[str, Any] = field(default_factory=dict)

    def key(self) -> str:
        return f"{self.rule_id}:{','.join(sorted(self.entities)) or 'global'}"

    def to_gelf(self) -> dict[str, Any]:
        result = {
            "host": self.entities[0] if self.entities else "oms-xdr",
            "short_message": f"[{self.severity.upper()}] {self.title}",
            "full_message": self.evidence.get("narrative", self.title),
            "level": {"low": 6, "medium": 4, "high": 3, "critical": 2}.get(self.severity, 5),
            "_event_source": "xdr_incident",
            "_oms_event": "xdr_incident",
            "_rule_id": self.rule_id,
            "_severity": self.severity,
            "_mitre": ",".join(self.mitre),
            "_tactic": ",".join(self.tactic),
            "_entities": ",".join(self.entities),
            "_signals": ",".join(self.signals),
            "_remediation": self.evidence.get("remediation_text", ""),
        }
        snapshot = self.evidence.get("snapshot")
        if isinstance(snapshot, dict):
            encoded = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
            if len(encoded.encode()) <= 24000:
                result["_xdr_evidence"] = encoded
        return result


class Correlator:
    def __init__(self, rules_path: str, gl: GraylogClient, window_minutes: int) -> None:
        rules_bytes = Path(rules_path).read_bytes()
        data = yaml.safe_load(rules_bytes)
        self.signals: dict[str, dict] = data.get("signals", {})
        self.rules: dict[str, dict] = data.get("rules", {})
        self.sessions_cfg: dict[str, dict] = data.get("sessions", {})
        self.gl = gl
        self.window = window_minutes
        self._sessions: dict[str, dict] = {}
        self.signal_windows: dict[str, dict] = {}
        self.skipped: list[str] = []
        self.sessions_failed = False
        self.rule_version = hashlib.sha256(rules_bytes).hexdigest()

    def _build_sessions(self) -> dict[str, dict]:
        """Cartes de session user<->host depuis les logons (4624) pour les règles
        cross-entité (`bridge: user_host`). Robuste : un échec => cartes vides."""
        out: dict[str, dict] = {}
        cfg = self.sessions_cfg.get("user_host")
        if not cfg:
            return out
        try:
            # fenêtre de session DÉDIÉE (un logon dure des heures) >> fenêtre détections
            swin = int(cfg.get("window", self.window))
            u2h = self.gl.pairs(cfg.get("query", ""), cfg.get("stream", ""),
                                cfg["user_field"], cfg["host_field"], swin)
        except Exception as exc:
            # Every `bridge: user_host` rule is off for this cycle: say so (log + xdr_health)
            # instead of returning empty maps that look like "nobody logged on".
            log.warning("Cartes de session user_host indisponibles: %s", exc)
            self.sessions_failed = True
            return out
        h2u: dict[str, set[str]] = {}
        for u, hosts in u2h.items():
            for h in hosts:
                h2u.setdefault(h, set()).add(u)
        out["user_host"] = {"u2h": u2h, "h2u": h2u}
        return out

    # ------------------------------------------------------------------
    def _eval_signal(self, sid: str) -> dict[str, int]:
        """Retourne {entite: count} pour un signal.

        Fenêtre : `window` du signal si présent, sinon la fenêtre globale
        (rétro-compatible ; requis pour S_LSASS_6H -> corrélation latérale lente).
        """
        sig = self.signals[sid]
        stream = sig.get("stream", "")
        query = sig["query"]
        ef = sig["entity_field"]
        window = int(sig.get("window", self.window))
        if sig["type"] == "distinct_by":
            # {entite: nb de valeurs DISTINCTES de distinct_field} >= threshold
            # (discriminant spray : 1 IP -> N comptes distincts, vs rotation = 1 compte)
            agg = self.gl.distinct_aggregate(query, stream, ef, sig["distinct_field"], window)
            self.signal_windows[sid] = dict(getattr(self.gl, "last_window", {}))
            thr = int(sig.get("threshold", 1))
            return {k: v for k, v in agg.items() if v >= thr}
        agg = self.gl.aggregate(query, stream, ef, window)
        self.signal_windows[sid] = dict(getattr(self.gl, "last_window", {}))
        if sig["type"] == "count_by":
            thr = int(sig.get("threshold", 1))
            return {k: v for k, v in agg.items() if v >= thr}
        return {k: v for k, v in agg.items() if v > 0}

    def _emit_health(self, failed: list[str]) -> None:
        """Réinjecte un événement de santé quand des signaux échouent.

        Sans cela, un signal en panne (timeout OpenSearch, mapping cassé) devient un
        ensemble VIDE indistinguable d'un signal qui n'a légitimement rien déclenché :
        toute règle `require_all` qui en dépend est alors SILENCIEUSEMENT supprimée.
        On émet `xdr_health` pour que le SIEM alerte sur la perte de couverture.
        """
        if not getattr(self, "gl", None):
            return
        try:
            self.gl.send_gelf({
                "host": "oms-xdr",
                "short_message": f"[XDR] {len(failed)} signal(aux) de corrélation en échec",
                "full_message": ("Signaux en échec : " + ", ".join(failed)
                                 + ". Les règles de corrélation qui en dépendent peuvent "
                                   "ne pas se déclencher (perte de couverture)."),
                "level": 4,
                "_event_source": "xdr_health",
                "_oms_event": "xdr_health",
                "_signals_failed": ",".join(failed),
                "_signals_failed_count": len(failed),
            })
        except Exception as exc:  # l'émission de santé ne doit jamais casser le cycle
            log.error("Émission xdr_health échouée : %s", exc)

    def evaluate(self) -> list[Incident]:
        # cache des signaux (évite de réinterroger Graylog plusieurs fois)
        fired: dict[str, dict[str, int]] = {}
        self.signal_windows = {}
        failed: list[str] = []
        # Signals whose stream alias is declared empty in the configuration: the source is
        # switched off on purpose, so the signal is skipped (no query, no warning, no
        # xdr_health event every cycle). An alias missing from the configuration, or any
        # search error, still goes through the failure path below.
        self.skipped = []
        disabled = getattr(getattr(self, "gl", None), "stream_disabled", None)
        for sid in self.signals:
            stream = self.signals[sid].get("stream", "")
            if stream and callable(disabled) and disabled(stream):
                log.debug("Signal %s ignoré : flux « %s » non configuré (source désactivée).", sid, stream)
                fired[sid] = {}
                self.skipped.append(sid)
                continue
            try:
                fired[sid] = self._eval_signal(sid)
            except Exception as exc:  # robustesse : un signal cassé ne bloque pas le reste
                log.warning("Signal %s en échec: %s", sid, exc)
                fired[sid] = {}
                failed.append(sid)

        # cartes de session (1 requête) si au moins une règle utilise le pont cross-entité
        self.sessions_failed = False
        self._sessions = self._build_sessions() if any(r.get("bridge") for r in self.rules.values()) else {}
        if self.sessions_failed:
            failed.append("sessions:user_host")
        if failed:  # ne pas masquer la dégradation : la rendre visible dans le SIEM
            self._emit_health(failed)

        incidents: list[Incident] = []
        for rid, rule in self.rules.items():
            inc = self._eval_rule(rid, rule, fired)
            for item in inc:
                self._snapshot(item, rule, fired)
            incidents.extend(inc)
        # tri par sévérité décroissante (sévérité inconnue -> -1, jamais de KeyError)
        for inc in incidents:      # "High" in rules.yaml is "high": same order, same notification threshold
            inc.severity = str(inc.severity or "").strip().lower()
        incidents.sort(key=lambda i: _SEV_ORDER.get(i.severity, -1), reverse=True)
        return incidents

    def _snapshot(self, incident, rule, fired):
        mode = "user_host_observation" if rule.get("bridge") else "shared_entity" if rule.get("join_entity") else "global_window"
        relevant = set(incident.entities)
        signals = []
        for sid in incident.signals[:32]:
            definition = self.signals[sid]
            counts = {entity: count for entity, count in fired.get(sid, {}).items() if entity in relevant}
            if not counts:
                continue
            signal = {"id": sid, "query": str(definition.get("query", ""))[:2000],
                      "stream": str(definition.get("stream", ""))[:100], "entity_field": definition.get("entity_field", ""),
                      "window_minutes": int(definition.get("window", self.window)), "threshold": int(definition.get("threshold", 1)),
                      "type": definition.get("type", "count"), "counts": dict(list(counts.items())[:24])}
            if self.signal_windows.get(sid):
                signal["window"] = self.signal_windows[sid]
            signals.append(signal)
        incident.signals = [signal["id"] for signal in signals]
        windows = [s["window"] for s in signals if s.get("window")]
        snapshot = {"schema_version": 1, "mode": mode, "rule_id": incident.rule_id,
                    "rule_version": self.rule_version, "evaluated_at": datetime.now(timezone.utc).isoformat(),
                    "signals": signals, "limitations": ["Comptages dans une fenêtre : ordre temporel et causalité non démontrés."]}
        if windows:
            snapshot["window"] = {"from": min(w["from"] for w in windows), "to": max(w["to"] for w in windows)}
        else:
            snapshot["limitations"].append("Bornes absolues des recherches non disponibles.")
        if mode == "user_host_observation":
            snapshot["limitations"].append("Rapprochement par logons observés, sans preuve de session encore active ni de causalité.")
        if mode == "global_window":
            snapshot["limitations"].append("Pas de jointure commune d'entité exigée par cette règle.")
        if len(json.dumps(snapshot, ensure_ascii=False).encode()) <= 24000:
            incident.evidence["snapshot"] = snapshot

    def _eval_rule(self, rid: str, rule: dict,
                   fired: dict[str, dict[str, int]]) -> list[Incident]:
        require_all = rule.get("require_all", [])
        any_of = rule.get("any_of", [])
        join = rule.get("join_entity", False)

        # les signaux "require_all" doivent tous avoir déclenché
        if any(not fired.get(s) for s in require_all):
            return []
        # au moins un "any_of" si la liste est non vide
        if any_of and not any(fired.get(s) for s in any_of):
            return []

        # --- PONT cross-entité user<->host : compte à risque (require_all, user-keyed)
        #     + détection (any_of, host-keyed) sur un HÔTE de SA session (logon 4624) ---
        if rule.get("bridge") == "user_host":
            sess = self._sessions.get("user_host")
            if not sess or not require_all or not any_of:
                return []
            user_sets = [set(fired[s]) for s in require_all if fired.get(s)]
            users_common = set.intersection(*user_sets) if user_sets else set()
            hosts_active: set[str] = set()
            for s in any_of:
                hosts_active |= set(fired.get(s, {}))
            if not users_common or not hosts_active:
                return []
            u2h = sess["u2h"]
            active = [s for s in (require_all + any_of) if fired.get(s)]
            bridged: list[Incident] = []
            for u in sorted(users_common):
                matched = u2h.get(u, set()) & hosts_active
                if not matched:
                    continue
                bridged.append(Incident(
                    rule_id=rid, title=rule["title"], severity=rule["severity"],
                    entities=[u] + sorted(matched), signals=active,
                    mitre=rule.get("mitre", []), tactic=rule.get("tactic", []),
                    evidence={"user": u, "hosts": sorted(matched),
                              "user_signals": {s: fired[s].get(u) for s in require_all if fired.get(s)},
                              "host_signals": {s: {h: fired[s][h] for h in sorted(matched) if h in fired[s]}
                                               for s in any_of if fired.get(s)}}))
            return bridged

        active_signals = [s for s in (require_all + any_of) if fired.get(s)]

        if join:
            # intersection des entités sur les signaux obligatoires,
            # puis exiger présence d'au moins un any_of sur la même entité
            sets = [set(fired[s]) for s in require_all if fired.get(s)]
            common = set.intersection(*sets) if sets else set()
            if any_of:
                any_entities: set[str] = set()
                for s in any_of:
                    any_entities |= set(fired.get(s, {}))
                common = common & any_entities if common else (any_entities if not require_all else common)
            if not common:
                return []
            entities = sorted(common)
        else:
            entities = sorted({
                e for s in active_signals for e in fired.get(s, {})
            })

        ev = {
            s: {e: fired[s][e] for e in (entities if join else fired[s]) if e in fired[s]}
            for s in active_signals
        }
        return [Incident(
            rule_id=rid,
            title=rule["title"],
            severity=rule["severity"],
            entities=entities,
            signals=active_signals,
            mitre=rule.get("mitre", []),
            tactic=rule.get("tactic", []),
            evidence={"counts": ev},
        )]
