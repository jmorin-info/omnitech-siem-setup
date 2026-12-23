"""Orchestrateur OMS-XDR.

Boucle : corréler -> enrichir (LLM) -> remédiation -> réponse (dry-run) ->
réinjecter l'incident dans Graylog (GELF) + notifier Teams.
Déduplication sur fenêtre glissante via état local.

Usage :
    python -m oms_xdr.engine --once         # un cycle (idéal via systemd timer)
    python -m oms_xdr.engine                # démon (loop_seconds)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import time
from pathlib import Path

import requests

from .config import load_config
from .correlation import Correlator, Incident, _SEV_ORDER
from .enrich import enrich
from .graylog_client import GraylogClient
from .remediation import build_remediation
from .responder import Responder

log = logging.getLogger("oms-xdr.engine")


def _load_state(path: str) -> dict[str, float]:
    """Deduplication state. Missing file: first run, empty state. A file that exists but
    cannot be parsed (or is not a JSON object) is kept aside as
    ``incident_state.json.corrupt-<UTC time>`` and reported: starting again from an empty
    state re-emits every current incident once, which must leave a trace. A read error that
    is not "file missing" (permissions, I/O) is raised: nothing is overwritten on the
    strength of a failed read."""
    p = Path(path) / "incident_state.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
        why = "not a JSON object"
    except FileNotFoundError:
        return {}
    except ValueError as exc:
        why = f"invalid JSON ({str(exc)[:80]})"
    kept = p.with_name(p.name + ".corrupt-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    os.replace(p, kept)
    log.error("État de déduplication illisible (%s) : copie gardée dans %s, les incidents en cours "
              "seront réémis une fois.", why, kept)
    return {}


def _save_state(path: str, state: dict[str, float]) -> None:
    """Atomic write: an interrupted run never leaves a truncated state file behind."""
    Path(path).mkdir(parents=True, exist_ok=True)
    target = Path(path) / "incident_state.json"
    tmp = target.with_name(target.name + f".{os.getpid()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(state))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            tmp.unlink()


_ENTITES_VIDES = {"", "none", "null", "-", "n/a", "(empty value)", "unknown"}


def _entites_valides(entities: list) -> list[str]:
    """Entités exploitables, sans doublon : jamais « None » ni valeur vide (fiche d'incident sans sujet)."""
    out: list[str] = []
    for e in entities or []:
        s = str(e).strip() if e is not None else ""
        if s.lower() not in _ENTITES_VIDES and s not in out:
            out.append(s)
    return out


def _entites_nouvelles(state: dict, rule_id: str, entities: list[str], now: float, dedup: float) -> list[str]:
    """Entités pas encore signalées pour cette règle dans la fenêtre de déduplication.

    La clé historique (règle + ENSEMBLE des entités) recréait un incident à chaque variation de
    l'ensemble (un hôte de plus ou de moins) : jusqu'à 35 incidents identiques pour une même règle.
    La déduplication se fait désormais entité par entité (clé « règle|entité »)."""
    return [e for e in entities if now - state.get(f"{rule_id}|{e}", 0) >= dedup]


def _notify_teams(cfg: dict, inc: Incident) -> None:
    tc = cfg.get("teams", {})
    if not tc.get("enabled"):
        return
    url = os.environ.get(tc.get("webhook_env", ""), "")
    if not url:
        return
    card = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "content": {
                "type": "AdaptiveCard", "version": "1.4",
                "body": [
                    {"type": "TextBlock", "size": "Large", "weight": "Bolder",
                     "text": f"[{inc.severity.upper()}] {inc.title}"},
                    {"type": "FactSet", "facts": [
                        {"title": "Règle", "value": inc.rule_id},
                        {"title": "Entités", "value": ", ".join(inc.entities) or "n/a"},
                        {"title": "MITRE", "value": ", ".join(inc.mitre)},
                        {"title": "Signaux", "value": ", ".join(inc.signals)},
                    ]},
                    {"type": "TextBlock", "wrap": True,
                     "text": inc.evidence.get("narrative", "")},
                ],
            },
        }],
    }
    try:
        requests.post(url, json=card, timeout=20)
    except requests.RequestException as exc:
        log.warning("Notification Teams échouée: %s", exc)


def run_cycle(cfg: dict, gl: GraylogClient, corr: Correlator, resp: Responder) -> int:
    state = _load_state(cfg["engine"]["state_dir"])
    now = time.time()
    dedup = cfg["engine"].get("dedup_minutes", 60) * 60
    min_sev = _SEV_ORDER[cfg["engine"].get("min_severity_notify", "medium")]

    incidents = corr.evaluate()
    processed = 0
    bad_severity: list[str] = []
    for inc in incidents:
        inc.severity = str(inc.severity or "").strip().lower()     # "High" in rules.yaml is "high"
        # Deduplication + seuil de notification EN PREMIER (F.5).
        # Ces deux tests etaient evalues APRES enrich() et resp.execute() : un incident
        # deja notifie, ou sous le seuil, payait quand meme la narration LLM (Ollama
        # qwen2.5:3b, CPU) et declenchait toutes les actions de reponse, a chaque cycle
        # de 5 min. Un incident ecarte ici ne doit RIEN declencher : ni LLM, ni action.
        inc.entities = _entites_valides(inc.entities)
        key = inc.key()
        if now - state.get(key, 0) < dedup:
            log.info("Incident %s déjà notifié récemment — ignoré.", key)
            continue
        if inc.entities and not _entites_nouvelles(state, inc.rule_id, inc.entities, now, dedup):
            log.info("Incident %s : aucune entité nouvelle depuis %d min — ignoré.", key, dedup // 60)
            continue
        if inc.severity not in _SEV_ORDER:
            # A typo in rules.yaml used to raise KeyError here and stop the whole cycle,
            # every cycle: the other incidents are still processed, and the rule that can
            # no longer fire is reported in the log and by one xdr_health event below.
            log.error("Incident %s : sévérité inconnue « %s » dans la règle — ignoré.", key, inc.severity)
            if inc.rule_id not in bad_severity:
                bad_severity.append(inc.rule_id)
            continue
        if _SEV_ORDER[inc.severity] < min_sev:
            continue

        # remédiation
        rem = build_remediation(inc.rule_id, inc.mitre)
        inc.evidence["remediation_text"] = rem["text"]
        # narration LLM
        inc.evidence["narrative"] = enrich(inc, cfg)
        # Keep an auditable incident before attempting a response. Failed delivery
        # neither marks deduplication nor repeats unrecorded response actions.
        if gl.send_gelf(inc.to_gelf()) is False:
            log.error("Incident %s non reçu par le SIEM ; conservation de la possibilité de réémission.", key)
            continue
        # réponse (dry-run par défaut)
        action_log: list[str] = []
        for action in dict.fromkeys(rem["actions"]):
            action_log += resp.execute(action, inc.entities)
        inc.evidence["actions"] = action_log

        # réinjection SIEM + Teams
        _notify_teams(cfg, inc)
        state[key] = now
        for ent in inc.entities:
            state[f"{inc.rule_id}|{ent}"] = now
        processed += 1
        log.warning("INCIDENT [%s] %s | entités=%s | actions=%s",
                    inc.severity.upper(), inc.title, inc.entities, action_log)

    if bad_severity and gl is not None:
        failed = ["rule:" + r for r in bad_severity]
        try:
            gl.send_gelf({
                "host": "oms-xdr",
                "short_message": f"[XDR] {len(failed)} règle(s) de corrélation sans sévérité valide",
                "full_message": ("Règles ignorées (sévérité inconnue dans rules.yaml) : " + ", ".join(bad_severity)
                                 + ". Elles ne produisent plus d'incident (perte de couverture)."),
                "level": 4,
                "_event_source": "xdr_health",
                "_oms_event": "xdr_health",
                "_signals_failed": ",".join(failed),
                "_signals_failed_count": len(failed),
            })
        except Exception as exc:  # the health event must never break the cycle
            log.warning("Événement xdr_health non émis: %s", exc)

    # état borné : une entrée plus ancienne que la fenêtre (et au moins 7 jours) n'a plus d'effet
    garde = max(dedup, 7 * 86400)
    state = {k: v for k, v in state.items() if isinstance(v, (int, float)) and now - v < garde}
    _save_state(cfg["engine"]["state_dir"], state)
    skipped = list(getattr(corr, "skipped", []) or [])
    note = f" ; {len(skipped)} signal(aux) inactif(s), flux non configuré : {', '.join(skipped)}" if skipped else ""
    log.info("Cycle terminé : %d incident(s) traité(s) sur %d détecté(s)%s.",
             processed, len(incidents), note)
    return processed


def main() -> None:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    ap = argparse.ArgumentParser(description="OMS-XDR — moteur de corrélation")
    ap.add_argument("--config", default="/etc/oms-xdr/config.yaml")
    ap.add_argument("--once", action="store_true", help="un seul cycle puis sortie")
    ap.add_argument("--rules", default=None, help="chemin rules.yaml (défaut: paquet)")
    args = ap.parse_args()

    cfg = load_config(args.config)
    # Lecture via OpenSearch local : aucun token Graylog requis.
    gl = GraylogClient(cfg["graylog"])
    rules_path = args.rules or str(Path(__file__).parent / "rules.yaml")
    corr = Correlator(rules_path, gl, cfg["engine"]["window_minutes"])
    resp = Responder(cfg)

    if args.once:
        run_cycle(cfg, gl, corr, resp)
        return
    interval = cfg["engine"].get("loop_seconds", 300)
    log.info("Démon OMS-XDR démarré (cycle %ds).", interval)
    while True:
        try:
            run_cycle(cfg, gl, corr, resp)
        except Exception as exc:  # le démon ne doit jamais mourir sur une erreur de cycle
            log.exception("Erreur de cycle: %s", exc)
        time.sleep(interval)


if __name__ == "__main__":
    main()
