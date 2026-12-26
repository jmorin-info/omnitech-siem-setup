# Triage and alerting

> How Omni SIEM decides which detections reach a human, in what form and how fast, so the security mailbox carries signal instead of noise.

| | |
|---|---|
| **Audience** | SOC analyst · Platform admin |
| **Components** | `omni-alert-triage.service` (127.0.0.1:8089), `omni-alert-lot.timer`, `omni-alert-digest.timer`, Graylog HTTP notification "OMNI - Triage (mail critique)", `/usr/local/lib/omni-siem/omni_mail_v3.py`, `omni_v5_tri.py` |
| **Configuration** | `/etc/omni-alert-triage.env`, `/etc/omni-alert-triage-tiers.json` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Decisions](#decisions)
- [Scoring and tiers](#scoring-and-tiers)
- [Grey-zone judge](#grey-zone-judge)
- [KEV escalation](#kev-escalation)
- [Batching and the daily digest](#batching-and-the-daily-digest)
- [Mail format](#mail-format)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Graylog event definitions do not send mail themselves. Every definition that may deserve a
human calls one HTTP notification that posts the event, its backlog and its fields to
`omni-alert-triage`. The service acknowledges at once (`{"decision":"queued"}`), then a single
worker thread classifies, scores, correlates and deduplicates each alert and chooses one of:
immediate mail, hourly batch, daily digest, or drop. Every decision is written back to Graylog
so the triage itself is auditable.

Why: before the triage tier, direct e-mail produced tens of thousands of mails a week and
bypassed every filter. Today the mailbox receives a few immediate mails a day plus hourly
batches, and nothing Critical is ever suppressed.

## How it works

```mermaid
flowchart TD
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
  G[Graylog event + backlog]:::detect --> Q[Queue, single worker]:::proc
  Q --> QA{Test site?}:::proc
  QA -- yes --> QC[qa_console]:::store
  QA -- no --> RD{Burn-in rule?}:::proc
  RD -- yes --> RO[rodage: digest]:::store
  RD -- no --> SC[Tier from title, score,<br/>kill-chain correlation]:::proc
  SC --> C{Critical or kill-chain?}:::proc
  C -- yes --> M[Immediate mail]:::respond
  C -- no --> F{FP signature, learned FP,<br/>known admin, digest rule?}:::proc
  F -- yes --> DG[digest or drop]:::store
  F -- no --> J{Grey zone: judge or score}:::proc
  J -- mail --> L[Hourly batch]:::respond
  J -- no --> DR[drop]:::store
  M & L & DG & DR & RO & QC --> T[(GELF decision<br/>event_source:alert_triage)]:::store
  T --> U[Console and digest]:::ui
```

## Decisions

| Decision | Meaning |
|---|---|
| `mail` | Immediate mail (Critical, kill-chain, KEV-escalated grey alert, long-open physical alarm) |
| `lot` | Queued in `/var/lib/omni-alert-triage/lot.json`, sent by `omni-alert-lot` at :05 every hour |
| `digest` | Listed in the next daily digest (heuristic detection, known administration, storm cap) |
| `rodage` | Detection in burn-in: digest only, no correlation |
| `dedup` | Same title and entity already handled inside the dedup window |
| `drop` | Noise, or proven false positive (`fp_v4:*`, `fp_soc(...)`, `fp_connu`) |
| `qa_console` | Alert from the test site of the physical-security application: console only |
| `seal_recap`, `seal_relance` | Physical alarms summarized in the digest; hourly re-emission of an alarm already mailed |
| `mail_echec` | SMTP failure (the decision and the reason are still recorded) |

Each decision is a GELF message with `triage_decision`, `triage_tier`, `triage_score`,
`triage_reason`, `triage_signals`, `triage_entity` and `alert_title`, stored in the internal index.

## Scoring and tiers

1. **Tier** from the title: built-in Critical and noise patterns, extended by
   `/etc/omni-alert-triage-tiers.json` (`{"critical": [...], "noise": [...]}`); invalid patterns
   are ignored rather than crashing the service. Anything else is the grey zone.
2. **Score**: base 100 (Critical), 50 (grey) or 10 (noise); +25 for priority 3, +10 for priority 2;
   +30 for a critical asset (`ASSET_CRITICAL_REGEX`); +20 for a threat-intelligence hit; +10 off
   hours; +25 when `KILLCHAIN_COUNT` distinct detections hit the same entity within
   `KILLCHAIN_WINDOW`; +20 when they span three or more ATT&CK tactics. Capped at 100.
3. **Correlation keys** are computed across sources (user, host, source IP, internal destination
   IP, badge), so a console login and a Windows brute force on the same account join up. A
   kill-chain is re-injected as `event_source:alert_correlation`.

## Grey-zone judge

| `OMNI_V5_JUGE` | Behavior |
|---|---|
| `cloud` (any value other than `local`/`off`) | Hosted language-model judge, URL/key/header from `OMNI_LLM_URL`, `OMNI_LLM_CLE`, `OMNI_LLM_ENTETE`, model `OMNI_TRIAGE_LLM_MODEL` |
| `local` | Local model server at `OMNI_V5_JUGE_URL` (`OMNI_V5_JUGE_MODELE`), bounded by `OMNI_V5_JUGE_DELAI` seconds; fallback `OMNI_V5_JUGE_REPLI` |
| `off` | No judge: score threshold, then the documented default |

The judge only sees an allowlisted, redacted context (no raw log, IPs and e-mail addresses
masked). After a failure it pauses for `LLM_PAUSE_SECONDS`. When it is unavailable, a grey alert
mails (batched) if its score reaches `GRAY_SCORE_THRESHOLD`, or if `OMNI_TRIAGE_GRAY_DEFAULT=mail`
and the failure is transient; otherwise it is dropped and traced.

> [!WARNING]
> Remove the judge key only after setting `OMNI_V5_JUGE=off`: with the key missing and the mode
> still `cloud`, grey alerts below the threshold are dropped instead of batched.

## KEV escalation

When the host of a non-Critical alert carries a vulnerability from the CISA Known Exploited
Vulnerabilities (KEV) catalog (latest scan per machine in the vulnerability index), the
decision is raised one step: drop → digest → hourly batch → immediate mail. It never lowers a
decision and never applies to Critical alerts, kill-chains, proven false positives, known
administration, vulnerability alerts themselves or health detections (`OMNI_V5_KEV_EXCLURE`).
The reason shows `|kev:CVE-…(host)`.

The map covers workstation and server software (`vuln_type:constat`) and Linux packages (`vuln_type:paquet`). It reads
complete runs only, that is runs whose closing `vuln_type:passage` message was received: a run still being sent never hides a
host. A host leaves the map when a later complete run read it without any known-exploited vulnerability; a host that
could not be read keeps its last known state, for seven days at most.

## Batching and the daily digest

- **Hourly batch** (`omni-alert-lot.timer`, `*:05`): one mail with a card per alert, each with the
  entity's 7-day history.
- **Daily digest** (`omni-alert-digest.timer`, Monday to Friday 08:00): grouped signals, known
  legitimate activity that was filtered, detections in burn-in, physical alarms, and 7-day
  indicators (volume per level, false positives per detection and at triage).
- **Storm cap**: a grey detection that already mailed `GRAY_STORM_CAP_PER_HOUR` times in the hour
  goes to the digest.

## Mail format

Every mail answers the analyst's questions in the same order: **what** (title, ATT&CK badge),
**where** (entity with a human label, host, IP, country, site), **when** (first and last event),
**how serious** (level and score with the reasons), **why** (signals, correlated alerts, KEV
note), **what to do** (playbook from `lookups/alert-guidance.json`: what to check, remediation,
durable fix; a generic checklist when no entry exists). Buttons open the console, the matching
Graylog search, a signed "block IP" link for public addresses and a signed "false positive"
link (never on Critical). Raw events are rendered per source (FortiGate key=value, JSON, Sysmon).
Subjects follow `[<prefix>][CRITIQUE|ATTENTION|INFO][SIEM] <title>`. `OMNI_MAIL_CHARTE=v2`
restores the previous template; a rendering error falls back to it automatically.

## Configuration

| Key | Default | Description |
|---|---|---|
| `MAIL_RECIPIENTS` | — | Destination mailbox(es) |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`, `SMTP_SUBJECT_PREFIX` | — | Mail relay and subject prefix |
| `MAIL_SCORE_THRESHOLD` | `80` | Score above which a noise alert escalates |
| `GRAY_SCORE_THRESHOLD` | `90` | Score above which a grey alert mails without judge |
| `OMNI_TRIAGE_GRAY_DEFAULT` | `drop` | `mail` sends grey alerts when the judge fails transiently |
| `ASSET_CRITICAL_REGEX` | empty | Entity pattern of critical assets |
| `KILLCHAIN_COUNT`, `KILLCHAIN_WINDOW` | `4`, `1800` | Distinct detection types and window (seconds) for a kill-chain |
| `TRIAGE_DEDUP_SECONDS` | `3600` | Dedup window for mailed alerts |
| `TRIAGE_DEDUP_GRAY_SECONDS` | `TRIAGE_DEDUP_SECONDS` | Dedup window for grey alerts |
| `GRAY_STORM_CAP_PER_HOUR` | `0` (off) | Max grey mails per detection per hour |
| `GRAY_BATCH` | `1` | `1` sends grey alerts in the hourly batch |
| `DIGEST_TITLES_REGEX` | four heuristic detections | Grey titles always sent to the digest |
| `DIGEST_ENTITY_RULES` | empty | `title regex\|entity regex;…` known administration routed to the digest |
| `TRIAGE_FP_ENTITIES` | empty | Exact entities always dropped (never Critical) |
| `FP_DEFAULT_TTL_DAYS` | `30` | Lifetime of a false positive learned from the console. A rule created while the console setting `DLP_CASES_ENABLED` is on carries the mark `no_dlp`: the triage never applies it to a DLP alert, which it recognises from the alert itself (title of the event definition, `dlp_*` fields) |
| `TRIAGE_TOKEN` | generated by `38-alert-triage.sh` | Shared secret expected in the `X-Triage-Token` header of every write (alerts, `/fp`) |
| `TRIAGE_AUTH_REQUIRED` | `0` | `1` refuses every write (HTTP 403) while `TRIAGE_TOKEN` is empty; `0` accepts them all in that case |
| `OMNI_FP_V4` | `1` | Exact false-positive signatures on the whole backlog |
| `OMNI_RODAGE`, `OMNI_RODAGE_REGLES`, `OMNI_RODAGE_*` | see [Detections](detections.md#burn-in-rollout-of-new-detections) | Burn-in |
| `OMNI_V5_JUGE` and `OMNI_V5_JUGE_*`, `OMNI_LLM_*`, `LLM_PAUSE_SECONDS` | `cloud`, `3600` | Grey-zone judge |
| `OMNI_V5_KEV`, `OMNI_V5_KEV_ECARTEES`, `OMNI_V5_KEV_EXCLURE` | `1`, `1`, health patterns | KEV escalation |
| `OMNI_V5_DIGEST` | `1` | Burn-in and indicator sections in the digest |
| `OMNI_SEAL_V5`, `OMNI_SEAL_MAIL_DUREE_MIN`, `OMNI_SEAL_RAPPEL_MIN`, `OMNI_SEAL_MAIL_CLASSES` | `1`, `240`, `480`, `critical` | Physical alarms: digest unless a critical alarm stays open, then one mail and a reminder |
| `SEAL_QA_SITE` | test site name | Alerts of this site stay in the console |
| `OMNI_MAIL_CHARTE` | `v3` | Mail template |
| `OMNI_TRIAGE_ASYNC` | `1` | `0` restores synchronous processing |

All keys are re-read for every alert: changes apply without a restart, except code updates.

## Operating it

1. Health and recent decisions:
   ```bash
   systemctl is-active omni-alert-triage
   journalctl -u omni-alert-triage --since -1h -o cat | tail
   curl -s http://127.0.0.1:8089/stats
   ```
2. Decisions of the last 24 hours in Graylog: `event_source:alert_triage`, grouped by
   `triage_decision` and `alert_title`.
3. Put a detection in burn-in for two weeks, without restart:
   ```bash
   sudoedit /etc/omni-alert-triage.env   # OMNI_RODAGE_REGLES=…;OMNI - <title prefix>|YYYY-MM-DD
   ```
4. List learned false positives: `curl -s http://127.0.0.1:8089/fp`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Graylog logs "Failed permanently to execute notification" for the triage | Service down or restarting | `systemctl status omni-alert-triage`; Graylog retries |
| Every grey alert says `llm_erreur:pause` | Judge unavailable (credit, network) | Choose `OMNI_V5_JUGE=local` or `off`; behavior stays safe |
| A detection mails every hour for the same evidence | Window longer than the dedup window | Raise `TRIAGE_DEDUP_SECONDS` or shorten the definition window |
| Nothing in the digest on Monday | Digest runs Monday to Friday 08:00 | Check `systemctl list-timers omni-alert-digest.timer` |
| New detection mails on day one | Not in burn-in | Add its title prefix to `OMNI_RODAGE_REGLES` |

## Security notes

> [!CAUTION]
> Never add a Critical pattern to the noise list or to a false-positive rule: the triage
> guarantees that Critical alerts always mail. Fix the detection logic instead.

- `/etc/omni-alert-triage.env` holds secrets (judge key, signing secret, token): mode 600, never copied.
- Action links are HMAC-signed and time-boxed (24 hours for "block IP").
- The service listens on the loopback only and requires the shared token header.

## Related

- [Detections](detections.md)
- [Threat intelligence](threat-intelligence.md)
- [Response and SOAR](response-and-soar.md)
- [SOC console](soc-console.md)

---
<p align="center"><a href="threat-intelligence.md">← Previous: Threat intelligence</a> · <a href="README.md">Documentation hub</a> · <a href="dashboards.md">Next: Dashboards →</a></p>
