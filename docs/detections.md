# Detections

> How Omni SIEM turns normalized logs into ATT&CK-mapped alerts, how new rules are burned in, and how the catalog is kept honest.

| | |
|---|---|
| **Audience** | SOC analyst · Detection engineer · Platform admin |
| **Components** | Graylog pipelines and event definitions, `tools/omni-v3/`, `tools/omni-v5-ad/`, `tools/omni-v5-ti/`, `tools/detections-v6/`, `tools/omni-site-detections.py`, `tools/omni-detection-validate.py`, `tools/maj-detections-2026-11.py`, `omni-detection-validate.timer` |
| **Configuration** | `/etc/omni-alert-triage.env` (`OMNI_RODAGE_*`), `/etc/omni-v5-ad/site.json`, `/etc/omni-siem/detections.json` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Detection layers](#detection-layers)
- [Burn-in (rollout) of new detections](#burn-in-rollout-of-new-detections)
- [Tuning and exclusions](#tuning-and-exclusions)
- [ATT&CK coverage](#attck-coverage)
- [Continuous validation](#continuous-validation)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Detection catalog](#detection-catalog)
- [Related](#related)

## Overview

A detection is a Graylog **event definition** (an aggregation over one or more streams) fed by
**pipeline rules** that normalize vendor fields and stamp tags such as `alert_tag`, `v3_tag`,
`v5_tag` or `ti_*`. Every definition carries a priority (1 informational, 2 high, 3 critical),
a per-entity `group_by` key and one or more notifications. Mail never leaves Graylog directly:
the definitions that deserve a human are wired to the triage service, which scores, deduplicates
and batches them (see [Triage and alerting](triage-and-alerting.md)).

Why layers instead of one big rule set: each layer was added without touching the previous one,
with its own pipeline stage, title prefix, build script and rollback. A faulty layer can be
removed by name without collateral damage.

## How it works

```mermaid
flowchart LR
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
  S[Windows Security / Sysmon / FortiGate / M365 / ESET / ...]:::src --> I[Inputs and streams]:::ingest
  I --> N[Normalization pipelines<br/>stages 0-10]:::proc
  N --> E[Enrichment: accounts, GeoIP,<br/>threat intel stage 19, ATT&CK stage 20]:::proc
  E --> FP[False-positive allowlist<br/>stage 25: fp_signature]:::proc
  FP --> L[Detection layers<br/>core, v3 stage 40-41, v5 stage 45]:::detect
  L --> D[Event definitions<br/>aggregation, group_by, threshold]:::detect
  D -->|HTTP notification| T[omni-alert-triage]:::respond
  D -->|SOAR notification| X[omni-soar blocklist]:::respond
  D --> C[SOC console and dashboards]:::ui
```

1. Pipelines normalize each source to common fields (`user`, `host`, `src_ip`, `dest_ip`,
   Windows `winlogbeat_winlog_event_data_*`).
2. Detection rules evaluate one message at a time and stamp a tag (for example
   `v5_tag:adcs_modele_ca`) plus context fields (`v5_entite`, `v5_mitre`, `v5_detail`).
3. Event definitions aggregate tagged messages over a window (`search_within_ms`) on a schedule
   (`execute_every_ms`) and fire when the condition holds (usually `count() >= N`) per
   `group_by` key.
4. The resulting event is stored in `gl-events` and sent to the configured notifications.

> [!IMPORTANT]
> Graylog searches the **event timestamp**, not the reception time. A source whose logs arrive
> late (Microsoft 365 audit records arrive about 85 minutes after the fact) needs a window
> longer than its ingestion delay, otherwise late messages fall outside every window and are
> never evaluated. The Microsoft 365 definitions use five-hour windows for that reason.

## Detection layers

| Layer | Title prefix | Pipeline | Build and rollback | What it covers |
|---|---|---|---|---|
| Core | `OMNI - ` | per-source pipelines, "Detections extra 2/3/4", "Detection AD", "Allowlist FP" | numbered installer scripts (`13-graylog-alerts.sh`, `47-…`, `80-…`, `85-…`, `86-…`, `87-…`) | Broad catalog: credential access, persistence, defense evasion, lateral movement, M365, WAF, VPN, health |
| v3 | `OMNI v3 - ` | "OMNI v3 - Detections et correlation" (stages 40-41) | `tools/omni-v3/` | gMSA password read, weak Kerberos encryption, firewall administration from a public IP or with the local admin account, unremediated EDR threats, backup tampering, EDR + admin logon correlation |
| v5 AD/M365 | `OMNI v5 - AD`, `OMNI v5 - M365` | "OMNI v5 - Detections AD et M365" (stage 45) | `tools/omni-v5-ad/` | Kerberoasting with AES tickets, AS-REP preparation, DCSync and Shadow Credentials outside the exact sync account, AD CS SAN abuse and template/CA changes, services on tier-0 servers, sensitive GPO links, LSASS reads outside a strict allowlist, deception, mailbox forwarding and inbox rules, MFA fatigue |
| v5 TI | `OMNI v5 - TI` | "OMNI v5 - TI enrichissement" (stage 19) | `tools/omni-v5-ti/` | Matches against Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar and Tor exit nodes (see [Threat intelligence](threat-intelligence.md)) |
| v6 | `OMNI v6 - ` | none (queries on normalized fields) | `tools/detections-v6/v6_build.py`, catalog `objets-graylog/v6/omni-v6-detections.json` | Rogue domain controller (DCShadow), firewall disabled from the command line, mass account disabling or deletion, PsExec/Impacket-style remote services, BITS downloads |
| Site-driven | `OMNI v5 - ` | per site | `tools/omni-site-detections.py` | Portable catalog deployed only for the sources a site declares (see below) |

### Site-driven deployment

`tools/omni-site-detections.py` deploys `objets-graylog/detections-site/catalogue.json`
according to `/etc/omni-siem/detections.json` (outside Git, mode 600, template
`objets-graylog/detections-site/site.exemple.json`). A definition is scheduled only when every
check passes: the source stream received messages in the last 24 hours, witness events prove
the required audit policy is on, site parameters are filled in, synthetic samples pass the
pipeline simulator, and a 30-day replay through the scheduler gives at most five firings per
day. Otherwise it is created disabled, with the reason in its description.

```bash
python3 tools/omni-site-detections.py valider                 # offline, CI
python3 tools/omni-site-detections.py plan
python3 tools/omni-site-detections.py appliquer-regles --simuler
python3 tools/omni-site-detections.py rejeu --jours 30
python3 tools/omni-site-detections.py appliquer-definitions --simuler
python3 tools/omni-site-detections.py verifier                # exit code 1 on any defect
python3 tools/omni-site-detections.py retour --simuler        # rollback by ID
```

## Burn-in (rollout) of new detections

A new detection has never met production data. Burn-in sends its alerts to the daily digest
for a fixed period instead of mailing them one by one, so the rule can be corrected before it
reaches the inbox.

| Mechanism | Key | Behavior |
|---|---|---|
| Per-detection rules | `OMNI_RODAGE_REGLES` | `title prefix\|YYYY-MM-DD` entries separated by `;`. A matching alert goes to the digest (decision `rodage`) until that date, inclusive. **A Critical alert is never held back** by these rules. |
| Historical single prefix | `OMNI_RODAGE_PREFIXE`, `OMNI_RODAGE_JUSQUA`, `OMNI_RODAGE_IMMEDIAT` | Used for the first v5 rollout. Critical alerts matching the `OMNI_RODAGE_IMMEDIAT` regex bypassed it. |
| Master switch | `OMNI_RODAGE=0` | Disables every burn-in immediately (read on each alert, no restart). |

An alert in burn-in does not feed kill-chain correlation: an unproven rule must not build
incidents out of proven ones. The digest lists burn-in alerts in "Nouvelles détections en
rodage" with count, expected severity, entities and last occurrence.

**Exit criteria**, checked before the end date:

1. No firing at all: run the validator fixtures for the rule; silence alone is not proof.
2. Firings present: every entity in the digest is explained; recurring legitimate activity
   becomes a precise exclusion (see below), never a broader threshold on a Critical rule.
3. Severity confirmed: the title still matches the intended triage tier.

> [!NOTE]
> A detection that is *corrected* and suddenly matches much more (for example a case-sensitivity
> fix) can be put back in burn-in by adding its title prefix to `OMNI_RODAGE_REGLES`.

## Tuning and exclusions

Exclusions are a liability: each one is a place an attacker can hide. The model below keeps
them narrow, documented and reversible.

| Level | Where | Scope | Use it for |
|---|---|---|---|
| Rule logic | pipeline rule `when` clause | structural, generic | Behavior that is legitimate by construction (for example a certification authority publishing its own revocation lists) |
| Site parameters | `/etc/omni-v5-ad/site.json`, `/etc/omni-siem/detections.json` | site-specific values | Exact account or host names (sync account, domain controllers, CA computer account) |
| False-positive signatures | pipeline "OMNI - Allowlist FP" (stage 25) | account + host + process | Proven recurring false positives; sets `fp_signature` and removes `alert_tag`, the message stays searchable with `_exists_:fp_signature` |
| Triage | `omni-alert-triage` | mail decision only | Known administration activity routed to the digest, learned false positives from the console (time-boxed, never applied to Critical) |

Rules for every exclusion:

- prove the false positive on real data first (replay or digest), then exclude the **smallest**
  combination of fields that describes it;
- never exclude a whole host, subnet or account from a Critical detection;
- keep site values out of the repository: the public code holds the logic, the site file holds
  the names;
- record why and when in the rule comment, and keep the rollback (`retour.sh`) next to the change.

## ATT&CK coverage

Each definition maps to a technique from its title (for example `- T1219`), from the
`v5_mitre`/`v3_mitre` field its rule stamps, or from the `alert_tag` lookup used by the
"Enrichissement ATT&CK" pipeline. The catalog below lists the mapped technique per definition:
148 of 247 definitions carry one, covering 87 distinct techniques.

Gaps that still matter for an Active Directory and Microsoft 365 estate, and why they remain open:

| Technique | Gap | What is needed |
|---|---|---|
| T1550.002 / T1550.003 Pass-the-Hash / Pass-the-Ticket | No reliable signal on logon events alone | Correlation of 4624 logon type 9 / NTLM with endpoint process data |
| T1539 Steal Web Session Cookie | Token replay is invisible in audit logs | Entra ID sign-in risk data |
| T1530 Data from Cloud Storage | SharePoint/OneDrive mass download not modeled | `FileDownloaded` volume per user |
| T1546.003 WMI Event Subscription | Sysmon events 19-21 not collected | Collect Sysmon 19/20/21 |
| T1072 Software Deployment Tools | RMM and EDR console actions not logged | Collect RMM and EDR management audit trails |
| T1557.001 LLMNR/NBT-NS poisoning | No network sensor | NDR on UDP 5355/137 |

The v6 layer closed T1207, T1562.004, T1531, T1569.002 (remote service execution) and T1197 with
sources already collected.

## Continuous validation

`tools/omni-detection-validate.py` runs every Monday (`omni-detection-validate.timer`), read-only,
and writes `/var/lib/omni-detection-validate/validation-detections-<date>.{md,json}` (symlinks
`dernier.md` and `dernier.json`).

| Check | What it proves |
|---|---|
| Static | every queried field is produced by some rule or source, grouping keys exist, notifications exist |
| Liveness | `vivante` (matches recently), `rare`, or `muette` (source alive, query silent on the long window) |
| Fixtures | synthetic documents in `tools/detection-validation/fixtures/*.json` replayed against the production query: the expected number of events and keys must come out |

Exit code 2 means at least one critical detection is broken; the unit then shows as failed.

`tools/maj-detections-2026-11.py` applies reviewed query corrections listed in
`tools/maj-detections-2026-11/cibles.json`: plan by default (diff plus 30-day match counts),
`--apply --sauvegardes DIR` to write after backup, `--rollback --sauvegardes DIR` to restore.
A production value that drifted from the recorded one blocks the target unless `--forcer`.

## Configuration

| Key | Default | Description |
|---|---|---|
| `OMNI_RODAGE` | `1` | `0` disables every burn-in |
| `OMNI_RODAGE_REGLES` | empty | Per-detection burn-in: `prefix\|YYYY-MM-DD;prefix\|YYYY-MM-DD` |
| `OMNI_RODAGE_PREFIXE` | `OMNI v5 -` | Historical single burn-in prefix |
| `OMNI_RODAGE_JUSQUA` | empty | End date (inclusive) of the historical burn-in |
| `OMNI_RODAGE_IMMEDIAT` | empty | Regex of Critical titles that bypass the historical burn-in |
| `compte_machine_ca` (`/etc/omni-v5-ad/site.json`) | — | Computer account of the certification authority, excluded only for its own AIA/CDP publications |

## Operating it

1. **Read the latest validation report** every Monday:
   ```bash
   sudo sed -n '1,40p' /var/lib/omni-detection-validate/dernier.md
   ```
2. **Plan a reviewed correction** before applying it:
   ```bash
   cd /opt/omni-siem/repository
   python3 tools/maj-detections-2026-11.py --vars 00-vars.env --fenetre-jours 30
   ```
3. **Deploy the v6 catalog** on a new site (plan first, then apply with a backup folder):
   ```bash
   python3 tools/detections-v6/v6_build.py --plan
   python3 tools/detections-v6/v6_build.py --appliquer --sauvegardes /var/backups/siem/v6-$(date +%Y%m%d-%H%M)
   ```
   Then add `OMNI v6 -|<end date>` to `OMNI_RODAGE_REGLES`.
4. **Roll back** the v6 catalog: `python3 tools/detections-v6/v6_build.py --retour --sauvegardes <same folder>`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| A rule never matches although the attack was simulated | Case-sensitive wildcard on a keyword field (`*anydesk*` misses `AnyDesk.exe`) | Use a Lucene regex with character classes (`/.*[aA][nN][yY].*/`) |
| Microsoft 365 detection silent while the audit shows the event | Window shorter than the ingestion delay | Use a window of at least five hours |
| The same alert every day at the same time | Scheduled legitimate job (for example CRL publication) | Exclude the exact actor + attribute + object in the rule logic |
| `SEARCH_ERROR: Aggregation search failed` in system events | OpenSearch search queue full or timeout during a load peak | Transient; Graylog retries the window. Investigate only if one definition fails repeatedly |
| Validator exit code 2 | A fixture of a critical detection no longer produces the expected event | Read `dernier.md`, fix the query, rerun |

## Security notes

> [!CAUTION]
> Never publish exclusion lists, protected targets, decoy or canary details. Deception
> detections are listed in the catalog without their details on purpose.

- Rules run with Graylog's privileges and see every message; keep rule logic free of secrets.
- Site files (`/etc/omni-v5-ad/site.json`, `/etc/omni-siem/detections.json`) are mode 600 and
  never committed.

## Detection catalog

Generated from the production event definitions (December 2026). Titles are the deployed
identifiers; host names are replaced by `<host>`, the site name by `<SITE_NAME>`. Route:
`triage` mail decision service, `teams` channel firehose, `soar` blocklist, `seal-teams`
physical-security channel, `push` console push.

| Layer | Detection (deployed title) | ATT&CK | Priority | Window / every (min) | Route | State |
|---|---|---|---|---|---|---|
| SEAL | OMNI - SEAL ACC-001 - Attribution d'un passe général (master key) | – | 3 | 10 / 10 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL ACC-002 - Attribution en masse de droits d'accès | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL ACC-003 - Création de badge | – | 1 | 15 / 15 | teams | enabled |
| SEAL | OMNI - SEAL ACC-004 - Réactivation de badge (Status ANN vers VAL) | – | 3 | 10 / 10 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL ACC-006 - Accès refusés répétés sur une porte | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL ACC-007 - Accès accordé hors plage horaire | – | 2 | 15 / 15 | teams | enabled |
| SEAL | OMNI - SEAL ACC-008 - Badge refusé hors plage horaire (tentative persistante) | – | 3 | 60 / 15 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL ALM-001 - Inhibition d'une alarme (IS_INHIBITED) | – | 3 | 10 / 10 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL ALM-003 - Intrusion physique (effraction porte/bouton panique) | – | 3 | 5 / 5 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL ALM-004 - Alarme intempestive/flood capteur | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL DMS-001 - Flux Audit interrompu (>15 min) | – | 3 | 15 / 15 | seal-teams+teams+triage | disabled |
| SEAL | OMNI - SEAL DMS-002 - Flux Accès interrompu (>15 min) | – | 3 | 15 / 15 | seal-teams+teams+triage | disabled |
| SEAL | OMNI - SEAL DMS-003 - Flux Alarmes interrompu (>15 min) | – | 3 | 15 / 15 | seal-teams+teams+triage | disabled |
| SEAL | OMNI - SEAL DMS-004 - Flux Audit interrompu sur site <host> (>15 min) | – | 3 | 15 / 15 | seal-teams+teams | disabled |
| SEAL | OMNI - SEAL DMS-005 - Flux Audit interrompu sur site <host> (>15 min) | – | 3 | 15 / 15 | seal-teams+teams | disabled |
| SEAL | OMNI - SEAL DMS-006 - Flux Accès interrompu sur site <host> (>15 min) | – | 3 | 15 / 15 | seal-teams+teams+triage | disabled |
| SEAL | OMNI - SEAL DMS-007 - Flux Accès interrompu sur site <host> (>15 min) | – | 3 | 15 / 15 | seal-teams+teams | enabled |
| SEAL | OMNI - SEAL DMS-008 - Flux Alarmes interrompu sur site <host> (>15 min) | – | 3 | 15 / 15 | seal-teams+teams+triage | disabled |
| SEAL | OMNI - SEAL DMS-009 - Flux Alarmes interrompu sur site <host> (>15 min) | – | 3 | 15 / 15 | seal-teams+teams | enabled |
| SEAL | OMNI - SEAL DQ-001 - Pont badge->AD non peuplé (détection d'identité aveugle) | – | 1 | 1440 / 1440 | teams | enabled |
| SEAL | OMNI - SEAL EVT-001 - Accès usager accordé (base corrélation/chasse) | – | 1 | 5 / 5 | none | enabled |
| SEAL | OMNI - SEAL EVT-002 - Badge inconnu/non enrôlé présenté | – | 2 | 10 / 10 | teams | disabled |
| SEAL | OMNI - SEAL HYP-001 - Brute force console (échecs d'authentification) | – | 3 | 10 / 10 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL HYP-002 - Brute force suivie d'un succès (même compte) | – | 3 | 15 / 15 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL HYP-003 - Connexion console d'administration (SealAdmin) | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL HYP-004 - Changement de profil en session (SwitchProfile) | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL HYP-005 - Connexion admin hors heures ouvrées | – | 3 | 15 / 15 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL HYP-006 - Export/téléchargement de journaux d'audit | – | 2 | 15 / 15 | teams | enabled |
| SEAL | OMNI - SEAL HYP-007 - Création/modification de compte ou de rôle | – | 3 | 10 / 10 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL HYP-008 - Modification des autorisations de profil | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL HYP-009 - Migration d'unité locale (reconfig contrôleur) | – | 2 | 15 / 15 | teams | enabled |
| SEAL | OMNI - SEAL HYP-010 - Modification d'objet physique (porte/commande) | – | 2 | 15 / 15 | teams | enabled |
| SEAL | OMNI - SEAL HYP-011 - Sessions simultanées multi-IP (même compte) | – | 2 | 10 / 10 | teams | enabled |
| SEAL | OMNI - SEAL HYP-012 - Compte console actif sur plusieurs sites (multi-site) | – | 2 | 30 / 30 | teams | enabled |
| SEAL | OMNI - SEAL SLA-001 - Alarme CRITIQUE non traitee au-dela du SLA | – | 3 | 2 / 2 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL SLA-002 - Alarme severe non traitee au-dela du SLA | – | 3 | 5 / 5 | seal-teams+teams+triage | enabled |
| SEAL | OMNI - SEAL ZON-001 - Rafale de refus d'acces dans une zone | – | 2 | 10 / 10 | teams | disabled |
| core | OMNI - AS-REP Roasting (compte sans pré-auth Kerberos) | T1558.004 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Abus AD CS / certificats (ESC1-ESC8) | T1649 | 3 | 30 / 30 | push+teams+triage | enabled |
| core | OMNI - Accès credentials GPP/SYSVOL (T1552.006) | T1552.006 | 3 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Accès massif à des fichiers sensibles (exfiltration?) | T1039 | 3 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Accès mémoire LSASS (vol de credentials) | T1003.001 | 2 | 10 / 10 | teams+triage | enabled |
| core | OMNI - AdminSDHolder modifié (persistance Tier-0) | T1098 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Ajout au groupe Administrateurs LOCAL (4732) | T1098 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Altération des journaux d'audit cloud M365 (T1562.008) | T1562.008 | 2 | 15 / 5 | teams+triage | enabled |
| core | OMNI - Anomalie d'autorite M365 (user inattendu) | T1098.001 | 1 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Anomalie de volume (z-score) | – | 3 | 90 / 90 | teams+triage | enabled |
| core | OMNI - Application Office lance un interpreteur (macro) | T1204.002 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Arrêt service de sécurité (précurseur ransomware) | T1489 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Authentification legacy M365 (bypass MFA) - T1078.004 | T1078.004 | 3 | 60 / 10 | teams+triage | enabled |
| core | OMNI - Backup config SIEM absent (>26h) | – | 3 | 1560 / 1560 | teams+triage | enabled |
| core | OMNI - Backup config SIEM en échec | – | 3 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Balayage de partages admin (>=3 hôtes / compte / 15 min) | T1021.002 | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Beaconing / C2 suspect (NDR) | T1071 | 2 | 420 / 420 | teams+triage | enabled |
| core | OMNI - Boucle reseau / STP (Aruba) | T1498 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Brute force M365 depuis l'étranger (spray cloud) | T1110 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Brute force SSH (Linux) | T1110 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Brute force admin switch (Aruba) | T1110 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Brute force coffre Vaultwarden (>=10 échecs / IP / 15 min) | T1555.005 | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - BunkerWeb : pic de blocages WAF (>=20 / IP / 10 min) | T1190 | 3 | 10 / 10 | teams+triage | enabled |
| core | OMNI - C2 connu contacte (IP malveillante abuse.ch/Feodo) | T1071 | 3 | 5 / 5 | teams+triage | enabled |
| core | (deception detection, details withheld) | T1078 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Centreon : hôtes DOWN dont les notifications sont coupées (récapitulatif) | – | 3 | 5 / 5 | triage | enabled |
| core | OMNI - Centreon : poller muet depuis plus d'1 h | – | 3 | 5 / 5 | triage | enabled |
| core | OMNI - Certificat SIEM expire bientôt (<45j) | – | 3 | 10080 / 10080 | teams+triage | enabled |
| core | OMNI - Certificat du parc expire bientôt | – | 3 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - Changement config switch (Aruba) | T1601.001 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Cohérence SIEM (sentinelle : fielddata, définitions en échec, SOAR, canal muet) | – | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Collecte des états (ESET, Tools, Centreon) en échec | – | 3 | 5 / 5 | triage | enabled |
| core | OMNI - Collecte des états (ESET, Tools, Centreon) sans passage depuis 75 min | – | 3 | 75 / 15 | triage | enabled |
| core | OMNI - Compte AD renommé (4781) | T1098 | 2 | 5 / 5 | teams | enabled |
| core | OMNI - Compte M365 à risque (Entra ID Protection) | T1078 | 3 | 120 / 120 | teams+triage | enabled |
| core | OMNI - Compte créé dans le domaine (4720) | T1136.001 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Compte privilégié réactivé (4722) | T1098 | 2 | 5 / 5 | teams | enabled |
| core | OMNI - Compte verrouillé (4740) | – | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Comptes/données <SITE_NAME> exposés (fuite / dark web) | T1589.001 | 3 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - Connexion compte admin (adm-*) hors heures ouvrées | – | 3 | 60 / 60 | triage | enabled |
| core | OMNI - Connexion géographique anormale (compte) | T1078 | 3 | 60 / 60 | teams+triage | enabled |
| core | OMNI - Contournement AMSI (patch mémoire PowerShell) | T1562.001 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Contournement UAC (élévation de privilèges) | T1548.002 | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Création de compte LOCAL (4720 hors DC) | T1136.001 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - DCSync suspect | T1003.006 | 3 | 5 / 5 | push+teams+triage | enabled |
| core | OMNI - Defender : détection ou désactivation | T1204.002 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Destruction des sauvegardes (vssadmin/wbadmin/bcdedit) | T1490 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Disque SIEM >80% (/data) | – | 3 | 390 / 390 | teams+triage | enabled |
| core | OMNI - Dump LSASS via comsvcs.dll MiniDump | T1003.001 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Dérive dépôt/production détectée | – | 3 | 10080 / 10080 | teams+triage | enabled |
| core | OMNI - Détournement IFEO (valeur Debugger) | T1574.012 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - ESET : détection/menace antivirus | T1059 | 2 | 15 / 15 | teams+triage | enabled |
| core | OMNI - ESET : protection désactivée ou suspendue sur un poste (attention requise) | – | 3 | 5 / 5 | triage | enabled |
| core | OMNI - Effacement de journal d'événements (wevtutil) | T1070.001 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Effacement de journaux Windows (anti-forensic) | T1070.001 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Entité à risque UEBA élevé (>=80) | – | 2 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - Exfiltration email via eDiscovery/export M365 (T1114.002) | T1114.002 | 2 | 60 / 10 | teams+triage | enabled |
| core | OMNI - Exfiltration par volume (flux sortant anormal) | T1048 | 2 | 120 / 120 | teams+triage | enabled |
| core | OMNI - Exploitation client : navigateur/PDF lance un interpreteur - T1203 | T1203 | 3 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Extraction NTDS.dit (vol base AD) | T1003.003 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Extraction NTDS.dit via ntdsutil IFM | T1003.003 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Exécution d'un binaire déposé via archiveur ou Outlook (T1204.002) | T1204.002 | 2 | 15 / 5 | teams+triage | enabled |
| core | OMNI - Exécution proxy via InstallUtil | T1218.004 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Exécution via WMI (process call create) | T1047 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Exécution à distance WMI (latéral) | T1047 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Force brute (>=10 échecs / compte / 10 min) | – | 3 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Force brute SUIVIE d'un succès (même compte / 15 min) | – | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Force brute portail VPN (>=30 échecs / IP / h) | – | 2 | 60 / 60 | soar+teams+triage | disabled |
| core | OMNI - FortiGate : balayage IKE (>=10 échecs phase 1 / IP / 6h) -> SOAR | – | 2 | 360 / 10 | soar | enabled |
| core | OMNI - FortiGate : virus / IPS | T1190 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - FortiManager : échecs de login admin (>=5 / 10 min) | T1110 | 3 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Fuite potentielle sur GitHub (données <SITE_NAME>) | T1552.001 | 3 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - HA FortiGate instable / out-of-sync (>=5 / membre / h) - ops | – | 2 | 60 / 10 | teams+triage | enabled |
| core | OMNI - Hôte go-dark (collecte interrompue >26h) | – | 2 | 90 / 90 | teams+triage | enabled |
| core | OMNI - Hôte à risque élevé (score MITRE cumulé / 1h) | – | 2 | 60 / 60 | teams+triage | enabled |
| core | OMNI - IP malveillante (Tor / Spamhaus) | T1071 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Incident critique (kill-chain corrélée) | – | 3 | 30 / 30 | teams+triage | disabled (retired, copy kept) |
| core | OMNI - Incident critique XDR (kill-chain corrélée) | – | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Indicateur de ransomware (suppression shadow copies) | T1486 | 3 | 5 / 5 | push+teams+triage | enabled |
| core | OMNI - Injection de processus (Sysmon 8/25) | T1055 | 2 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Intégrité des logs COMPROMISE (chaîne rompue) | – | 3 | 60 / 60 | push+teams+triage | enabled |
| core | OMNI - Kerberoasting (ticket Kerberos RC4 demande) | T1558.003 | 3 | 5 / 5 | teams+triage | enabled |
| core | (deception detection, details withheld) | T1005 | 3 | 5 / 5 | teams+triage | enabled |
| core | (deception detection, details withheld) | T1078 | 3 | 5 / 5 | teams+triage | enabled |
| core | (deception detection, details withheld) | T1558.003 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - LOLBin suspect (binaire système détourné) | T1218 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Logiciel d'acces distant non autorise (RAT/RMM) - T1219 | T1219 | 2 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Login SSL-VPN depuis IP malveillante ou Tor (T1133) | T1133 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Login admin hors segment admin (Aruba/EMS) | T1078 | 2 | 10 / 5 | teams+triage | enabled |
| core | OMNI - M365 : transfert mail externe EXISTANT (audit) | T1114.003 | 3 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - M365 Golden SAML / détournement de fédération (T1606.002) | T1606.002 | 2 | 15 / 5 | teams+triage | enabled |
| core | OMNI - M365 connexion réussie hors France | T1078 | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - M365 consentement OAuth applicatif | T1528 | 2 | 60 / 60 | teams+triage | enabled |
| core | OMNI - M365 délégation de boîte mail | T1098.002 | 2 | 300 / 15 | teams+triage | enabled |
| core | OMNI - M365 enregistrement appareil / méthode MFA (T1098.005) | T1098.005 | 3 | 60 / 10 | triage | enabled |
| core | OMNI - M365 force brute (>=10 échecs / compte / 30 min) | – | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - M365 modification de rôle privilégié | T1098 | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - M365 partage externe / lien anonyme | T1567 | 2 | 15 / 15 | teams+triage | enabled |
| core | OMNI - M365 suppression massive de fichiers (>=100 / compte / 15 min) | – | 2 | 15 / 15 | teams+triage | enabled |
| core | OMNI - M365 transfert mail vers domaine externe | T1114.003 | 3 | 300 / 15 | teams+triage | enabled |
| core | OMNI - MFA fatigue / push bombing M365 (>=5 refus / compte / 10 min) - T1621 | T1621 | 2 | 300 / 15 | teams+triage | enabled |
| core | OMNI - Malware sur endpoint (FortiClient AV) | T1204 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Masquerading : binaire système déplacé ou renommé (T1036.005) | T1036.005 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Modification d'un groupe privilégié | – | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Modification de GPO par un humain (5136) | T1484.001 | 3 | 60 / 60 | teams+triage | enabled |
| core | OMNI - Mouvement latéral WinRM (wsmprovhost -> recon) | T1021.006 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Mouvement latéral réussi (1 compte -> N hôtes) | T1021 | 2 | 90 / 90 | teams+triage | enabled |
| core | OMNI - NPS : refus d'accès en masse (>=10 / compte / 15 min) | – | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Neutralisation de Defender (tamper/exclusion) | T1562.001 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Nouveau pays pour un compte (first-seen) | T1078.004 | 3 | 60 / 60 | teams+triage | disabled |
| core | OMNI - Nouveau service installé (7045) | – | 2 | 10 / 10 | teams+triage | enabled |
| core | OMNI - PURGE D'URGENCE rétention (disque presque plein) | – | 3 | 390 / 390 | teams+triage | enabled |
| core | OMNI - Password spraying (>=8 comptes / IP / 10 min) | – | 3 | 10 / 10 | soar+teams+triage | enabled |
| core | OMNI - Password spraying Kerberos (>=6 comptes / IP / 10 min) | – | 3 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Persistance autorun malveillant (Run key) - T1547.001 | T1547.001 | 3 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Port-flap switch (Aruba) | – | 1 | 10 / 5 | teams+triage | enabled |
| core | OMNI - PowerShell suspect | T1059.001 | 2 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Protection endpoint desactivee (FortiClient) | T1562.001 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - RANSOMWARE : <SITE_NAME> nomme sur un site d'extorsion | T1657 | 3 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - RBCD : délégation contrainte ajoutée (T1098.005) | T1098.005 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Rapport hebdomadaire en échec | – | 3 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Reconnaissance Active Directory (nltest/dsquery/BloodHound) | T1087.002 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Reconnaissance LDAP (énumération annuaire) | T1087.002 | 3 | 60 / 60 | teams+triage | enabled |
| core | OMNI - Reconnaissance de l'antivirus/EDR (Security Software Discovery) - T1518.001 | T1518.001 | 2 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Robot d'analyse en panne (auto-supervision) | – | 3 | 60 / 60 | teams+triage | enabled |
| core | OMNI - SOAR : IP bloquée automatiquement | – | 3 | 10 / 10 | none | enabled |
| core | OMNI - SPN ajouté à un compte utilisateur (kerberoast ciblé) | T1558.003 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Sabotage de l'audit (journal Sécurité effacé / DSRM / SID-history) | T1562.002 | 3 | 5 / 5 | push+teams+triage | enabled |
| core | OMNI - Sauvegarde MongoDB absente (>26h) | – | 3 | 1560 / 1560 | teams+triage | enabled |
| core | OMNI - Sauvegarde MongoDB en échec | – | 3 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Sauvegarde quotidienne SIEM absente (>26h) | – | 3 | 1560 / 1560 | teams+triage | disabled |
| core | OMNI - Sauvegarde quotidienne SIEM en échec | – | 3 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Scan réseau interne (reconnaissance / latéral) | T1046 | 2 | 90 / 90 | teams+triage | enabled |
| core | OMNI - Service Windows installé (hors svchost) | T1543.003 | 2 | 60 / 60 | teams+triage | enabled |
| core | OMNI - Service exposé sur Internet (port à risque) | T1190 | 3 | 60 / 60 | teams+triage | enabled |
| core | OMNI - Service système lance un shell (exploitation) | T1068 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Shadow Credentials (msDS-KeyCredentialLink) | T1556 | 3 | 30 / 30 | push+teams+triage | enabled |
| core | OMNI - Silence Winlogbeat (0 log Windows / 15 min) | – | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Source de collecte silencieuse (SIEM aveugle) | T1562.001 | 3 | 30 / 30 | teams+triage | enabled |
| core | OMNI - Suppression du journal USN (fsutil, anti-forensique) | T1070 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Suppressions massives de fichiers (ransomware?) | T1485 | 3 | 10 / 10 | push+teams+triage | enabled |
| core | OMNI - Tentative sur compte désactivé | – | 2 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Tunnel sortant ngrok/cloudflared (Protocol Tunneling) - T1572 | T1572 | 2 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Tunneling DNS suspect (exfiltration) | T1071.004 | 2 | 120 / 120 | teams+triage | enabled |
| core | OMNI - Tâche planifiée créée (4698) | T1053.005 | 2 | 60 / 60 | teams+triage | enabled |
| core | OMNI - Tâche planifiée à charge offensive (4698) | T1053.005 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Téléchargement via certutil (LOLBin) | T1105 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Usage de credentials explicites (RunAs / latéral) | T1078 | 2 | 30 / 30 | teams+triage | enabled |
| core | OMNI - VIB rogue / script de démarrage ESXi (T1505.005) | T1505.005 | 2 | 15 / 5 | teams+triage | enabled |
| core | OMNI - VMware Tools arrêtés sur une VM allumée | – | 3 | 5 / 5 | triage | enabled |
| core | OMNI - VPN monté depuis l'étranger | – | 3 | 10 / 10 | teams+triage | enabled |
| core | OMNI - Veeam : job en échec ou avertissement | T1490 | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Version SIEM en retard (montee manuelle requise) | – | 2 | 1440 / 1440 | teams | enabled |
| core | OMNI - Violation port-security (Aruba) | T1200 | 2 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Vol Credential Manager Windows (cmdkey/vaultcmd) - T1555.004 | T1555.004 | 3 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Vol de ruche SAM/SYSTEM (reg save) | T1003.002 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Vulnerabilite critique sur endpoint (EMS) | T1190 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Vulnérabilité KEV exploitée (à patcher en urgence) | T1190 | 3 | 1440 / 1440 | teams+triage | enabled |
| core | OMNI - Vulnérabilité exploitée (KEV) sur une machine de dev | – | 3 | 1440 / 1440 | triage | enabled |
| core | OMNI - WAF : IP attaquante (>=20 blocages / IP / 6h) -> SOAR | T1190 | 2 | 360 / 10 | soar+teams | enabled |
| core | OMNI - WAF : scan applicatif (>=25 erreurs 404 / IP / 10 min) | – | 3 | 10 / 10 | teams | enabled |
| core | OMNI - WAF : scanner 404 récidiviste (>=150 / IP / 6h) -> SOAR | – | 3 | 360 / 30 | soar+teams | enabled |
| core | OMNI - Web shell (process web -> shell) | T1505.003 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - Zerologon suspecté (4742 par ANONYMOUS LOGON) | T1210 | 3 | 5 / 5 | teams+triage | enabled |
| core | OMNI - vCenter : compte de service a mot de passe expire (boucle d'authentification) | – | 2 | 360 / 360 | triage | enabled |
| core | OMNI - vSphere accès SSH/Shell ESXi | T1059 | 2 | 10 / 5 | teams+triage | enabled |
| core | OMNI - vSphere brute force (>=5 échecs / source / 10 min) | T1110 | 2 | 10 / 5 | teams+triage | enabled |
| core | OMNI - vSphere suppression de VM | T1485 | 3 | 10 / 5 | teams+triage | enabled |
| core | OMNI - Échec logon service/batch (compte de service cassé) | – | 3 | 15 / 15 | teams+triage | enabled |
| core | OMNI - Échecs AD + connexion M365 étrangère (même compte / 1 h) | T1078 | 3 | 60 / 60 | teams+triage | enabled |
| v3 | OMNI v3 - Connexion admin RDP vers un actif critique depuis un segment utilisateurs | – | 2 | 5 / 5 | teams+triage | disabled |
| v3 | OMNI v3 - Correlation : menace ESET + connexion admin sur le meme poste (1 h) | – | 3 | 60 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - ESET : menace NON remediee | T1204 | 2 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - ESET : menace NON remediee sur un actif critique | T1204 | 3 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - FortiGate : administration depuis une IP publique | T1133 | 3 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - FortiGate : echecs de connexion admin repetes (>=5 / source / 10 min) | T1110 | 2 | 10 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - FortiGate : usage du compte local admin | T1078.003 | 3 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - Kerberos : chiffrement faible (RC4/DES) reapparu | T1558 | 2 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - Lecture d'un mot de passe LAPS (hors équipe IT) | T1555 | 3 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - Lecture du mot de passe d'un gMSA par un compte utilisateur | T1003 | 3 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - Veeam : restauration lancee par un compte inattendu | T1005 | 2 | 5 / 5 | teams+triage | enabled |
| v3 | OMNI v3 - Veeam : suppression de job ou de sauvegarde | T1490 | 2 | 5 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD Accès mémoire LSASS hors liste stricte | T1003.001 | 3 | 10 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD CS : demande de certificat avec SAN différent du demandeur (ESC1/ESC6) | T1649 | 3 | 30 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD CS : modèle de certificat ou configuration de la CA modifiés | T1649 | 2 | 30 / 5 | teams+triage | enabled |
| v5 AD/M365 | (deception detection, details withheld) | T1558.003 | 3 | 5 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD DCSync par un compte machine non-DC ou un compte MSOL_ inconnu | T1003.006 | 3 | 5 / 5 | teams+triage | enabled |
| v5 AD/M365 | (deception detection, details withheld) | T1083 | 3 | 10 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD GPO sensible : lien sur domaine/DC ou GPO modifiée par SYSTEM | T1484.001 | 2 | 10 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD Kerberoasting AES (TGS vers un compte utilisateur à SPN) | T1558.003 | 2 | 10 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD Préparation AS-REP roasting (pré-authentification retirée) | T1558.004 | 2 | 10 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD Service installé sur un contrôleur de domaine ou une PKI | T1543.003 | 2 | 10 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - AD Shadow Credentials par SYSTEM ou un compte MSOL_ inconnu | T1556 | 3 | 5 / 5 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - M365 Mot de passe validé depuis l'étranger (MFA exigée) | T1621 | 2 | 300 / 15 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - M365 Rafale de défis MFA (fatigue MFA) | T1621 | 2 | 300 / 15 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - M365 Règle de boîte suspecte (étranger ou nom anormal) | T1564.008 | 2 | 300 / 15 | teams+triage | enabled |
| v5 AD/M365 | OMNI v5 - M365 Transfert de messagerie vers une adresse externe | T1114.003 | 2 | 300 / 15 | teams+triage | enabled |
| v5 TI | OMNI v5 - TI : acces a un hote ou une URL URLhaus en ligne (DNS, web, ESET) | – | 2 | 60 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : connexion sortante AUTORISEE vers un C2 Feodo | – | 3 | 10 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : connexion sortante autorisee vers une IP:port malveillante (ThreatFox/URLhaus, port identique) | – | 2 | 60 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : connexion vers un C2 Feodo BLOQUEE par le FortiGate | – | 2 | 60 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : hachage malveillant EXECUTE sur un poste (Sysmon 1/7) | – | 3 | 10 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : hachage malveillant vu hors execution (fichier Sysmon, ESET) | – | 2 | 60 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : resolution DNS d'un domaine ThreatFox | – | 2 | 60 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : trafic entrant accepte depuis un noeud de sortie Tor (INFO) | – | 1 | 60 / 5 | triage | enabled |
| v5 TI | OMNI v5 - TI : trafic sortant autorise vers un noeud de sortie Tor | – | 2 | 60 / 5 | triage | enabled |
| v6 | OMNI v6 - AD Contrôleur de domaine non autorisé (SPN de réplication posé par un compte utilisateur, DCShadow) - T1207 | T1207 | 3 | 10 / 5 | triage | enabled |
| v6 | OMNI v6 - AD Désactivations ou suppressions de comptes en masse (>=10 / compte / 15 min) - T1531 | T1531 | 2 | 15 / 5 | triage | enabled |
| v6 | OMNI v6 - Pare-feu Windows désactivé en ligne de commande - T1562.004 | T1562.004 | 2 | 10 / 5 | triage | enabled |
| v6 | OMNI v6 - Service distant de type PsExec / Impacket (cmd, __output, PSEXESVC) - T1569.002 | T1569.002 | 3 | 10 / 5 | triage | enabled |
| v6 | OMNI v6 - Téléchargement ou exécution par BITS (bitsadmin) - T1197 | T1197 | 2 | 10 / 5 | triage | enabled |

## Related

- [Threat intelligence](threat-intelligence.md)
- [Triage and alerting](triage-and-alerting.md)
- [Response and SOAR](response-and-soar.md)
- [Dashboards](dashboards.md)

---
<p align="center"><a href="backup-and-restore.md">← Previous: Backup and restore</a> · <a href="README.md">Documentation hub</a> · <a href="threat-intelligence.md">Next: Threat intelligence →</a></p>
