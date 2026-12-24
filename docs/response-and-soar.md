# Response and SOAR

> How Omni SIEM turns a detection into a containment action: an automatic, self-expiring IP blocklist for the firewalls, and a graduated, human-approved response service for hosts and identities that stays in simulation until each action is explicitly switched to live.

| | |
|---|---|
| **Audience** | SOC analyst · SOC administrator · Network admin · Security reviewer |
| **Components** | `omni-soar`, `omni-soar-expire`, `omni-soar-exclusions`, `omni-soar-rapport`, `omni-soar-debloquer`, `omni-soc-actions`, `omni-v5-reponse`, `oms-xdr` responder, `oms-graph` responder |
| **Configuration** | `/etc/omni-soar/soar.env`, `/etc/omni-soar/exclusions-statiques.txt`, `00-vars.env` (`SOAR_*`), `/etc/omni-v5-reponse/reponse.env`, `/etc/omni-v5-reponse/cibles-protegees` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [SOAR blocklist (live)](#soar-blocklist-live)
- [Graduated response service (simulation)](#graduated-response-service-simulation)
- [Playbooks](#playbooks)
- [Safeguards](#safeguards)
- [Audit trail](#audit-trail)
- [Incident handling workflow](#incident-handling-workflow)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Simulation to live: switch by switch](#simulation-to-live-switch-by-switch)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Response is where a SIEM can do the most good and the most harm. A wrong block cuts a remote employee off; a wrong account
disable stops a payroll run; isolating a domain controller takes the whole company down. Omni SIEM therefore splits
response into two families with very different trust levels:

| Family | Targets | Trigger | State |
|---|---|---|---|
| **SOAR blocklist** ([SOAR](glossary.md)) | Public IP addresses only | Threshold detections, analyst button in mail or console | **Live**, self-expiring, reversible |
| **Graduated response** (`omni-v5-reponse`) | Hosts, AD accounts, Entra ID sessions, IPs | Analyst request, playbook level, user answer "it was not me" | **Simulation**: everything is validated, journaled and described, nothing is executed |

The rule behind the split: an action that can only hurt an attacker's IP for 24 hours can be automatic; an action that
touches people, identities or endpoints needs a human, a second pair of eyes, a timer and an undo path.

> [!IMPORTANT]
> `omni-v5-reponse` contains **no** ESET, Active Directory, Microsoft Graph, FortiGate or SMTP client. Live execution is
> not a configuration flag: it requires new code, dedicated least-privilege identities and an explicit decision per action
> (see [Simulation to live](#simulation-to-live-switch-by-switch)). Any other value than `simulation` stops the service.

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

  DET[Graylog event definitions]:::detect --> SOAR[omni-soar :8088]:::respond
  SOAR --> FEED[(blocklist.txt)]:::store
  FEED -->|poll every 2 min| FG[FortiGate threat feed]:::src
  XDR[oms-xdr incidents]:::detect --> REQ
  MAIL[Alert mail / console]:::ui --> REQ[omni-v5-reponse :8091]:::proc
  USER[User answer: not me]:::ui --> REQ
  REQ -->|one-time link or 1 click| VAL{SOC administrator}:::ui
  VAL -->|approve| SIM[Simulated execution + timer]:::respond
  SIM --> AUD[(audit.jsonl SHA-256 chain + GELF)]:::store
  SIM -->|deadline| EXP[auto-undo or reminder]:::respond
```

1. Detections feed `omni-soar` (IP blocking) through a Graylog HTTP notification, and analysts or users feed
   `omni-v5-reponse` (everything else).
2. The SOAR applies its safeguards and publishes the IP in a text feed that every firewall reads.
3. The response service checks every step of a request against hard-coded and site safeguards, then waits for a SOC
   administrator other than the requester.
4. On approval, simulation records what *would* have happened, starts the timer of temporary actions, and writes a
   hash-chained audit entry plus a GELF event.
5. At the deadline, a temporary action is undone automatically (`annuler`) or the SOC is reminded to decide (`rappeler`).

## SOAR blocklist (live)

The SOAR keeps the firewalls free of credentials: the SIEM never logs into a FortiGate. It only publishes a list that the
firewalls pull.

| Element | Role |
|---|---|
| `omni-soar` (service, `127.0.0.1:8088`) | Receives Graylog notifications (`POST /block` also accepts manual requests), applies safeguards, writes `/var/lib/omni-soar/blocklist.json` and the served feed `/var/www/siem-kit/soar/blocklist.txt` (`/kit/soar/blocklist.txt`) |
| FortiGate external connector | Reads the feed every 2 minutes; a local-in deny policy and a WAN deny policy at the top of the rule base use it |
| `omni-soar-expire` (timer, every hour at :30) | Removes expired entries and rewrites the feed |
| `omni-soar-exclusions` (timer, every hour at :10) | Recomputes dynamic exclusions: every IP with a successful VPN or Microsoft 365 sign-in over the last `SOAR_EXCL_JOURS` days |
| `omni-soar-rapport` (timer, daily 08:05) | HTML summary of blocks, expiries and exclusions |
| `omni-soar-debloquer <ip> [--exclure "reason"]` | Manual unblock (and optional permanent exclusion) |
| `omni-soc-actions` (path unit + 5-minute timer) | Executes unblock requests queued by the console (`/var/lib/omni-mobile/soc-requests/pending`), capped at 30 per hour, logged in `/var/log/omni-soc-actions.log` |
| `omni-siem-coherence` | Raises `soar_fg_ne_lit_plus` when a firewall has not read the feed for 15 minutes and `soar_flux_fige` when the feed stops moving |

Safeguards of the blocklist: never a private, loopback, link-local or reserved address; never an address listed in the
static exclusions (sites, partners, mail relays) or in the dynamic exclusions; a minimum number of hits, higher for
countries listed in `SOAR_PAYS_NORMAUX`; a cap on simultaneous entries; automatic expiry after `SOAR_TTL_HOURS`. Detections
listed in `SOAR_DETECTIONS_SIMULATION` are journaled but never blocked, which is how a new detection is burned in.

Alert mails carry a signed **Block IP** link (HMAC, 24-hour validity) for the first public IP of the alert. It opens a
confirmation page; the block happens only after the click, and still goes through every SOAR safeguard.

## Graduated response service (simulation)

`omni-v5-reponse` listens on `127.0.0.1:8091` and is published by nginx under `/m/reponse/`. It reuses the console
session: the cookie is verified by asking `omni-mobile-api` (`GET /m/api/me`), so the service never holds the session secret.

**Request.** An analyst creates a request from the console (one action or one level of a playbook), from the plain form
`/m/reponse/proposer`, or indirectly when a user answers "it was not me" to a confirmation. Each step is checked against
the safeguards; refused steps are kept, displayed and never executed. Validators receive a notification with a one-time
link valid 15 minutes (notifications are simulated, see [SOC interactions](soc-interactions.md)).

**Approval.** A member of `SOC_ADMINS` with the console role *administrateur* approves either from the link (one click on
the confirmation page) or from the console (one click per request). With `REPONSE_SEPARATION=1`, the validator must differ
from the requester. Safeguards are evaluated again at approval time: the situation may have changed in 15 minutes.

**Temporary actions.** Reversible containment steps carry a duration and a deadline mode:

| Action | Level | Default / maximum | At the deadline |
|---|---|---|---|
| `bloquer_ip_fortigate` | 2 | 24 h / 168 h | `annuler` (auto-undo) |
| `isoler_poste_eset` | 2 | 4 h / 72 h | `rappeler` (reminder, stays in place) or `annuler` |
| `desactiver_compte_ad` | 3 | 8 h / 72 h | `rappeler` or `annuler` |
| `revoquer_sessions_entra`, `forcer_changement_mdp` | 2 | — | not reversible, no timer |
| `confirmer_utilisateur`, `surveiller_entite` | 1 | — | no timer |

The default for hosts and accounts is a **reminder**, not an automatic undo: re-enabling a compromised account because
nobody looked at it in time would hand it back to the attacker. Administrators can **lift** or **extend** an active action
(up to the maximum) at any time. A background task runs every 30 seconds.

## Playbooks

Each playbook groups the steps of three levels — **1 Verify**, **2 Contain (reversible)**, **3 Contain hard** — plus a
manual checklist. The console proposes the playbook that matches the correlation rule of the incident.

| Playbook | Typical triggers | Level 1 | Level 2 | Level 3 |
|---|---|---|---|---|
| `PB-ID-CONNEXION` Unusual sign-in | impossible travel, sign-in from abroad | ask the user, watch | revoke sessions, force password change, block IP | disable account |
| `PB-ID-MFA` New MFA method or device | MFA registration, MFA fatigue | ask the user | revoke sessions, force password change | disable account |
| `PB-MAIL-REGLE` Mailbox rule, forward, delegation | external forward, hiding rule | call the user, watch | revoke sessions, force password change | disable account |
| `PB-OAUTH` OAuth consent | consent to an application | ask the user | revoke sessions | — |
| `PB-PRIV` Privilege change | privileged group, local admin | ask the author | manual removal | disable account (never admin accounts) |
| `PB-CRED` Credential abuse | brute force then success, spraying | ask the user, watch | block IP, force password change, revoke sessions | disable account |
| `PB-POSTE` Endpoint threat | LSASS access, ransomware, C2, malware | watch | isolate host | isolate host, disable account, revoke sessions |
| `PB-IP-EXT` Hostile external IP | scanning, web attacks | — | block IP | — |

Every correlation rule observed over a 30-day window maps to one playbook, so every incident has a suggested next step.

> [!NOTE]
> Older response engines remain in recommendation mode and are not wired to execution: the `oms-xdr` responder (only
> `block_fortigate` can be armed, through the SOAR) and the `oms-graph` responder (double lock `OMNI_SENTINEL_ARM=1`,
> identity actions never armed). `omni-v5-reponse` is the single human-approved gateway for future live actions.

## Safeguards

Safeguards are layered; a target refused by any layer is refused.

| Layer | Content | Can be disabled? |
|---|---|---|
| Generic, in code | domain-controller name patterns, the SIEM itself, built-in accounts, `adm-*` accounts, service and sync account patterns, gMSA and computer accounts, MAC-address (NAC) accounts, break-glass names, private IPs | No |
| Site file `cibles-protegees` | domain controllers (`dc`, `ip`), protected public IPs (`ip-publique`), infrastructure host patterns (`hote-rx`), service accounts (`compte`), decoy accounts (`leurre`) | No: the service refuses to start without a valid file |
| Rate limits and caps | 10 requests per 5 minutes per analyst, 3 account disables per hour, 20 active temporary actions | Values only |
| Process | separation of duties, one-time links, CSRF tokens, Origin checks, internal networks only | `REPONSE_SEPARATION` only |

Decoy accounts are refused with a dedicated reason and are never contacted: touching a honeytoken would destroy the
detection it exists for. The site file stays outside the repository; the model is
[`cibles-protegees.exemple`](../tools/omni-v5-reponse/cibles-protegees.exemple).

## Audit trail

Every step — request, safeguard refusal, approval, refusal, simulated execution, deadline, undo, extension, simulated
notification — is written twice:

- `audit.jsonl` in the service state directory: append-only, each entry carries `seq`, `prev` and `hash` (SHA-256 of the
  entry), so any edit or deletion breaks the chain; the console **Journal** tab verifies the whole chain;
- a GELF message with `event_source=reponse`, `reponse_etape`, `action`, `cible`, `demandeur`, `valideur`, `mode`,
  `aurait_fait` and `execute=non`. Search: `event_source:reponse`.

## Incident handling workflow

The platform covers the technical part of an incident procedure; roles, escalation criteria and communication belong
to the organization's own procedure. The table maps each step to the [ISO 27001](glossary.md#iso-27001):2022 Annex A
control it supports and to the place where the analyst works.

| Step | Control | Where | What happens |
|---|---|---|---|
| Detect | A.5.24 Preparation | Detections, oms-xdr correlation | Event definitions and behavioral robots raise alerts; correlation groups them into incidents with a risk score and the ATT&CK tactics in sequence. |
| Notify | A.5.24 | Triage | One triage service scores, deduplicates and batches alerts, then sends a mail, an hourly batch or a digest line. See [Triage and alerting](triage-and-alerting.md). |
| Assess and decide | A.5.25 Assessment | Console **Incidents**, **Entities** | The analyst reads the attack narrative, the entity risk and the evidence, then records *false positive*, *true positive (handled)* or escalates. Escalate when the technique is critical (credential dumping, ransomware, DCSync), a privileged account is involved, the entity score is 80 or more, or several tactics follow each other. |
| Respond | A.5.26 Response | SOAR, graduated response | Hostile public IPs are blocked automatically with a time limit; identity and endpoint actions are proposed as playbooks and validated by a second person. Manual containment (disable the account, isolate the host, revoke sessions), eradication (persistence, vulnerability, password reset) and recovery follow the site procedure. |
| Collect evidence | A.5.28 Evidence | Graylog, integrity chain | The raw `message` field is retained; an export can be sealed with `sha256sum` and attested with `omni-integrity --verify` to establish the chain of custody. See [Security model](security-model.md#log-integrity). |
| Learn | A.5.27 Lessons | Detections, triage | Recurring false positives become false-positive rules or threshold changes; weekly and monthly reports consolidate trends for the management review. |

> [!TIP]
> Pivot on the `identity` field to follow one person across directory, Microsoft 365, VPN and endpoint sources, and on
> `src_hostname` to resolve an internal IP to a host.

## Configuration

`/etc/omni-v5-reponse/reponse.env` (no secret, mode 644). Model: [`reponse.env.exemple`](../tools/omni-v5-reponse/reponse.env.exemple).

| Key | Default | Description |
|---|---|---|
| `REPONSE_MODE` | `simulation` | Only accepted value |
| `REPONSE_PORT` | `8091` | Loopback port (bind address is hard-coded) |
| `REPONSE_HOTES` | — | Host names accepted in `Origin`/`Referer` |
| `REPONSE_BASE_URL` | — | Public base URL used in links |
| `REPONSE_RESEAUX` | `10.0.0.0/8,127.0.0.1/32` | Source networks accepted (real client IP from nginx) |
| `REPONSE_DOMAINES_UPN` | — | Managed UPN domains; guests and partners are refused |
| `REPONSE_CIBLES` | `/etc/omni-v5-reponse/cibles-protegees` | Site safeguards file (mandatory) |
| `REPONSE_SEPARATION` | `1` | Validator must differ from requester |
| `REPONSE_DEMANDES_MAX_5MIN` | `10` | Requests per analyst per 5 minutes |
| `REPONSE_DESACTIVATIONS_MAX_HEURE` | `3` | Account disables per hour |
| `REPONSE_ACTIONS_ACTIVES_MAX` | `20` | Simultaneous temporary actions |
| `REPONSE_EXPIRATION_AUTO` | `1` | Background deadline task |
| `REPONSE_NOTIFICATIONS` | `simulation` | Only accepted value (outbox, no sending) |
| `REPONSE_OS_URL`, `REPONSE_GRAPHE`, `REPONSE_SOAR_ETAT` | local defaults | Read-only context sources |

SOAR settings live in `/etc/omni-soar/soar.env` (`SOAR_MODE=actif|simulation`, `SOAR_MIN_HITS_PAYS_NORMAL`,
`SOAR_PAYS_NORMAUX`, `SOAR_EXCL_JOURS`, `SOAR_MAIL_TO`, `SOAR_DETECTIONS_SIMULATION`) and in `00-vars.env`
(`SOAR_MIN_HITS`, `SOAR_MAX`, `SOAR_TTL_HOURS`, `SOAR_WHITELIST`). Model: [`soar.env.exemple`](../soar-v2/soar.env.exemple).

### Authenticate the block route (optional)

`omni-soar` listens on the loopback interface only, and by default accepts every local caller of `POST /block`.
Three optional settings of `/etc/omni-soar/soar.env` close that route. The file is read again at every call, so a
change needs no restart.

| Setting | Default | Effect |
|---|---|---|
| `SOAR_AUTH` | `off` | `observe` accepts every call and records the callers that send no valid token (`auth_absente` in `decisions.log` and in the SIEM, one line per caller and per five minutes). `token` refuses them with HTTP 403 (`auth_refusee`). Any other value counts as `token`. |
| `SOAR_TOKEN` | *(empty)* | Shared secret expected in the `X-Soar-Token` header. With `SOAR_AUTH=token` and no token, every call is refused. Write the line without a trailing comment. |
| `SOAR_MANUAL_FORCE` | `1` | `0` makes a manual block respect the exclusion lists even when the caller sends `force`. |

The console, `oms-xdr` and `oms-graph` read `SOAR_TOKEN` from the same file and send the header as soon as the
token exists. The Graylog notification `OMNI - SOAR auto-block` receives it from `36-soar.sh` (or by hand: custom
header `X-Soar-Token` in the notification).

1. Add `SOAR_TOKEN` (for example the output of `openssl rand -hex 32`, appended without displaying it) and
   `SOAR_AUTH=observe` to `soar.env`.
2. Give the token to the Graylog notification.
3. Watch `auth_absente` for a few days: `grep -c auth_absente /var/log/omni-soar/decisions.log`.
4. When no caller is recorded any more, set `SOAR_AUTH=token`.

Rollback: set `SOAR_AUTH=off` or remove the line. The token can stay.

## Operating it

### Approve or refuse a request

1. Open the console page **Response and interactions**, tab **To approve**, or the one-time link from the notification.
2. Read the steps: each shows its target, its safeguard verdict and what would be done in live mode.
3. Optionally set the duration of temporary steps, then click **Approve (simulation)** or **Refuse**.

### Check the service

```bash
curl -s http://127.0.0.1:8091/m/reponse/sante
systemctl status omni-v5-reponse --no-pager
```

Expected: `{"ok": true, "mode": "simulation", "version": "2.0.0-20261206", ...}` and an active service.

### Unblock an IP

```bash
sudo omni-soar-debloquer 203.0.113.45                      # remove now
sudo omni-soar-debloquer 203.0.113.45 --exclure "home office of a user"   # and never block again
sudo omni-soar-debloquer --liste
```

The firewalls apply the change within 2 minutes. From the console, use the **SOAR** page (administrators).

### Install or update the response service

```bash
bash tools/omni-v5-reponse/installer.sh <sources_dir> --simuler   # dry run
bash tools/omni-v5-reponse/installer.sh <sources_dir>
```

The installer refuses to run without a completed `cibles-protegees` and never replaces an existing one.
`tools/omni-v5-reponse/retour.sh [--simuler]` removes the service and moves its state and audit trail to a backup folder.

## Simulation to live: switch by switch

Nothing below can be enabled by editing a value: each item needs code, an identity and a written decision.

| Capability | Prerequisites | Main risks | Suggested order |
|---|---|---|---|
| Revoke Entra ID sessions | Entra application with the single permission `User.RevokeSessions.All`, certificate authentication, certificate delivered by `LoadCredential=`, administrative unit limited to standard users | Mass sign-out if the safeguards fail; Graph outage blocks the action | 1st: low impact, user signs in again |
| Force password change | AD delegation limited to `pwdLastSet` on user OUs, executed by a task on a domain controller from a signed queue (the SIEM never holds the secret) | Users locked out during holidays; sync delay to Entra | 2nd |
| Block IP from a request | Call `omni-soar` `POST /block` (already live for detections) | Same as the SOAR: a wrong IP for 24 h | Can follow the SOAR policy |
| Isolate a host in ESET PROTECT | Native ESET account limited to isolation tasks on the workstation group, executed on the ESET server from a signed queue | Isolating a production machine; ESET console unreachable | 3rd, workstations only |
| Disable an AD account | gMSA used by a task on a domain controller, delegation "write userAccountControl" on user OUs only, explicit deny on admin and service OUs | Business stop for the user; AdminSDHolder accounts never in scope | Last |

> [!CAUTION]
> Keep `REPONSE_SEPARATION=1` and at least two validators before any live action: with a single administrator, the same
> person would request and approve.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Service stops with exit code 78 | `cibles-protegees` missing or malformed, or a switch set to an unsupported value | Read `journalctl -u omni-v5-reponse`; fix the file or the value |
| "validation réservée aux comptes SOC_ADMINS" | Validator not in `SOC_ADMINS` or role not *administrateur* | Add the account to `SOC_ADMINS` in `/etc/default/omni-mobile`, restart both services |
| "le valideur doit être différent du demandeur" | Same account requested and approves | Have another administrator approve |
| Console page missing | Module not loaded or service down | Check `GET /m/reponse/api/etat` and the console integration |
| A firewall no longer blocks | Connector cannot reach the feed | Check the `soar_fg_ne_lit_plus` alert and nginx access logs for `/kit/soar/blocklist.txt` |

## Security notes

- The response service runs as a systemd dynamic user, binds to loopback, may only talk to localhost
  (`IPAddressAllow=localhost`) and has no write access outside its state directory.
- Approval links are random 32-byte tokens; only their SHA-256 is stored; they are single-use and expire after 15 minutes.
- Public documentation and the repository never contain the site safeguards, decoy names or exclusion lists.

## Related

- [SOC interactions](soc-interactions.md) — user confirmation, user reporting, feedback to IT
- [Security model](security-model.md) — trust boundaries and service sandboxing
- [Glossary](glossary.md) — SOAR, MFA, UPN, GELF and other terms

---
<p align="center"><a href="attack-paths.md">← Previous: Attack paths</a> · <a href="README.md">Documentation hub</a> · <a href="soc-interactions.md">Next: SOC interactions →</a></p>
