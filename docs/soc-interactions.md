# SOC interactions

> How the SOC talks to the people and teams around it: it asks users "was this you?", lets them report what looks wrong, prepares crisis communications and sends structured feedback to IT and infrastructure — all traced, all in simulation until each channel is opened on purpose.

| | |
|---|---|
| **Audience** | SOC analyst · SOC administrator · IT/infrastructure team · Security reviewer |
| **Components** | `omni-v5-reponse` (confirmations, reports, crisis drafts, IT feedback, outbox), console module `mobile/soc/app-interactions.js`, `omni-alert-triage` (alert mails), `omni-mobile-api` (push) |
| **Configuration** | `/etc/omni-v5-reponse/reponse.env` (`REPONSE_CONFIRMATIONS`, `REPONSE_CONFIRMATION_AUTO`, `REPONSE_SIGNALEMENT`, `REPONSE_NOTIFICATIONS`, …) |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [User confirmation: "was this you?"](#user-confirmation-was-this-you)
- [User reporting](#user-reporting)
- [Crisis communication drafts](#crisis-communication-drafts)
- [Feedback loop to IT and infrastructure](#feedback-loop-to-it-and-infrastructure)
- [Notifications and the outbox](#notifications-and-the-outbox)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Simulation to live: switch by switch](#simulation-to-live-switch-by-switch)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Most identity alerts have the same unanswered question: *was it really the user?* A sign-in from abroad, a new MFA
device, a mailbox forwarding rule or a privilege change is either a normal Tuesday or the start of a business e-mail
compromise. The person who knows is the user, not the analyst. Omni SIEM closes that loop:

- **Ask** the user, with a one-click yes/no answer that never asks for a password, and qualify the incident from the answer.
- **Listen**: give every employee a simple way to report a suspicious mail or a strange computer.
- **Inform** in a crisis with ready-to-adapt drafts, because nobody writes well during a ransomware night.
- **Feed back** to the infrastructure team the structural fixes that keep incidents from coming back.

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

  ALERT[Identity alert]:::detect --> CONF[Confirmation request]:::proc
  ANALYST[Analyst in console]:::ui --> CONF
  CONF --> OUT[(Outbox: rendered, not sent)]:::store
  OUT -.->|live mode only| U[User]:::ui
  U -->|yes| Q1[Qualified benign or to verify]:::proc
  U -->|no| ESC[Level 2 playbook request]:::respond
  EMP[Employee report form]:::ui --> REP[Report P1/P2/P3]:::proc
  REP -->|P1| ESC
  KEV[(KEV, attack paths, incidents)]:::store --> FB[IT feedback sheet]:::proc
  FB --> IT[Infrastructure team]:::ui
```

## User confirmation: "was this you?"

**Types and channels.**

| Type | Typical detection | Channel | Answer valid | Is "yes" enough to close? |
|---|---|---|---|---|
| `connexion_inhabituelle` | sign-in from an unusual country, impossible travel | mail | 8 h | yes, unless the alert is high or critical |
| `methode_mfa` | new MFA method or device registered | mail | 24 h | yes, unless high or critical |
| `consentement_oauth` | consent granted to an application | mail | 24 h | yes, unless high or critical |
| `transfert_boite` | forwarding or inbox rule | **phone call** | 8 h | **no** |
| `delegation_boite` | mailbox delegation | **phone call** | 24 h | **no** |
| `elevation_droits` | privileged group, local administrators | mail to the author | 8 h | **no** |

Mailbox-related questions are never sent by mail: if the mailbox is compromised, the attacker would read the question
and answer it. The SOC receives a call sheet instead and records the answer in the console.

**Asymmetric trust.** A **"no"** is always believed and escalates immediately: the response service creates a level 2
request of the matching playbook (for example revoke sessions and force a password change) that still needs a SOC
administrator's approval, and notifies the validators. A **"yes"** is weak evidence: it qualifies a medium alert as
benign, but for high or critical alerts and for mailbox or privilege types it only marks the case "to be verified by the
SOC". No answer before the deadline sets `sans_reponse` and asks the SOC to call the user.

**User journey.** The link `/m/reponse/c/<id>?t=<token>` opens a page with the question and two buttons. Opening the
page records nothing — mail security gateways open links automatically — the answer is recorded only by clicking a
button (`POST`). The token is random, single-use and stored only as a hash. The page never asks for credentials and
repeats who to call in case of doubt.

**Recipients and safeguards.** Questions go to people only: decoy accounts, service and technical accounts, MAC-address
accounts and partner domains are refused; an `adm-alice` administration account is mapped to the person `alice` when
`REPONSE_ADM_VERS_PERSONNE=1`. The same user is not asked twice about the same type within 24 hours, and at most
`REPONSE_CONFIRMATIONS_MAX_HEURE` questions leave per hour, so a detection storm cannot become a mail storm.

**Volume to expect.** On the reference site, the eight identity detections that map to a confirmation type fired about
140 times in 30 days before deduplication, roughly 4 to 5 questions a day.

## User reporting

`/m/reponse/signaler` is a plain form (no JavaScript) for employees: *suspicious mail*, *clicked a link*, *typed my
password on a strange page*, *computer slow*, *computer acting strangely*, *lost or stolen device*, *other*. Check boxes
raise the priority:

| Priority | When |
|---|---|
| **P1** | password typed, files renamed or unreadable, ransom note, lost or stolen device |
| **P2** | link clicked or attachment opened, strange computer behavior |
| **P3** | everything else |

Each report receives a reference (`SIG-YYYYMMDD-XXXX`), a type-specific instruction (for example "disconnect the network
cable but do not switch the computer off"), and a simulated acknowledgment. The SOC follows reports in the console
(new, in progress, closed, notes). Anti-abuse: 5 reports per hour per source address, size limits, a hidden honeypot field.
`REPONSE_SIGNALEMENT` controls who can open the form (see [Configuration](#configuration)).

> [!TIP]
> The most effective report button for suspicious mail is the mail client's own *Report message* button sending to a
> dedicated mailbox; reading that mailbox from the SIEM is a separate, read-only integration to decide on.

## Crisis communication drafts

The console **Crisis** tab renders drafts for five scenarios — ransomware, mailbox compromise, data leak, major outage,
phishing campaign — for employees, management and partners, plus a checklist (evidence preservation, insurer, data
protection authority within 72 hours, complaint, out-of-band channel). Placeholders (organization, date, contact,
affected services, instructions) are filled from the configuration and the form. Nothing is sent: in a real crisis the
mail system may be the victim, so the drafts are meant to be copied to the crisis channel.

## Feedback loop to IT and infrastructure

The **IT feedback** tab computes, on demand and cached for one hour, the points the infrastructure team can fix:

| Section | Source (read-only) | Suggested action |
|---|---|---|
| Priority patches (KEV) | vulnerability index, last 8 days, machines with known-exploited vulnerabilities | patch or isolate the application |
| Tiering gaps | attack-path engine output (`tier_violations`, `foothold_risk`) | remove privileged sessions and local rights that open a path to Tier 0 |
| Recurring incidents | correlation incidents over 30 days per rule | structural fix per rule (MFA, lockout policy, LSA protection…) |
| Inactive accounts | not collected by the SIEM | reconcile with the directory's inactive-account report |

Each item has a stable key and a follow-up status — *to send*, *sent*, *fixed*, *risk accepted* — stored by the service,
so the next sheet shows what is still open. The plain-text version (`GET /m/reponse/api/retour-infra?format=texte`) is the
body of the weekly mail to the infrastructure team once that channel is opened.

## Notifications and the outbox

Every message the service would send — approval requests to validators, questions to users, call sheets, report
acknowledgments, deadline reminders — is written to the **outbox** (`boite-envoi/` in the state directory) with its
channel, recipients, subject, body and link, and journaled as `notification_simulee`. Administrators read it in the
console; in simulation it keeps the answer links so the SOC can test the user journey end to end.

The console shows it in the administrators-only **Outbox** tab of the *Response and interactions* page (the 100 most
recent messages, never sent in simulation), each with a **Copy** button. The **Crisis** tab has the same button on every
draft. A page that already knows the context (an incident or an entity panel) opens the response form with
`window.socRespond({compte, upn, hote, ip, incident, motif})`: the form arrives filled in, and nothing is sent until the
analyst reviews it and creates the request.

Alert mails themselves are produced by `omni-alert-triage` (see [Triage and alerting](triage-and-alerting.md)); push
notifications to the console PWA are reserved for `SOC_ADMINS` and come from `omni-mobile-api`.

## Configuration

| Key | Default | Description |
|---|---|---|
| `REPONSE_CONFIRMATIONS` | `simulation` | `off` or `simulation` (rendered, never sent); any other value stops the service |
| `REPONSE_CONFIRMATION_AUTO` | `0` | `1` lets a Graylog HTTP notification (direct local call to `/m/reponse/webhook/graylog`) create confirmations |
| `REPONSE_CONFIRMATIONS_MAX_HEURE` | `20` | Questions per hour, all users |
| `REPONSE_ADM_VERS_PERSONNE` | `1` | Map `adm-x` to the person `x` |
| `REPONSE_DOMAINE_MAIL` | — | Domain used to build an address from an account name |
| `REPONSE_ORGANISATION`, `REPONSE_CONTACT_SUPPORT` | — | Shown in messages and user pages |
| `REPONSE_SIGNALEMENT` | `soc` | `off`, `soc` (console sessions only, for testing) or `ouvert` (every computer in `REPONSE_RESEAUX`) |
| `REPONSE_SIGNALEMENTS_MAX_HEURE_IP` | `5` | Reports per hour per source address |
| `REPONSE_NOTIFICATIONS` | `simulation` | Only accepted value |

## Operating it

### Ask a user

1. Console → **Response and interactions** → **Confirmations**.
2. Choose the type, enter the account or UPN and the details the user will recognize (country, address, device).
3. Create. In simulation, read the rendered message in the outbox (administrators).
4. For a phone-call type, call the user and record **Yes** or **No** in the confirmation card.

### Read the outbox and the audit trail

```bash
curl -s http://127.0.0.1:8091/m/reponse/sante
journalctl -u omni-v5-reponse --since today --no-pager
```

In Graylog: `event_source:reponse AND reponse_etape:confirmation_*` for answers, `reponse_etape:signalement` for reports.

## Simulation to live: switch by switch

| Channel | Prerequisites | Main risks |
|---|---|---|
| Questions to users by mail | SMTP sending code, dedicated sender address, user communication campaign ("the SOC may ask you to confirm; it never asks for a password"), answer page reachable by users (internal network or VPN; publishing it on the Internet needs a WAF and a review) | Being mistaken for phishing; answers by an attacker who controls the mailbox (mitigated by asymmetric trust and phone channel) |
| Automatic questions from Graylog | Notification wired to the eight identity definitions, deduplication and hourly cap kept | Question storms during a detection burst |
| Report form for all employees | `REPONSE_SIGNALEMENT=ouvert`, link on the intranet, SOC staffing to answer P1 reports | Spam or abuse of the form (rate limits, no file upload) |
| Notifications to validators | Mail or push sending with secrets delivered by `LoadCredential=` | Alert fatigue if every request pings everyone |
| Weekly IT feedback mail | Recipients list, schedule | Sensitive host and account names in mail: keep it internal |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "destinataire refusé" | Service, decoy, technical or partner account | Ask the person behind the account by phone |
| User link says "lien invalide" | Token altered, already used or expired | Create a new confirmation (24-hour deduplication applies per type) |
| Report form returns "Service non ouvert" | `REPONSE_SIGNALEMENT=off`, or `soc` without a console session | Change the switch after decision |
| IT feedback shows "indisponible" | OpenSearch or attack-path output unreachable | Check `REPONSE_OS_URL` and `REPONSE_GRAPHE` |

## Security notes

- User pages are server-rendered, have no script, a restrictive CSP and `noindex`; they are reachable only from
  `REPONSE_RESEAUX`.
- Answer and approval tokens are 32 random bytes, single-use and stored as SHA-256 hashes.
- The automatic creation endpoint accepts only direct local calls (no `X-Real-IP` header set by nginx) and is off by default.
- Reports, confirmations and the outbox contain names: they are only served to authenticated SOC roles, never to the
  repository.

## Related

- [Response and SOAR](response-and-soar.md) — graduated response, approvals, safeguards
- [Triage and alerting](triage-and-alerting.md) — alert mails and their action buttons
- [Glossary](glossary.md)

---
<p align="center"><a href="response-and-soar.md">← Previous: Response and SOAR</a> · <a href="README.md">Documentation hub</a> · <a href="security-model.md">Next: Security model →</a></p>
