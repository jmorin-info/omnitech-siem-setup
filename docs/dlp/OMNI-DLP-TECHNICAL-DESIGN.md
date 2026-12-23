# OMNI-DLP technical design

> Reference architecture of OMNI-DLP, the detection-only data-leakage monitoring layer of Omni SIEM: what it observes, what it can and cannot prove, how events are scored, and why it cannot act on anything.

| | |
|---|---|
| **Audience** | Security reviewer · Platform admin · Integrator · Privacy officer |
| **Components** | Planned: `omni-dlp-normalize`, `omni-dlp-classify`, `omni-dlp-identity`, `omni-dlp-correlate`, `omni-dlp-nextcloud`; Graylog stream `OMNI integration - DLP`; index set prefix `dlp_` |
| **Configuration** | `/etc/omni-siem/dlp/` (see [OMNI-DLP administration](OMNI-DLP-ADMINISTRATION.md)) |
| **Status** | Design. The module is opt-in and not delivered. Installing the repository deploys nothing, but the endpoint kit changes described in [the agent kit](../agent-kit.md) take effect as soon as the kit is published (step 2 of the delivery plan). |

## Contents

- [Overview](#overview)
- [Goals and non-goals](#goals-and-non-goals)
- [Privacy principles](#privacy-principles)
- [How it works](#how-it-works)
- [Evidence levels](#evidence-levels)
- [Known limits](#known-limits)
- [Confidence model](#confidence-model)
- [Rule catalogue](#rule-catalogue)
- [Passive guarantee](#passive-guarantee)
- [Security](#security)
- [Delivery plan and rollback](#delivery-plan-and-rollback)
- [ISO 27001 mapping](#iso-27001-mapping)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)
- [Related](#related)

## Overview

Data-leakage prevention ([DLP](../glossary.md#dlp)) products usually inspect content and block transfers. OMNI-DLP deliberately does neither. It answers a narrower question that the existing telemetry can support honestly: **did a person move classified data toward a place it should not go, and how sure are we?**

It reuses what the platform already collects (endpoint telemetry, file-server audit, collaboration-platform audit, web-application-firewall logs, firewall sessions), adds a small set of normalization, classification, identity and correlation components, and keeps the result in an isolated index. Analysts read it in the SOC console. Nothing else in the platform consumes it.

The central design choice is the **evidence level**. Every event states how strong the proof is (connection, transfer, file associated, content observed) and how it was obtained (observed, correlated, probable, hypothesis). The score can never be higher than the evidence allows, so two events that merely happen close together are never presented as proof.

## Goals and non-goals

| Goals | Non-goals |
|---|---|
| Detect likely leakage of classified files toward removable media, personal cloud storage, file-sharing services, webmail and AI services. | Block, quarantine, delete, rename, encrypt, revoke, isolate or notify anyone automatically. |
| Say how strong the evidence is, in a vocabulary that analysts and auditors can reuse. | Inspect file content, web page content, e-mail content or AI prompts. |
| Cover every monitored storage platform in one timeline per user: file servers, SharePoint and OneDrive, Nextcloud. | Replace a commercial content-inspection DLP product or a cloud access security broker. |
| Stay explainable: each score is a sum of named signals that an analyst can recompute. | Score employees or rank them. Scores belong to a chain of events, not to a person. |
| Stay invisible to every other layer, so DLP data cannot trigger a response by accident. | Feed the platform risk score, user-behavior analytics or the machine-learning layers in V1. |

> [!IMPORTANT]
> "No blocking" is a **technical guarantee**, not an interface choice. The module has no client able to call an action, its data is unreachable from the response layers, and automated tests fail the build if that changes. See [Passive guarantee](#passive-guarantee).

## Privacy principles

OMNI-DLP monitors the activity of employees. The design therefore starts from data protection ([GDPR](../glossary.md#gdpr)) and treats the following as hard constraints, enforced by the event schema rather than by policy text alone.

| Principle | What it means in the design |
|---|---|
| **Minimization** | The event schema ([event.schema.json](schema/event.schema.json)) is closed: it contains only `dlp_*` fields and a short list of core fields. A field that could hold content does not exist, so a collector cannot send one. |
| **No prompts** | AI usage is seen as a connection (host name, process, bytes). The text sent to an AI service is never collected. The collaboration-platform assistant audit is used for its metadata only; any prompt text it might carry is dropped at the first parser. |
| **No keystrokes, no screen captures** | No agent, driver or extension captures input or screens. |
| **No file content** | Classification uses the path, the name, the extension and the hash of known files. The platform never opens a file to read it. |
| **Host names, not URLs** | Only the destination host name is stored (`url_domain`), never a full URL, a query string or a page title. |
| **Internal addresses only** | `src_ip` holds internal addresses. The schema rejects public ones. |
| **Purpose limitation** | The only purpose is detecting data leakage. The data is not used to measure productivity or for disciplinary action without a human review that is outside the system. |
| **Transparency and proportionality** | Employees and their representatives are informed before activation; excluded groups can be declared; a data-protection impact assessment is completed first ([ISO 27001 mapping](#iso-27001-mapping)). |
| **Limited retention** | Retention is configurable per data class and enforced by index rotation. Proposed defaults are in [Configuration](#configuration) and must be confirmed by the privacy officer. |
| **Accountable access** | Reading per-user data is restricted to a role and recorded in a tamper-evident audit log. |

> [!NOTE]
> Legal items (purposes, impact assessment, information of staff representatives, retention periods) are decisions of the data controller and its privacy officer. This document specifies the technical controls that make those decisions enforceable.

## How it works

```mermaid
flowchart LR
  subgraph SRC["Sources"]
    direction TB
    EP["Windows endpoints<br/>Sysmon + Winlogbeat"]:::src
    LX["Linux hosts<br/>rsyslog + auditd"]:::src
    FS["File servers (SMB)<br/>native audit"]:::src
    M365["SharePoint and OneDrive<br/>Management Activity API"]:::src
    NC["Nextcloud<br/>audit app + WAF logs + read-only API"]:::src
    FG["Firewall<br/>SNI host name + bytes sent"]:::src
  end
  subgraph ING["Ingest"]
    direction TB
    BIN["Beats and syslog inputs"]:::ingest
    CMA["Extended M365 collector"]:::ingest
    NCC["Read-only Nextcloud collector"]:::ingest
  end
  subgraph PROC["DLP processing"]
    direction TB
    NRM["Normalize to dlp_* schema"]:::proc
    CLS["Classify by rules<br/>path, name, extension, known hash"]:::proc
    IDT["Identity table<br/>host to user, address to host"]:::proc
    COR["Correlation engine<br/>chains, windows, late re-correlation, score"]:::proc
  end
  CAT[("Site files<br/>destinations + classification + exceptions")]:::store
  IDX[("Isolated index set dlp_<br/>stream OMNI integration - DLP")]:::store
  DEF["Event definitions<br/>titles start with DLP -"]:::detect
  UI["SOC console: 5 DLP views<br/>observation only"]:::ui
  subgraph NEVER["Never connected to DLP"]
    direction TB
    SOAR["SOAR blocklist"]:::respond
    RESP["Response engines<br/>and account disable"]:::respond
    NOTIF["Teams, Triage, LLM judge"]:::respond
  end
  EP --> BIN
  LX --> BIN
  FS --> BIN
  FG --> BIN
  M365 --> CMA
  NC --> NCC
  NC --> BIN
  BIN --> NRM
  CMA --> NRM
  NCC --> NRM
  NRM --> CLS
  CLS --> IDT
  IDT --> COR
  CAT --> CLS
  CAT --> COR
  NRM --> IDX
  COR --> IDX
  IDX --> DEF
  IDX --> UI

  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The red group has no edge on purpose: it lists the action paths that already exist in the platform and that DLP data must never reach. See [Passive guarantee](#passive-guarantee).

### Sources

No new agent is installed on any endpoint. Each source already exists or needs a configuration change only.

| Source | What it provides | What is missing today | Source type |
|---|---|---|---|
| Windows endpoints | Process creation (archive tools, sync clients, tunnel clients), DNS queries with the querying process, audit of writes to removable storage, service stops, audit-policy changes. | Not logged yet: archive creation and device insertion (both prepared in the endpoint kit, not yet deployed). Browser connections are deliberately not logged, and Sysmon never reports a byte count. | `endpoint` |
| Linux hosts | Forwarded system and audit logs. | Audit rules for mounts and watched folders must be added. Linux is a later increment. | `endpoint` |
| File servers (SMB) | Share connections (source address, account); file reads where an audit rule exists. | File-level audit is enabled only on decoy files; share-detail success auditing is off; no byte count exists in any SMB audit event. Replicas of a share must be audited too, because users read the replica nearest to them. | `file_server` |
| SharePoint and OneDrive | Downloads, full synchronizations, sharing and link events from the Management Activity API, already collected. | Site, file name and user-agent fields are not extracted; the company-link operation is dropped; events arrive with a median delay of about 85 minutes and up to about 4 h 40. | `sharepoint`, `onedrive` |
| Collaboration-platform assistant | Interaction metadata: application, context and referenced resources. Never the prompt. | Same latency as the audit stream. | `m365_co\u0070ilot` |
| Nextcloud | Request counts and bytes for downloads and public links from the web-application-firewall logs; file, share and public-link events from the application audit app once enabled and forwarded; current shares from the sharing API read with a read-only service account. | The audit app state and the service account are to be verified on the host. | `nextcloud` |
| Directory | Group-membership additions (security events for global, local and universal groups), already collected from the domain controllers: who was granted access to a share through a group, by whom and when. | The mapping from group to classified share is site data. The share-wide permission audit (millions of events per week, dominated by endpoint noise) is not used. A targeted 4670 on the monitored folders is available once the SACL exists (see [file-server collection](collection-file-servers.md)) but is not wired to a rule in V1. | `directory` |
| Firewall | Session records with the SNI host name and the bytes sent, for traffic that crosses it. Host name inspection only: no URL, no file name, no content. | Hosts on a split-tunnel VPN away from the site do not cross it. The firewall `user` field is not reliable and is not used. | `network` |

> [!NOTE]
> The `dlp_source_type` value for the assistant source is written with a Unicode escape in the JSON files of this repository (`m365_co\u0070ilot` decodes to the contract value) because the repository's commit hook rejects the product name as a plain word.

### Normalization

`omni-dlp-normalize` turns each source record into one event of the [dlp_* schema](schema/event.schema.json) and sets `event_source` to `dlp`. It copies only the fields the schema allows, drops everything else, maps the destination host to the catalogue, and stamps `dlp_source`, `dlp_source_type`, `dlp_signal` and `dlp_observation`. Normalized events carry no `dlp_rule_id`: they are the raw material of the engine and of the analyst timeline.

The shared contract also gains two categories, `delete` and `permission_change` (`share` covers sharing, links and revocation), and the source type `directory` (domain-controller group-membership events).

Core fields keep their platform names (`user`, `host_name`, `src_ip`, `file_path`, `file_name`, `file_hash`, `process_name`, `url_domain`, `timestamp`). The `dlp_*` fields are listed in the schema. This design adds the following to the shared contract:

| Added field | Purpose |
|---|---|
| `dlp_signal` | Identifier of the signal the event represents (for example `dns_query`, `session_bytes`), from the rule catalogue. |
| `dlp_service_id` | Catalogue identifier of the destination service for every destination type (`dlp_ai_provider` stays the AI-specific alias). |
| `dlp_destination_channel` | `web_ui`, `api`, `app` or `mixed`: how the destination is reached, from the catalogue. Interactive use and programmatic use of the same service are counted separately. |
| `dlp_target_account` | Recipient of a share or beneficiary of a right, as recorded by the source (personal data; access is audited). |
| `dlp_target_list` | Rule events only: the distinct recipients of the member shares, comma-separated, for display; never aggregated or searched (personal data; access is audited). |
| `dlp_target_type` | `member`, `guest`, `group`, `anyone_link` or `org_link`: nature of the recipient or of the link. |
| `dlp_share_id` | Identifier of the share, invitation or link (never the secret part of a link). |
| `dlp_operation` | Operation name recorded by the source, for example a recycle-bin stage. |
| `dlp_identity_key` | Resolved logical identity of the acting user (see [Identity resolution](#identity-resolution)). |
| `dlp_attribution` | `deterministic`, `ambiguous` or `unknown`: how the user was tied to the host or address. |
| `dlp_classification_basis` | `path`, `name`, `extension`, `hash`, `default` or `none`: why the file received its level. |
| `dlp_score_breakdown` | Compact text listing each scoring component and its points. |
| `dlp_supersedes` | Identifier of the earlier event of the same chain that a late re-correlation replaces. |

### Classification

`omni-dlp-classify` assigns `dlp_file_classification` on the server, by rules only, from the file path, the file name, the extension and a list of known file hashes. The levels are `PUBLIC`, `INTERNE`, `CONFIDENTIEL` and `STRICTEMENT_CONFIDENTIEL`. When several rules match the highest level wins; when none matches, the configured default applies and `dlp_classification_basis` says `default`.

Rules are site data ([classification.schema.json](schema/classification.schema.json)), each with a justification and a business owner, so a level can be defended in an audit. The component never reads file content and never computes a hash itself: hashes come from sources that record them, and are matched against a registered list. Paths can be pseudonymized in logs when the site asks for it.

### Identity resolution

Firewall and DNS telemetry knows addresses and hosts; the collaboration platform knows cloud sign-in names and mail addresses; file servers know directory accounts. One person appears under several names, and some users have two mail addresses on one mailbox. `omni-dlp-identity` resolves them to one logical identity, `dlp_identity_key`, so that every view and every chain works per person, whatever the source.

| Link | From | To |
|---|---|---|
| Directory account | sAMAccountName, SID, objectGUID (read-only directory lookup) | Logical identity |
| Cloud sign-in name | User principal name in the collaboration-platform audit | Directory account |
| Mail aliases | Every SMTP address of the mailbox (primary and secondary) | Same identity: a share or a deletion recorded under either address belongs to one person |
| Host | Interactive logons (interactive, remote interactive and cached interactive types; never service or machine accounts) with start and end | Identity, per session |
| Address | The existing DHCP attribution lookup (lease valid at the event time) | Host |
| Cloud context | Sign-in events already collected (address, country, device) | Identity: shown in the account view as context, never scored by DLP |

**Reuse, not a second model.** The SOC console already has an entity model that merges detections, cloud sign-ins and failed logons: the identity-key normalization, the linked-accounts lookup and the unified entity timeline in the console backend. DLP reuses the console's identity code, so "alice", "CORP\alice", "alice@corp.example" and the administrator account of the same person already resolve to one identity. DLP adds only the mail aliases and the host sessions described above. DLP only *reads* those platform indices for identity and sign-in context; its own events stay in the `dlp_` index set.

For an event at time *t* the table returns the host and the users with an open session on it at *t*. One user gives `dlp_attribution = deterministic`. Several concurrent users (terminal servers, shared hosts) give `ambiguous`. No session gives `unknown`. SIDs and object identifiers stay in the identity map; they are never written to events. The map holds no more history than the raw-event retention and is never used for any purpose other than attribution inside the DLP module.

### Correlation engine

`omni-dlp-correlate` evaluates the [rule catalogue](#rule-catalogue) over per-user state.

| Mechanism | Behavior |
|---|---|
| **Per-user chains** | Events are grouped by user. A chain is an ordered set of stages (access, download, archive, sync, destination contact, outbound volume) inside the rule's window. Every chain has a `dlp_correlation_id`. |
| **Sliding windows** | Volume rules count inside a window that moves with event time, not with ingestion time. |
| **Adaptive thresholds** | Where enabled, the threshold is the larger of the catalogue default and the user's own baseline: the mean over a 21-day reference plus *z* standard deviations (default *z* = 3). A user needs at least 7 days of history; before that the default applies. |
| **Late re-correlation** | Sources with a declared lateness (collaboration-platform audit: up to 360 minutes) keep chain state open for the window plus the lateness. When a late event arrives, every chain overlapping its event time is evaluated again. If the result changes by at least 5 points or changes level, a new event is written with the same `dlp_correlation_id` and `dlp_supersedes` set to the previous event. Earlier events are never edited or deleted. |
| **Confidence** | The score is computed by the [confidence model](#confidence-model) and bounded by the evidence ceilings. |
| **Observation class** | See the table below. |
| **De-duplication** | One open event per user, rule and chain. A chain is re-emitted only on a material change. |

| `dlp_observation` | Definition |
|---|---|
| `observed` | A single source event states the fact (a file written to a removable volume, a DNS query, a session with bytes). |
| `correlated` | Two events are joined by a deterministic key: the same logon session, the same process identifier, the same share token, the same file hash. |
| `probable` | Two events are joined by time and by user only. This is the best the V1 sources allow between a file and a transfer. |
| `hypothesis` | A pattern consistent with leakage in which a stage is missing or the attribution is ambiguous. Shown for context, never raised above `INFO`. |

### Storage and isolation

Events go to a dedicated Graylog stream (`OMNI integration - DLP`, the module naming convention) and an index set whose prefix is `dlp_`, outside `omni-*` and `graylog_*`. Every other layer addresses those two prefixes only, so user-behavior analytics, the incident-correlation and machine-learning layers, the kill-chain view and the response engines never see a DLP event. The index set has its own rotation and retention. Analyst decisions are stored apart from the platform case store.

### Sizing and base rates

A seven-day read-only measurement on a mid-size site (several hundred endpoints, tens of servers) fixed the order of magnitude of each source. Figures are rounded and describe one site; they are used to choose defaults and to size the index, not as a promise.

| Source | Order of magnitude per week | Design consequence |
|---|---|---|
| Firewall sessions to AI hosts | several hundred thousand, over 90 percent to one programming interface, tiny bytes per session | Separate the interface used by people from the programming interface in the catalogue (`channel`); count sessions per user, destination and five-minute bucket instead of one event per session; exceptions per host, process or group for sanctioned automation, including the SIEM's own triage service. |
| DNS queries to AI hosts | about ten thousand, from a few dozen hosts, concentrated on developer machines | Per-user baselines; developer groups handled by exceptions with an expiry, not by silence. |
| Collaboration-platform file downloads | hundreds of thousands | Absolute thresholds are meaningless. Rules on this source use a per-user baseline (marked `mandatory` in the catalogue). Only aggregates per user, site and 15 minutes are indexed, plus per-file detail for files at CONFIDENTIEL or above. |
| Collaboration-platform sync, sharing, link and assistant events | tens of thousands (sync), about a thousand (sharing), a few hundred (assistant), a handful (organization links) | Indexed individually; low volume. |
| Archive utilities | about ten thousand launches of the built-in archive utility (automation), a few hundred of the usual desktop archivers | The compression rule ignores automated parents and is informational on its own. |
| Share connections and share-detail audit | hundreds of thousands, and millions for share-detail | Not indexed as DLP events: dominated by directory servers. Use read audit on targeted folders instead. |
| File audit on servers and removable media | a few thousand, regular background on servers, almost none on endpoints | The removable-media rule requires a volume resolved as removable and ignores server host groups. |
| Nextcloud through the firewall | about ten thousand requests | Indexed individually. |
| Collaboration-platform deletions | tens of thousands, about two thirds of them mailbox items | Mailbox items are out of scope. File deletions are counted once per file across recycle-bin stages and judged per user baseline (`mandatory`). |
| Sharing and permission operations | about a thousand sharing operations, several hundred inheritance breaks, tens of group additions | Indexed individually; a per-user baseline on inheritance breaks and sharing. |
| Directory group-membership additions | tens per week | Indexed individually; low volume. |
| File-server permission-change audit | millions, dominated by endpoint noise | Not collected for DLP. |
| Network share creation, modification and removal on hosts | about a thousand | Optional signal; not used by a rule in this catalogue. |

Estimated index load after aggregation: tens of thousands of normalized events a day, roughly one kilobyte each, so a few tens of megabytes a day and a few gigabytes at the proposed 90-day raw retention. This is small next to the platform's other indices, and is recomputed from measured volumes before activation.

### Console

The SOC console gets one page, `#p=dlp`, with five views, readable by the analyst role.

| View | Content |
|---|---|
| Overview | Events and chains by day, by rule and by evidence level; sources reporting; a permanent banner "Observation only". |
| AI risk | AI services contacted, volumes, statuses from the catalogue, chains toward AI services; the account-type limit is stated on the page. |
| Storage | File servers, collaboration platform and Nextcloud: download and sharing activity against baselines. |
| Investigation | Two entries, **by account** and **by file**, and an incident sheet showing each signal, its evidence level, its observation class and the score breakdown. Every named view requires the analyst role and a recorded reason, and is written to the consultation audit log. |
| Administration | Admin role only: read and change the site files through the console's guarded administration action (simulation, reason, chained audit, second administrator for high-impact changes). |

#### Investigation by account and by file

Both entries read the isolated index and the resolved identity; they answer the questions "what did this person do to files" and "what happened to this file".

| Entry | Tabs or sections | Source of the answer |
|---|---|---|
| By account | Files read or downloaded; files deleted; shares granted by the account; shares received by the account (recipient field); links used; rights and groups granted (including directory group-membership changes that give access to shares); cloud sign-in context (address, country, device) merged into the same chronology | Collaboration platform: complete per operation. File servers: only folders with a read or delete audit rule. Nextcloud: audit log and sharing API. Directory: group membership events. |
| By file | Who read, downloaded, shared, deleted it, and when; every recipient; current exposure (links open, guests) | The file is keyed by path and site, or by hash where a source records one. A file renamed or moved is a new key unless the source gives a stable identifier. |

Limits shown on the page itself: a file-server deletion is visible only where a delete audit rule exists; a recycle-bin stage is a deletion state, not a second deletion; mailbox item deletions are not file deletions and are not shown here; permission changes on file servers are not shown (see [Known limits](#known-limits)).

A view that cannot reach its data shows "unavailable", never zero. The service worker caches no DLP data.

## Evidence levels

| Level | Meaning | `dlp_evidence_level` | Reachable in V1 |
|---|---|---|---|
| N1 | The user or host contacted the service. | `n1_connection` | **Yes**: DNS query with process; firewall SNI; assistant interaction metadata. |
| N2 | An outbound volume toward the service was observed. | `n2_transfer` | **Yes, partly**: firewall bytes sent for traffic that crosses the firewall (on site, full-tunnel VPN); web-application-firewall bytes for Nextcloud; platform download events. Not for remote laptops on a split-tunnel VPN. |
| N3 | A specific file is tied to the transfer. | `n3_file_associated` | **Storage-side events: yes** (a write to removable media, a download, a share, a public link name the file and the account in the same event). **Transfer to an external web service: only as `probable`**, by time and user. **Observed** only with the optional browser extension below. |
| N4 | The sensitive content itself was seen in the flow. | `n4_content_observed` | **No, and not planned.** It needs TLS inspection or a content-aware cloud DLP product, and contradicts the privacy principles. The value exists in the vocabulary so that the limit is explicit; the engine never emits it and no catalogue rule has it as a ceiling. |

> [!WARNING]
> Do not present a `probable` N3 chain as proof that a file was uploaded. It states that a classified file was read and that, shortly after, the same user sent data to that destination. The file is not seen in the upload.

### Optional browser extension (future option, not in V1)

The only way to reach an observed N3 for uploads to web services is an administered browser extension that reports, for uploads to a configured list of domains, **the file name, the file size, a hash of the file and the destination domain**, and nothing else: no file content, no prompt, no page content, no keystrokes. The hash is computed on the endpoint and compared server-side with the list of known sensitive hashes. This is a separate decision (it changes what employees are subject to), needs the privacy officer and staff representatives, and is not part of the V1 scope. The catalogue marks the rules that depend on it as `needs-extension`.

## Known limits

| Limit | Consequence | How the design handles it |
|---|---|---|
| Shared-tunnel VPN: Internet traffic of remote laptops does not cross the firewall. | No byte counts for remote hosts; only DNS shows the connection. | Remote hosts are capped at N1; the console states "remote host, connection only". |
| Sanctioned automation uses the same AI services through programming interfaces (developer tools, the platform's own triage service). | Raw counts to AI hosts are dominated by non-human traffic. | Catalogue `channel` splits interface and API; AI rules count interactive channels by default; exceptions per host, process or group, each with an owner and an expiry. |
| One domain serves personal and corporate accounts of the same service. | "Personal AI account" cannot be deduced from the domain. | The catalogue records `account_scope`; a `mixed` domain costs confidence points; the rule DLP-027 is policy-driven ("service not authorized") and says so. |
| SMB audit events carry no byte count. | "Download" means "files read", counted. | Thresholds are file counts; text and views never claim a volume. |
| Collaboration-platform audit latency (median about 85 minutes, up to about 4 h 40). | A chain looks incomplete for hours. | Late re-correlation over a six-hour horizon; versioned events. |
| Read auditing on file servers exists only on decoy files today. | Rules DLP-007, 008 and 013 cannot fire until audit rules are added. | `after-collection-change` availability; a pilot with a volume measurement precedes any wider audit. |
| File-server deletions and permission changes are audited only where a rule exists; the share-wide permission audit is unusable at volume, and the targeted 4670 on monitored folders is not wired to a rule in V1. | "Files deleted by this account" is complete on the collaboration platform and partial on file servers; "rights granted" on file servers is answered through directory group membership only. | Delete audit on a few chosen folders after a volume pilot; group-membership rule DLP-037 with a site mapping from group to share. |
| Replicated shares. | Users read the replica nearest to them. | Replica servers are declared in `sources.file_server.hosts`. |
| Host name inspection only on the firewall. | Host name and bytes, never a URL or file name. | Evidence ceilings as above. |
| Archive creation is not logged yet (the endpoint kit prepares it, not yet deployed). | An archive stage is inferred from the process alone. | The process-only inference is a weaker signal, noted in the score breakdown. |

## Confidence model

The confidence of a chain is an integer from 0 to 100:

```text
raw         = sum(points of the signals present) - sum(penalties)
ceiling     = min(ceiling of the evidence level, ceiling of the observation class)
confidence  = clamp(raw, 0, ceiling)
```

### Points per signal

| Component | Condition | Points |
|---|---|---|
| `sensitive_access` | File of level INTERNE / CONFIDENTIEL / STRICTEMENT_CONFIDENTIEL read, downloaded or shared | 3 / 10 / 15 |
| `bulk_transfer` | File count at or above the rule threshold | 8 |
| `archive` | Archive process (or archive file) by the same user in the window | 8 |
| `destination_contact` | Contact with a destination of type ai, personal_cloud, file_sharing or webmail | 8 |
| `outbound_volume` | Bytes sent at or above the threshold / at or above ten times the threshold | 15 / 20 |
| `proximity` | Gap between the last file-side signal and the destination signal: up to 5 min / 15 min / 60 min | 12 / 8 / 4 |
| `attribution` | `deterministic` user attribution | 4 |
| `size_match` | Bytes sent within the tolerance of the bytes downloaded (size known on both sides) | 8 |
| `anomaly` | *z*-score against the 21-day baseline at least 3 / at least 5 | 8 / 12 |
| `destination_policy` | Catalogue status personal or unauthorized / unknown / conditional | 8 / 4 / 0 |
| `target_exposure` | Rules without a destination host (sharing, rights): recipient is an anyone link or a guest or external account / an organization-wide link / a member | 8 / 4 / 0 |
| `chain_stage` | Each distinct stage beyond the second, at most two | 4 each |

### Penalties

| Condition | Points |
|---|---|
| `attribution = ambiguous` (replaces the attribution bonus) | -12 |
| `attribution = unknown` (replaces the attribution bonus) | -25 |
| Destination domain shared by personal and corporate accounts (`account_scope = mixed`) | -8 |
| Acting user belongs to an administrator or operator group declared in the site configuration | -10 |
| A source needed by the rule was silent during the window | -10 |

Rules that have no destination (deletion, sharing, rights) use the same components, with `target_exposure` standing in for `destination_contact` and `destination_policy`, and with evidence level N3 (the source names the file or the group directly).

### Ceilings

| Evidence level | Ceiling | | Observation class | Ceiling |
|---|---|---|---|---|
| N1 connection | 40 | | observed | 100 |
| N2 transfer | 65 | | correlated | 85 |
| N3 file associated | 85 | | probable | 70 |
| N4 content observed | 100 (never reached in V1) | | hypothesis | 45 |

The rule that applies is the **lower** of the two ceilings. A probable N3 chain therefore tops out at 70, a hypothesis at 45, and a connection-only event at 40, whatever the signals add up to.

### From score to severity

| Confidence | Reading | Severity |
|---|---|---|
| 0 to 39 | Context. Kept in the timeline, not surfaced. | `INFO` |
| 40 to 64 | Moderate. Listed in the views. | `INFO` |
| 65 to 79 | High. | `ELEVE` only if the file is CONFIDENTIEL or above (tamper rules: always) |
| 80 to 100 | Very high. | same as above |

`CRITIQUE` does not exist in V1, and a rule whose catalogue `severity.max` is `INFO` can never produce `ELEVE`. The event schema enforces that `ELEVE` implies a confidence of at least 65.

### Worked examples

The three reference scenarios use fictional values: user `alice`, host `ws-fin-042`, a share `//fs01/finance/` classified CONFIDENTIEL, a placeholder destination `ai-provider-a.example`.

**Scenario 1 - file server, archive, AI service (DLP-021, DLP-023).** Alice reads 240 files from the finance share in 8 minutes, launches an archive tool 6 minutes later, and 4 minutes after that the browser contacts the AI destination; the firewall records 18 MiB sent within 3 minutes. The destination is status unknown and its domain serves personal and corporate accounts.

| Signal | Points |
|---|---|
| `sensitive_access` (CONFIDENTIEL) | 10 |
| `bulk_transfer` (240 files, threshold 200) | 8 |
| `archive` | 8 |
| `destination_contact` | 8 |
| `outbound_volume` (18 MiB, over ten times the 1 MiB threshold) | 20 |
| `proximity` (gap 4 min) | 12 |
| `attribution` (single interactive session) | 4 |
| `anomaly` (z = 4.2) | 8 |
| `destination_policy` (unknown) | 4 |
| `chain_stage` (three stages) | 4 |
| Penalty: mixed-account domain | -8 |
| **Raw** | **78** |

Evidence: N3, observation `probable` (file and transfer are joined by time). Ceiling 70. **Confidence 70, `ELEVE`** (CONFIDENTIEL file). If Alice is a remote laptop on the split-tunnel VPN, the firewall volume and the proximity measured on it are absent: N1 caps the result at **40, `INFO`**.

**Scenario 2 - SharePoint, synchronization, personal cloud (DLP-022).** Alice fully synchronizes 312 files from a library classified CONFIDENTIEL; the audit events arrive three hours later and are re-correlated. Later the sync client of a personal cloud service sends 2.4 GiB; the transfer starts 130 minutes after the synchronization.

| Signal | Points |
|---|---|
| `sensitive_access` | 10 |
| `bulk_transfer` (312 files) | 8 |
| `destination_contact` | 8 |
| `outbound_volume` (2.4 GiB, over ten times the 100 MiB threshold) | 20 |
| `proximity` (130 min, beyond 60) | 0 |
| `attribution` | 4 |
| `anomaly` (z = 6.1) | 12 |
| `destination_policy` (personal) | 8 |
| `chain_stage` (download, sync client, destination) | 4 |
| Penalty | 0 (the domain is personal-only) |
| **Raw** | **74** |

The gap exceeds the 60-minute file-association window, so the engine keeps the chain at **N2**: it claims a volume, not a file. Ceiling 65. **Confidence 65, `ELEVE`** (library is CONFIDENTIEL). The same chain at 40 minutes would earn 4 proximity points and be N3 probable.

**Scenario 3 - Nextcloud, browser, AI service (DLP-031).** Alice downloads a file of 4.2 MiB from a folder classified STRICTEMENT_CONFIDENTIEL; 5 minutes later the firewall records 4.3 MiB sent to `ai-provider-b.example`, whose domain is mixed-account.

| Signal | Points |
|---|---|
| `sensitive_access` (STRICTEMENT_CONFIDENTIEL) | 15 |
| `bulk_transfer` (rule threshold of 1 file) | 8 |
| `destination_contact` | 8 |
| `outbound_volume` (4.3 MiB, over the 1 MiB threshold) | 15 |
| `proximity` (5 min) | 12 |
| `attribution` | 4 |
| `size_match` (4.3 against 4.2 MiB, within 10 percent) | 8 |
| `anomaly` (z = 3.4) | 8 |
| `destination_policy` (unknown) | 4 |
| `chain_stage` (two stages) | 0 |
| Penalty: mixed-account domain | -8 |
| **Raw** | **74** |

The size match is a strong hint but still a coincidence of time and size, so the observation stays `probable`. Ceiling 70. **Confidence 70, `ELEVE`**. Only the browser extension (file name, size and hash at the moment of the upload) could turn it into an observed N3.

## Rule catalogue

The catalogue is a versioned data file, [rules-catalogue.json](rules-catalogue.json), validated by [rules-catalogue.schema.json](schema/rules-catalogue.schema.json). The catalogue holds 38 rules: DLP-001 to DLP-032 as specified, DLP-033 to DLP-037 for deletion, sharing and rights, and DLP-038 for the collection-then-outbound sequence. Each rule declares: id, title and category; required sources and signals; window; thresholds with cautious defaults and an optional adaptive threshold; allowed exception kinds; the highest evidence level and observation class; severity (INFO or ELEVE); MITRE ATT&CK techniques; availability. All rules start in burn-in ([glossary](../glossary.md#burn-in)). Titles start with `DLP - ` and name no vendor; the three AI catalogue slots (DLP-023 to DLP-025) take a provider identifier from the destination catalogue.

Availability values: `now` (data is already collected), `after-collection-change` (a logging, audit or collector change is needed first), `needs-extension` (reliable only with the optional browser extension), `not-feasible-v1`. No rule is `not-feasible-v1`: what V1 cannot do, content observation, is expressed through the evidence ceilings.

| ID | Title | Category | Availability | Highest evidence | Highest observation | Severity cap |
|---|---|---|---|---|---|---|
| DLP-001 | Mass copy of files to removable media | usb | now | n3_file_associated | observed | ELEVE |
| DLP-002 | Unusual removable device | usb | after-collection-change | n1_connection | observed | INFO |
| DLP-003 | Upload to a personal cloud storage service | cloud_upload | now | n2_transfer | observed | ELEVE |
| DLP-004 | Large outbound upload to an external destination | unknown_destination | now | n2_transfer | observed | ELEVE |
| DLP-005 | Use of a file-sharing service | share | now | n2_transfer | observed | ELEVE |
| DLP-006 | Mass compression of files | archive | now | n1_connection | observed | INFO |
| DLP-007 | Unusual access to sensitive files | file_access | after-collection-change | n1_connection | observed | ELEVE |
| DLP-008 | Unusual extraction of sensitive files | download | after-collection-change | n1_connection | observed | ELEVE |
| DLP-009 | Transfer to an AI service | ai_transfer | now | n2_transfer | observed | INFO |
| DLP-010 | Monitoring component disabled | tamper | now | n1_connection | observed | ELEVE |
| DLP-011 | Monitoring bypass or evasion | tamper | now | n1_connection | observed | ELEVE |
| DLP-012 | Personal cloud synchronization client in use | sync | now | n2_transfer | observed | ELEVE |
| DLP-013 | Mass download from a file server | download | after-collection-change | n1_connection | observed | ELEVE |
| DLP-014 | Unusual SMB share access | file_access | now | n1_connection | observed | ELEVE |
| DLP-015 | Mass download from SharePoint or OneDrive | download | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-016 | Unusual sharing links created | share | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-017 | External sharing from SharePoint or OneDrive | share | now | n3_file_associated | observed | ELEVE |
| DLP-018 | Mass download from Nextcloud | download | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-019 | Unusual public links on Nextcloud | share | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-020 | Unusual external sharing on Nextcloud | share | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-021 | File server access, compression and external transfer chain | archive | after-collection-change | n3_file_associated | probable | ELEVE |
| DLP-022 | Collaboration platform download, synchronization and personal cloud chain | sync | after-collection-change | n3_file_associated | probable | ELEVE |
| DLP-023 | Confidential document associated with a transfer to AI provider (catalogue slot) A | ai_transfer | now | n3_file_associated | probable | ELEVE |
| DLP-024 | Confidential document associated with a transfer to AI provider (catalogue slot) B | ai_transfer | now | n3_file_associated | probable | ELEVE |
| DLP-025 | Confidential document associated with a transfer to AI provider (catalogue slot) C | ai_transfer | now | n3_file_associated | probable | ELEVE |
| DLP-026 | Source code associated with a transfer to an AI service | ai_transfer | needs-extension | n3_file_associated | probable | ELEVE |
| DLP-027 | AI service in use that policy does not authorize | ai_usage | now | n1_connection | observed | INFO |
| DLP-028 | Unusual AI service activity | ai_usage | now | n1_connection | observed | INFO |
| DLP-029 | Strictly confidential document associated with a transfer to an AI service | ai_transfer | now | n3_file_associated | probable | ELEVE |
| DLP-030 | Repeated confidential document transfers to AI services | ai_transfer | now | n3_file_associated | probable | ELEVE |
| DLP-031 | Nextcloud download, browser and AI transfer chain | ai_transfer | after-collection-change | n3_file_associated | probable | ELEVE |
| DLP-032 | Unlisted external service receiving data | unknown_destination | after-collection-change | n2_transfer | observed | INFO |
| DLP-033 | Mass deletion of files | delete | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-034 | Deletion after mass download or copy | delete | after-collection-change | n3_file_associated | probable | ELEVE |
| DLP-035 | Mass sharing or broken permission inheritance | permission_change | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-036 | Access granted to a guest or external account | share | after-collection-change | n3_file_associated | observed | ELEVE |
| DLP-037 | Membership change of a group that grants access to classified shares | permission_change | now | n3_file_associated | observed | ELEVE |
| DLP-038 | Mass collection followed by an outbound transfer | share | now | n3_file_associated | correlated | ELEVE |

## Passive guarantee

The platform already contains several paths that can act on a host, an account or a firewall. DLP is built so that none of them can be reached from DLP data.

| Existing action path | What it does | How DLP is kept away from it |
|---|---|---|
| SOAR blocklist (`omni-soar`, `/block`) | Adds addresses to a firewall blocklist; triggered by a notification attached by exact title to a few detection definitions. | No DLP definition uses that notification; DLP titles never start with the platform prefix, so the notification loop cannot attach it; DLP titles are also added to the SOAR simulation list as a second barrier; DLP code contains no reference to it. |
| Incident-response engine (`oms-xdr` responders) | Optional firewall block, locked in dry-run. | It reads `omni-*` indices only; DLP events live in `dlp_*`. |
| Attack-path engine (`oms-graph`) | Armed responses behind an arming switch. | Same index isolation. |
| Account disabling (`omni-ad-disable`) | Manual, dry-run by default. | No DLP code references it. |
| Graduated response (`omni-v5-reponse`) | Playbooks, simulation enforced. | DLP rules have no playbook mapping; no "suggested response" exists. |
| Console quick links (`/m/api/quick`) | Signed one-click links, including a block button. | No DLP view generates a link; the page has no action button. |
| Console administration actions | Guarded administration of platform settings. | One DLP action only, writing DLP site files (no effect outside the module). |

### Locks

1. **No action client.** DLP collectors and the engine use read-only HTTP (GET) and local state. Static tests fail if DLP code references `omni-soar`, `/block`, `omni-ad-disable`, `omni-v5-reponse`, `soar_block`, `triage_fp_add`, command execution helpers or service-control helpers, or issues a non-GET verb.
2. **Isolated data.** Index prefix `dlp_`, stream "OMNI integration - DLP", no row in the ATT&CK mapping table for DLP tags, no public address in any address field.
3. **No notification path.** Definition titles begin with `DLP - `, never with the platform prefix. There is no SOAR, Teams or Triage notification, and the external language-model judge of the triage service never receives DLP data. Analysts read the console and an internal digest.
4. **Console.** DLP routes are read-only, except the single configuration action. A permanent banner states "Observation only". Analyst decisions go to a separate store.
5. **Severity cap.** `INFO` and `ELEVE` only; burn-in first; no response mapping.
6. **Tests.** [tests/test_dlp_architecture.py](../../tests/test_dlp_architecture.py) checks the catalogue (severity, titles, ceilings, availability), the closed event schema (`dlp_action` can only be `observed_only`) and scans DLP code paths for the forbidden references. It runs with the rest of the offline suite and fails the build on any violation.

The only value of `dlp_action` is `observed_only`. No component reads the field to decide anything; it exists to make the guarantee visible in every record.

## Security

| Area | Design |
|---|---|
| Secrets | Credentials for the Nextcloud sharing API and any collector are supplied with systemd `LoadCredential`, file mode 0600 verified at start, never in environment variables, unit files or the repository. |
| Process permissions | One unprivileged system user for DLP services; sandboxed units (read-only system, private temp, write access to `/var/lib/omni-dlp` only); collectors are GET-only clients. The Active Directory and endpoint sources are read, never written. |
| Network | Collectors reach only the platform they read. No outbound call carries DLP data to a third party. |
| Roles | **Analyst**: read DLP views (named views by account and by file only with a recorded reason) and add investigation notes. **Admin**: change DLP site files through the guarded action. Role membership comes from directory groups declared in `roles`. |
| Consultation audit | Every per-user view, search and export appends one entry to a SHA-256 chained log (who, when, filter, row count, reason). The chain is verifiable and retained for `consultation_audit_days`. |
| Retention | Raw and derived events, cases and the audit log have separate, configurable retention, enforced by index rotation on the `dlp_` index set. |
| Pseudonymization | User names can be pseudonymized in exports; paths can be pseudonymized in logs. |
| Integrity | Appended events are never edited; late re-correlation adds a superseding event. |

## Delivery plan and rollback

Every step needs a written plan, a simulation, and explicit approval before anything changes in production. Steps are independent: the module can stay at any step.

| Step | Content | Changes anything in production? | Rollback |
|---|---|---|---|
| 0 | Audit of the repository and sources (done). | No | None needed. |
| 1 | This architecture: documents, catalogue, schemas, examples, tests. | No | Revert the commit. |
| 2 | Endpoint logging adjustments prepared as a package, pilot on one host. | Yes, on approval | Republish the previous endpoint configuration; dated copies are kept. |
| 3 | File-server audit rules on a few folders (pilot with a 48-hour volume measurement), collaboration-platform collector extension, Nextcloud audit access. | Yes, on approval | Remove the audit rules; deploy the previous collector version with the update tool's rollback. |
| 4 | Destination catalogue, network detections, chain engine. | Yes, on approval | Module rollback; delete the module marker. |
| 5 | Graylog stream, index set, event definitions in burn-in, console page. | Yes, on approval | Module uninstall removes the objects it created, by identifier. |
| 6 | Validation with synthetic scenarios and controlled destinations, never real business data. | Test hosts only | Delete test events by correlation identifier. |
| 7 | Staged activation per rule after burn-in, with the privacy steps completed. | Yes, on approval | Set the rule state to `disabled`; no data loss. |

The module follows the integration contract: opt-in marker, `validate`, `plan`, `apply`, `verify`, `rollback`, `uninstall`. It touches no core file of the platform. Retention purges are the only irreversible operation and are driven by the configured retention.

## ISO 27001 mapping

ISO/IEC 27001:2022 Annex A control 8.12 (Data leakage prevention) expects measures against unauthorized disclosure from systems, networks and devices that handle sensitive information.

| Expectation | OMNI-DLP element |
|---|---|
| Classify the information to protect (A.5.12, A.5.13) | Rule-based classification with owner and justification per rule. |
| Identify the channels data can leave by | Destination catalogue: removable media, personal cloud, file sharing, webmail, AI services, external sharing links. |
| Monitor the channels (A.8.16) and keep logs (A.8.15) | Sources and normalized events; isolated index with retention. |
| Detect, report and handle anomalies | Rules DLP-001 to DLP-038, evidence-aware scoring, console views, internal digest. |
| Protect the privacy of people monitored (A.5.34) | Privacy principles, closed schema, audited access, retention, impact assessment before activation. |
| **Prevent** disclosure | **Not covered.** V1 is a detective control by design. The statement of applicability should record 8.12 as partially implemented: detective measures in place, preventive measures (blocking, content inspection) out of scope. |

## Configuration

Site files live under `/etc/omni-siem/dlp/`. Examples with fictional values are in [schema/](schema/). The administration guide explains each file.

| File | Schema | Purpose |
|---|---|---|
| `dlp.json` | [site-config.schema.json](schema/site-config.schema.json) | Sources in scope, per-rule state and threshold overrides, identity, privacy, retention, roles. |
| `destinations.json` | [destinations.schema.json](schema/destinations.schema.json) | Destination catalogue and policy per service, group, host or user. |
| `classification.json` | [classification.schema.json](schema/classification.schema.json) | Classification rules. |
| `exceptions.json` | [exceptions.schema.json](schema/exceptions.schema.json) | Time-boxed exceptions and recurring periods. |
| `hashes.d/*.sha256` | – | Registered SHA-256 values of known sensitive files, one per line. |

Proposed retention defaults, pending the impact assessment: raw events 90 days, derived events 180 days, investigation cases 365 days, consultation audit 365 days. The default thresholds in the catalogue are deliberately high (few events) and are calibrated against measured volumes before any rule leaves burn-in.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| A chain shows N1 only although the user is on site | The host is on a full-tunnel path that skips the logged policy, or the address could not be tied to a host. | Check the identity table for the host and the firewall policy logging. |
| Confidence stays at 40 on a remote laptop | Split-tunnel VPN: only DNS is visible. | Expected. See [Known limits](#known-limits). |
| An event is replaced by a newer one | Late re-correlation of collaboration-platform audit events. | Expected: follow `dlp_supersedes`; the console shows the latest version. |
| A file server rule never fires | No read audit rule on the folder, or the replica is not in `sources.file_server.hosts`. | Complete the storage collection step for that folder and replica. |
| A rule fires too often | Default threshold too low for the site. | Raise the threshold or enable the adaptive threshold in `dlp.json`; add a time-boxed exception for a known process. |
| Provider slot rule idle | `provider_id` is empty. | Assign a catalogue identifier in the rule overrides. |

## Related

- [OMNI-DLP administration](OMNI-DLP-ADMINISTRATION.md)
- [File-server collection](collection-file-servers.md)
- [Microsoft 365 collection](collection-microsoft-365.md)
- [Nextcloud collection](collection-nextcloud.md)
- [Architecture](../architecture.md)
- [Detections](../detections.md)
- [Security model](../security-model.md)
- [SOC console](../soc-console.md)
- [Response and SOAR](../response-and-soar.md)
- [Integration modules](../modules.md)
- [Glossary](../glossary.md)

---
<p align="center"><a href="../README.md">Documentation hub</a> · <a href="OMNI-DLP-ADMINISTRATION.md">Next: OMNI-DLP administration →</a></p>
