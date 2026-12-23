# OMNI-DLP engine
> The correlation engine behind the DLP page of the SOC console: what it reads, which rules it evaluates today, how it scores, how to run it without sending anything, and how it is provisioned and rolled back.

| | |
|---|---|
| **Audience** | Platform admin · Security reviewer · Integrator |
| **Components** | `deploye/sbin/omni-dlp-engine`, package `deploye/lib/omni-siem/omni_dlp/`, `tools/omni-dlp-module.py`, module `integrations/dlp/` |
| **Configuration** | `/etc/omni-siem/dlp/` (see [OMNI-DLP administration](OMNI-DLP-ADMINISTRATION.md)), state in `/var/lib/omni-dlp` |
| **Status** | Written and tested offline. The module is opt-in and not installed by installing the repository. The firewall and endpoint sources of the AI rules are written and tested offline and are opt-in inside the module. |

## Contents
- [Overview](#overview)
- [How it works](#how-it-works)
- [Rules evaluated in V1](#rules-evaluated-in-v1)
- [AI sources and rules](#ai-sources-and-rules)
- [Rules not evaluated](#rules-not-evaluated)
- [Running it](#running-it)
- [Confidence and severity in practice](#confidence-and-severity-in-practice)
- [Late events and re-correlation](#late-events-and-re-correlation)
- [Passive guarantee](#passive-guarantee)
- [Provisioning the Graylog objects](#provisioning-the-graylog-objects)
- [Rollback](#rollback)
- [Troubleshooting](#troubleshooting)
- [Related](#related)

## Overview
The [technical design](OMNI-DLP-TECHNICAL-DESIGN.md) names four components: normalize, classify, identity and correlate. They are implemented as four modules of one Python package run by one `oneshot` service, started by a timer every five minutes. The engine reads two sources that exist today (file-server audit events and SharePoint/OneDrive activity) and, when the site file enables them, two more for the AI rules (firewall sessions and endpoint DNS queries, see [AI sources and rules](#ai-sources-and-rules)). It writes DLP events to a dedicated local GELF HTTP input, and never writes anywhere else but its own state directory.

| Component | Module | Role |
|---|---|---|
| `omni-dlp-normalize` | `normalize.py` | One source record becomes one event of [event.schema.json](schema/event.schema.json) with `event_source=dlp`. Probes (`\Device\...` objects, machine accounts) are dropped and counted. |
| `omni-dlp-classify` | `classify.py` | Level from `classification.json`: path prefix, name, extension, known hash. Local server paths such as `S:\Dir\file.xlsx` match the prefix `s:/dir/` after normalization (lower case, `\` to `/`). |
| `omni-dlp-identity` | `identity.py` | One identity key per person. The key function mirrors the console's identity normalization; a test extracts the console function and compares both, so there is no second model. |
| `omni-dlp-correlate` | `correlate.py` | Per-user buffers, sliding windows on event time, late re-correlation, confidence model, de-duplication. |

## How it works
```mermaid
flowchart LR
  FS["omni-winsec: 4663 / 4660 / 4670"]:::src --> RD["Reader: _search only<br/>cursor on gl2_receive_timestamp"]:::ingest
  M365["omni-m365: activity"]:::src --> RD
  RD --> NRM["normalize"]:::proc --> CLS["classify"]:::proc --> IDT["identity"]:::proc --> COR["correlate"]:::proc
  COR --> GEL["GELF HTTP, one connection per message"]:::ingest --> IN["dedicated input<br/>stream OMNI integration - DLP<br/>index set dlp_"]:::store
  COR -.-> ST[("state: 0700<br/>hashes, no paths;<br/>recipients per episode, bounded")]:::store
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```
- **Reading.** Read-only `_search` against `omni-winsec_*` and `omni-m365_*`, never against `dlp_*`. A cursor on the receive time, with a ten-minute overlap, drives each pass; documents already seen are skipped, so the overlap costs nothing.
- **Normalized events** carry no `dlp_rule_id`. High-volume classes (downloads and accesses below CONFIDENTIEL) are aggregated per user, site and 15 minutes. Mailbox items are out of scope.
- **Rule events** carry the rule, a confidence, an evidence level, an observation class and a compact score breakdown. Identifiers are deterministic: the same source record or chain version always gives the same identifier.
- **Output.** One HTTP connection per message, with `Connection: close`. A reused connection toward an input that receives in bulk lost every message while answering 202 (17/12/2026), so the dedicated input has bulk receiving disabled and the sender never reuses a connection. Events that cannot be delivered stay in an outbox of the state file and are retried at the next pass (the run then exits with code 2).

## Rules evaluated in V1
Only the rules the two available sources can compute. All start in burn-in.

| Rule | What the engine computes | Evidence / observation |
|---|---|---|
| DLP-007 | Distinct files read in 10 minutes at or above the minimum level (100 by default) | n1 / observed |
| DLP-013 | Files read in 10 minutes at or above the minimum level (200), adaptive baseline | n1 / observed |
| DLP-014 | First read of a CONFIDENTIEL share by a user with at least 7 days of history | n1 / observed |
| DLP-015 | Files downloaded or synchronized from SharePoint/OneDrive in 15 minutes (500), adaptive baseline | n3 / observed |
| DLP-016 | Organization or anonymous links created in 60 minutes (10) | n3 / observed |
| DLP-017 | Share with an external recipient or an anonymous link; the shares of one person less than 15 minutes apart make one signal | n3 / observed |
| DLP-022 | **Partial**: the download or synchronization stage only (200 files in 360 minutes). The destination and volume stages are not V1 sources, so the chain is a hypothesis and a missing-source penalty applies | n1 / hypothesis |
| DLP-033 | Files deleted in 15 minutes (100), counted once per file across recycle-bin stages, server and platform | n3 / observed |
| DLP-034 | At least 50 files downloaded or synchronized, then at least 20 deleted within 240 minutes; `correlated` when a file appears in both stages, `probable` otherwise. File-server reads do not count: without write events a move cannot be told from a cleanup | n3 / probable or correlated |
| DLP-035 | Sharing operations (30) or inheritance breaks (20) in 60 minutes | n3 / observed |
| DLP-036 | Access granted to a guest or an anyone link, grouped like DLP-017 | n3 / observed |
| DLP-038 | At least 50 distinct files downloaded, synchronized or read, then within 240 minutes a share with an external recipient or an anyone link, or at least 5 MiB sent to a personal cloud, file-sharing or unlisted service (or to an AI service whose status is personal, unauthorized or unknown). `correlated` when the shared file is one of the collected files. Computed in one pass over the buffer (sliding window, the 240 minutes before the start of the outbound record) | n3 / probable or correlated; n2 for an upload |

## AI sources and rules

Two more sources feed the rules about AI services, personal cloud storage, file-sharing services and unlisted services. Both are **opt-in**: the engine reads them only when `dlp.json` has `sources.network.enabled` or `sources.endpoint.enabled` set to true, and only when `destinations.json` (the catalogue of services) exists. They are read-only, like the others.

| Source | Index | What is read | What is never read |
|---|---|---|---|
| Firewall (`network`) | `omni-fortigate_*` | Traffic records (application name, bytes sent, source address), application-control and web-filter records and DNS records that carry a catalogue host name | URL, user field, content |
| Endpoint DNS (`endpoint`) | `omni-sysmon_*` | Event 22 with the querying account, host and program, for catalogue domains only | Every other endpoint event |
| Interactive logons (identity only) | `omni-winsec_*` | Event 4624 of logon types 2, 10 and 11 for people (never service or machine accounts), over the look-back window | Anything else |
| Address table (identity only) | `/etc/graylog/lookup/dhcp-attribution.csv` | Address to host name, read only | |

**Bounded queries.** The firewall index holds over a billion documents and the endpoint index several hundred million. Every query carries a time window on the receive timestamp (the same cursor and overlap as the other sources) **and** a filter: the GenAI application category, the catalogue domains (exact and suffix, case-insensitive) and the catalogue application names for the firewall; event 22 and the catalogue domains for the endpoint; event 4624 and three logon types for the logons. Without a catalogue the reader issues no request at all. Byte counts are read from the integer field and converted when only the keyword field exists.

**Aggregation.** A firewall record is one session. The engine never emits one event per connection: it aggregates per person, service, channel, source and 15 minutes, with the bytes sent and the number of sessions or queries (`dlp_session_count`). Ten thousand connections of one person to one service make a handful of events. A volume guard caps the aggregates of one pass and counts what it drops.

**Services.** `destinations.json` maps host names (exact or suffix) to a service, a type, a status and a channel. Traffic records carry the application name but no host name, so the application is mapped through an optional `apps` list of the service, or learned at run time from an application-control record that carries both (bounded to 500 names). A record with the GenAI category that no entry lists is counted under the service identifier `unlisted`.

**Attribution.** The address names a host through the address table, then the interactive logons of the look-back window (`identity.interactive_logon_lookback_hours`, 12 by default) name the person. One user: `deterministic`. Two or three users: the record is written once per candidate, each flagged `ambiguous`. More than three, or none: the record is attributed to the host (`ambiguous` or `unknown`), never to a person. An address without a lease is attributed to the address. Endpoint DNS records name the account themselves; service accounts are `unknown` and are never evaluated. The address table holds current leases only, so an old address can name another host today: the logons are what attribute, never the table alone.

| Rule | What the engine computes | Evidence / observation |
|---|---|---|
| DLP-003 | Bytes sent to a personal cloud service in 15 minutes (50 MiB), or DNS queries (3) when no byte count exists | n2 / observed, or n1 on the DNS fallback |
| DLP-005 | Same for a file-sharing service in 30 minutes (20 MiB, 2 queries) | n2 / observed, or n1 |
| DLP-009 | Bytes sent to a catalogue AI service in 15 minutes (1 MiB), channels web, app and mixed only, authorized services excluded, adaptive baseline | n2 / observed |
| DLP-012 | A program listed as a sync client of a personal cloud service queries it; a hypothesis while no byte count exists | n2 / observed or hypothesis |
| DLP-027 | DNS queries (3 in 60 minutes) to an AI service whose status for this host or person is in `statuses` (personal and unauthorized by default) | n1 / observed |
| DLP-028 | AI queries in 24 hours above the floor (40) and the personal baseline, or at least 4 distinct AI services | n1 / observed |
| DLP-032 | Bytes sent to a GenAI application that no catalogue entry lists (100 MiB in 60 minutes) | n2 / observed |
| DLP-023, 024, 025 | A file at CONFIDENTIEL or above read on a file server or downloaded from SharePoint, then at least 1 MiB sent to the provider assigned to the slot within 60 minutes, by the same person. **Idle until `provider_id` is set** | n3 / probable |
| DLP-029 | Same with STRICTEMENT_CONFIDENTIEL and any AI service, unlisted ones included | n3 / probable |
| DLP-030 | Three chain events of the same person in a week, each of at least 40 points | n3 / probable |

A chain is **probable and never more**: the file is not seen in the transfer, the link is the person and the time. A conditional service inside its condition (for example up to CONFIDENTIEL) and an authorized service are not findings. The chain needs a firewall transfer of at least the byte threshold: a DNS query alone never closes a chain. An ambiguous or unknown attribution is a hypothesis capped at 45 points. All of these rules start in burn-in.

Exceptions from `exceptions.json` are honoured per record: `host` (by host name, or by address for a host without a lease), `host_group` and `user_group` (static members of a group of `destinations.json`; a group that only names a directory group is reported as unsupported), `user`, `process_name` and `destination_service`. They apply to the rules they name, so an infrastructure host that calls an AI interface by design (the SIEM server, for example) is recorded but never a finding.
## Rules not evaluated
`omni-dlp-engine status` lists them with the reason. None is silently skipped.

| Reason | Rules |
|---|---|
| The endpoint source is DNS only: no removable-media, archive or audit-policy events | DLP-001, 002, 006, 010, 011 |
| No source-code signal in any source | DLP-026 |
| Traffic records carry no destination host, so there is no per-host volume (an unbounded scan of the index is never issued) | DLP-004 |
| Needs the archive-process stage, which is not read | DLP-021 |
| No Nextcloud source | DLP-018, 019, 020, 031 |
| No directory source | DLP-037 |
| Overlaps DLP-007 and DLP-013 | DLP-008 (decision pending) |

## Running it
```bash
# Offline sample replay (tests, documentation): nothing is read from the platform, nothing is sent
omni-dlp-engine replay --fichier sample.jsonl --sortie events.jsonl

# Real data, read only, nothing sent, nothing persisted; only counts are printed
omni-dlp-engine run --simuler --jours 7 --site-dir /etc/omni-siem/dlp --sortie /root/sim-events.jsonl
# Over the last 24 hours, or one hour for a first test on the large firewall and endpoint indices
omni-dlp-engine run --simuler --heures 24 --site-dir /etc/omni-siem/dlp --sortie /root/sim-events.jsonl

# What is evaluated and what is not
omni-dlp-engine status
```
The simulation writes the events it would have produced to the file you name (it contains real names and paths: keep it private and delete it) and prints counts only. Normal operation is `omni-dlp-engine run`, started by `omni-dlp-engine.timer`.

Site files read from `/etc/omni-siem/dlp/`: `dlp.json` (rule states, thresholds, sources, `file_server.hosts`), `classification.json`, `destinations.json` (the services of the AI rules), `exceptions.json`, optional `identity-links.json` and `hashes.d/*.sha256`. A missing `classification.json` means every file is INTERNE by default, so no CONFIDENTIEL rule can fire: prudent, not silent.

| Setting | Behavior |
|---|---|
| Rule state `disabled` | The rule is not evaluated. |
| `thresholds` overrides | Replace the catalogue default by name. |
| `severity_max` | `INFO` caps the rule. |
| Exceptions | `user`, `backup_job`, `host`, `share`, `path_prefix`, `site`, `host_group`, `user_group` (static members), `process_name` and `destination_service` are honoured, with their expiry date; other kinds (directory groups, device serials, parent processes) need data the engine does not have and are counted as unsupported, never silently honoured. |
| Periods | `suppress` drops the rule events inside the period, `tighten` halves the thresholds. Local times use UTC unless `OMNI_DLP_TZ` names a time zone. |
| Adaptive threshold | The larger of the catalogue default and the user's baseline (mean plus z standard deviations over the active days of the last 21 days), once at least 7 days of history exist. |

`identity-links.json` (optional): `{"links": {"alias": "key"}, "ambiguous": ["account"], "service_accounts": ["account"]}`. An alias maps a second mail address to the identity key; an ambiguous account lowers the attribution; a service account is `unknown`.

## Confidence and severity in practice
The engine applies the [confidence model](OMNI-DLP-TECHNICAL-DESIGN.md#confidence-model) as written. With the V1 sources, the sum of the signal points that can be present stays low: a CONFIDENTIEL file (10), the bulk bonus (8), the attribution (4), an anomaly (up to 12) and a proximity (up to 12) give at most about 50 to 65 points, and file-server rules are capped at 40 by their evidence level. In practice every V1 event is `INFO`; `ELEVE` is reachable only by a chain that earns at least 65 points on a CONFIDENTIEL or higher file. Raising it requires the endpoint and network stages, or a decision to recalibrate the points. This is intentional prudence, not a defect.

## Member events and console views

Rule events also carry, when the member events of the pass name them, the recipients of the shares (`dlp_target_list`: distinct, in order, cut at 512 characters; `dlp_target_account` stays one recipient per raw event, the field the console aggregates and searches) and the most frequent host of the members (`host_name`). Both are read from the member events of each pass and accumulated over the episode, so every version carries all the recipients met so far, also those of a pass that produced no version. This is the one place where the state holds personal data: at most 20 recipients (the others are counted, shown as "+N more") and 10 host names per episode, in `/var/lib/omni-dlp/state.json` (directory mode 0700, file mode 0600), removed with the episode two days after its last activity. The per-user buffers keep holding no names of files and no paths.

Each correlated event now carries `dlp_member_event_ids` (comma-separated identifiers of the raw events that formed it, at most 200, most recent kept) and `dlp_window_start` (start of the observation window; the event `timestamp` is its end). The per-user buffer stores only the identifier (`ei`) next to the hashed record, so it still holds no names or paths. Events emitted before this change have no member list; the console then reconstructs the members from the identity and the rule window and flags the list as reconstructed.

The console reads these through GET-only routes `/m/api/dlp/signals`, `/signal`, `/people`, `/files` (named views: analyst role, written reason in the `X-DLP-Motif` header, chained journal entry `dlp_consult_<view>` written before any data is returned; paging, filters and sheets each ask for a new reason) and `/rules` (rule book, not named). The priority shown in the console (`a_regarder`, `normale`, `information`) is calculated from the file classification and its basis, the destination status and type, the share target and the attribution; it is independent of the engine severity.

## Late events and re-correlation
Microsoft 365 events arrive up to about five hours late. The engine keeps a 13-hour buffer of compact records per user (no names of files, no paths: a short hash identifies a file) and, at each pass, evaluates again every user who received a new record, over the whole buffer. A chain keeps its `dlp_correlation_id`. When the new result is higher by at least 5 points, or raises the level or the severity, a new event is written with `dlp_supersedes` set to the previous event. Earlier events are never edited or deleted; the console shows the latest version.

**One signal per episode.** Findings of one rule and one person that are less than one window apart belong to one episode: they are folded into the strongest of them (earliest start, latest end, union of the member events, highest level and exposure) before they are compared with the episode. The count of a window or chain finding is then measured over its whole extent (distinct files for a distinct metric), so two folded clusters of 60 files are 120 files. A result that falls (records leaving the buffer, a weaker neighbouring window) is counted as `lower_kept_silent` and produces no new version: the signal keeps its highest assessment. A new version is emitted when the assessment rises (confidence by 5 points or more, level, severity) or when the episode grows: its count rose by half of the last published count or by half of the rule threshold (the smaller), or enough member events were never published (any for a share, since every recipient or document is new information; 5 or half of those published for the file rules; 4 or as many as published for the AI rules, whose informational signals at confidence 0 get no version for their growth alone). The episode keeps the hashed identifiers of its published members (at most 400, no names), so windows that take turns over the same records stay silent. An episode spans at most 4 hours, or the rule window when it is longer (one day for DLP-028): later activity opens a new episode, and a finding whose members were all published by another episode is not emitted (`already_published`). Before this rule, two neighbouring windows of one person took turns as the new version of their shared episode at every pass; on a production SIEM one chain of the AI transfer rule was re-emitted 221 times in 26 hours and 84 % of that rule's events were such versions.

## Passive guarantee
- The package imports the standard library only, executes no command, deletes nothing, and sends nothing but HTTP GET `_search` requests to the local search backend and GELF messages to the local dedicated input.
- The unit denies every address but loopback (`IPAddressDeny=any`) and can write only to `/var/lib/omni-dlp`. The only extra file it reads is the address table of the DHCP fetcher, declared in `ReadOnlyPaths`.
- The firewall and endpoint reads add no verb: still `_search` over GET, only against `omni-fortigate_*`, `omni-sysmon_*` and `omni-winsec_*`; a test fails the build if a query has no time window or matches everything.
- [tests/test_dlp_architecture.py](../../tests/test_dlp_architecture.py) and `tests/test_dlp_engine_passivity.py` fail the build if the code references an action, notification or process helper, imports anything outside the standard library, opens a file for writing outside the state module, or uses the network outside the transport module.
- Every event is validated against the closed event schema before it is sent; an invalid event is dropped and counted.

## Provisioning the Graylog objects
`tools/omni-dlp-module.py` has the six module commands (`validate`, `plan`, `apply`, `verify`, `rollback`, `uninstall`). `plan`, `verify` and `validate` only read; the others are simulations unless `--apply` is given. It creates, by identifier:

| Object | Settings |
|---|---|
| Input | GELF HTTP bound to `127.0.0.1`, dedicated port (12236 by default), **bulk receiving disabled** |
| Index set | Prefix `dlp`, daily rotation, retention from `dlp.json` (the larger of the raw and derived retentions: one index set cannot purge them separately) |
| Stream `OMNI integration - DLP` | Rules `event_source == dlp` and the dedicated input, removed from the default stream; `plan` fails if another stream would also capture these messages |
| Event definitions `DLP - ...` | One per evaluated rule, **burn-in**: `alert` false, no notification, no backlog |

Each identifier is recorded in `/var/lib/omni-dlp/installation.json` (0600) right after its creation.

## Rollback
`tools/omni-dlp-module.py rollback --apply` removes what the last `apply` created, by recorded identifier; `uninstall --apply` removes everything recorded. Indices are always kept until their retention expires (`delete_indices=false`). The engine itself is stopped by removing `dlp` from `site.modules`, running `modules uninstall dlp` and disabling the timer. State and site files are never deleted by the module.

## Troubleshooting
| Symptom | Likely cause | Fix |
|---|---|---|
| Run exits with code 2 | The GELF input does not answer: events wait in the outbox | Check the input state, then the next pass resends them |
| No rule event on a quiet site | Everything below the minimum level (no `classification.json`), or the thresholds are not reached | Check `omni-dlp-engine status` and the classification file |
| Count of `device_object` drops is large | Optical-drive probes by system accounts | Expected: they are noise by design |
| An event appears twice with `dlp_supersedes` | Late re-correlation | Expected: the console shows the latest version |
| `plan` reports another stream capturing | A stream rule matches `event_source` or the DLP input | Narrow that stream's rule before `apply` |
| No AI event although the sources are enabled | `destinations.json` is missing or empty (the reader then issues no request), or no service has a status the rule filters on | Check `omni-dlp-engine status` and the catalogue |
| Many `unknown` attributions on AI records | The host has no interactive logon in the look-back window (servers, shared hosts) or the address has no lease | Expected for hosts without a person; raise the look-back or add a host exception |

## Related
- [OMNI-DLP technical design](OMNI-DLP-TECHNICAL-DESIGN.md)
- [OMNI-DLP administration](OMNI-DLP-ADMINISTRATION.md)
- [File-server collection](collection-file-servers.md)
- [Microsoft 365 collection](collection-microsoft-365.md)
- [Integration modules](../modules.md)

---
<p align="center"><a href="../README.md">Documentation hub</a> · <a href="OMNI-DLP-TECHNICAL-DESIGN.md">← OMNI-DLP technical design</a></p>
