# OMNI-DLP administration

> How an administrator declares sources, destinations, classifications, exceptions, thresholds and periods for OMNI-DLP, who may change what, how long data is kept, how to verify the setup and how to roll a change back.

| | |
|---|---|
| **Audience** | Platform admin · Integrator · Privacy officer |
| **Components** | Site files under `/etc/omni-siem/dlp/`; planned module `dlp`; SOC console Administration view |
| **Configuration** | `dlp.json`, `destinations.json`, `classification.json`, `exceptions.json`, `hashes.d/` |

## Contents

- [Overview](#overview)
- [What is available when](#what-is-available-when)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [SOC console page](#soc-console-page)
- [Roles](#roles)
- [Retention](#retention)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

OMNI-DLP is configured by four JSON files owned by the site, never by the repository. The repository ships the **catalogue** of rules, the **schemas** that define what a valid site file looks like, and **examples** with fictional values. Everything that names a real server, share, user group or service stays on the site.

The design intent is that a change is always data, never code: a threshold, a catalogue entry, an exception with an expiry date. None of these files can enable an action, because no action exists in the module. See the [technical design](OMNI-DLP-TECHNICAL-DESIGN.md#passive-guarantee).

## What is available when

Only the catalogue, the schemas, the examples and the tests exist today. The module that reads your site files is not built yet. The table shows what is available now and what is still planned.

| Item | Status |
|---|---|
| Rule catalogue [rules-catalogue.json](rules-catalogue.json) and its schema | **Available** in the repository. |
| Schemas and examples for `dlp.json`, `destinations.json`, `classification.json`, `exceptions.json` and the event | **Available** in [schema/](schema/). |
| Offline tests of the catalogue, schemas and passivity rules | **Available** ([tests/test_dlp_architecture.py](../../tests/test_dlp_architecture.py)). |
| Module `dlp` (opt-in marker, `validate` / `plan` / `apply` / `verify` / `rollback` / `uninstall`) | **Planned**, delivered with the Graylog and console step. |
| Components `omni-dlp-normalize`, `omni-dlp-classify`, `omni-dlp-identity`, `omni-dlp-correlate`, `omni-dlp-nextcloud` | **Planned**. |
| Endpoint logging changes, file-server audit rules, collector extensions | **Planned**, each on explicit approval. |
| Graylog stream, index set, event definitions, console page `#p=dlp` | **Planned**. |
| Console Administration view that edits these files | **Planned**; until then, edit files directly as described below. |

> [!NOTE]
> Nothing described under "Operating it" changes the platform until the module is installed. Preparing the site files in advance is safe: the module reads them only when it is enabled.

## How it works

```mermaid
flowchart LR
  EX["Repository<br/>catalogue + schemas + examples"]:::src
  SITE["Site files<br/>/etc/omni-siem/dlp/"]:::store
  VAL["Validation<br/>schema + cross-checks"]:::proc
  MOD["Module dlp<br/>components read the files at start"]:::proc
  ENG["Engine and classifier<br/>effective thresholds"]:::detect
  CON["Console Administration view<br/>simulation, reason, audit"]:::ui
  EX --> VAL
  SITE --> VAL
  CON --> SITE
  VAL --> MOD
  MOD --> ENG

  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

**Effective value of a threshold** = the value in `dlp.json` for that rule if present, otherwise the catalogue default. With the adaptive threshold enabled, the engine uses the larger of that value and the user's own baseline (21-day reference, *z* = 3 by default).

## Configuration

All files are in `/etc/omni-siem/dlp/`, directory mode 0750, files mode 0640, owner root, group of the DLP service user. They contain no secret. Credentials for collectors are kept outside this directory, root-owned with mode 0600, and passed to services with systemd `LoadCredential` (see [Security model](../security-model.md)).

| File | Schema | What it controls |
|---|---|---|
| `dlp.json` | [site-config.schema.json](schema/site-config.schema.json) | Sources in scope, per-rule state, thresholds and adaptive settings, identity, privacy, retention, roles. |
| `destinations.json` | [destinations.schema.json](schema/destinations.schema.json) | Services (AI, personal cloud, file sharing, webmail), domains, channel, status, overrides per group, host or user. |
| `classification.json` | [classification.schema.json](schema/classification.schema.json) | Rules that give a file its level. |
| `exceptions.json` | [exceptions.schema.json](schema/exceptions.schema.json) | Exceptions with owner and expiry, and recurring periods. |
| `hashes.d/*.sha256` | – | Known sensitive files, one SHA-256 value per line. |

Start from the examples in [schema/](schema/): [site-config.example.json](schema/site-config.example.json), [destinations.example.json](schema/destinations.example.json), [classification.example.json](schema/classification.example.json), [exceptions.example.json](schema/exceptions.example.json).

### Declare sources

In `dlp.json`, `sources` lists which source types are in scope. Enable a source only when its collection exists; a rule whose required source is disabled stays idle and the console says so.

| Key | Default | Description |
|---|---|---|
| `sources.<type>.enabled` | `false` | Source types: `endpoint`, `file_server`, `sharepoint`, `onedrive`, `nextcloud`, `network`, `directory`. |
| `sources.file_server.hosts` | `[]` | File servers in scope. **Include every replica** of a replicated share, or users reading the replica stay invisible. |

### Declare destinations

Each service in `destinations.json` has an `id`, a `type` (`ai`, `personal_cloud`, `file_sharing`, `webmail`), a `status`, and one or more `domains` (`exact` or `suffix`, each with a `channel`).

| Status | Meaning | Effect on scoring |
|---|---|---|
| `authorized` | Approved for corporate use. | No chain rule fires on it; volume rules skip it when `exclude_authorized` is set. |
| `conditional` | Approved under conditions, declared in `conditions` (highest classification allowed). | Data above the allowed level is flagged. |
| `personal` | Personal-use service. | Adds destination-policy points. |
| `unauthorized` | Forbidden by policy. | Adds destination-policy points. |
| `unknown` | No decision yet. | Smaller destination-policy bonus. A host in no entry is `unknown` too. |

Rules for a good catalogue:

1. **Never set `authorized` by default.** A new service stays `unknown` until its business owner decides.
2. **Separate the interface from the programming interface.** Give each domain a `channel`: `web_ui` (a person in a browser), `api` (programs), `app` (desktop or mobile client) or `mixed`. On a real site, API traffic is far larger than interactive use and mostly comes from approved automation. AI rules therefore count `web_ui`, `app` and `mixed` by default. They count `api` only if you ask; the source-code rule is the exception.
3. Set `account_scope` to `mixed` when the same domain serves personal and corporate accounts: the engine then subtracts confidence, because the account type cannot be told from the domain.
4. Distinguish a corporate tenant domain (`business_only`) from the consumer domain of the same vendor by separate entries.
5. Mark a domain `to_verify: true` when it comes from general knowledge and has not been confirmed in the logs.
6. Use `overrides` for exceptions to the status: a group (directory group or static list), a host or a user, each with a reason and an expiry.
7. List `processes` of desktop or sync clients so that DLP-012 can recognize them.

### Classify files

`classification.json` holds ordered rules; the **highest matching level wins**, and `default_level` applies when none matches. A rule matches on `path_prefix`, `path_contains`, `name_regex`, `extension_in`, `site_url_prefix` or a `hash_list` file name under `hashes.d/`. Paths are compared lower-cased with `/` separators.

Every rule needs a `justification`; record the business `owner` and the `validated_on` date. A level that nobody can justify cannot be defended in an audit.

### Declare exceptions and periods

An **exception** suppresses a rule (or `*`) for a user, group, host, process, parent process, destination, recipient domain of a share, path prefix, share, device serial, site or backup job. It requires a `reason`, an `owner` and an `expires` date: there is no permanent exception. Expired exceptions are ignored and listed by the verification below.

Typical exceptions on a real site: developer workstations and the platform's own triage service calling an AI programming interface; build agents and schedulers launching archive tools; the backup account reading every share.

A **period** is a recurring or dated window with mode `suppress` (hide matching events, for example a maintenance night) or `tighten` (halve the thresholds, for example outside business hours). Times are local times of the site.

### Tune thresholds

Per rule in `dlp.json`:

```json
{
  "rules": {
    "DLP-003": {
      "state": "burn_in",
      "thresholds": { "sent_mib": 100 },
      "adaptive": { "enabled": true, "z_threshold": 3.5 }
    }
  }
}
```

| Key | Default | Description |
|---|---|---|
| `state` | `burn_in` | `disabled`, `burn_in` (events visible in the console, flagged as under observation) or `active`. |
| `thresholds.<name>` | catalogue | Override of a catalogue threshold by name. |
| `adaptive.enabled` | catalogue | Per-user baseline on or off. Cannot be turned off for a rule whose catalogue entry marks the adaptive threshold `mandatory` (collaboration-platform downloads, file-server mass reads). |
| `adaptive.z_threshold` | 3.0 | Number of standard deviations above the user's mean. Minimum 2. |
| `adaptive.reference_days` | 21 | Reference period, 7 to 90 days. |
| `severity_max` | catalogue | Can only lower the catalogue ceiling, never raise it. |

### Assign AI provider slots

DLP-023, DLP-024 and DLP-025 are catalogue slots. Assign each a service identifier from `destinations.json`:

```json
{
  "rules": {
    "DLP-023": { "state": "burn_in", "thresholds": { "provider_id": "ai-provider-a" } }
  }
}
```

A slot with an empty `provider_id` is idle. The identifier must exist in the destination catalogue and be of type `ai`; verification rejects anything else.

### Map directory groups to classified shares

Rule DLP-037 watches membership changes of the directory groups that give access to classified shares. List them in `dlp.json`:

```json
{
  "rules": {
    "DLP-037": { "state": "burn_in", "thresholds": { "access_groups": ["share-finance-readers", "share-hr-editors"] } }
  }
}
```

An empty list keeps the rule idle. This is also what lets the investigation view by account answer "which rights was this person granted": the share-wide permission audit is not used and the targeted 4670 events are not wired to a rule in V1, so group membership is the evidence.

### Retention, privacy and roles

| Key | Default | Description |
|---|---|---|
| `retention.raw_events_days` | 90 | Normalized events. |
| `retention.derived_events_days` | 180 | Correlated events and chains. |
| `retention.cases_days` | 365 | Analyst investigation notes. |
| `retention.consultation_audit_days` | 365 | Chained log of who read what. |
| `privacy.pseudonymize_user_in_exports` | `true` | Replace user names in exports. |
| `privacy.pseudonymize_paths_in_logs` | `false` | Replace paths in service logs. |
| `privacy.excluded_user_groups` | `[]` | Directory groups never analyzed. Agree the list with the privacy officer. |
| `identity.interactive_logon_lookback_hours` | 12 | How far back a session can be matched to a flow. |
| `identity.shared_host_groups` | `[]` | Hosts where several users share a session host. |
| `roles.analyst_group` / `roles.admin_group` | – | Directory groups for the two console roles. |
| `roles.second_admin_required_for` | – | Change classes that need a second administrator. |

The defaults are proposals pending the data-protection impact assessment, not a legal position.

## Operating it

### Prepare or change a site file

1. Copy the file to a dated backup next to it: `cp dlp.json dlp.json.before-YYYYMMDD`.
2. Edit the file. Keep it valid JSON.
3. Check the syntax:

   ```bash
   python3 -m json.tool /etc/omni-siem/dlp/dlp.json > /dev/null && echo "syntax ok"
   ```

4. Validate it against its schema with any JSON Schema (draft 2020-12) validator, for example:

   ```bash
   check-jsonschema --schemafile docs/dlp/schema/site-config.schema.json /etc/omni-siem/dlp/dlp.json
   ```

5. **Planned** (module delivered): run the module checks, which add the cross-file verifications listed below, then apply.

Expected output of step 3 is `syntax ok`; a schema failure names the key path that is wrong.

### Cross-file verifications

The module's `verify` step (planned) and the offline tests of the repository check that:

- every `provider_id` exists in `destinations.json` and has type `ai`;
- every `rules` key and every exception `rules` entry is a catalogue identifier, or `*` for exceptions;
- no exception has expired (expired ones are reported, not applied);
- every classification rule has a justification, and every `hash_list` names an existing file under `hashes.d/`;
- no rule is `active` while a required source is disabled, or while a `mandatory` adaptive threshold has less than the minimum history;
- `severity_max` never raises a catalogue ceiling;
- no DLP event definition carries a SOAR, Teams or Triage notification, and every DLP definition title starts with `DLP - `;
- the `dlp_` index set exists, is separate from `omni-*` and `graylog_*`, and the stream is named `OMNI integration - DLP`.

### Calibrate before activating

1. Keep every rule in `burn_in`. Review events in the console for at least two weeks.
2. Compare the volume of events per rule with the expected volume; raise thresholds or enable the adaptive threshold for noisy rules. Typical noise sources are sanctioned automation on AI programming interfaces, archive tools launched by schedulers, and directory servers on share connections.
3. Add time-boxed exceptions for known business processes (build agents, backup accounts, developer groups).
4. Move a rule to `active` only when its owner agrees and the privacy steps are complete.

The catalogue defaults are cautious estimates informed by a one-week measurement on one site, not guarantees. Replace them with measured values from your own site before activation.

### Review cycle

| Frequency | Action |
|---|---|
| Monthly | Review exceptions that expire within 30 days; review services still `unknown`. |
| Quarterly | Review the classification rules with their owners; review the access list of the analyst and admin roles. |
| After every change of storage layout | Update `classification.json` and `sources.file_server.hosts`. |

### Roll back a change

1. Restore the dated copy: `cp dlp.json.before-YYYYMMDD dlp.json`.
2. Restart the DLP services (**planned**; the module reads files at start).
3. To stop DLP processing entirely, set `state` to `disabled` for the rules, or remove the module marker (**planned**). No data is lost; retention purges only on schedule.

## SOC console page
The **DLP** page of the [SOC console](../soc-console.md) (Investigation group, deep link `#p=dlp`) shows what the DLP layer observes. It is a page of the existing console, not a separate application: same session, same roles, same service worker. It is **observation only**: it has no block, isolate, delete, disable or response button, no link to the response engine or to the one-click mail actions, and it never calls the external judge. Every route is a read (`GET /m/api/dlp/...`); the only things the console writes are the consultation journal described below and, when enabled, the qualification of signals ([Qualifying signals](#qualifying-signals)).

| View | Content | Who |
|---|---|---|
| Overview | Readiness ("where do we stand": sources, rules in burn-in, site files), events per day, most triggered rules, evidence levels, observation types. | Any signed-in console account (aggregates only, no account or host name). |
| Artificial intelligence | AI services contacted (distinct accounts, contacts, catalogue status), channel (people or programs), services to decide, sequences toward an AI. | Same. |
| Storage and sharing | File servers, SharePoint, OneDrive, Nextcloud: last 7 days against the 21-day site normal, external shares, group changes. | Same. |
| Investigation | Look-up by account, by file (path or hash) or by sequence identifier, with a tab per kind of activity and the score breakdown of a sequence. | Accounts listed in `DLP_ANALYSTS` that hold the analyst role (console administrators only while the list is empty), with a reason. |
| Settings | Read-only: rule catalogue and state, site files and their validity, destinations to decide, classification, exceptions with expiry, cross-checks, integrity of the consultation journal. | Same as Investigation; the journal itself is visible to console administrators. |

**Empty and failure states.** Without a `dlp_` index the page says *No DLP data yet: collection is not enabled* and shows only the readiness card (rule catalogue, source states, site files present). An index without events says so. A failed or partial search is shown as *unavailable*, never as zero.

**Named look-ups.** The investigation view needs the analyst role, a reason of at least 10 characters and a subject. The subject and the reason travel in request headers (`X-DLP-Subject`, `X-DLP-Motif`, URL-encoded), never in the URL, so they stay out of web server logs. Each look-up is typed with its own reason: the form never pre-fills it, and changing a tab, a filter or a page of a result, or opening a signal sheet from a row, is a new look-up that asks for a new reason. The front end never keeps a reason, and the server ignores any client claim of reuse (journal entries marked `motif_reuse` predate 22 December 2026). A result is dropped from the page after 5 minutes or when the view is left. Each successful look-up is appended to a SHA-256 chained, append-only journal, `dlp-consult.jsonl`, in the console administration directory (mode 0640): time, account, role, client address, kind, subject, reason, number of rows. The entry is written **before** the data is returned; if the journal cannot be written the look-up is refused and no row is shown. Refused attempts are traced in the same journal as `dlp_denied_*` entries (missing role, invalid subject, missing reason, rate limit; the code is in the entry): best effort, capped like the look-ups so probing cannot fill the file, and the response says nothing more than a plain refusal. This journal is separate from the administration audit and is never copied to the general log index. At most 30 look-ups per account per 5 minutes. Only the closed field list of the event schema is returned: never message text, URL, file content or prompts.

**Isolation.** The page reads only `DLP_INDEX` (default `dlp_*`). The index is deliberately absent from `SOC_LOG_INDICES`, so the console's global search cannot reach it. The service worker never keeps DLP responses offline.

| Setting (`/etc/default/omni-mobile`) | Default | Meaning |
|---|---|---|
| `DLP_INDEX` | `dlp_*` | Index pattern read by the page; must start with `dlp_`. |
| `DLP_SITE_DIR` | `/etc/omni-siem/dlp` | Site files read for the Settings view (read only). |
| `DLP_CATALOGUE` | `<repository>/docs/dlp/rules-catalogue.json` | Rule catalogue read for titles and availability. |
| `DLP_ANALYSTS` | empty | Comma-separated accounts allowed in the named views (they must also hold the analyst or administrator console role). **Empty means closed**: only console administrators open the named views, because the default console role of an account without an explicit role is `analyste`. The readiness card warns administrators while the list is empty. Directory groups are not used in this version. |

**What is needed before data appears.** The `dlp` module (stream and `dlp_` index set), the normalize, classify, identity and correlate components, the Microsoft 365 collector and the file-server audit rules described in the collection guides, and the site files. Until then the readiness card is the only content.
### Qualifying signals
Off by default. Setting `DLP_CASES_ENABLED=1` in `/etc/default/omni-mobile` (then restarting the console service) lets a listed DLP analyst open, comment, classify and close a signal from its sheet. Nothing else changes until then: no route, no extra field in any answer. Once it is on, the console also shows the state of each signal in the *Signals* list (*Case* column, *Case* filter with the number of signals to handle), a *Qualification* card in the Settings view (cases by rule and verdict, exception proposals, CSV export of the register for administrators), and a warning in the list while a damaged register is set aside.

- **One case per chain.** The key is `dlp_correlation_id`, so a new version of the same episode is the same case. A closed case is shown as *reopened* when a later version of the chain is stronger than the one that was judged (confidence up by 5 points or more, a more sensitive file, or a higher severity). Nothing is written when that happens; the sheet and the list compute it.
- **Actions** (`POST /m/api/dlp/case`, same-origin, same guard as the named views): `take`, `status` (`new`, `in_progress`, `closed`), `verdict`, `close` (verdict and closing in one step) and `note`. Up to 500 chains per request, all or nothing. **Every action needs a reason of 10 to 300 characters.** Closing needs a firm verdict.
- **Verdicts:** `legitimate` (normal business activity), `policy_breach` (a rule was not followed, no leak), `confirmed_leak`, `false_positive` (the engine was wrong) and `undetermined` ("to follow": the case stays open, and a closed case that receives it goes back to in progress).
- **Trace.** Each request is written to the chained consultation journal (`dlp_case_<action>`, with the reason, the chain identifiers and the verdict) **before** the answer; if the journal cannot be written the action is refused and nothing is stored. The register is `dlp-cases.json` (mode 0600, next to the incident file, `MOBILE_DLP_CASES_FILE`); it holds identifiers, states and the analysts' reasons, never a person or a file name of its own.
- **Reading.** The signal list carries `case_status`, `case_verdict` and `case_assignee`, accepts `case=todo|new|in_progress|reopened|closed|all` and returns `case_counts`; the signal sheet carries the case and its history. `GET /m/api/dlp/cases` gives the counts per rule and, when at least 5 cases of a rule are false positives and they make 80 % or more of its qualified cases, a **proposal** to study an exception. A proposal never creates anything: exceptions stay in `exceptions.json`, reviewed by a person.
- **Evidence of review.** `GET /m/api/dlp/cases/export` (console administrators, reason in the `X-DLP-Motif` header, written to the consultation journal as `dlp_case_export`) returns the register as a CSV file: one row per chain with rule, state, verdict, assignee, dates, number of actions and the last action with its author and reason. Cells starting with `=`, `+`, `-` or `@` are neutralised for spreadsheets.
- **Damaged register.** A register that cannot be parsed is set aside as `dlp-cases.json.corrupt-<time>` and the page starts empty. While such a file sits next to the register, the signal list returns `case_register_reset: true` and the signal sheet shows a warning, so nobody re-qualifies signals that were already judged. Check the set-aside file (it holds the history), restore what is needed, then move it away to clear the warning.
- **Unreachable register.** When the register cannot be read at all (rights, disk error), the signal list and the signal sheet stay available without the `case_*` fields, the state filter and the qualification section, and return `case_register_error: true`. The console then shows a warning above the signal list and in the *Qualification* section of the sheet. The statistics, the export and the qualification itself answer HTTP 503 until the file is readable again. Check the owner and mode of the file (service account, `0600`) and the disk.
- **No action on people.** Qualifying blocks, disables and sends nothing. The false-positive button of the detections page refuses DLP alerts for the same reason: it would silence the person's next alerts without a reason or a trace.

## Roles

| Role | Can | Cannot |
|---|---|---|
| Analyst | Read the DLP views, open the investigation by account or by file with a recorded reason (every named view is written to the consultation audit log), add investigation notes. | Change any DLP file; trigger any action (none exists). |
| Admin | Everything an analyst can, plus change the site files through the guarded administration action. | Raise a severity ceiling; enable any action (none exists). High-impact changes (retention, privacy, excluded groups, rule state) require a second administrator when listed in `roles.second_admin_required_for`. |
| Privacy officer (read access to the audit log, outside the console) | Verify the chain of the consultation audit log; review the retention settings. | Change rules. |

Role membership comes from directory groups, never from local accounts. In the console page of this version the named views use the console roles plus the `DLP_ANALYSTS` list (closed to non-administrators while it is empty) (see [SOC console page](#soc-console-page)); directory groups remain the target.

## Retention

Retention is enforced by rotation of the `dlp_` index set and by the age limit of the investigation store and the audit log. After changing a retention value, confirm the rotation settings on the index set and, once, the age of the oldest event in each class.

Shortening a retention period deletes data at the next rotation and cannot be undone; lengthening it does not recover what was already deleted. Record the change and the approval.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Schema validation names `thresholds` | A threshold name that is not in the catalogue for that rule. | Use the names listed for the rule in [rules-catalogue.json](rules-catalogue.json). |
| A rule stays idle | Its required source is disabled, or `provider_id` is empty. | Enable the source in `dlp.json`, or assign the slot. |
| A service is flagged `unknown` although it is listed | The domain is missing or the match mode is `exact` for a sub-domain. | Add the domain or use `suffix`. |
| Too many AI events | Programmatic access counted, or sanctioned automation not excepted. | Check the `channel` of the domains; add a time-boxed exception per host, process or group. |
| Too many events on one rule | Default threshold below the site's normal activity. | Raise the threshold, enable the adaptive threshold, add an exception with an expiry. |
| An exception no longer applies | It expired. | Renew it with a new expiry after review, or remove it. |
| A user group is not excluded | The directory group name does not match, or the change awaits a second administrator. | Check the group name and the pending change. |

## Security notes

- Site files contain structure that helps an attacker (which shares are most sensitive, which services are tolerated): keep them mode 0640 and out of any shared copy.
- Never put a credential in these files. The schemas have no field for one.
- Do not weaken the guarantee: there is no setting that enables an action, and a change that adds one is a defect to report.
- Treat the consultation audit log as evidence: do not edit or truncate it.

## Related

- [OMNI-DLP technical design](OMNI-DLP-TECHNICAL-DESIGN.md)
- [File-server collection](collection-file-servers.md)
- [Microsoft 365 collection](collection-microsoft-365.md)
- [Nextcloud collection](collection-nextcloud.md)
- [Site configuration](../site-configuration.md)
- [Integration modules](../modules.md)
- [SOC console](../soc-console.md)
- [Security model](../security-model.md)
- [Glossary](../glossary.md)

---
<p align="center"><a href="OMNI-DLP-TECHNICAL-DESIGN.md">← Previous: OMNI-DLP technical design</a> · <a href="../README.md">Documentation hub</a></p>
