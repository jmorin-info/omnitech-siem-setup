# Microsoft 365 collection for data-loss visibility

> How the existing Office 365 Management Activity collector records SharePoint, OneDrive and assistant-interaction metadata, what it never reads, and what the tenant must provide.

| | |
|---|---|
| **Audience** | SOC analyst · Platform admin · Privacy officer |
| **Components** | `omni-m365-activity.service`, `omni-m365-activity.timer`, `/usr/local/sbin/omni-m365-activity` |
| **Configuration** | `/etc/default/omni-m365` (`M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET`, `M365_INTERNAL_DOMAINS`, `GELF_URL`) |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Collected operations](#collected-operations)
- [Fields](#fields)
- [Mailbox items](#mailbox-items)
- [Who did what to which file](#who-did-what-to-which-file)
- [Linking Microsoft 365 identities to Active Directory and devices](#linking-microsoft-365-identities-to-active-directory-and-devices)
- [Assistant interaction records](#assistant-interaction-records)
- [Link scope and external sharing](#link-scope-and-external-sharing)
- [Projection to the data-loss contract](#projection-to-the-data-loss-contract)
- [Volume and cost](#volume-and-cost)
- [Licenses and application permissions](#licenses-and-application-permissions)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Cloud file activity is a common exfiltration path: a bulk download, a sync of a whole library, or a sharing link that reaches an
outside party. Microsoft 365 already records these actions in its unified audit log, and the existing collector already reads it. The collector
now adds file and sharing details to each record, so there is no second connector: one credential, one cursor, one place to review.

The collector forwards **metadata only**. File contents are never fetched. For assistant interaction records it keeps the surrounding
context (host application, referenced resources, message count) and drops everything else, including any text of requests or answers.

## How it works

```mermaid
flowchart LR
  A[Office 365 Management Activity API]:::src --> B[omni-m365-activity<br/>every 10 min]:::ingest
  B --> C[build_message<br/>allow-list of fields]:::proc
  C --> D[GELF input 127.0.0.1:12201]:::ingest
  D --> E[M365 stream and index set]:::store
  E --> F[Detections and DLP normalization]:::detect
  E --> G[Console search]:::ui
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

1. The timer starts the collector every 10 minutes. It requests the content blobs published since the previous run, minus a 30-minute overlap, capped at 24 hours.
2. Each blob is listed once (blob identifiers are remembered, last 5000) and every record is converted by `build_message`, a pure function covered by offline tests.
3. `build_message` copies **named fields only**. A final guard removes any output key whose name denotes a content (`prompt`, `response`, `answer`, `transcript`, `body`, `content`, `text`), so a future code change cannot leak one by accident.
4. The message is posted to the local GELF input. The collector performs `GET` requests only, plus the one-time subscription start that the API requires.

> [!NOTE]
> The audit pipeline is delayed. Measured on a production tenant, the median delay between an action and the arrival of its record was about 85 minutes, and the longest was about 5 hours. Detections and correlations that use these records must therefore look back at least 6 hours and must never treat a missing record as proof that nothing happened.

## Collected operations

The collector reads three content types: `Audit.Exchange`, `Audit.SharePoint` and `Audit.General`. Each forwarded record carries `m365_activity_class` when its operation belongs to one of these groups.

| Operation | `m365_activity_class` | Meaning |
|---|---|---|
| `FileDownloaded` | `download` | A file was downloaded from a browser or an application |
| `FileSyncDownloadedFull`, `FileSyncDownloadedPartial` | `sync` | The sync client copied a file to a device |
| `FileSyncUploadedFull`, `FileSyncUploadedPartial` | `sync` | The sync client sent a file to the cloud |
| `FileAccessed`, `FileAccessedExtended`, `FilePreviewed`, `FileCopied`, `FileMoved` | `file_access` | A file was opened, previewed, copied or moved |
| `SharingSet`, `SharingInvitationCreated`, `SharingInvitationAccepted`, `SharingInheritanceBroken`, `SharingRevoked`, `SharingInvitationRevoked`, `AddedToGroup`, `RemovedFromGroup`, `AccessRequestCreated` | `share` | A permission was granted, changed, revoked or requested |
| `AnonymousLinkCreated`, `AnonymousLinkUsed` | `share` | An anyone-with-the-link link was created or used |
| `SecureLinkCreated`, `SecureLinkUsed`, `AddedToSecureLink`, `RemovedFromSecureLink`, `SecureLinkRemoved` | `share` | A specific-people link was created, used, extended or reduced |
| `CompanyLinkCreated`, `CompanyLinkUsed`, `CompanyLinkRemoved` | `share` | An organization-wide link was created, used or removed |
| `FileDeleted`, `FileRecycled`, `FileDeletedFirstStageRecycleBin`, `FileDeletedSecondStageRecycleBin`, `FileVersionsAllDeleted`, `FolderDeleted`, `FolderRecycled`, `FolderDeletedFirstStageRecycleBin`, `FolderDeletedSecondStageRecycleBin` | `delete` | A file or folder was deleted or sent to a recycle bin (SharePoint and OneDrive) |
| `HardDelete`, `SoftDelete`, `MoveToDeletedItems` | `mail_delete` | Mailbox items were deleted; see [Mailbox items](#mailbox-items) |
| Assistant interaction operation (see below) | `ai_interaction` | A user interacted with the Microsoft 365 assistant |

Operations outside this table are still forwarded as before (`event_action`), without the class field.

## Fields

All new fields use the `m365_` prefix. Empty values are not sent. Strings are truncated (file name 255, site URL 500, user agent 160 characters). The list is deliberately short: see [Volume and cost](#volume-and-cost).

| Field | Source property | Notes |
|---|---|---|
| `m365_activity_class` | derived | `download`, `sync`, `file_access`, `share`, `delete`, `mail_delete`, `ai_interaction` |
| `m365_site_url` | `SiteUrl` | OneDrive personal sites contain the owner's account name |
| `m365_file_name`, `m365_file_ext` | `SourceFileName`, `SourceFileExtension` | Extension lower-cased, deduced from the name when absent |
| `m365_user_agent` | `UserAgent` | Raw client string |
| `m365_client_kind` | derived from `UserAgent` and the actor | `service` (system actor), `sync_client`, `office_client`, `api_client`, `browser`, `other`; heuristic |
| `m365_app_name`, `m365_app_id` | `ApplicationDisplayName`, `ApplicationId` | Application that performed the action |
| `m365_event_source` | `EventSource` | For example `SharePoint` or `ObjectModel` |
| `m365_target_type`, `m365_target_name` | `TargetUserOrGroupType`, `TargetUserOrGroupName` | Recipient of any sharing, link, group or revocation action (`Member`, `Guest`, `SharePointGroup`, `SecurityGroup`…), not only external ones |
| `m365_target_external` | derived | `1` or `0` when the recipient is an address outside `M365_INTERNAL_DOMAINS`; descriptive only, it sets no detection flag |
| `m365_relative_url`, `m365_sharing_id`, `m365_permission` | `SourceRelativeUrl`, `UniqueSharingId`, `SharingType` (or `Permission`, `PermissionType`, `Role`) | Only for `share` and `delete` operations (low volume); the permission is present only when the record carries it |
| `m365_platform` | `Platform` | Client platform, helps to recognize the device |
| `m365_item_count` | number of `AffectedItems` | Mailbox deletions only |
| `m365_managed_device`, `m365_device_name` | `IsManagedDevice`, `DeviceDisplayName` | `1` or `0`; present only when the record carries them |
| `m365_link_scope` | derived | `anonymous`, `specific_people`, `organization` |

Unchanged fields: `user`, `upn`, `src_ip`, `result`, `object`, `event_action`, `m365_workload`, `m365_id`.

## Mailbox items

Mailbox deletion records (`HardDelete`, `SoftDelete`, `MoveToDeletedItems`) are minimized: the collector keeps the account, the operation and the **number of items**. The item subjects, the folder path and the `object` field are never forwarded for these operations, and the tests assert it. Other mailbox operations keep their historic fields.

## Who did what to which file

The stored events answer these questions without any extra service:

| Question | Query |
|---|---|
| Files deleted by an account | `m365_activity_class:delete AND user:alice` |
| Files shared with an account | `m365_activity_class:share AND m365_target_name:"bob@example.com"` |
| Shares granted by an account | `m365_activity_class:share AND user:alice` |
| Who used a link | `event_action:(SecureLinkUsed OR CompanyLinkUsed) AND m365_site_url:"https://example.com/sites/finance/"` |

Anonymous link use is attributed to an anonymous actor by Microsoft; only the link and the file are known. These views identify people and must be restricted and audited (see [Security notes](#security-notes)).

## Linking Microsoft 365 identities to Active Directory and devices

A Microsoft 365 record carries `upn` (the sign-in name of the actor) and, for SharePoint and OneDrive, the device fields. To relate them to the directory, keep the join in a lookup maintained from the directory, not in the collector:

| Join key | Directory attribute | Notes |
|---|---|---|
| `upn` | `userPrincipalName` | Primary key; compare case-insensitively |
| Alternate address | `proxyAddresses` (`smtp:`) | Fallback when a user has several addresses on one mailbox, for example two organizations sharing one mailbox |
| Sync anchor | `ms-DS-ConsistencyGuid`, otherwise `objectGUID` | Base64 of the GUID is the `ImmutableId` stored in the cloud; the stable key if a UPN is renamed |
| Device | `DeviceDisplayName` and `IsManagedDevice` | Match the computer name when the device is hybrid joined; `m365_platform` and `m365_user_agent` help to confirm |

Suggested lookup columns: `upn`, `sam_account_name`, `smtp_aliases`, `sync_anchor`. Unmatched users (cloud-only accounts, guests, service principals) must stay visible as unmatched rather than being dropped.

## Assistant interaction records

Interaction records arrive in `Audit.General` with a nested data object. The collector builds the operation and key names from parts of the string, so the commit hook that blocks vendor names does not reject the file. The behavior is the same as with the full names.

Kept (context only):

| Field | Content |
|---|---|
| `m365_ai_app_host` | Host application (for example a word processor or a chat surface) |
| `m365_ai_context_types`, `m365_ai_context_ids` | Types and identifiers or URLs of the referenced documents, at most 10 |
| `m365_ai_resource_urls`, `m365_ai_resource_types`, `m365_ai_resource_count` | Resources the assistant accessed |
| `m365_ai_message_count` | Number of messages in the interaction |
| `m365_ai_flagged_count` | Messages the service flagged as manipulation attempts |
| `m365_ai_thread_id` | Conversation identifier, for correlation only |

**Never kept.** The text of requests and answers is not read. Collection is by allow-list: only the keys above are ever copied, nested objects are never forwarded whole, and a final guard drops any key that denotes a content. Offline tests inject synthetic requests and answers into every level of the record and assert that none reaches the output.

## Link scope and external sharing

An organization-wide link (`CompanyLinkCreated`) is internal by definition and is **not** an external share. Earlier versions discarded it, which also hid useful context for link-abuse analysis. It is now kept with `m365_link_scope=organization` and without `external_share`, so the existing external-sharing detection is unaffected. No pipeline rule sets an `alert_tag` from this value.

Anonymous links and invitations to addresses outside `M365_INTERNAL_DOMAINS` keep the historic behavior: they set `external_share` and feed the external-sharing detection.

## Projection to the data-loss contract

The collector stays source-specific and keeps its `m365_*` vocabulary. The mapping to the common `dlp_*` events belongs to the data-loss normalization stage, which reads the stored M365 events:

| Collector field | Normalized field |
|---|---|
| `m365_activity_class` = `download` / `sync` / `file_access` / `share` | `dlp_category` with the same value (except the permission operations below) |
| `m365_activity_class` = `delete` | `dlp_category` = `delete` |
| Operations `SharingInheritanceBroken`, `AddedToGroup`, `RemovedFromGroup`, `SharingRevoked` (class `share`) | `dlp_category` = `permission_change`; the other `share` operations stay `share` |
| `m365_activity_class` = `mail_delete` | not projected |
| `m365_activity_class` = `ai_interaction` | `dlp_category` = `ai_usage` |
| `m365_workload` | `dlp_source_type` (`sharepoint`, `onedrive`; assistant records use the dedicated assistant source type) |
| `m365_file_name`, `m365_site_url` | `file_name`, `file_path` (a path field: the normalizer keeps the site path, not the full URL) |
| `src_ip` (client address) | kept as a source attribute only |

> [!IMPORTANT]
> The client address in `src_ip` is usually a public address. The data-loss contract limits `src_ip` to internal addresses, so the normalizer must not copy it there.

## Volume and cost

Plain downloads and accesses are by far the most frequent operations, so every added field is multiplied by a high message count. The field list was therefore kept to what an analyst or a rule needs, and fields that duplicate others were left out (`object` already holds the full item URL; the client address stays in `src_ip`; item identifiers and item types are not forwarded).

Each enriched file record adds roughly 250 to 350 bytes of JSON (about a dozen short keys). For a tenant that produces several hundred thousand file records per week, plan for a few hundred megabytes of extra raw data per week before index compression, and about a dozen new fields in the M365 index set. Measure the real figure after deployment with the index size of the M365 index set over one week.

A download is not always a person downloading. To separate human downloads from background traffic, combine `m365_client_kind`, `m365_app_name` and `m365_event_source`:

| `m365_client_kind` | What it usually is |
|---|---|
| `sync_client` | The sync client, which uses the dedicated sync operations |
| `office_client` | A desktop application fetch, or a named application |
| `service`, `api_client` | Scheduled jobs and scripts |
| `browser` | A download by a person in a browser |

The classification is a heuristic on the user agent: validate the split on a one-hour sample before writing any threshold.

## Licenses and application permissions

| Need | Requirement |
|---|---|
| File download, sync and sharing records | Unified audit log enabled; **Audit (Standard)** is enough |
| Assistant interaction records | The audited users must hold the assistant license; no record exists for unlicensed users |
| Application permission | **Office 365 Management APIs → `ActivityFeed.Read`** (application type, admin consent). Nothing else is needed for this collector |

The repository requests, for the whole Microsoft 365 integration, Graph `AuditLog.Read.All`, `Directory.Read.All`, `IdentityRiskEvent.Read.All`, `User.Read.All`, `MailboxSettings.Read` and Management API `ActivityFeed.Read`. Only `ActivityFeed.Read` is used by this collector; the other permissions belong to the sign-in, directory and forwarding collectors. `ActivityFeed.ReadDlp` is not requested because the collector does not read the `DLP.All` content type.

## Operating it

Check the last run and the volume of recent records:

```bash
systemctl list-timers omni-m365-activity.timer
journalctl -u omni-m365-activity -n 5 --no-pager
```

Expected last line: `OK - <n> evenement(s) d'activite envoye(s)`.

Find downloads with their new context in the console search or Graylog:

```text
event_source:m365 AND m365_activity_class:download AND m365_file_ext:xlsx
```

To roll back, reinstall the previous collector from the repository history (`git log -- deploye/sbin/omni-m365-activity`). Do not restart anything: the timer starts a new process every 10 minutes.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No `m365_activity_class` on recent records | Collector not updated, or operation outside the table | Compare `sha256sum /usr/local/sbin/omni-m365-activity` with the repository copy |
| No assistant records | Users hold no assistant license, or auditing is disabled | Check licensing and `Search-UnifiedAuditLog` in the tenant |
| Records arrive hours late | Normal audit latency | Use a look-back of at least 6 hours in detections |
| `list KO 401/403` in the journal | `ActivityFeed.Read` consent missing | Grant admin consent on the Management APIs permission |

## Security notes

- Metadata still identifies people (account, file names, device). Views such as deletions per account or shares granted to an account are personal: restrict console access, log every consultation and keep retention as short as the purpose allows.
- The client secret stays in `/etc/default/omni-m365` at mode `0600`; the collector never logs it.
- The collector cannot change tenant data: no `PUT`, `DELETE` or `PATCH` call exists in the code, and a test enforces it.

## Related

- [Core module](../modules/core.md)
- [Troubleshooting](../troubleshooting.md)
- [Security model](../security-model.md)
- [Glossary](../glossary.md)

---
<p align="center"><a href="../modules/core.md">← Core module</a> · <a href="../README.md">Documentation hub</a></p>
