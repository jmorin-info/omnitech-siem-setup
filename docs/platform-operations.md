# Platform operations

> The runbook that keeps the SIEM platform healthy: what to check every day and every week, how indexing, retention and capacity work, and what each `omni-*` / `oms-*` service and timer does.

| | |
|---|---|
| **Audience** | Platform admin · SOC lead |
| **Components** | `graylog-server`, `opensearch`, `mongod`, `logstash`, `nginx`, every `omni-*` / `oms-*` unit |
| **Configuration** | `00-vars.env`, `/etc/graylog/server/server.conf`, `/etc/opensearch/opensearch.yml`, `/etc/oms-snap-siem.conf`, `/etc/default/omni-watchdog` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
  - [Daily checks](#daily-checks)
  - [Weekly checks](#weekly-checks)
  - [Indexing health](#indexing-health)
  - [Inputs and silent sources](#inputs-and-silent-sources)
  - [Retention and capacity](#retention-and-capacity)
  - [Index compression](#index-compression)
  - [Services and timers](#services-and-timers)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Omni SIEM runs on a single node: Graylog receives and parses the events, OpenSearch stores them, MongoDB holds the
Graylog configuration. Around this core, systemd timers run the robots (collectors, analytics, health checks,
backups). A SIEM that silently stops indexing, loses a source or fills its disk is a blind spot, so the platform
watches itself and emits its own health events in GELF (`event_source=siem_*`) to the internal stream.

Three rules drive day-to-day operations:

1. **Nothing is lost silently.** Indexing failures, processing errors, silent sources and failed robots each have a
   check and an alert.
2. **Capacity is planned, not discovered.** Retention is counted in indices, so every retention change is checked
   against measured daily volumes before it is applied.
3. **Every change is reversible.** Each production change keeps a backup under `/var/backups/siem/<topic>-avant-<date>/`
   with a `retour.sh` rollback script.

## How it works

```mermaid
flowchart LR
  subgraph Sources
    W[Windows endpoints<br/>Beats TLS]:::src
    F[Firewalls / analyzer<br/>syslog]:::src
    C[Cloud APIs<br/>M365 / Graph]:::src
    O[Other syslog<br/>hypervisor, switches, EDR]:::src
  end
  subgraph Graylog
    I[Inputs]:::ingest --> J[(Disk journal<br/>/data/graylog-journal)]:::store
    J --> P[Process buffer<br/>stream rules + pipelines]:::proc
    P --> OUT[Output buffer<br/>bulk indexer]:::ingest
  end
  W --> I
  F --> I
  O --> I
  C -->|omni-m365-fetch<br/>GELF HTTP| I
  OUT --> OS[(OpenSearch<br/>one index set per source)]:::store
  OS --> EV[Event definitions<br/>and robots]:::detect
  EV --> T[Triage, SOAR,<br/>console]:::respond
  OS --> SN[(Snapshots<br/>oms-snap-siem)]:::store
  H[Health robots<br/>self-health, watchdog,<br/>coherence, disk guard]:::ui -.->|siem_* events| I
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

- **Inputs** write every raw message to the on-disk journal first. If OpenSearch is slow or down, the journal absorbs
  the backlog (size limit `message_journal_max_size`) and nothing is dropped until it is full.
- **Processing** runs the message processors in this order: message filter chain, stream rules, pipeline processor,
  GeoIP resolver. Parsing is done by pipelines only (no extractors). Convention: stage `0` normalizes, stage `5`
  enriches with lookups, stage `10` and above detect.
- **Every source has its own stream and index set** (`remove_matches_from_default_stream=true`), so the *Default
  index set* should stay empty. A message that lands there was not routed and must be investigated.
- **Index sets** rotate daily for high-volume sources and monthly for small ones. Retention deletes whole indices.

## Configuration

| Key | Where | Default | Description |
|---|---|---|---|
| `GL_HEAP` / `OS_HEAP` | `00-vars.env` | site-specific | JVM heap of Graylog and OpenSearch. Keep OpenSearch at or below half of the RAM and never above 31 GB. |
| `JOURNAL_SIZE` | `00-vars.env` → `message_journal_max_size` | `20gb` | Disk journal size. At about 1.8 KB per message it holds several hours of peak traffic. |
| `DATA_MOUNT` | `00-vars.env` | `/data` | Volume that holds OpenSearch data, the journal and, by default, the snapshot repository. |
| `elasticsearch_index_optimization_jobs` | `server.conf` | `2` | Parallel force-merge jobs run after each rotation. |
| `indices.fielddata.cache.size` | `opensearch.yml` | `20%` | Caps the fielddata cache so a stray sort cannot fill the heap. |
| `indices.id_field_data.enabled` | cluster setting (persistent) | `false` | Forbids fielddata on `_id` (a sort on `_id` once tripped the circuit breaker). |
| `WATCHDOG_SOURCES` | `/etc/default/omni-watchdog` | per site | `event_source:minutes` pairs: silence threshold per source for `omni-source-watchdog`. |
| `SEUIL_WARN` / `SEUIL_PRUNE` / `CIBLE` | `32-disk-guard.sh` | `80` / `88` / `82` | Disk guard: warning, emergency purge start and purge target (percent of `/data`). |
| `DISK_GUARD_SKIP_SINGLE` / `DISK_GUARD_PROTECT` | `00-vars.env` | `0` / empty | Disk guard emergency purge: by default it stops when the oldest index is the only one of its stream; `1` makes it move on to the next stream (it then deletes indices it would not have touched). `DISK_GUARD_PROTECT` is a space-separated list of index prefixes (for example `omni-dlp`) that are never deleted from, in both modes. |
| `INDEX_CODEC` | `00-vars.env` or environment | `best_compression` | Codec applied by `tools/omni-index-codec.sh` (see [Index compression](#index-compression)). |
| `INDEX_CODEC_PREFIXES` | `00-vars.env` or environment | `omni-fortigate omni-winsec omni-sysmon omni-winother` | Index prefixes that receive the codec template. |
| `DEPOT`, `SELECTION`, `GARDER` | `/etc/oms-snap-siem.conf` | see [Backup and restore](backup-and-restore.md) | Snapshot repository and selection. |

## Operating it

### Daily checks

Run these on the SIEM host as root; each takes seconds. The console **Health and collection** page shows the same
signals continuously.

```bash
# 1. Cluster green, no unassigned shard, journal not growing
curl -s http://127.0.0.1:9200/_cluster/health | jq '{status, active_shards, unassigned_shards}'
curl -sk -u "admin:$GRAYLOG_ADMIN_PASS" https://127.0.0.1:9000/api/system/journal \
  | jq '{uncommitted_journal_entries, append_events_per_second, read_events_per_second}'

# 2. No failed unit
systemctl list-units --state=failed 'omni-*' 'oms-*'

# 3. Indexing failures over the last 24 h (expect 0)
curl -sk -u "admin:$GRAYLOG_ADMIN_PASS" \
  "https://127.0.0.1:9000/api/system/indexer/failures/count?since=$(date -u -d '-1 day' +%FT%T.000Z)"

# 4. Disk
df -h /data /home
```

Expected: `green`, uncommitted journal entries in the hundreds at most (not growing), no failed unit, `count: 0`,
`/data` below the 80 % warning threshold.

> [!TIP]
> Load `00-vars.env` first (`set -a; . /opt/omni-siem/repository/00-vars.env; set +a`) so that `$GRAYLOG_ADMIN_PASS`
> is defined without being typed on the command line. The Graylog API listens on TLS only (`https://127.0.0.1:9000/api`).

### Weekly checks

| Check | Command or place | Expected |
|---|---|---|
| Snapshots of the last 3 nights | `oms-snap-siem --etat` | three `SUCCESS`, 0 failed shard |
| Weekly restore test (Wednesday) | `journalctl -u oms-snap-siem-test --since -8days` | `Test de restauration OK` |
| Drift between repository and production | `journalctl -u omni-drift-check --since -8days` | no unexpected difference |
| Detection validation (Monday) | `journalctl -u omni-detection-validate --since -8days` | exit 0; exit 2 means a critical detection is broken (see [Detections](detections.md)) |
| Intermittent robot failures | see the one-liner below | zero or isolated timeouts |
| Capacity forecast | [Retention and capacity](#retention-and-capacity) | 85 % of `/data` not reached within 60 days |
| Certificates | `journalctl -u omni-cert-check --since -8days` | nothing below 45 days |

```bash
# Robots that failed at least once in 7 days, with the number of failures
journalctl --since -7days -o cat _PID=1 \
  | grep -E '^(omni|oms)-[^:]+: Failed with result' | sort | uniq -c | sort -rn
```

### Indexing health

Two kinds of loss exist and are checked separately:

| Kind | Where it shows | Typical cause | What to do |
|---|---|---|---|
| **Indexing failure** (document refused by OpenSearch) | `GET /api/system/indexer/failures?limit=50`, *System › Overview* | field type conflict (`mapper_parsing_exception`), value too long for a keyword (`immense term`), date that does not parse | Fix the producing pipeline rule, or force the field type on the index set (below). The message is lost; the failure entry keeps its first characters. |
| **Processing error** (pipeline or codec error) | field `gl2_processing_error` on the message; `ERROR [DecodingProcessor]` in `server.log` | rule calling a function on a missing field, unparsable syslog header | Fix the rule; for an unparsable device header, use a raw input plus a parsing rule (as done for the firewall manager). |

Group the failures by cause and field before acting:

```bash
curl -sk -u "admin:$GRAYLOG_ADMIN_PASS" "https://127.0.0.1:9000/api/system/indexer/failures?limit=200" \
  | jq -r '.failures[] | [.index, (.message | capture("type=(?<t>[a-z_]+)").t // "?"),
           (.message | capture("field \\[(?<f>[^]]+)\\]").f // "-")] | @tsv' | sort | uniq -c | sort -rn
```

To force the type of a field on one index set (effective at the next rotation, no restart):

```bash
curl -sk -u "admin:$GRAYLOG_ADMIN_PASS" -H 'X-Requested-By: cli' -H 'Content-Type: application/json' \
  -X PUT https://127.0.0.1:9000/api/system/indices/mappings \
  -d '{"index_sets":["<INDEX_SET_ID>"],"field":"<FIELD>","type":"string","rotate":false}'
# rollback
curl -sk -u "admin:$GRAYLOG_ADMIN_PASS" -H 'X-Requested-By: cli' -H 'Content-Type: application/json' \
  -X PUT https://127.0.0.1:9000/api/system/indices/mappings/remove_mapping \
  -d '{"index_sets":["<INDEX_SET_ID>"],"fields":["<FIELD>"],"rotate":false}'
```

Pipeline rule health comes from the Graylog metrics: any `org.graylog.plugins.pipelineprocessor.ast.Rule.<rule>.<pipeline>.<stage>.failed`
meter above zero points at a rule that throws. The mean pipeline cost per message is
`org.graylog.plugins.pipelineprocessor.processors.PipelineInterpreter.executionTime` (a few hundred microseconds is normal).

### Inputs and silent sources

- `GET /api/system/inputstates` must list every input as `RUNNING`.
- Compare each input's last 24 hours with its 7-day daily average (`terms` on `gl2_source_input` with a 24-hour
  sub-filter). A ratio near 0 on a weekday is an outage; workstation sources and SaaS audit feeds drop on weekends.
- **Duplicate listeners** (TCP and UDP on the same port for the same device) are kept only as a fallback. Stop an
  input that has not received anything for 30 days once its device is confirmed on the other transport.
- `omni-source-watchdog` raises `alert_tag=source_silent` when an `event_source` stays quiet longer than its
  threshold. Two flows that share one `event_source` hide each other: give each flow its own value.
- Per-host silence (an endpoint agent that stops) is covered by `omni-collect-health` (go-dark detection against a
  30-day baseline).

> [!NOTE]
> A new source outside the networks already allowed by the host firewall (`/etc/nftables.conf`) is silently dropped:
> ping works, TCP does not. Add an explicit `accept` rule for the source address and port, check with `nft -c -f`,
> then reload.

### Retention and capacity

Retention is **counted in indices**, not in days. A daily index set with `max_number_of_indices=180` keeps about
180 days; a monthly set with the same value would keep 15 years. When you change the rotation period, change the
retention in the same operation, and remember that existing indices count immediately: lowering the number deletes
the oldest indices at the next retention run.

Forecast the disk before any retention change:

1. Measure the average size of the last seven **complete** daily indices of each growing set
   (`_cat/indices/<prefix>_*?bytes=b&s=creation.date`).
2. For each set that has not reached its maximum yet:
   `remaining growth = (max_number_of_indices − current indices) × average daily size`.
3. Sets already at their maximum grow by `new daily size − size of the oldest index` (negative when new indices are
   smaller, for example after compression or volume reduction).
4. Add the snapshot repository if it lives on the same volume.
5. Compare with the thresholds below.

| `/data` usage | What happens |
|---|---|
| 80 % | `omni-disk-guard` emits `disk_warn` every 6 hours. |
| 85 % | OpenSearch low watermark (no effect on a single node's primaries). |
| 88 % | `omni-disk-guard` **deletes the oldest `omni-*` indices**, any source, until 82 % (at most 20 per run). |
| 95 % | OpenSearch flood stage: every index becomes read-only, indexing stops, the journal fills. |

> [!WARNING]
> The 88 % purge is a safety net, not a retention policy: it deletes the oldest indices of every source in creation
> order, regardless of each set's retention. If the forecast reaches 88 %, decide on retention or compression first.

Example forecast from a reference deployment (December): firewall 20.4 GB/day and Windows Security 17.0 GB/day
with a 180-index retention, both at about 95 indices, needed 3.3 TB more on a volume that had 2.3 TB free. Without
action, the 80 % warning came within about three weeks and the 88 % purge within about six.

### Index compression

`tools/omni-index-codec.sh` adds one legacy template per prefix (`zz-omni-codec-<suffix>`, order 50) that only sets
`index.codec`. OpenSearch merges it with the Graylog template (order 0): mappings and analyzers are unchanged.

```bash
cd /opt/omni-siem/repository
bash tools/omni-index-codec.sh              # plan: current template and write-index codec per prefix
bash tools/omni-index-codec.sh --apply      # create or update the templates
bash tools/omni-index-codec.sh --rollback   # remove them; the next indices use the default codec again
```

Measured gain (200,000 documents re-indexed and force-merged into one segment, as Graylog does after rotation):

| Source | `default` (LZ4) | `best_compression` | `zstd_no_dict` |
|---|---|---|---|
| Firewall traffic | 315 MB | 176 MB (−44 %) | 197 MB (−37 %) |
| Windows Security | 300 MB | 171 MB (−43 %) | 139 MB (−54 %) |

- The codec applies at the **next rotation** of each set; existing indices keep their codec until retention deletes them.
- `best_compression` is built into Lucene. `zstd` and `zstd_no_dict` need the `opensearch-custom-codecs` plugin on the
  cluster **and on any restore target**, which is why they are not the default.
- Check the first index after rotation:
  `curl -s localhost:9200/<prefix>_deflector/_settings/index.codec`.

### Services and timers

Every robot logs to the journal: `journalctl -u <unit>`. Long-running services restart on failure; timers that fail
leave the unit in `failed` until the next successful run. `omni-self-health` checks every 30 minutes that each robot
ran recently and raises *Robot d'analyse en panne* otherwise.

**Platform health and maintenance**

| Unit | Schedule | Purpose | Output / failure mode |
|---|---|---|---|
| `omni-self-health` | every 30 min | Checks that every robot ran recently ("who watches the watchers"). | `siem_health` events; missing robot → alert. |
| `omni-collect-health` | hourly at :07 | Collection SLA per host against a 30-day baseline, go-dark detection. | `siem_*` events, console health page. |
| `omni-source-watchdog` | every 15 min | Freshness of each `event_source` against `WATCHDOG_SOURCES`. | `source_silent` events. Retries once and waits up to 120 s for OpenSearch. |
| `omni-siem-coherence` | every 5 min | Sentinel: `_id` fielddata, circuit breakers, event definitions failing repeatedly, abandoned notifications, SOAR feed read by the firewalls, silent channels. | `siem_health/coherence` events; captures in `/var/log/omni-siem-coherence/`. |
| `omni-disk-guard` | 00:45, 06:45, 12:45, 18:45 | `/data` usage: warning at 80 %, emergency purge of the oldest indices at 88 %. | `siem_disk_guard` events. |
| `omni-drift-check` | Monday 07:00 | Compares deployed files with the repository. | Report in the journal; differences to reconcile. |
| `omni-version-watch` | daily 07:15 | Detects available stack versions (read-only, installs nothing). | `siem_update_available` events. |
| `omni-cert-check` | Monday 07:30 | Expiry of the SIEM certificates. | Alert below 45 days. |
| `omni-cert-renew` | daily 06:00 | Renews the console certificate through the internal CA when due. | Logs the renewal. |
| `omni-detection-validate` | Monday 05:30 | Read-only validation of every event definition. | Exit 2 when a critical detection is broken: the unit stays `failed` on purpose. |
| `omni-postboot-check` | at boot | Checks that `/data` is unlocked and the core services run. | Journal and GELF. |
| `omni-console-update-check` | daily 06:40 | Fetches the repository, plans an update, runs the offline tests (no change). | Console *Updates* page. |
| `omni-console-update` | on demand | Applies or rolls back an update requested from the console. | Console and journal. |
| `oms-maj-siem` | Sunday 04:30 | Controlled weekly update: health check, backup, package upgrade within pinned series, known fixes, reboot only if required. `--simuler` for a dry run. | Mail report only when something changed. |
| `oms-maj-siem-postboot` | after an update reboot | Re-runs the full health check. | Mail on failure. |

**Backup and integrity** (details in [Backup and restore](backup-and-restore.md))

| Unit | Schedule | Purpose |
|---|---|---|
| `oms-snap-siem` | daily 01:30 | Selective, incremental OpenSearch snapshot; keeps 3. |
| `oms-snap-siem-test` | Wednesday 11:00 | Restores one index of the last snapshot under a temporary name and compares counts. |
| `omni-mongo-backup` | daily 02:40 | Native MongoDB dump of the Graylog configuration, verified, 14-day retention. |
| `omni-backup-config` | daily 03:15 | Encrypted configuration archive copied off-host. |
| `omni-integrity` / `omni-integrity-verify` | daily 03:30 / Monday 04:00 | Signed hash chain of the logs and its weekly verification. |

**Collection** (pull-based sources)

| Unit | Schedule | Purpose |
|---|---|---|
| `omni-m365-fetch` | every 5 min | Entra ID sign-ins, directory audits and risk detections through Microsoft Graph, sent in GELF. Cursors in its state file, so a failed cycle is caught up by the next one. Retries transient timeouts. |
| `omni-m365-activity` | every 10 min | Office 365 Management Activity (Exchange, SharePoint). |
| `omni-m365-fwd-audit` | Monday 06:30 | Inventory of existing external mail forwarding. |
| `omni-fortidhcp-fetch` | every 15 min | Firewall DHCP leases → IP/MAC/hostname lookup table and GELF. |
| `omni-ti-feeds` / `omni-v5-ti-fetch` | daily 05:15 / every 2 h at :17 | Threat-intelligence feeds into the lookup tables (see [Threat intelligence](threat-intelligence.md)). |
| `omni-leak-*` | daily, 06:24 to 07:47 | Leak and exposure monitoring sources. |
| `omni-vuln-scan` | daily 07:15 | Vulnerability exposure (KEV catalog, patch age). |

**Analytics and response** (owned by the detection and response pages)

| Unit | Schedule | Purpose |
|---|---|---|
| `omni-ueba-score`, `omni-ueba-geo`, `omni-ueba-geo-newcountry`, `omni-ueba-volume` | every 30 min / hourly | Entity risk score, impossible travel, new country, volume anomaly. |
| `omni-ndr-scan`, `omni-ndr-lateral`, `omni-ndr-exfil`, `omni-ndr-dns`, `omni-ndr-beacon` | 15 min to 6 h | Network detections (scan, lateral movement, exfiltration, DNS tunneling, beaconing). |
| `omni-ldap-recon` | every 15 min | LDAP reconnaissance detection. |
| `omni-incident-correlate` | every 15 min | Attack-chain correlation into incidents. |
| `oms-xdr` | every 5 min | Correlation cycle (dry run). |
| `oms-ml-anomaly` / `oms-ml-fp` | hourly / daily 03:40 | Unsupervised anomaly scoring; false-positive model training. |
| `oms-graph` / `oms-graph-respond` | daily / every 15 min | Attack-path model; graduated response to triggered decoys (audit only). See [Attack paths](attack-paths.md). |
| `oms-seal-sla` | every minute | Acknowledgement SLA of severe physical-security alarms. |
| `omni-alert-triage` (service), `omni-alert-lot` (hourly :05), `omni-alert-digest` (weekdays 08:00) | | Alert triage, hourly batch and daily digest. See [Triage and alerting](triage-and-alerting.md). |
| `omni-soar` (service), `omni-soar-exclusions` (hourly :10), `omni-soar-expire` (hourly :30), `omni-soar-rapport` (08:05) | | Blocklist service and its maintenance. See [Response and SOAR](response-and-soar.md). |
| `omni-soc-actions`, `omni-soc-admin-exec` | every 5 min | Catch-up of actions requested from the console. |
| `omni-mobile-api` (service) | | Console back end. See [SOC console](soc-console.md). |
| `omni-geo-flux` | every 30 s | Geolocated flows for the console map. |
| `omni-weekly-report` / `omni-monthly-report` / `omni-iso-evidence` | Monday 08:00 / 1st 06:00 / 1st 07:00 | Weekly report, executive report, audit evidence pack. |

> [!IMPORTANT]
> Do not restart OpenSearch between 01:15 and the end of the nightly snapshot, nor during the Wednesday 11:00 restore
> test: `oms-snap-siem.service` requires `opensearch.service`. After a restart, OpenSearch needs a few minutes to turn
> green again; robots that query it during that window fail one cycle, which is expected.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `mapper_parsing_exception` on one field in the failure list | First value of the day was numeric, later values are text (or the opposite) | Force the field type on the index set ([Indexing health](#indexing-health)); fix the rule that produces it. |
| `Document contains at least one immense term` | A parsed field holds more than 32 KB (attack payload in a header) | Truncate the field in the normalization rule (`substring(…, 0, 1024)`). |
| `failed to parse date field [-]` | A rule writes a placeholder into a date field | Only set the date field when the value parses. |
| Many `ERROR [DecodingProcessor] Could not deserialize Syslog message` | Device sends a non-standard syslog header | Move the device to a raw input and parse the header in a stage `-1` rule. |
| `Timeout while executing search job` for event definitions, bulk errors at the same minute | OpenSearch paused (garbage collection, merge, restart) | Check `JvmGcMonitorService` lines in the OpenSearch log; definitions catch up on the next run. |
| Journal `uncommitted_journal_entries` keeps growing | OpenSearch rejects or is slow; disk full | Check cluster health, disk, `index.blocks` on the write indices. |
| A robot fails once a day with `timed out` | Transient API or local back-pressure | Already retried; investigate only if it repeats several cycles in a row. |
| `omni-detection-validate` failed | A critical detection is broken (exit 2), not a platform fault | Read its report and fix the detection. |
| Disk above 80 % | Retention larger than the volume | Run the [forecast](#retention-and-capacity), then reduce retention or enable compression. |

## Security notes

- OpenSearch and MongoDB listen on loopback only; the OpenSearch security plugin is disabled for that reason. Never
  bind them to a routable address.
- The Graylog API is served over TLS on loopback; nginx publishes the console on 443 with TLS 1.2/1.3 and HSTS.
- Inputs listen on all interfaces: the host firewall (`nftables`, policy `drop`) restricts each port to its senders.
  Review that every unused port rule and every idle input is still needed.
- The Beats input uses TLS without client certificates: any host allowed by the firewall can send events. Mutual TLS
  requires a client certificate on every endpoint.
- API tokens: use a dedicated read-only user per consumer, with an expiry, and review `GET /api/users/<id>/tokens`
  quarterly.

## Related

- [Backup and restore](backup-and-restore.md) — snapshots, MongoDB, restore drill, RPO/RTO.
- [Updating](updating.md) — `omni-update`, weekly package updates.
- [Detections](detections.md) — event definitions and their validation.
- [Troubleshooting](troubleshooting.md) — cross-cutting symptoms.

---
<p align="center"><a href="updating.md">← Previous: Updating</a> · <a href="README.md">Documentation hub</a> · <a href="backup-and-restore.md">Next: Backup and restore →</a></p>
