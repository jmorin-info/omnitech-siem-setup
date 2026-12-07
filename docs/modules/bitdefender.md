# Bitdefender GravityZone

> Brings Bitdefender GravityZone detections, [EDR](../glossary.md#edr) and [XDR](../glossary.md#xdr) incidents and
> [MDR](../glossary.md#mdr) follow-up into the [SIEM](../glossary.md#siem), and correlates them with Windows, Sysmon, the firewall, threat
> intelligence and the endpoint inventory.

| | |
|---|---|
| **Audience** | Integrator · SOC analyst |
| **Components** | `/usr/local/sbin/omni-bitdefender`, `omni-bitdefender-fetch.timer`, `omni-bitdefender-push.service`, `omni-bitdefender-correlate.timer` |
| **Configuration** | `site.modules` contains `bitdefender`; `integrations.bitdefender.parameters`; `/etc/omni-siem/secrets/bitdefender/` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [What it installs](#what-it-installs)
- [Vendor-side setup](#vendor-side-setup)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

| | |
|---|---|
| Module ID | `bitdefender` |
| Manifest | [`integrations/bitdefender/manifest.json`](../../integrations/bitdefender/manifest.json) |
| Schema, status, revision | 2, `preview`, 1 |
| Activation | Opt-in: active only when `site.modules` lists it, including on a legacy site |
| Source | `bitdefender` (`event_source:bitdefender`) |
| Coexistence | A site activates only its own EDR. `bitdefender` and `eset` share no Graylog object |

The module offers two collection channels that can be combined, plus a correlation job:

| Channel | Switch | Unit | Secrets | What arrives |
|---|---|---|---|---|
| Event Push Service | `push_enabled` | `omni-bitdefender-push.service` (long-running, enabled by hand) | `push_entete`, `tls_cert`, `tls_key` | Detections (antimalware, advanced threat control, anti-exploit, ransomware mitigation, network monitoring), EDR and XDR incidents, incident follow-up and MDR actions, module state, agent events |
| Read-only JSON-RPC [API](../glossary.md#api) | `api_enabled` | `omni-bitdefender-fetch.timer` | `api` | Inventory, agent version, signatures, applied policy, active modules, quarantine, incidents (cloud only) |
| Correlations | `correlate_enabled` | `omni-bitdefender-correlate.timer` | none | Kill chain, firewall, threat intelligence, MDR to triage link, daily EDR coverage |

Push gives near-real-time detections; the API gives the state of the fleet. A site behind a strict perimeter can run
the API channel alone.

## How it works

```mermaid
flowchart LR
  gz["GravityZone cloud or appliance"]:::src -->|"Event Push HTTPS + token"| push["omni-bitdefender push"]:::ingest
  fetch["omni-bitdefender fetch"]:::ingest -->|"JSON-RPC read only"| gz
  push --> gelf["GELF HTTP 127.0.0.1:12215"]:::ingest
  fetch --> gelf
  gelf --> stream["Stream: Bitdefender GravityZone"]:::store
  stream --> idx["Index set omni-bitdefender"]:::store
  os["OpenSearch local, read only"]:::store --> corr["omni-bitdefender correlate"]:::proc
  corr --> gelf
  corr --> lk["omni-bitdefender-incidents.csv"]:::store
  stream --> det["Site detections bd-*, ti-bd-*"]:::detect
  stream --> dash["Dashboard EDR and MDR"]:::ui
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

**Push receiver.** `omni-bitdefender push` listens in HTTPS ([TLS](../glossary.md#tls) 1.2 minimum) and accepts a `POST` only when:
the source address is in the allowed list (the list published by Bitdefender, embedded in the collector, unless
`push_allowed_sources` overrides it), the `Authorization` header equals the `push_entete` secret (constant-time
comparison), and the body is at most `push_max_body_mb`. Each `addEvents` batch is normalized and forwarded to the
local [GELF](../glossary.md#gelf) input. If that input is unavailable the receiver answers `503`; GravityZone treats any
non-2XX answer as an error and documents no resend, so the failure is visible in its push statistics. A local
`GET /sante` from loopback returns counters.

**API collector.** `omni-bitdefender fetch` calls only a fixed list of read methods (`getEndpointsList`,
`getManagedEndpointDetails`, `getNetworkInventoryItems`, `getPoliciesList`, `getPolicyDetails`,
`getQuarantineItemsList`, `getIncidentsList`, `getReportsList`, `getPushEventSettings`, `getPushEventStats`); any other
method is refused before it is sent. It waits `api_min_interval_ms` between calls and honors `429` answers.

**Correlations** (every 15 minutes, read-only `_search` on local [OpenSearch](../glossary.md#opensearch)):

| Correlation (`bd_correlation`) | Logic |
|---|---|
| `killchain` | A Bitdefender detection and a Windows or Sysmon signal on the same host within `correlation_window_min`: admin logon (4672), service creation (7045 or 4697), [LSASS](../glossary.md#lsass) access (Sysmon 10) |
| `detection_connexion_admin` | Detection followed by an admin logon only |
| `pare_feu` | External addresses seen by Bitdefender also allowed by the site firewall (`firewall_query`) |
| `mdr_lien` | SIEM alerts from the triage index linked to an open Bitdefender incident on the same host |
| `couverture_sans_edr` | Once a day after `coverage_hour`: hosts seen by the inventory sources but without a Bitdefender agent |
| `couverture_muette` | Hosts known to Bitdefender that the inventory sources do not see |

Open incidents per host are written to the lookup table `omni-bitdefender-incidents`, so triage can show them next
to any alert on that host.

## Configuration

All keys go under `integrations.bitdefender.parameters`.

| Key | Default | Description |
|---|---|---|
| `deployment` | `cloud` | `cloud` or `onpremise`; the incident list API exists only in the cloud |
| `api_enabled` | `false` | Enables the API collector (`omni-bitdefender-fetch.timer`) |
| `api_url` | empty | API access URL shown in the GravityZone console, for example `https://cloud.gravityzone.example/api`; must be `https://` |
| `api_key_type` | `personnelle` | `personnelle`: Basic authentication with the key followed by `:`; `service`: `X-API-Key` header |
| `api_services` | `["network", "quarantine", "incidents"]` | Data collected: inventory and protection state, quarantine, incidents |
| `api_min_interval_ms` | `250` | Minimum delay between two API calls |
| `push_enabled` | `false` | Enables the Event Push receiver |
| `push_bind` | `0.0.0.0` | Listening address of the receiver |
| `push_port` | `8443` | HTTPS port of the receiver, exposed to the Bitdefender cloud through NAT |
| `push_allowed_sources` | `[]` | Allowed source addresses or networks; empty means the list published by Bitdefender |
| `push_max_body_mb` | `20` | Maximum size of one `addEvents` batch |
| `gelf_port` | `12215` | Port of the module's local GELF HTTP input (`127.0.0.1`) |
| `retention_indices` | `365` | Daily indices kept in the `omni-bitdefender` index set |
| `correlate_enabled` | `true` | Enables the correlation timer |
| `correlation_window_min` | `60` | Kill-chain window in minutes |
| `opensearch_url` | `http://127.0.0.1:9200` | Local OpenSearch, read-only searches |
| `indices` | `graylog_*,omni-*` | Indices searched by the correlations |
| `triage_indices` | `omni-interne*` | Indices of triage decisions (alert to incident link) |
| `windows_host_fields` | `["source", "winlogbeat_winlog_computer_name"]` | Fields that carry the host name in Windows and Sysmon logs |
| `killchain_signals` | `[]` | Signals as `name|Lucene query`; empty means admin logon, service creation, LSASS access |
| `firewall_query` | `event_source:(watchguard OR fortigate)` | Query that selects the site's firewall logs |
| `inventory_sources` | `[]` | Inventories as `name|query|host field`; empty means NinjaOne (`event_source:ninjaone`) and Windows logs |
| `coverage_exclusions` | `[]` | Regular expressions of host names excluded from the coverage check |
| `coverage_hour` | `7` | Local hour after which the daily coverage check runs |
| `critical_modules` | `["malware_status", "avc_status"]` | Modules whose stop event marks protection as disabled |

**Secrets** (paths only; override with `integrations.bitdefender.secrets.<name>`):

| Name | Default path | Required when | Content |
|---|---|---|---|
| `api` | `/etc/omni-siem/secrets/bitdefender/api` | `api_enabled` | API key of a read-only account (Network, Policies, Quarantine, Incidents APIs only) |
| `push_entete` | `/etc/omni-siem/secrets/bitdefender/push_entete` | `push_enabled` | Exact value of the `Authorization` header declared in the push subscription |
| `tls_cert` | `/etc/omni-siem/secrets/bitdefender/tls_cert` | `push_enabled` | PEM certificate chain of the receiver; must be valid for a public name |
| `tls_key` | `/etc/omni-siem/secrets/bitdefender/tls_key` | `push_enabled` | PEM private key of the receiver |

## What it installs

| Kind | Object |
|---|---|
| Executable | `/usr/local/sbin/omni-bitdefender` (Python standard library), subcommands `fetch`, `push`, `correlate`, `install`, `normalize` |
| Timers | `omni-bitdefender-fetch.timer`: 6 min after boot, then every 15 min (random delay up to 60 s); `omni-bitdefender-correlate.timer`: 8 min after boot, then every 15 min |
| Service | `omni-bitdefender-push.service`: long-running, `DynamicUser=yes`, restarts on failure; not enabled by `modules apply` |
| Unit conditions | Marker `modules.d/bitdefender.enabled` only, plus the secret files of each channel |
| Input | GELF HTTP `127.0.0.1:12215`, titled `OMNI integration - Bitdefender (GELF local 12215)` |
| Stream, index set | `OMNI integration - Bitdefender GravityZone`, `omni-bitdefender` |
| Lookup table | `omni-bitdefender-incidents` (`/etc/graylog/lookup/omni-bitdefender-incidents.csv`) |
| State | `/var/lib/omni-bitdefender/` |
| Detections | Site catalog `objets-graylog/detections-site/catalogue.json`, rules `omni-v5-bd-*` and `omni-v5-ti-bd-*` |
| Dashboard | `OMNI - Bitdefender - EDR et MDR`, four pages: overview, incidents and MDR, fleet and protection, correlations |

**Fields.** Normalized: `host_name` (short name, lower case), `host_ip`, `user`, `user_sid`, `src_ip`, `dest_ip`,
`dest_port`, `network_protocol`, `threat_name`, `severity`, `severity_score`, `mitre_technique`, `file_path`,
`file_name`, `file_hash_md5`, `file_hash_sha1`, `file_hash_sha256`, `process_path`, `process_pid`,
`process_command_line`, `parent_process_path`, `parent_process_pid`, `url`, `url_domain`, `vulnerability_id`. Raw
fields are prefixed `bd_` (for example `bd_event_type`, `bd_channel`, `bd_non_remediee`, `bd_protection_off`,
`bd_incident_status`, `bd_mdr`, `bd_correlation`). Threat intelligence adds `ti_*` fields; detections add `v5_*` fields.

**Site detections** (created by `tools/omni-site-detections.py` when `/etc/omni-siem/detections.json` declares the
`bitdefender` source; see [Detections](../detections.md)):

| ID | Detects |
|---|---|
| `bd-menace-non-remediee` | Threat not remediated |
| `bd-ransomware` | Ransomware mitigation event |
| `bd-protection-desactivee` | A critical protection module stopped |
| `bd-agent-obsolete` | Agent or signatures out of date |
| `bd-incident-ouvert` | New EDR or XDR incident |
| `bd-incident-mdr` | Incident handled by the MDR service |
| `bd-killchain` | Kill-chain correlation |
| `bd-detection-connexion-admin` | Detection followed by an admin logon |
| `bd-pare-feu-autorise` | Address flagged by Bitdefender and allowed by the firewall |
| `bd-couverture-sans-edr` | Host without Bitdefender agent |
| `ti-bd-hachage` | File hash known to threat intelligence |
| `ti-bd-reseau` | Address or domain known to threat intelligence |

## Vendor-side setup

1. **API key (API channel).** In the GravityZone console, create an API key for a dedicated account and enable only
   the Network, Policies, Quarantine and Incidents APIs. Note the API access URL shown on the same page; it becomes
   `api_url`.
2. **Push subscription (push channel).** Publish the receiver on a public name with a valid certificate (GravityZone
   requires `requireValidSslCertificate`), forward the public port to `push_port` on the SIEM, and allow only the
   Bitdefender source addresses on the perimeter firewall.
3. Configure the subscription with the GravityZone API method `setPushEventSettings`, as an administrator, outside
   this module (the module never calls a write method): service type `jsonRPC`, URL `https://<public name>:<port>/`,
   an `authorization` value that you also store in `push_entete`, and the event types you want.
4. Check the subscription with `getPushEventStats` after a few minutes; errors there usually mean a certificate,
   token or source-address problem.

> [!WARNING]
> The managed firewall (`06-firewall.sh`, rendered by `tools/render-firewall.py`) has a drop policy and no rule for
> `push_port`. Until the renderer supports module ports, add an allow rule to the `inet omni_siem` table for the
> Bitdefender sources and re-add it after every run of `06-firewall.sh`, which flushes that table.

## Operating it

1. Add the module and its parameters to `/etc/omni-siem/integrations.json` (start from
   `integrations/profiles/site-pme-bitdefender.example.json`), deposit the secrets, then plan, deploy and apply as in
   [Integration modules](../modules.md#enable-modules-on-a-site).
2. Create the Graylog objects (index set, GELF input, stream, lookup table). The command reads the Graylog admin
   credentials from `00-vars.env`; without `--appliquer` it only prints the plan:

   ```bash
   sudo /usr/local/sbin/omni-bitdefender install
   sudo /usr/local/sbin/omni-bitdefender install --appliquer
   ```

3. Dry-run the API collector without sending anything:

   ```bash
   sudo /usr/local/sbin/omni-bitdefender fetch --simuler
   ```

4. For the push channel, start the receiver and check its counters:

   ```bash
   sudo systemctl enable --now omni-bitdefender-push.service
   curl -sk https://127.0.0.1:8443/sante
   ```

   Expected: JSON with `"etat": "ok"` and counters `evenements`, `refus_jeton`, `refus_source`, `corps_invalides`,
   `echecs_gelf`.
5. Publish the dashboard and the site detections:

   ```bash
   sudo -E python3 tools/omni-integrations.py dashboards bitdefender --api http://127.0.0.1:9000/api
   sudo -E python3 tools/omni-integrations.py dashboards bitdefender --api http://127.0.0.1:9000/api --apply --backup-dir /var/backups/omni-bd-$(date +%Y%m%d%H%M)
   ```

6. Verify:

   ```bash
   sudo -E python3 tools/omni-integrations.py modules verify --api http://127.0.0.1:9000/api
   ```

   Checks: `flux` (stream received data in 24 h, warning only: a quiet fleet with push only may be empty), `entree`
   (GELF input running), `champs` (`host_name`, `bd_event_type`), and per enabled channel the secrets, the units and
   the incident lookup file.

To test normalization offline on a saved push body:

```bash
/usr/local/sbin/omni-bitdefender normalize /tmp/push-sample.json
```

**Rollback.** `omni-bitdefender install --retour --appliquer` deletes, by the IDs it recorded, the lookup table, cache
and adapter, the stream, the input and the index set (indices are kept). Markers and timers follow
`modules rollback`, files `omni-deploy.py rollback`.

**Uninstall.** Remove `bitdefender` from `site.modules`, run `modules uninstall bitdefender --apply`, stop
`omni-bitdefender-push.service`, run `omni-bitdefender install --retour --appliquer`, then revoke the API key and
disable the push subscription in GravityZone (`setPushEventSettings` with `status` 0).

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Collector prints `module non configuré sur ce site` | `bitdefender` not in `site.modules` | Add it, `modules apply --apply` |
| `fetch` prints `relevé API désactivé` | `api_enabled` is false | Set it to `true`, re-apply |
| `fetch` fails with `api_url invalide` | URL not `https://` | Use the API access URL from the console |
| `getIncidentsList` empty on an appliance | Incident API exists only in the cloud | Use the push channel for incidents |
| Push receiver does not start | Secret `push_entete`, `tls_cert` or `tls_key` missing (unit conditions) | Deposit the three secrets at `0600` |
| GravityZone push statistics show errors | Certificate not publicly valid, token mismatch, or source address blocked | Check the certificate chain, the exact header value, the perimeter and `nftables` rules |
| `refus_source` grows | Bitdefender published new source addresses | Update the collector, or set `push_allowed_sources` |
| `echecs_gelf` grows | Local GELF input `12215` stopped | Start it in Graylog, or re-run `install --appliquer` |
| No `couverture_sans_edr` results | Before `coverage_hour`, or no inventory source | Wait for the daily run; set `inventory_sources` |

## Security notes

- The API client refuses every method outside its read list before sending; the module never changes GravityZone
  settings, policies, quarantine or tasks.
- The push token is compared in constant time and never logged; the receiver logs the client address and the request
  line only.
- The push service runs with a dynamic user and receives its three secrets through `LoadCredential=`.
- Exposing the receiver to the Internet is a deliberate choice: restrict the perimeter to Bitdefender addresses and
  keep `push_allowed_sources` empty or minimal.

## Related

- [Integration modules](../modules.md)
- [NinjaOne](ninjaone.md) (inventory source for EDR coverage)
- [Detections](../detections.md)
- [Threat intelligence](../threat-intelligence.md)
- [Triage and alerting](../triage-and-alerting.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="core.md">Next: Core platform (socle) →</a></p>
