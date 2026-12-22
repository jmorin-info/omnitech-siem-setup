# FortiManager

> Collects [FortiManager](../glossary.md#fortimanager) administration logs (logins, configuration changes, policy
> installs) on raw inputs and repairs the malformed syslog header and date that a standard syslog input would reject.

| | |
|---|---|
| **Audience** | Integrator · SOC analyst |
| **Components** | `63-fortimanager.sh`, pipeline `OMNI - FortiManager`, rules `omni-fmg-*` |
| **Configuration** | `site.modules` contains `fortimanager`; `integrations.fortimanager.parameters`; `IP_FORTIMANAGER`, `FMG_IP`, `FMG_PORT` in `00-vars.env` |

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
| Module ID | `fortimanager` |
| Manifest | [`integrations/fortimanager/manifest.json`](../../integrations/fortimanager/manifest.json) |
| Schema, status, revision | 2, `legacy`, 1 |
| Activation | Status `legacy`: active on a legacy site; on a site with `site.modules`, only when listed |
| Source | `fortimanager` (`event_source:fortimanager`), expected at least once a day |

FortiManager is where firewall policies are changed and pushed. Its audit trail answers "who changed what, when, and
on which device", which matters both for incident response and for change-management evidence.

FortiManager 7.x sends an RFC 5424 header whose timestamp is invalid (a colon before the milliseconds, for example
`2026-01-15T09:30:12:045Z`). A Graylog syslog input rejects every such message ("Could not deserialize Syslog
message") and the event is lost. The module therefore uses raw inputs and repairs the header in the pipeline.

## How it works

```mermaid
flowchart LR
  fmg["FortiManager"]:::src -->|"syslog 1517 TCP or UDP"| raw["Raw inputs FortiManager"]:::ingest
  raw --> st["Stream OMNI - FortiManager, routed by gl2_remote_ip"]:::store
  st --> hdr["omni-fmg-00-raw-header: split header, fix date"]:::proc
  hdr --> kv["key=value parsing, normalization, tags"]:::proc
  kv --> idx["Index set omni-fortimanager"]:::store
  idx --> det["Admin login failure alert"]:::detect
  idx --> ui["Dashboards"]:::ui
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The stream routes on `gl2_remote_ip` equal to the FortiManager address, so it does not depend on the input ID. The
pipeline parses key=value pairs, normalizes `user`, `event_action` and `src_ip` (from `userfrom`), and tags failed and
successful admin logins, configuration changes and policy installs. The failed admin login tag is mapped to
[ATT&CK](../glossary.md#attack) T1110 and raises one alert.

## Configuration

`integrations.fortimanager.parameters`:

| Key | Default | Description |
|---|---|---|
| `device_ip` | none | FortiManager address used to route the stream (historical key `FMG_IP`) |
| `syslog_port` | `1517` | Port of the raw TCP and UDP inputs (historical key `FMG_PORT`) |

> [!IMPORTANT]
> `63-fortimanager.sh` still reads `FMG_IP` and `FMG_PORT` from `00-vars.env`, and the firewall opens 1517 to
> `IP_FORTIMANAGER`. Set `FMG_IP`, `IP_FORTIMANAGER` and `device_ip` to the same address.

Secrets: none.

## What it installs

| Kind | Object |
|---|---|
| Inputs | `FortiManager (Raw TCP 1517)`, `FortiManager (Raw UDP 1517)` (keys `raw_tcp`, `raw_udp`, adoptable) |
| Stream, index set | `OMNI - FortiManager`, `omni-fortimanager` (365 daily indices: configuration audit) |
| Pipeline | `OMNI - FortiManager`, rules `omni-fmg-*` (first `omni-fmg-00-raw-header`) |
| Fields | `syslog_host`, `devname`, `device_id`, `log_id`, `subtype`, `user`, `userfrom`, `msg`, `desc`, `operation`, `performed_on`, `changes`, `adom`, `src_ip`, `event_action`, `event_category`, `alert_tag` |
| Checks | `flux` (data within 24 h, critical), `entree` (raw TCP input running, critical), `champs` (`devname`, `user`, `operation`, warning) |

## Vendor-side setup

1. In FortiManager, System Settings, Advanced, Syslog Server: add the [SIEM](../glossary.md#siem) name or address, port `1517`.
2. Enable sending local logs to that syslog server (CLI `config system locallog syslogd setting`), with the
   severity you want (information keeps logins and changes).
3. Allow the flow on any firewall between FortiManager and the SIEM.

## Operating it

1. Set `IP_FORTIMANAGER`, `FMG_IP` (and optionally `FMG_PORT`) in `00-vars.env`, then:

   ```bash
   cd /opt/omni-siem/repository
   sudo bash 06-firewall.sh
   sudo bash 63-fortimanager.sh
   ```

2. Verify:

   ```bash
   sudo -E python3 tools/omni-integrations.py modules verify --api http://127.0.0.1:9000/api
   ```

   Then search `event_source:fortimanager` and check that the message timestamps match the device time, not the
   reception time only.

**Migrating from a historical syslog input.** `63-fortimanager.sh` never replaces an existing
`FortiManager (Syslog <port>)` input, which holds the same port. To migrate:

1. Export the old input definition (`GET /system/inputs/<id>` on the Graylog [API](../glossary.md#api)) and keep the JSON.
2. Run `63-fortimanager.sh` so the rules and stream exist.
3. Stop the syslog input, create the raw input on the same port immediately, and check the timestamps of new
   messages.
4. Delete the syslog input.

Rollback of the migration: delete the raw input and recreate the syslog input from the export.

**Uninstall.** Remove `fortimanager` from `site.modules`, run `modules uninstall fortimanager --apply`, then, after
export, remove by name the raw inputs, the stream, the pipeline and the `omni-fmg-*` rules. The
`omni-fortimanager` indices stay until their retention expires.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Graylog logs "Could not deserialize Syslog message" | A syslog input still holds the port | Migrate to raw inputs as above |
| Raw input receives data but the stream stays empty | `FMG_IP` differs from the sending address | Align `FMG_IP`, `IP_FORTIMANAGER`, `device_ip`; re-run `63` |
| Nothing received | Port 1517 closed for the sender | Set `IP_FORTIMANAGER`, run `06-firewall.sh` |
| `user` or `operation` missing | Event type without those fields (system messages) | Expected for non-administrative events |

## Security notes

- Syslog is unencrypted; keep FortiManager and the SIEM on a management network and restrict 1517 to
  `IP_FORTIMANAGER`.
- The module never connects to FortiManager and holds no credential.

## Related

- [Integration modules](../modules.md)
- [FortiGate](fortigate.md)
- [Detections](../detections.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="ninjaone.md">Next: NinjaOne →</a></p>
