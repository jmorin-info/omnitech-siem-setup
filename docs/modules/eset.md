# ESET PROTECT

> Receives ESET PROTECT events (threats, firewall, HIPS, audit) exported as JSON syslog by the management console,
> normalizes them and adds a risk score and remediation state.

| | |
|---|---|
| **Audience** | Integrator · SOC analyst |
| **Components** | `52-new-sources.sh`, pipeline `OMNI - Sources externes`, rules `omni-eset-*` |
| **Configuration** | `site.modules` contains `eset`; `integrations.eset.parameters`; `IP_ESET`, `ESET_PORT` in `00-vars.env` |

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
| Module ID | `eset` |
| Manifest | [`integrations/eset/manifest.json`](../../integrations/eset/manifest.json) |
| Schema, status, revision | 2, `legacy`, 1 |
| Activation | Pre-contract: active on a legacy site; on a site with `site.modules`, only when listed |
| Source | `eset` (`event_source:eset`), expected at least once a day |

The module is `legacy`: its Graylog objects are still created by `52-new-sources.sh`, which checks
`omni_module_enabled eset` and skips the ESET part when the module is not active. The module declares no collector
and no secret: the ESET console pushes events to the [SIEM](../glossary.md#siem).

## How it works

```mermaid
flowchart LR
  ep["ESET PROTECT console"]:::src -->|"syslog TCP 1515, JSON"| inp["Input ESET (Syslog TCP 1515)"]:::ingest
  inp --> st["Stream OMNI - ESET"]:::store
  st --> pipe["Pipeline OMNI - Sources externes, rules omni-eset-*"]:::proc
  lk["lookups/eset-severity.csv"]:::store --> pipe
  pipe --> idx["Index set omni-eset"]:::store
  idx --> det["Detections and allowlist"]:::detect
  idx --> dash["SOC dashboard, Antivirus page"]:::ui
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The `omni-eset-*` rules run in the shared `OMNI - Sources externes` pipeline. They map the ESET severity through
`lookups/eset-severity.csv`, compute `eset_risk_score`, and flag threats that were not cleaned or blocked with
`eset_non_remediee`. ESET-specific detections and false-positive allowlists are created by `47-detections-extra.sh` and
`81-fp-allowlist.sh`.

## Configuration

`integrations.eset.parameters`:

| Key | Default | Description |
|---|---|---|
| `syslog_port` | `1515` | TCP port of the ESET input (historical key `ESET_PORT` in `00-vars.env`) |
| `retention_indices` | `365` | Indices kept in the `omni-eset` index set |

> [!IMPORTANT]
> These two parameters document the module contract, but `52-new-sources.sh` and the firewall still read the historical
> `00-vars.env` keys (`ESET_PORT`, `IP_ESET`) and create the index set with 365 indices. Keep `ESET_PORT` and
> `syslog_port` equal, and change the retention in Graylog if you need another value.

`00-vars.env` keys used by this module:

| Key | Default | Description |
|---|---|---|
| `IP_ESET` | `10.0.0.20` | Address of the ESET PROTECT server; the firewall opens the port to this address only |
| `ESET_PORT` | `1515` | Listening port, TCP |

Secrets: none.

## What it installs

| Kind | Object |
|---|---|
| Input | Syslog TCP `ESET (Syslog TCP 1515)` (key `syslog_tcp`, adoptable) |
| Stream | `OMNI - ESET` |
| Index set | `omni-eset` (365 indices) |
| Pipeline | Rules `omni-eset-*` in the shared pipeline `OMNI - Sources externes` |
| Lookup | `lookups/eset-severity.csv` |
| Fields | `eset_threat_name`, `eset_hostname`, `eset_severity`, `eset_risk_score`, `eset_outcome`, `eset_non_remediee`, other raw fields prefixed `eset_` |
| Checks | `flux` (stream data within 24 h, critical), `entree` (input running, critical), `champs` (`eset_hostname` present, warning) |

## Vendor-side setup

1. In the ESET PROTECT console, open the server settings and enable the syslog server export.
2. Set the format to JSON, the transport to TCP, the destination to the SIEM name and port `1515` (or your
   `ESET_PORT`), and select the event types to export (threats, firewall, HIPS, audit).
3. Set `IP_ESET` in `00-vars.env` to the address the console sends from, then apply the firewall:

   ```bash
   sudo bash 06-firewall.sh
   ```

## Operating it

1. Make sure `eset` is in `site.modules` (or the site is a legacy site), then provision:

   ```bash
   cd /opt/omni-siem/repository
   sudo bash 52-new-sources.sh
   ```

2. Check the input and the first events:

   ```bash
   sudo ss -ltnp | grep ':1515'
   sudo -E python3 tools/omni-integrations.py modules verify --api http://127.0.0.1:9000/api
   ```

   Expected: the `eset` checks `flux`, `entree` and `champs` are `ok`.
3. In Graylog, search `event_source:eset AND _exists_:eset_hostname` over the last hour.

**Rollback.** No system file is involved: `modules rollback <tx> --apply` restores the marker.

**Uninstall.** Remove `eset` from `site.modules` and run `modules uninstall eset --apply`. Then, after exporting
them, remove by name the ESET input, the `OMNI - ESET` stream and the `omni-eset-*` rules. Keep the shared pipeline
`OMNI - Sources externes`: other sources use it. The `omni-eset` indices stay until their retention expires.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No message on the input | Firewall does not allow `IP_ESET`, or the console sends to another port | Fix `IP_ESET` or `ESET_PORT`, run `06-firewall.sh` |
| Messages arrive but no `eset_*` field | Export format is not JSON | Switch the console export to JSON |
| `entree` check fails with "not designated" | Input renamed and no ID in `integrations.eset.inputs` | Set `integrations.eset.inputs.syslog_tcp` to the input ID |
| ESET and Bitdefender alerts both expected | Both [EDR](../glossary.md#edr) modules active on one site | Keep only the EDR the site really uses in `site.modules` |

## Security notes

- Syslog over TCP is not encrypted. Keep the ESET server and the SIEM on a trusted management network and restrict
  the port to `IP_ESET`.
- The module never connects to the ESET console and holds no credential.

## Related

- [Integration modules](../modules.md)
- [Core platform (socle)](core.md)
- [Bitdefender GravityZone](bitdefender.md)
- [Detections](../detections.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="fortigate.md">Next: FortiGate →</a></p>
