# Ubiquiti UniFi Network

> A native Graylog [content pack](../glossary.md#content-pack) that receives the UniFi Network [SIEM](../glossary.md#siem) export in
> [CEF](../glossary.md#cef), maps it to the core fields and ships a ready-made dashboard.

| | |
|---|---|
| **Audience** | Integrator |
| **Components** | `integrations/unifi/`, `omni_integrations/core.py`, `omni_integrations/client.py`, `tools/omni-integrations.py` |
| **Configuration** | `site.modules` contains `unifi`; optional `integrations.unifi.source_input` for the adopt path |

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
| Module ID | `unifi` |
| Manifest | [`integrations/unifi/manifest.json`](../../integrations/unifi/manifest.json), fixtures in `fixtures.json` |
| Schema, status, revision | 1, `preview`, 2 |
| Activation | Pre-contract: active on a legacy site; on a site with `site.modules`, only when listed |
| Proposed port | UDP 1522 |
| Supported format | UniFi Network CEF SIEM export, vendor `Ubiquiti`, product `UniFi Network` |

Legacy text syslog from UniFi devices and kernels does not follow this contract: it is kept with
`omni_parse_status:unparsed`. The module enables no notification, no [SOAR](../glossary.md#soar) action and no automatic detection.

## How it works

```mermaid
flowchart LR
  uf["UniFi Network application"]:::src -->|"CEF over syslog UDP 1522"| inp["Input OMNI integration - Ubiquiti UniFi Network UDP"]:::ingest
  inp --> st["Stream OMNI integration - Ubiquiti UniFi Network"]:::store
  st --> pipe["Pipeline, rules omni-integration-unifi-r2-*"]:::proc
  pipe --> idx["Default index set"]:::store
  idx --> dash["Dashboard OMNI - Ubiquiti UniFi Network"]:::ui
  idx --> hunt["Searches on normalized fields"]:::detect
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The CEF parser keeps vendor fields prefixed `unifi_` and maps:

| CEF key | Core field |
|---|---|
| `device_event_class_id` | `event_id` |
| `name` | `event_action` |
| `src`, `dst` | `src_ip`, `dest_ip` |
| `spt`, `dpt` | `src_port`, `dest_port` |
| `proto` | `network_protocol` |
| `UNIFIadmin` | `user` |
| `UNIFIhost` | `host` |
| `UNIFIcategory` | `event_category` |

`event_source` is `unifi`, `omni_parse_status` is `parsed` or `unparsed`. Raw messages are kept; the indexed
timestamp is the reception time.

## Configuration

| Option | Default | Description |
|---|---|---|
| `--port` | `1522` | UDP port of the input |
| `--bind` | `127.0.0.1` | Bind address; set the collection interface address to receive remote devices |

For the adopt path, set `integrations.unifi.source_input`. No secret.

> [!WARNING]
> The managed firewall does not open UDP 1522. Add an allow rule for the UniFi application address to the
> `inet omni_siem` table and re-add it after every run of `06-firewall.sh`, which flushes that table.

## What it installs

| Kind | Object |
|---|---|
| Input | `OMNI integration - Ubiquiti UniFi Network UDP` (new-input path only) |
| Stream | `OMNI integration - Ubiquiti UniFi Network`, in the default index set |
| Pipeline | `OMNI integration - Ubiquiti UniFi Network`, rules `omni-integration-unifi-r2-*` |
| Dashboard | `OMNI - Ubiquiti UniFi Network`: volume received, unrecognized formats, sending devices, actions, source addresses, log table |
| Checks | None declared |

## Vendor-side setup

1. In the UniFi Network application, open the system logs settings and enable the SIEM integration.
2. Select the CEF format, the SIEM collection address and port `1522`.
3. Generate some activity (admin login, blocked traffic) and check that messages arrive.

## Operating it

1. Validate and export offline:

   ```bash
   cd /opt/omni-siem/repository
   python3 tools/omni-integrations.py validate unifi
   python3 tools/omni-integrations.py export unifi --output /tmp/unifi-r2.json
   ```

2. Plan, then install:

   ```bash
   sudo -E python3 tools/omni-integrations.py plan unifi --api http://127.0.0.1:9000/api --bind 192.0.2.10 --port 1522
   sudo -E python3 tools/omni-integrations.py install unifi --api http://127.0.0.1:9000/api --bind 192.0.2.10 --port 1522 --apply
   ```

   Or `adopt unifi` when the logs already arrive on an existing input.
3. Check data:

   ```text
   streams:"OMNI integration - Ubiquiti UniFi Network" AND omni_parse_status:parsed
   ```

4. Uninstall: `uninstall unifi --api ... --installation-id <INSTALLATION_ID> [--existing-input] [--apply]`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Every message `unparsed` | Device syslog instead of the SIEM CEF export | Enable the SIEM integration in CEF |
| No message | Port not open, or bound to `127.0.0.1` | Add the `nftables` rule; reinstall with the collection address |
| `user` empty | Event without an administrator | Expected for traffic and device events |

## Security notes

- UDP syslog is neither encrypted nor reliable; restrict the port to the UniFi application address.
- The installer verifies the Graylog certificate and host name and never accepts an unverified [TLS](../glossary.md#tls) mode.

## Related

- [Integration modules](../modules.md)
- [Palo Alto PAN-OS](paloalto.md)
- [WatchGuard Firebox](watchguard.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="watchguard.md">Next: WatchGuard Firebox →</a></p>
