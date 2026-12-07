# Palo Alto PAN-OS

> A native Graylog [content pack](../glossary.md#content-pack) that receives PAN-OS TRAFFIC logs in the default CSV
> format, maps them to the core fields and ships a ready-made dashboard, without any additional plugin.

| | |
|---|---|
| **Audience** | Integrator |
| **Components** | `integrations/paloalto/`, `omni_integrations/core.py`, `omni_integrations/client.py`, `tools/omni-integrations.py` |
| **Configuration** | `site.modules` contains `paloalto`; optional `integrations.paloalto.source_input` for the adopt path |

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
| Module ID | `paloalto` |
| Manifest | [`integrations/paloalto/manifest.json`](../../integrations/paloalto/manifest.json), fixtures in `fixtures.json` |
| Schema, status, revision | 1, `preview`, 2 |
| Activation | Pre-contract: active on a legacy site; on a site with `site.modules`, only when listed |
| Proposed port | UDP 1523 |
| Supported format | PAN-OS default TRAFFIC CSV field order, at least the first 31 columns (through `action`) |

Custom CSV formats and the THREAT, SYSTEM and CONFIG log types are kept but not parsed
(`omni_parse_status:unparsed`). IPv6 variants are not covered. The module enables no notification, no
[SOAR](../glossary.md#soar) action and no automatic detection; FortiGate detections are not made compatible with this
firewall automatically.

## How it works

```mermaid
flowchart LR
  pa["PAN-OS firewall"]:::src -->|"syslog UDP 1523, CSV TRAFFIC"| inp["Input OMNI integration - Palo Alto PAN-OS UDP"]:::ingest
  inp --> st["Stream OMNI integration - Palo Alto PAN-OS"]:::store
  st --> pipe["Pipeline, rules omni-integration-paloalto-r2-*"]:::proc
  pipe --> idx["Default index set"]:::store
  idx --> dash["Dashboard OMNI - Palo Alto PAN-OS"]:::ui
  idx --> hunt["Searches on normalized fields"]:::detect
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The CSV parser splits the message into the 31 PAN-OS columns (`receive_time`, `serial`, `log_type`, `subtype`,
`src_ip`, `dest_ip`, NAT addresses, `rule`, `src_user`, `application`, zones, interfaces, `session_id`, ports, `protocol`,
`action`), keeps them prefixed `paloalto_`, and maps them to the core fields:

| PAN-OS column | Core field |
|---|---|
| `subtype` | `event_id` |
| `action` | `event_action` |
| `src_ip`, `dest_ip`, `src_port`, `dest_port` | same names |
| `protocol` | `network_protocol` |
| `src_user` | `user` |
| `src_zone`, `dest_zone` | same names |
| `application` | `network_application` |
| `rule` | `network_rule` |

`event_source` is `paloalto`, `omni_parse_status` is `parsed` or `unparsed`. Raw messages are always kept; the
pipeline never drops a message. The indexed timestamp is the reception time.

## Configuration

Version 1 manifests have no site parameter schema. Install-time parameters are given on the command line:

| Option | Default | Description |
|---|---|---|
| `--port` | `1523` | UDP port of the input (content pack parameter) |
| `--bind` | `127.0.0.1` | Bind address of the input; set the collection interface address to receive remote devices |

For the adopt path, set `integrations.paloalto.source_input` to the ID of the existing input. No secret.

> [!WARNING]
> The managed firewall does not open UDP 1523. Add an allow rule for the firewall addresses to the `inet omni_siem`
> table and re-add it after every run of `06-firewall.sh`, which flushes that table.

## What it installs

| Kind | Object |
|---|---|
| Input | `OMNI integration - Palo Alto PAN-OS UDP` (new-input path only) |
| Stream | `OMNI integration - Palo Alto PAN-OS`, in the default index set |
| Pipeline | `OMNI integration - Palo Alto PAN-OS`, rules `omni-integration-paloalto-r2-*` |
| Dashboard | `OMNI - Palo Alto PAN-OS`: volume received, unrecognized formats, sending devices, actions, source addresses, log table |
| Checks | None declared; verify with searches as below |

Content pack entity IDs are derived from the module ID and revision, so the export is reproducible and contains no ID
from any existing installation.

## Vendor-side setup

1. Create a syslog server profile pointing at the [SIEM](../glossary.md#siem) collection address, UDP, port `1523`, default (non-custom)
   format.
2. Create or edit a log forwarding profile that forwards TRAFFIC logs to that syslog profile, and attach it to the
   security rules you want to see.
3. Commit, then check that new sessions produce messages.

## Operating it

1. Validate and inspect offline (Python 3.10 or later, no dependency):

   ```bash
   cd /opt/omni-siem/repository
   python3 tools/omni-integrations.py validate paloalto
   python3 tools/omni-integrations.py export paloalto --output /tmp/paloalto-r2.json
   ```

   `export` refuses to overwrite an existing file. The JSON can also be uploaded in System, Content Packs.
2. Plan (only `GET` requests), then install on the collection interface:

   ```bash
   sudo -E python3 tools/omni-integrations.py plan paloalto --api http://127.0.0.1:9000/api --bind 192.0.2.10 --port 1523
   sudo -E python3 tools/omni-integrations.py install paloalto --api http://127.0.0.1:9000/api --bind 192.0.2.10 --port 1523 --apply
   ```

   Expected: an `installation_id`. A second identical run returns `already-installed`.
   If the logs already arrive on an existing input, use `adopt paloalto --api ... [--apply]` instead (see
   [Integration modules](../modules.md#adopt-an-existing-input-or-create-a-new-one)).
3. Check data in Graylog:

   ```text
   streams:"OMNI integration - Palo Alto PAN-OS" AND omni_parse_status:unparsed
   ```

   A high share of `unparsed` means a custom format or other log types.
4. Uninstall one installation (plan first, then `--apply`):

   ```bash
   sudo -E python3 tools/omni-integrations.py uninstall paloalto --api http://127.0.0.1:9000/api --installation-id <INSTALLATION_ID>
   ```

   Add `--existing-input` for an installation made with `adopt`. Indexed messages stay under the index set retention.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Input running, no message | Port not open in the managed firewall, or `--bind 127.0.0.1` | Add the `nftables` rule; reinstall with the collection address |
| Every message `unparsed` | Custom CSV format or THREAT/SYSTEM logs | Use the default format for TRAFFIC |
| Stream paused after a manual upload | Graylog 7.2 creates content pack streams paused | Start the stream; the `install` command resumes only the stream it created |
| `install` refuses with a port conflict | Another input uses the port | Use `adopt` with `source_input` |
| Retention differs from other firewall logs | Stream in the default index set | Create a dedicated index set and move the stream before sending data |

## Security notes

- Syslog over UDP is neither encrypted nor reliable; restrict the port to the firewall addresses and use a collection
  relay if you need [TLS](../glossary.md#tls) or guaranteed delivery.
- The [API](../glossary.md#api) token used by `plan` and `install` stays in the environment; HTTP redirects are refused so the token cannot
  leak to another host.

## Related

- [Integration modules](../modules.md)
- [Ubiquiti UniFi Network](unifi.md)
- [WatchGuard Firebox](watchguard.md)
- [Dashboards](../dashboards.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="unifi.md">Next: Ubiquiti UniFi Network →</a></p>
