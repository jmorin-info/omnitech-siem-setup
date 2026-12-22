# WatchGuard Firebox

> Parses Fireware syslog (traffic, proxies, [VPN](../glossary.md#vpn), authentication, administration) into the core fields, and publishes
> three catalog dashboards and the WatchGuard site detections for small and mid-size sites protected by a Firebox.

| | |
|---|---|
| **Audience** | Integrator · SOC analyst |
| **Components** | `integrations/watchguard/`, `tools/omni-integrations.py` (`install`, `adopt`, `dashboards`, `check`), `tools/omni-site-detections.py` |
| **Configuration** | `site.modules` contains `watchguard`; `integrations.watchguard` (`source_input`, `parameters.external_zones`, `dashboards`) |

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
| Module ID | `watchguard` |
| Manifest | [`integrations/watchguard/manifest.json`](../../integrations/watchguard/manifest.json), fixtures in `fixtures.json` |
| Schema, status, revision | 2, `preview`, 4 |
| Activation | Pre-contract: active on a legacy site; on a site with `site.modules`, only when listed |
| Source | `watchguard` (`event_source:watchguard`), expected every 15 min; firewall source with country field `src_country` |
| Proposed port | UDP 1521 |

Revision 4 recognizes every Fireware message that carries a `msg_id`: the syslog header (device, serial number,
process mapped to `event_category`), the action, zones and protocol tuple, quoted `key="value"` pairs (addresses,
ports, interfaces, users, countries, web categories, domain, application, bytes), the policy at the end of the line,
[IKE](../glossary.md#ike) [VPN](../glossary.md#vpn) messages (peer, gateway, failure reason), SSL VPN, session open, close and denial (`user`,
`event_outcome`), administration actions and temporarily blocked hosts. The Traffic Monitor form is also accepted.
Diagnostic messages without `msg_id` stay `omni_parse_status:unparsed`. Raw messages are kept and never dropped; the
indexed timestamp is the reception time.

## How it works

```mermaid
flowchart LR
  fb["Firebox, Fireware syslog"]:::src -->|"syslog UDP 1521"| inp["Existing or new syslog input"]:::ingest
  inp --> st["Stream OMNI integration - WatchGuard Firebox"]:::store
  st --> pipe["Regex parser rules omni-integration-watchguard-r4-*"]:::proc
  pipe --> ti["Threat intelligence enrichment ti_*"]:::proc
  ti --> det["Site detections wg-*, ti-wg-*"]:::detect
  pipe --> dash["Dashboards Activity, Security, Parsing quality"]:::ui
  site["integrations.watchguard: external_zones, dashboards"]:::store --> dash
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

Key mappings to the core fields:

| Fireware data | Core field |
|---|---|
| Action, `src_ip`, `dst_ip`, ports, protocol | `event_action`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `network_protocol` |
| Source and destination zones | `src_zone`, `dest_zone` |
| Process in the header | `event_category` |
| Device name, serial number | `observer_name`, `observer_serial` |
| Policy | `network_rule` |
| Users, authentication source | `user`, `dest_user`, `auth_type`, `event_outcome` |
| Countries | `src_country`, `dest_country` |
| Application, categories | `network_application`, `network_application_category`, `url_category` |
| SNI or destination name | `url_domain` |
| Byte counters | `bytes_out`, `bytes_in` |
| Botnet and virus names | `threat_indicator`, `threat_name` |
| VPN details | `vpn_client_ip`, `vpn_local_ip`, `vpn_peer_ip`, `vpn_gateway`, `event_reason` |

Graylog 7.2's GeoIP resolver does not geolocate addresses written with `to_ip()`, so the dashboards use the country
fields provided by the Firebox.

## Configuration

`integrations.watchguard`:

| Key | Default | Description |
|---|---|---|
| `parameters.external_zones` | `["External"]` | Fireware zones treated as external (inbound exposure pages, internal host widgets, detections) |
| `source_input` | none | ID of the existing input that already receives Firebox syslog (adopt path) |
| `dashboards.activity`, `dashboards.security`, `dashboards.quality` | none | Existing view IDs to replace in place by the catalog dashboards (same ID, favorites kept) |

A widget whose query uses `{external_zones}` is not published when the parameter has no value, and the plan reports it.
Install-time options for the new-input path: `--port` (default `1521`) and `--bind` (default `127.0.0.1`; set the
collection interface address). No secret.

> [!WARNING]
> The managed firewall does not open UDP 1521. Add an allow rule for the Firebox addresses to the `inet omni_siem`
> table and re-add it after every run of `06-firewall.sh`, which flushes that table.

## What it installs

| Kind | Object |
|---|---|
| Input | New path: `OMNI integration - WatchGuard Firebox UDP`; adopt path: none (the existing input is selected by `gl2_source_input`) |
| Stream | `OMNI integration - WatchGuard Firebox` |
| Pipeline | `OMNI integration - WatchGuard Firebox`, rules `omni-integration-watchguard-r4-*` |
| Dashboards | `OMNI - WatchGuard - Activité` (overview, applications and bandwidth, users and hosts, policies, administration and cluster); `OMNI - WatchGuard - Sécurité` (blocks, inbound exposure, threats, web and applications, VPN, authentication); `OMNI - WatchGuard - Qualité du parsing` |
| Checks | `dashboards` (every widget returns data, warning), `flux` (data within 60 min, critical), `entree` (input running, critical) |

**Site detections** (created by `tools/omni-site-detections.py` when `/etc/omni-siem/detections.json` declares the
`watchguard` source; see [Detections](../detections.md)):

| ID | Detects |
|---|---|
| `wg-admin-externe` | Firebox administration from an external zone |
| `wg-config-modifiee` | Firebox configuration change |
| `wg-ike-rafale` | Burst of IKE failures |
| `wg-hote-bloque` | Host temporarily blocked by the Firebox |
| `wg-vpn-ssl-etranger` | SSL VPN session from an unexpected country |
| `ti-wg-feodo-autorise`, `ti-wg-feodo-bloque` | Traffic to a known botnet command server, allowed or blocked |
| `ti-wg-tor-sortant`, `ti-wg-tor-entrant` | Outbound or inbound Tor traffic |
| `ti-wg-ip-port` | Address and port both match a published indicator |
| `ti-wg-domaine` | Domain matches a published indicator |

Threat intelligence adds `ti_tag`, `ti_match`, `ti_source`, `ti_type`, `ti_malware`, `ti_confiance`,
`ti_direction`, `ti_contexte`, `ti_port_match`, `ti_ioc_ports`, `ti_ioc_date` and `ti_ref`; detections add `v5_tag`,
`v5_severite`, `v5_mitre`, `v5_entite` and `v5_detail`. See [Threat intelligence](../threat-intelligence.md).

## Vendor-side setup

1. In Fireware, open the logging settings and add a syslog server: the [SIEM](../glossary.md#siem) collection address, port `1521`, format
   Syslog.
2. Include the serial number and the syslog header, and send traffic, alarm, event and diagnostic messages as needed.
3. Enable logging on the policies you want to see (allowed and denied packets).
4. Test each family separately: a working traffic format does not prove that VPN or proxy messages parse.

## Operating it

1. Install in a test instance first, without production notifications.
2. If the Firebox already sends to an existing input, set `integrations.watchguard.source_input` and adopt:

   ```bash
   cd /opt/omni-siem/repository
   sudo -E python3 tools/omni-integrations.py adopt watchguard --api http://127.0.0.1:9000/api
   sudo -E python3 tools/omni-integrations.py adopt watchguard --api http://127.0.0.1:9000/api --apply
   ```

   Otherwise create a new input with `plan` and `install --bind <collection address> --port 1521 --apply`.
3. Publish the catalog dashboards (plan, then apply with a new backup directory):

   ```bash
   sudo -E python3 tools/omni-integrations.py dashboards watchguard --api http://127.0.0.1:9000/api
   sudo -E python3 tools/omni-integrations.py dashboards watchguard --api http://127.0.0.1:9000/api --apply --backup-dir /var/backups/omni-wg-$(date +%Y%m%d%H%M)
   ```

4. Run every widget and list empty ones and fields absent from received logs:

   ```bash
   sudo -E python3 tools/omni-integrations.py check watchguard --api http://127.0.0.1:9000/api --days 1
   ```

   Exit code 1 means a widget is empty or failed. Widgets marked `may_be_empty` (optional log types) are reported as
   `expected-empty` and do not count as failures.
5. Watch the share of `omni_parse_status:unparsed` on the quality dashboard and the pipeline errors.

**Rollback.** `restore-dashboards watchguard --api ... --backup-dir <dir> --apply` republishes the original views and
deletes the views it created, from `state.json` in the backup directory. Then
`uninstall watchguard --existing-input --installation-id <ID> --apply` removes the content pack installation by ID;
messages and indices are kept.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Many `unparsed` messages | Diagnostic messages without `msg_id`, or a non-syslog format | Expected for diagnostics; otherwise switch Fireware to the Syslog format |
| Inbound exposure pages missing | `external_zones` empty | Set the external zone names of your Firebox |
| `check` reports empty widgets | Optional log types not enabled on the Firebox | Enable them, or accept `expected-empty` widgets |
| Country maps empty | Firebox does not send country fields | Enable geolocation on the Firebox |
| `adopt` creates nothing | `source_input` missing or wrong | Set the existing input ID |
| No message on the new input | Port not open, or bound to `127.0.0.1` | Add the `nftables` rule; reinstall with the collection address |

## Security notes

- Syslog over UDP is unencrypted; restrict the port to the Firebox addresses.
- `dashboards --apply` always writes a JSON backup of each replaced view before changing it.
- The module enables no notification and no response action by itself; detections go through the site detection
  catalog and its [burn-in](../glossary.md#burn-in) period.

## Related

- [Integration modules](../modules.md)
- [Detections](../detections.md)
- [Threat intelligence](../threat-intelligence.md)
- [Dashboards](../dashboards.md)
- [Bitdefender GravityZone](bitdefender.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a></p>
