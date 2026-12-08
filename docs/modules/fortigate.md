# FortiGate

> Collects FortiOS key=value logs (traffic, UTM, [VPN](../glossary.md#vpn), events) forwarded by [FortiAnalyzer](../glossary.md#fortianalyzer)
> or sent by the firewalls, normalizes and enriches them, and optionally maps private addresses to host names through
> the FortiGate [DHCP](../glossary.md#dhcp) leases.

| | |
|---|---|
| **Audience** | Integrator · SOC analyst |
| **Components** | `07-inputs.sh`, `10-graylog-model.sh`, `12-graylog-pipelines.sh`, `56-fortidhcp.sh`, `/usr/local/sbin/omni-fortidhcp-fetch`, `omni-fortidhcp-fetch.timer` |
| **Configuration** | `site.modules` contains `fortigate`; `integrations.fortigate.parameters`; `IP_FAZ`, `FORTI_DHCP_*` in `00-vars.env` |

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
| Module ID | `fortigate` |
| Manifest | [`integrations/fortigate/manifest.json`](../../integrations/fortigate/manifest.json) |
| Schema, status, revision | 2, `legacy`, 1 |
| Activation | Pre-contract: active on a legacy site; on a site with `site.modules`, only when listed |
| Sources | `fortigate` (`event_source:fortigate`, expected every 2 h), `forti_dhcp` (DHCP attribution) |
| Console pages | `globe` (flow map), `entities` |

The recommended path is FortiAnalyzer forwarding: FortiAnalyzer stays the exhaustive network log lake and forwards to
the [SIEM](../glossary.md#siem) only what correlation needs. Firewalls can also send syslog directly to the same input.

The module is `legacy`: its Graylog objects are created by numbered scripts guarded by `omni_module_enabled fortigate`.
Other scripts still contain FortiGate-specific parts to be split out later (`13`, `14`, `28`, `36`, `97`).
`fortigate/*.conf` holds device-side configuration examples (UTM logging, FortiAnalyzer forwarding, VPN hardening,
threat feed); they are never applied automatically.

## How it works

```mermaid
flowchart LR
  fg["FortiGate firewalls"]:::src -->|logs| faz["FortiAnalyzer"]:::src
  faz -->|"syslog TCP or UDP 1514"| inp["Inputs FortiAnalyzer (Syslog 1514)"]:::ingest
  fg -.->|"direct syslog, fallback"| inp
  inp --> pipe["Pipeline OMNI - FortiGate"]:::proc
  dhcp["omni-fortidhcp-fetch, every 15 min"]:::ingest -->|"REST API read only"| fg
  dhcp --> csv["dhcp-attribution.csv"]:::store
  csv --> pipe
  ti["Threat intelligence lookups"]:::store --> pipe
  pipe --> idx["Stream OMNI - FortiGate, index set omni-fortigate"]:::store
  idx --> det["Detections, SOAR candidates"]:::detect
  idx --> ui["Dashboards, flow map"]:::ui
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The `OMNI - FortiGate` pipeline runs these rule families, in stage order:

| Rules | Role |
|---|---|
| `omni-forti-00-keyvalue` | Parses the native key=value message (triggered by `devname=`) |
| `omni-forti-05-*` | Event time, renaming to core fields (`srcip` to `src_ip`, and so on), severity number, byte counters (`bytes_*`, including GB and TB variants) |
| `omni-forti-06-*` | Source host, user clean-up, `src_hostname` and `dest_hostname` from the DHCP lookup `omni-dhcp-attribution` |
| `omni-forti-10-*`, `omni-forti-11-*` | UTM tagging (`alert_tag:fortigate_utm`) and threat intelligence matches on source and destination (`ti_tag`) |

**DHCP attribution.** `omni-fortidhcp-fetch` reads the DHCP leases through the FortiGate REST [API](../glossary.md#api), sends each lease as
[GELF](../glossary.md#gelf) (`event_source:forti_dhcp`) to `127.0.0.1:12201`, and rewrites `/etc/graylog/lookup/dhcp-attribution.csv`
(`ip,hostname,mac`), the file behind the Graylog lookup table `omni-dhcp-attribution`. Any pipeline can then name the
host behind a private address.

## Configuration

`integrations.fortigate.parameters`:

| Key | Default | Description |
|---|---|---|
| `syslog_port` | `1514` | Syslog TCP and UDP port of FortiAnalyzer or the firewalls |
| `retention_indices` | `180` | Indices kept in the `omni-fortigate` index set |
| `dhcp_enabled` | `false` | Enables the DHCP attribution collector; `modules apply` enables its timer only when true |
| `dhcp_host` | empty | Management address of the FortiGate queried read-only |
| `dhcp_port` | `443` | HTTPS port of the FortiGate REST API |

Secret: `dhcp_api` (`/etc/omni-siem/secrets/fortigate/dhcp_api`), a REST API token of a profile without any write
right; required only when `dhcp_enabled` is true. Historical equivalent: `FORTI_DHCP_TOKEN`.

> [!IMPORTANT]
> The provisioning scripts and the current collector still read the historical `00-vars.env` keys:
> `IP_FAZ` (firewall source of port 1514), `FORTI_DHCP_ENABLED`, `FORTI_DHCP_HOST`, `FORTI_DHCP_TOKEN` and
> `FORTI_DHCP_PORT`; the index set is created with 180 indices. `dhcp_enabled` decides whether the timer runs, but the
> collector takes its target and token from `00-vars.env`. Keep both places consistent until the collector reads the
> module configuration.

`00-vars.env` keys (see [Site configuration](../site-configuration.md#00-varsenv)):

| Key | Default | Description |
|---|---|---|
| `IP_FAZ` | `10.0.0.100` | FortiAnalyzer address allowed on 1514 TCP and UDP |
| `FORTI_DHCP_ENABLED` | `1` | `0` makes the collector exit cleanly |
| `FORTI_DHCP_HOST` | `10.0.0.254` | FortiGate queried for leases |
| `FORTI_DHCP_TOKEN` | `CHANGEME` | Read-only API token; the example value counts as not configured |
| `FORTI_DHCP_PORT` | `4443` | Administration port |

## What it installs

| Kind | Object |
|---|---|
| Inputs | `FortiAnalyzer (Syslog TCP 1514)`, `FortiAnalyzer (Syslog UDP 1514)` (keys `syslog_tcp`, `syslog_udp`, adoptable) |
| Stream, index set | `OMNI - FortiGate`, `omni-fortigate` (180 daily indices) |
| Pipeline | `OMNI - FortiGate`, rules `omni-forti-*` |
| Lookups | `lookups/forti-severity.csv`, `lookups/fortigate-sites.csv`, `omni-dhcp-attribution` |
| Collector | `/usr/local/sbin/omni-fortidhcp-fetch`; `omni-fortidhcp-fetch.timer`, 4 min after boot then every 15 min |
| Unit condition | Marker `modules.d/fortigate.enabled`, or no `modules.d` directory (legacy fallback) |
| Fields | `action`, `policyid`, `service`, `app`, `subtype`, `level`, `devname`, `vpn_tunnel`, `src_port`, `dest_port`, `srccountry`, `dstcountry`, `src_ip_country_code`, `src_hostname`, `dest_hostname`, `forti_severity_num`, `bytes_sent`, `bytes_rcvd`, `bytes_total` and their GB or TB variants; raw fields prefixed `forti_` |
| Checks | `flux` (data within 2 h, critical), `entree` (TCP input running, critical), `champs` (`action`, `policyid`), and with `dhcp_enabled` the collector unit and secret |

Detections that use this source are created by `13-graylog-alerts.sh` and `47-detections-extra.sh`; see
[Detections](../detections.md). [SOAR](../glossary.md#soar) blocking on FortiGate is covered in [Response and SOAR](../response-and-soar.md).

## Vendor-side setup

**FortiAnalyzer forwarding** (System Settings, Advanced, Log Forwarding, create new): remote server type syslog,
server address of the SIEM, port `1514`, reliable connection on (TCP), real-time sending, and a filter that keeps the
security value without the verbose accepted traffic. CLI equivalent:

```text
config system log-forward
  edit 1
    set mode forwarding
    set fwd-server-type syslog
    set server-addr 192.0.2.10
    set server-port 1514
    set fwd-reliable enable
    set fwd-max-delay realtime
    set log-filter-status enable
    set log-filter-logic or
    config log-filter
      edit 1
        set field type
        set oper =
        set value event
      next
      edit 2
        set field type
        set oper =
        set value utm
      next
      edit 3
        set field type
        set oper =
        set value anomaly
      next
      edit 4
        set field action
        set oper =
        set value deny
      next
      edit 5
        set field level
        set oper >=
        set value warning
      next
    end
  next
end
```

**FortiGate logging.** The SIEM only sees what the firewall logs. Enable the security profiles (antivirus, IPS, web
filter, [DNS](../glossary.md#dns) filter, application control) on the outbound policies with `set logtraffic all`, and enable logging inside
each profile. Without this, only traffic and system events arrive and UTM detections stay silent.

**DHCP API token.** Create a REST API administrator with a read-only profile, restrict its trusted hosts to the SIEM
address, and store the token in `/etc/omni-siem/secrets/fortigate/dhcp_api` and `FORTI_DHCP_TOKEN`.

## Operating it

1. Set `IP_FAZ` and apply the firewall, then make sure the inputs, model and pipelines exist:

   ```bash
   cd /opt/omni-siem/repository
   sudo bash 06-firewall.sh
   sudo bash 07-inputs.sh
   sudo bash 10-graylog-model.sh
   sudo bash 12-graylog-pipelines.sh
   ```

2. Check packets and parsing:

   ```bash
   sudo timeout 20 tcpdump -ni any port 1514 -c 5
   sudo -E python3 tools/omni-integrations.py modules verify --api http://127.0.0.1:9000/api
   ```

   Expected: packets from the FortiAnalyzer address; `fortigate` checks `flux`, `entree`, `champs` are `ok`.
3. Optional DHCP attribution: set `dhcp_enabled` to `true` and the `FORTI_DHCP_*` keys, then:

   ```bash
   sudo bash 56-fortidhcp.sh
   sudo python3 tools/omni-integrations.py modules apply --apply
   sudo systemctl start omni-fortidhcp-fetch.service
   sudo journalctl -u omni-fortidhcp-fetch -n 5 --no-pager
   ```

   Expected: a last line with the number of leases and the CSV path.

**Rollback.** Files with `omni-deploy.py rollback <tx> --apply`; marker and timer with `modules rollback <tx> --apply`.

**Uninstall.** Remove `fortigate` from `site.modules`, run `modules uninstall fortigate --apply`, then, after export,
remove by name the inputs, the stream, the pipeline and the `omni-forti-*` rules. The `omni-fortigate` indices stay
until their retention expires.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| No message on 1514 | `IP_FAZ` wrong or forwarding disabled | Check `tcpdump`, fix `IP_FAZ`, run `06-firewall.sh` |
| Messages arrive but `action` and `policyid` missing | Not native key=value format (for example [CEF](../glossary.md#cef)) | Use syslog format on FortiAnalyzer |
| Only traffic and system logs, no UTM | Security profiles do not log on the firewall | Enable logging in the profiles and policies |
| Messages look delayed or in the future | Device clock or time zone wrong | Fix NTP and time zone on FortiAnalyzer and the firewalls |
| `src_hostname` always empty | DHCP collector disabled, token invalid, or lookup file missing | `journalctl -u omni-fortidhcp-fetch`; check `FORTI_DHCP_*`; re-run `56-fortidhcp.sh` |
| Collector prints `non configures` | `FORTI_DHCP_HOST` or `FORTI_DHCP_TOKEN` empty or still `CHANGEME` | Set them in `00-vars.env` |

## Security notes

- The DHCP token must belong to a read-only API profile restricted to the SIEM address.
- The current DHCP collector does not verify the FortiGate HTTPS certificate. Keep the management interface on a
  trusted network until verification is added.
- Syslog from FortiAnalyzer is not encrypted; restrict port 1514 to `IP_FAZ` and keep the path on a management network.

## Related

- [Integration modules](../modules.md)
- [FortiManager](fortimanager.md)
- [Detections](../detections.md)
- [Threat intelligence](../threat-intelligence.md)
- [Response and SOAR](../response-and-soar.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="fortimanager.md">Next: FortiManager →</a></p>
