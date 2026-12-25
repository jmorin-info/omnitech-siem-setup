# Architecture

> How Omni SIEM fits together: the components, the path an event follows from a log source to an analyst, the trust boundaries and the ports each component listens on.

| | |
|---|---|
| **Audience** | Platform admin · Integrator · Security reviewer |
| **Components** | Graylog, OpenSearch, MongoDB, nginx, `omni-*` / `oms-*` services and timers |
| **Configuration** | `00-vars.env`, `/etc/omni-siem/`, `manifeste-deploye.txt` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Component reference](#component-reference)
- [Network and ports](#network-and-ports)
- [Storage layout](#storage-layout)
- [Repository layout](#repository-layout)
- [Trust boundaries](#trust-boundaries)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Omni SIEM is a single-node, self-hosted [SIEM](glossary.md#siem) and [SOC](glossary.md#soc) toolkit. It is built on the
open-source [Graylog](glossary.md#graylog) stack ([OpenSearch](glossary.md#opensearch) for message storage,
[MongoDB](glossary.md#mongodb) for configuration) and adds four layers on top of it:

1. **Collection and normalization**: Graylog [inputs](glossary.md#input), [pipelines](glossary.md#pipeline) and
   [lookup tables](glossary.md#lookup-table) that map every source to one common field schema, plus API collectors for
   cloud and vendor consoles that do not speak syslog.
2. **Detection and analytics**: Graylog [event definitions](glossary.md#event-definition) and a set of small Python
   services ("robots") for behavioral analytics ([UEBA](glossary.md#ueba), [NDR](glossary.md#ndr)), threat
   intelligence and health checks. Robots re-inject their findings as regular events.
3. **Triage and response**: one HTTP endpoint receives every alert, scores it, suppresses known
   [false positives](glossary.md#false-positive), batches what is left into readable mails, and hands confirmed attacker
   addresses to a guarded [SOAR](glossary.md#soar) [blocklist](glossary.md#blocklist).
4. **Analyst interface**: Graylog [dashboards](glossary.md#dashboard) and a dedicated SOC console served at `/soc/`
   (a [PWA](glossary.md#pwa) that also works on mobile).

Everything that is specific to a site (networks, addresses, recipients, enabled integrations, credentials) lives in the
[site configuration](site-configuration.md), never in the code. The same repository therefore installs and updates any
number of independent sites.

> [!NOTE]
> Omni SIEM is single-node by design. It targets small and mid-size estates where one well-sized server is easier to
> secure, back up and restore than a cluster. [Compatibility](compatibility.md) lists the supported versions and sizing tiers.

## How it works

```mermaid
flowchart LR
    subgraph SRC["Log sources"]
        WIN["Windows endpoints and servers<br/>Winlogbeat + Sysmon"]
        NET["Firewalls, switches, hypervisors<br/>syslog / CEF"]
        LNX["Linux hosts<br/>rsyslog forward"]
        API["Cloud and vendor APIs<br/>M365, EDR, RMM, DHCP"]
    end
    subgraph ING["Ingestion"]
        INP["Graylog inputs<br/>Beats TLS, syslog, GELF"]
        COL["API collectors<br/>omni-*-fetch timers"]
    end
    subgraph PROC["Normalization"]
        PIP["Pipelines + lookup tables<br/>common schema, GeoIP, TI flags"]
        STR["Streams"]
    end
    subgraph STORE["Storage"]
        OS[("OpenSearch<br/>index sets")]
        MG[("MongoDB<br/>Graylog config")]
    end
    subgraph DET["Detection"]
        EVD["Event definitions"]
        ROB["Analytics robots<br/>UEBA, NDR, TI, health"]
    end
    subgraph RESP["Triage and response"]
        TRI["omni-alert-triage<br/>score, dedupe, batch"]
        SOAR["omni-soar<br/>guarded blocklist"]
    end
    subgraph UI["Analyst interface"]
        DASH["Graylog dashboards"]
        CON["SOC console /soc/"]
        MAIL["Alert mails and digests"]
    end

    WIN --> INP
    NET --> INP
    LNX --> INP
    API --> COL --> INP
    INP --> PIP --> STR --> OS
    STR --> EVD
    OS --> ROB -->|"GELF re-inject"| INP
    EVD -->|"HTTP notification"| TRI
    TRI --> MAIL
    TRI --> SOAR
    OS --> DASH
    OS --> CON
    MG -.-> DASH

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class WIN,NET,LNX,API src
    class INP,COL ingest
    class PIP,STR proc
    class OS,MG store
    class EVD,ROB detect
    class TRI,SOAR respond
    class DASH,CON,MAIL ui
```

An event follows the same path whatever its origin:

1. **Ingest.** Agents and devices push to a Graylog input (Beats over [TLS](glossary.md#tls), syslog, or
   [GELF](glossary.md#gelf)). Sources that only expose an [API](glossary.md#api) are polled by a collector timer, which
   writes GELF to a loopback input.
2. **Normalize and enrich.** Pipelines map vendor fields to the common schema (`event_source`, `event_action`, `user`,
   `host`, `src_ip`, `alert_tag`, ATT&CK technique and tactic…), add GeoIP and threat-intelligence flags from lookup
   tables, and route each message to a [stream](glossary.md#stream).
3. **Store.** Each stream writes to its own [index set](glossary.md#index-set), with a [retention](glossary.md#retention)
   that follows the source's value and legal requirements.
4. **Detect.** Event definitions evaluate the streams and group results per entity (user, host, address). Robots query
   OpenSearch on a schedule for patterns that a single query cannot express (geo-velocity,
   [beaconing](glossary.md#beaconing), volume [exfiltration](glossary.md#exfiltration),
   [lateral movement](glossary.md#lateral-movement)) and send their findings back as events.
5. **Triage.** Every alerting definition notifies one endpoint, `omni-alert-triage`. It decides whether a human needs to
   be told now, later in a [digest](glossary.md#digest), or not at all. See [Triage and alerting](triage-and-alerting.md).
6. **Respond.** Confirmed hostile public addresses go to `omni-soar`, which maintains a time-limited blocklist read by the
   firewalls, with exclusions and limits. See [Response and SOAR](response-and-soar.md).
7. **Investigate.** Analysts work in Graylog and in the SOC console. See [SOC console](soc-console.md),
   [Dashboards](dashboards.md) and [Attack paths](attack-paths.md).

## Component reference

### Core stack

| Component | Role | Installed by |
|---|---|---|
| Graylog | Inputs, pipelines, streams, event definitions, dashboards, notifications, [RBAC](glossary.md#rbac) | `04-graylog.sh` |
| OpenSearch | Message indices, search backend, [snapshot](glossary.md#snapshot) repository | `03-opensearch.sh` |
| MongoDB | Graylog configuration store (single-node replica set) | `02-mongodb.sh` |
| [nginx](glossary.md#nginx) | TLS reverse proxy for the Graylog UI, the SOC console, its API and the endpoint kit | `05-nginx-tls.sh` |
| [nftables](glossary.md#nftables) | Host firewall: table `inet omni_siem`, default policy `drop` | `06-firewall.sh` |
| [systemd](glossary.md#systemd) | Runs every Omni service and timer with sandboxing directives | deployment manifest |

### Omni services

| Service | Listens on | Role | Documented in |
|---|---|---|---|
| `omni-alert-triage` | `127.0.0.1:8089` | Alert scoring, correlation, false-positive suppression, mail rendering | [Triage and alerting](triage-and-alerting.md) |
| `omni-soar` | `127.0.0.1:8088` | Blocklist webhook with exclusions, limits and expiry | [Response and SOAR](response-and-soar.md) |
| `omni-mobile-api` | `127.0.0.1:8090` | Backend of the SOC console (`/m/api/`) | [SOC console](soc-console.md) |
| `omni-v5-reponse` | `127.0.0.1:8091` | Graduated response and SOC interactions (`/m/reponse/`), simulation by default | [Response and SOAR](response-and-soar.md) |
| `omni-*-fetch`, `omni-*-correl*` | timers | Module collectors and correlators | [Integration modules](modules.md) |
| `omni-ueba-*`, `omni-ndr-*`, `omni-geo-flux` | timers | Behavioral analytics robots | [Detections](detections.md) |
| `omni-ti-feeds`, `omni-v5-ti-fetch`, `omni-leak-*` | timers | Threat intelligence and leak monitoring | [Threat intelligence](threat-intelligence.md) |
| `omni-alert-lot`, `omni-alert-digest` | timers | Batched alert mails and daily digest | [Triage and alerting](triage-and-alerting.md) |
| `omni-source-watchdog`, `omni-self-health`, `omni-collect-health`, `omni-disk-guard` | timers | Silent-source detection and platform health | [Platform operations](platform-operations.md) |
| `omni-drift-check`, `omni-integrity`, `omni-integrity-verify`, `omni-siem-coherence` | timers | Configuration drift and file integrity | [Security model](security-model.md) |
| `omni-backup-config`, `omni-mongo-backup`, `oms-snap-siem`, `siem-backup` | timers | Configuration, MongoDB and OpenSearch backups | [Backup and restore](backup-and-restore.md) |
| `oms-graph`, `oms-graph-respond` | timers | Attack-path computation | [Attack paths](attack-paths.md) |
| `omni-console-update-check`, `omni-version-watch`, `oms-maj-siem` | timers | Update checks and the guarded update window | [Updating](updating.md) |

All Omni services are written in Python. Each long-running service and each robot has its own
[virtual environment](glossary.md#venv) at `/opt/omni-siem/repository/<component>/.venv` when it needs third-party packages; most use only
the standard library.

### Optional relays

| Component | Role |
|---|---|
| [Logstash](glossary.md#logstash) | Relay for the optional application connector under `seal/`: reads its source and writes GELF TCP to the loopback input `127.0.0.1:12202` |
| Endpoint agent kit | [Winlogbeat](glossary.md#winlogbeat) and [Sysmon](glossary.md#sysmon) packages served under `/kit/`, see [Endpoint agent kit](agent-kit.md) |

## Network and ports

Inbound rules are rendered from the site configuration by [`tools/render-firewall.py`](../tools/render-firewall.py).
Each source port is opened only to the network or address declared for that source.

| Port | Protocol | Source (site key) | Purpose |
|---|---|---|---|
| 22 | TCP | `NET_ADMIN` | SSH administration |
| 80, 443 | TCP | `WEB_NET` (defaults to `NET_ADMIN`) | Graylog UI, SOC console, endpoint kit (80 redirects to 443) |
| 5044 | TCP | `NET_BEATS` | Beats over TLS (Winlogbeat, Filebeat) |
| 1514 | TCP/UDP | `IP_FAZ` | Syslog from FortiAnalyzer |
| 1515 | TCP | `IP_ESET` (`ESET_PORT`) | ESET PROTECT syslog |
| 1516 | TCP/UDP | `VSPHERE_NET` | vSphere and ESXi syslog |
| 1517 | TCP/UDP | `IP_FORTIMANAGER` | FortiManager syslog |
| 1518 | TCP | `IP_EMS` (`EMS_PORT`) | FortiClient EMS syslog over TLS |
| 1519 | TCP | `NET_BEATS` | Linux rsyslog forwarding |
| 1520 | TCP/UDP | `NET_ARUBA` | Aruba switch syslog |
| 161 | UDP | `IP_CENTREON` | SNMP polling by the monitoring server |

Modules declare additional inputs in their manifest (for example the WatchGuard module defaults to syslog UDP 1521).
See [Integration modules](modules.md).

Loopback-only listeners, never exposed:

| Address | Component |
|---|---|
| `127.0.0.1:9000` | Graylog API and UI (behind nginx) |
| `127.0.0.1:9200` | OpenSearch |
| `127.0.0.1:27017` | MongoDB (replica set `rs0`) |
| `127.0.0.1:8088` / `8089` / `8090` / `8091` | `omni-soar` / `omni-alert-triage` / `omni-mobile-api` / `omni-v5-reponse` |
| `127.0.0.1:12201` | GELF input used by collectors and robots |
| `127.0.0.1:12202` | GELF TCP input of the optional Logstash relay |

Outbound connections are limited to what the enabled features need: the SMTP relay, the Graylog and Python package
repositories during updates, the GitHub repository for releases, threat-intelligence feeds, and the vendor APIs of the
enabled modules.

## Storage layout

| Path | Site key | Content |
|---|---|---|
| `/data/opensearch` | `DATA_MOUNT` | OpenSearch indices |
| `/data/graylog-journal` | `DATA_MOUNT`, `JOURNAL_SIZE` | Graylog disk journal, the buffer used while OpenSearch is unavailable |
| `/home/siem-backup` | `BACKUP_DIR` | Configuration and MongoDB archives, snapshot repository |
| `/etc/omni-siem/` | – | Site configuration: `integrations.json`, `modules.d/` markers, signature files |
| `/opt/omni-siem/repository` | – | Canonical checkout of this repository, including the secret file `00-vars.env` |
| `/opt/omni-siem/repository/<component>/.venv` | – | Per-service Python virtual environments, built by the deployment engine |
| `/usr/local/sbin/omni-*`, `/usr/local/lib/omni-siem/` | – | Deployed executables and shared libraries |
| `/var/www/siem-soc/` | – | Static files of the SOC console |

> [!TIP]
> Put `BACKUP_DIR` on a different physical disk from `DATA_MOUNT`. A backup on the same disk as the data does not survive
> the loss of that disk. See [Backup and restore](backup-and-restore.md).

## Repository layout

| Path | Content |
|---|---|
| `install.sh`, `00-preflight.sh` … `99-cert-orchestrator.sh` | Numbered provisioning scripts, run in order. See [Installation](installation.md#provisioning-scripts-reference) |
| `lib-graylog.sh`, `lib-platform.sh`, `lib-modules.sh`, `lib-plan.sh` | Shared shell helpers for the provisioning scripts (`lib-plan.sh`: their `--plan` mode) |
| `deploye/` | Everything installed on the server (executables, units, nginx snippets, configuration templates) |
| `manifeste-deploye.txt` | The [deployment manifest](glossary.md#deployment-manifest): `target<TAB>source`, generated by `generer-manifeste.sh` |
| `omni_deploy/`, `omni_update/` | Transactional deployment engine and update orchestration. See [Updating](updating.md) |
| `omni_integrations/`, `integrations/` | Module contract, plan/apply engine and one directory per module. See [Integration modules](modules.md) |
| `manager/`, `distribution/` | Administration CLI and signed release tooling |
| `triage/`, `soar-v2/` | Triage service and SOAR service |
| `mobile/soc/` | SOC console (static PWA) |
| `oms-graph/`, `oms-ml/`, `oms-xdr/` | Attack paths, machine-learning scoring, cross-source correlation |
| `lookups/`, `objets-graylog/` | Lookup-table CSV files and versioned Graylog objects |
| `kit/`, `windows/` | Endpoint agent kit and Windows deployment scripts |
| `fortigate/` | Reference FortiGate configuration snippets |
| `tools/` | Operational tools, checks and one-off scripts (`tools/ponctuel/`) |
| `tests/` | Offline test suite. See [Testing](testing.md) |

## Trust boundaries

```mermaid
flowchart TB
    subgraph Z1["Untrusted: Internet"]
        TI["TI feeds, vendor APIs"]
    end
    subgraph Z2["Site networks"]
        DEV["Log sources"]
        ADM["Admin network<br/>NET_ADMIN / WEB_NET"]
    end
    subgraph Z3["SIEM host"]
        FW["nftables<br/>policy drop"]
        NG["nginx TLS<br/>auth, CSP, rate limits"]
        LO["Loopback services<br/>Graylog, OpenSearch, MongoDB, omni-*"]
    end
    DEV -->|"declared ports only"| FW
    ADM -->|"443"| FW
    FW --> NG --> LO
    LO -->|"outbound, allow-listed"| TI

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class TI,DEV src
    class ADM ui
    class FW,NG ingest
    class LO store
```

- Log sources can reach only their own input port. They cannot reach the web interface unless they are also in `WEB_NET`.
- Every web request goes through nginx, which terminates TLS and applies security headers, the console
  [CSP](glossary.md#csp) and rate limits before proxying to a loopback service.
- Graylog, OpenSearch, MongoDB and the Omni services listen on loopback only.
- Actions with an effect outside the SIEM (blocklist entries, identity actions) are guarded by allow-lists, limits and a
  simulation mode. See [Response and SOAR](response-and-soar.md).

## Security notes

- Secrets live in `00-vars.env` (mode `0600`, root) and in per-service environment files under `/etc/`. None is
  committed; the pre-commit scan rejects them. See [Security model](security-model.md).
- No web interface is exposed to the Internet by default: `WEB_NET` must list the client networks explicitly.
- The data volume can be encrypted at rest with [LUKS](glossary.md#luks). See [Security model](security-model.md#encryption-at-rest).

## Related

- [Installation](installation.md): build a site from scratch.
- [Site configuration](site-configuration.md): every key mentioned on this page.
- [Platform operations](platform-operations.md): run and watch the platform day to day.
- [Security model](security-model.md): threat model and hardening.

---
<p align="center"><a href="README.md">Documentation hub</a> · <a href="compatibility.md">Next: Compatibility →</a></p>
