<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/banner-light.svg">
    <img alt="Omni SIEM: detect, triage, respond. Self-hosted SIEM and SOC toolkit on Graylog, OpenSearch and MongoDB." src="docs/assets/brand/banner-dark.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="CHANGELOG.md"><img alt="Release" src="https://img.shields.io/badge/release-0.1.0--rc.5-00E5A0?style=flat-square&labelColor=0A0F1C"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-GPL--3.0-3B82F6?style=flat-square&labelColor=0A0F1C"></a>
  <img alt="Graylog" src="https://img.shields.io/badge/Graylog-7.2-22D3EE?style=flat-square&labelColor=0A0F1C">
  <img alt="OpenSearch" src="https://img.shields.io/badge/OpenSearch-2.19-22D3EE?style=flat-square&labelColor=0A0F1C">
  <img alt="MongoDB" src="https://img.shields.io/badge/MongoDB-8.0-22D3EE?style=flat-square&labelColor=0A0F1C">
  <img alt="Platforms" src="https://img.shields.io/badge/Ubuntu%20%7C%20Debian-amd64-A78BFA?style=flat-square&labelColor=0A0F1C">
  <a href="docs/testing.md"><img alt="Tests" src="https://img.shields.io/badge/tests-offline-00E5A0?style=flat-square&labelColor=0A0F1C"></a>
  <a href="docs/detections.md"><img alt="MITRE ATT&CK" src="https://img.shields.io/badge/MITRE-ATT%26CK-F59E0B?style=flat-square&labelColor=0A0F1C"></a>
</p>

<p align="center">
  <b><a href="docs/README.md">Documentation</a></b> ·
  <a href="docs/installation.md">Install</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/modules.md">Modules</a> ·
  <a href="docs/soc-console.md">SOC console</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="README.fr.md">Français</a>
</p>

---

**Omni SIEM** turns a single Linux server into a complete security operations platform. It provisions the open-source
Graylog stack, normalizes logs from endpoints, firewalls, identity and cloud services into one schema, runs layered
detections mapped to MITRE ATT&CK, triages every alert before it reaches a human, and gives analysts a dedicated SOC
console. Everything specific to a site lives in one configuration, so the same code installs and updates any number of
independent sites.

## Why Omni SIEM

| | |
|---|---|
| **Signal, not noise** | One triage service scores, deduplicates and batches every alert. Known false positives are suppressed by site-defined signatures; what remains arrives as a readable mail or digest. |
| **Detection in depth** | Graylog event definitions plus behavioral robots for geo-velocity, beaconing, DNS anomalies, exfiltration, lateral movement and per-entity risk, enriched with threat intelligence and KEV data. |
| **Modular by contract** | Each integration (firewall, EDR, RMM, cloud) is a module with a manifest. `plan` shows what would change; `apply` installs it as a reversible transaction; an inactive module installs nothing. |
| **Guarded response** | Hostile public addresses feed a time-limited blocklist with exclusions, limits and a simulation mode. Identity and endpoint actions stay human-validated. |
| **Built for operations** | Transactional deployment with automatic rollback, signed releases, nightly snapshots with restore tests, drift and integrity checks, health watchdogs. |
| **Analyst first** | A SOC console (installable PWA) with an incident queue, investigations, attack paths, indicators and an administration space, under a strict content security policy. |

## How it works

```mermaid
flowchart LR
    S["Endpoints · Firewalls<br/>Identity · Cloud APIs"] --> I["Graylog inputs<br/>and API collectors"]
    I --> P["Pipelines<br/>common schema, GeoIP, TI"]
    P --> O[("OpenSearch")]
    P --> E["Event definitions"]
    O --> R["Analytics robots<br/>UEBA · NDR · TI"]
    R --> I
    E --> T["Triage<br/>score · dedupe · batch"]
    T --> M["Mails and digests"]
    T --> B["SOAR blocklist"]
    O --> C["SOC console<br/>and dashboards"]

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class S src
    class I ingest
    class P proc
    class O store
    class E,R detect
    class T,B respond
    class M,C ui
```

Read the full picture, with ports and trust boundaries, in [Architecture](docs/architecture.md).

## Screenshots

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/overview.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/overview-light.png">
    <img alt="SOC console overview: threat level, items to handle, KPI cards and 24-hour activity" src="docs/assets/screenshots/overview.png" width="100%">
  </picture>
</p>

| Incident queue | Incident drawer |
|---|---|
| [![Grouped incident queue with filters and bulk actions](docs/assets/screenshots/incidents.png)](docs/soc-console.md#triage-the-incident-queue) | [![Incident drawer with entities, decision buttons and ATT&CK guide](docs/assets/screenshots/incident-drawer.png)](docs/soc-console.md#triage-the-incident-queue) |
| **Attack paths** | **ATT&CK graph** |
| [![Attack-path map with tiering violations and chokepoints](docs/assets/screenshots/attack-paths.png)](docs/attack-paths.md) | [![Entities linked to the ATT&CK techniques they triggered](docs/assets/screenshots/attack-graph.png)](docs/soc-console.md#pages) |

<p align="center">
  <img alt="Incident queue on a phone" src="docs/assets/screenshots/mobile-incidents.png" width="260"><br>
  <sub>The console is an installable PWA with a phone layout. Every screenshot uses synthetic data.</sub>
</p>

## Quick start

> [!IMPORTANT]
> Check [Compatibility](docs/compatibility.md) first: Ubuntu Server 24.04 or 22.04, or Debian 12 or 13, on amd64 with
> AVX and at least 16 GiB of RAM. Ubuntu 26.04 is experimental.

```bash
git clone https://github.com/jmorin-info/omnitech-siem-setup.git omni-siem
cd omni-siem
cp 00-vars.env.example 00-vars.env && chmod 600 00-vars.env
${EDITOR:-nano} 00-vars.env              # site name, networks, mail relay, sizing
sudo bash install.sh --generate-secrets  # creates missing technical secrets, keeps existing ones
sudo bash install.sh --plan              # read-only plan
sudo bash install.sh --apply
```

The core profile installs MongoDB, OpenSearch, Graylog, base inputs and pipelines, initial detections, nginx with TLS,
the `/soc/` console and a daily backup. Modules and extensions are enabled afterwards, each with its own plan. The SSH
administration menu wraps these operations: `sudo python3 tools/omni-manager.py`.

Next steps: [Installation](docs/installation.md) → [Site configuration](docs/site-configuration.md) →
[Integration modules](docs/modules.md) → [Endpoint agent kit](docs/agent-kit.md).

> [!WARNING]
> Never run the numbered provisioning scripts in a loop: some of them purge logs or change retention. Their role and
> safety level are listed in the [provisioning scripts reference](docs/installation.md#provisioning-scripts-reference).

## Integrations

| Area | Modules and sources |
|---|---|
| Firewalls and network | FortiGate (via FortiAnalyzer), FortiManager, FortiGate DHCP, WatchGuard, Palo Alto, UniFi, Aruba switches |
| Endpoints | Windows Event Log and Sysmon through Winlogbeat, Linux through rsyslog, ESET PROTECT, Bitdefender GravityZone, FortiClient EMS |
| Identity and cloud | Active Directory, Microsoft 365 and Entra ID, LDAPS authentication |
| Infrastructure | vSphere and ESXi, NinjaOne RMM, certificate inventory |
| Threat intelligence | abuse.ch feeds, Tor exit nodes, CISA KEV, leak monitoring |

Each module is documented in [Integration modules](docs/modules.md).

## Documentation

| Build | Run | Detect and respond | Reference |
|---|---|---|---|
| [Architecture](docs/architecture.md) | [Platform operations](docs/platform-operations.md) | [Detections](docs/detections.md) | [Security model](docs/security-model.md) |
| [Compatibility](docs/compatibility.md) | [Backup and restore](docs/backup-and-restore.md) | [Threat intelligence](docs/threat-intelligence.md) | [Troubleshooting](docs/troubleshooting.md) |
| [Installation](docs/installation.md) | [Updating](docs/updating.md) | [Triage and alerting](docs/triage-and-alerting.md) | [Testing](docs/testing.md) |
| [Site configuration](docs/site-configuration.md) | [Dashboards](docs/dashboards.md) | [Response and SOAR](docs/response-and-soar.md) | [Glossary](docs/glossary.md) |
| [Integration modules](docs/modules.md) | [SOC console](docs/soc-console.md) | [SOC interactions](docs/soc-interactions.md) | [Changelog](CHANGELOG.md) |
| [Endpoint agent kit](docs/agent-kit.md) | [Attack paths](docs/attack-paths.md) | | [Contributing](CONTRIBUTING.md) |

## Repository layout

```text
.
├── install.sh, 00-preflight.sh … 99-*.sh   numbered provisioning scripts
├── lib-*.sh                               shared shell helpers
├── deploye/                               files installed on the server (see manifeste-deploye.txt)
├── omni_deploy/  omni_update/             transactional deployment and updates
├── omni_integrations/  integrations/      module engine and one directory per module
├── manager/  distribution/                SSH administration menu, signed releases
├── triage/  soar-v2/                      alert triage and SOAR services
├── mobile/soc/                            SOC console (PWA)
├── oms-graph/  oms-ml/  oms-xdr/          attack paths, ML scoring, correlation
├── lookups/  objets-graylog/              lookup tables and versioned Graylog objects
├── kit/  windows/  fortigate/             endpoint agent kit, Windows scripts, firewall snippets
├── tools/                                 operational tools and checks (tools/ponctuel/: one-off scripts)
├── tests/  run-tests.sh                   offline test suite and documentation gate
└── docs/                                  documentation hub and guides
```

## Status and limitations

Omni SIEM runs in production and is distributed as signed pre-releases (`0.1.0-rc.*`). Known limitations:

- **Single server.** Graylog, OpenSearch, MongoDB and the Omni services share one host without high availability.
  Recovery relies on backups and the rebuild procedure, not on failover.
- **Detection rate not yet measured by attack simulation.** Offline tests cover the code and rules are replayed against
  history, but no automated adversary-emulation campaign measures coverage yet.
- **Optional language-model triage.** When enabled, it only decides whether a mail is sent and never triggers a
  blocking action; without it, triage falls back to rules.
- **Identity and endpoint response stay in simulation.** Account disabling and endpoint isolation are recommendations
  that a human validates.
- **Logs are covered by selective snapshots.** The daily archive covers configuration; message history is covered by
  incremental snapshots of selected indices.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md). No secret is ever committed: site values
live in `00-vars.env` and `/etc/` on the server, and a pre-commit scan blocks secret patterns. The controls of the
platform itself are described in the [Security model](docs/security-model.md).

## Contributing

Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md): a branch per change, offline tests and documentation updated,
dry-run by default for anything that writes to a platform.

## Acknowledgements

- [Graylog](https://graylog.org/), [OpenSearch](https://opensearch.org/), [MongoDB](https://www.mongodb.com/) and
  [nginx](https://nginx.org/) form the core stack. Elastic [Winlogbeat](https://www.elastic.co/beats/winlogbeat) and
  Microsoft Sysinternals [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) collect endpoint telemetry.
- [MITRE ATT&CK®](https://attack.mitre.org/) is a registered trademark of The MITRE Corporation. Technique identifiers
  and names are used under the ATT&CK terms of use.
- Threat-intelligence feeds from [abuse.ch](https://abuse.ch/) (Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar), the
  [Tor Project](https://www.torproject.org/) exit list, the [Tranco](https://tranco-list.eu/) ranking and the
  [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog are used under their respective terms;
  some abuse.ch feeds require a free key.
- IP geolocation by [DB-IP](https://db-ip.com/) (lite databases, CC BY 4.0).

## License

Omni SIEM is released under the [GNU General Public License v3.0](LICENSE).
