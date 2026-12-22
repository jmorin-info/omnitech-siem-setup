# Documentation hub

> Every guide of Omni SIEM, grouped by what you need to do. Start with the architecture, then follow the path for your role.

<p align="center">
  <img alt="Documentation" src="https://img.shields.io/badge/docs-English-00E5A0?style=flat-square&labelColor=0A0F1C">
  <img alt="Pages" src="https://img.shields.io/badge/guides-26-22D3EE?style=flat-square&labelColor=0A0F1C">
  <img alt="Diagrams" src="https://img.shields.io/badge/diagrams-Mermaid-A78BFA?style=flat-square&labelColor=0A0F1C">
</p>

## Reading paths

| I want to… | Read, in order |
|---|---|
| Understand what Omni SIEM is | [Architecture](architecture.md) → [Compatibility](compatibility.md) → [Security model](security-model.md) |
| Build a new site | [Compatibility](compatibility.md) → [Installation](installation.md) → [Site configuration](site-configuration.md) → [Integration modules](modules.md) → [Endpoint agent kit](agent-kit.md) |
| Run the platform | [Platform operations](platform-operations.md) → [Backup and restore](backup-and-restore.md) → [Updating](updating.md) → [Troubleshooting](troubleshooting.md) |
| Work alerts as an analyst | [SOC console](soc-console.md) → [Triage and alerting](triage-and-alerting.md) → [Dashboards](dashboards.md) → [Attack paths](attack-paths.md) |
| Tune detections | [Detections](detections.md) → [Threat intelligence](threat-intelligence.md) → [Triage and alerting](triage-and-alerting.md) |
| Respond to an incident | [Response and SOAR](response-and-soar.md) → [SOC interactions](soc-interactions.md) |
| Monitor data leakage (detection only) | [OMNI-DLP technical design](dlp/OMNI-DLP-TECHNICAL-DESIGN.md) → [OMNI-DLP administration](dlp/OMNI-DLP-ADMINISTRATION.md) |
| Contribute | [Contributing](../CONTRIBUTING.md) → [Testing](testing.md) → [Architecture](architecture.md#repository-layout) |

## All guides

### Foundations

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 1 | [Architecture](architecture.md) | Components, data flow, ports, storage, trust boundaries | Everyone |
| 2 | [Compatibility](compatibility.md) | Supported operating systems and stack versions, sizing tiers, endpoints, browsers | Platform admin · Integrator |

### Build a site

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 3 | [Installation](installation.md) | A new site from scratch, step by step, with a check after each step | Integrator |
| 4 | [Site configuration](site-configuration.md) | Every site setting: `00-vars.env`, `/etc/omni-siem/`, per-service files | Integrator · Platform admin |
| 5 | [Integration modules](modules.md) | Module contract, plan and apply, one page per integration | Integrator |
| 6 | [Endpoint agent kit](agent-kit.md) | Winlogbeat, Sysmon and Linux forwarding, deployment channels | Integrator · Endpoint admin |
| 7 | [Updating](updating.md) | Releases, transactional deployment, rollback | Platform admin |

### Run the platform

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 8 | [Platform operations](platform-operations.md) | Daily and weekly checks, indexing, retention, capacity, services and timers | Platform admin |
| 9 | [Backup and restore](backup-and-restore.md) | Snapshots, MongoDB and configuration backups, restore drill, RPO and RTO | Platform admin |

### Detect

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 10 | [Detections](detections.md) | Detection layers, catalog, burn-in, tuning, ATT&CK coverage | Detection engineer |
| 11 | [Threat intelligence](threat-intelligence.md) | Feeds, lookup tables, enrichment, retro-hunt | Detection engineer · SOC analyst |
| 12 | [Triage and alerting](triage-and-alerting.md) | Triage pipeline, batching, digest, KEV, mail format | SOC analyst · Detection engineer |

### Investigate and respond

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 13 | [Dashboards](dashboards.md) | Graylog views, information architecture, per-module views | SOC analyst |
| 14 | [SOC console](soc-console.md) | Console pages, analyst workflows, offline mode, authentication | SOC analyst |
| 15 | [Attack paths](attack-paths.md) | Attack-path engine, reading the map, remediation | SOC analyst · AD admin |
| 16 | [Response and SOAR](response-and-soar.md) | Graduated response, blocklist, safeguards, simulation to live | SOC analyst · Network admin |
| 17 | [SOC interactions](soc-interactions.md) | User confirmation, user reporting, feedback loops | SOC analyst |

### Data-leakage monitoring

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 22 | [OMNI-DLP technical design](dlp/OMNI-DLP-TECHNICAL-DESIGN.md) | Detection-only architecture, evidence levels, confidence model, rule catalogue, passive guarantee, ISO 27001 mapping | Security reviewer · Integrator · Privacy officer |
| 23 | [OMNI-DLP administration](dlp/OMNI-DLP-ADMINISTRATION.md) | Site files, destination catalogue, classification, exceptions, thresholds, roles, retention, rollback | Platform admin · Integrator |
| 24 | [File-server collection](dlp/collection-file-servers.md) | Audit of a few sensitive folders on Windows file servers, sizing, SACL, rollback | Platform admin · Windows admin |
| 25 | [Microsoft 365 collection](dlp/collection-microsoft-365.md) | SharePoint, OneDrive and assistant-interaction metadata, volume, licenses, permissions | Platform admin · M365 admin |
| 26 | [Nextcloud collection](dlp/collection-nextcloud.md) | Reverse-proxy logs and the optional audit app | Platform admin |

### Reference

| # | Guide | What it covers | Audience |
|---|---|---|---|
| 18 | [Security model](security-model.md) | Threat model, hardening, authentication, secrets, compliance mapping | Security reviewer · Platform admin |
| 19 | [Troubleshooting](troubleshooting.md) | Symptom, cause and fix across components | Everyone |
| 20 | [Testing](testing.md) | Offline suites, documentation gate, browser and VM tests | Contributor |
| 21 | [Glossary](glossary.md) | Every term and acronym used in these pages | Everyone |

## Project files

| File | Purpose |
|---|---|
| [README](../README.md) | Project overview and quick start |
| [README.fr.md](../README.fr.md) | Short overview in French |
| [CHANGELOG](../CHANGELOG.md) | Notable changes per release |
| [CONTRIBUTING](../CONTRIBUTING.md) | How to propose a change |
| [SECURITY](../SECURITY.md) | How to report a vulnerability |
| [LICENSE](../LICENSE) | GNU General Public License v3.0 |

## Component documents

Some components keep a short reference next to their code.

| Document | Purpose |
|---|---|
| [docker/README-DOCKER.md](../docker/README-DOCKER.md) | Compose bundle for staging and isolated recovery |
| [integrations/README.md](../integrations/README.md) | Module catalog: one directory and versioned manifest per module |
| [windows/README-WINDOWS.md](../windows/README-WINDOWS.md) | Windows and Active Directory scripts of the endpoint kit |
| [oms-xdr/README.md](../oms-xdr/README.md) | Incident correlation and response layer |
| [oms-ml/README.md](../oms-ml/README.md) | Machine-learning scoring layer |
| [oms-graph/README.md](../oms-graph/README.md) | Attack-path engine (see also [Attack paths](attack-paths.md)) |
| [seal/README.md](../seal/README.md) | Optional connector for a physical access-control database |

## Conventions used in these pages

- Commands run as root on the SIEM host unless stated otherwise. Paths are absolute.
- Examples use documentation-safe values only: `example.com`, `corp.example`, hosts such as `dc01` or `ws-fin-042`,
  users such as `alice`, and addresses from `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`.
- `<SITE_NAME>`-style placeholders must be replaced with values from your [site configuration](site-configuration.md).
- Callouts follow GitHub conventions: **Note** for context, **Tip** for shortcuts, **Important** for required steps,
  **Warning** for outage or data-loss risk, **Caution** for security-sensitive actions.
- Acronyms link to the [glossary](glossary.md) on first use in each page.
