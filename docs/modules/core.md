# Core platform (socle)

> The sources and views every Omni SIEM site gets without enabling a module: Windows and Sysmon through Winlogbeat,
> Linux syslog, Microsoft 365 and Entra ID, vSphere and other built-in collectors, plus the source-driven
> `OMNI - SOC` dashboard.

| | |
|---|---|
| **Audience** | Integrator · Platform admin · SOC analyst |
| **Components** | `integrations/sources.json`, `integrations/socle/dashboards.json`, `omni_integrations/socle.py`, numbered scripts `07`, `10`, `12`, `16`-`19`, `52`, `64`, `90`-`94`, `omni-m365-*` timers |
| **Configuration** | `site.sources`, `site.features`, `site.dashboards`, `site.inputs` in `/etc/omni-siem/integrations.json`; `00-vars.env`; `/etc/default/omni-m365` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [What it installs](#what-it-installs)
- [Built-in sources](#built-in-sources)
  - [Windows endpoints and servers](#windows-endpoints-and-servers)
  - [Linux servers](#linux-servers)
  - [Microsoft 365 and Entra ID](#microsoft-365-and-entra-id)
  - [VMware vSphere](#vmware-vsphere)
  - [Veeam Backup and Replication](#veeam-backup-and-replication)
  - [Other built-in sources](#other-built-in-sources)
  - [Directory sign-in (LDAPS)](#directory-sign-in-ldaps)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

`integrations/socle/` is not a module: it has no `manifest.json` and cannot be disabled. It describes what the core
platform collects and shows, so that the [SOC](../glossary.md#soc) dashboards and the console adapt to the sources a
site really has.

- `integrations/sources.json` is the catalog of sources (title, `event_source`, stream, expected silence, fields),
  SOC features and console pages. Modules declare their own sources in it with a `module` key.
- `integrations/socle/dashboards.json` describes the `OMNI - SOC` dashboard. Every page and widget declares the sources
  it `requires`; only the pages whose sources are active on the site are published.
- The console reads the same profile (`GET /m/api/site`), hides pages of absent sources and shows "not configured"
  instead of a misleading zero.

Without a `site` key in `integrations.json`, every source and feature is considered active (legacy behavior) and
`14-graylog-dashboards.sh` keeps producing `OMNI - SOC`. With a `site` key, that script stops without changing
anything and `omni-integrations.py soc-dashboards` publishes the dashboard instead.

## How it works

```mermaid
flowchart LR
  win["Windows hosts: Winlogbeat"]:::src -->|"Beats TLS 5044"| beats["Input Winlogbeat"]:::ingest
  lin["Linux hosts: rsyslog"]:::src -->|"syslog TCP 1519"| sys["Syslog inputs"]:::ingest
  esx["ESXi and vCenter"]:::src -->|"syslog 1516"| sys
  m365["Microsoft Graph and Management Activity APIs"]:::src --> fetch["omni-m365-* collectors"]:::ingest
  fetch -->|"GELF HTTP 127.0.0.1:12201"| gelf["Input GELF internal"]:::ingest
  beats --> pipe["Pipelines: normalization, enrichment"]:::proc
  sys --> pipe
  gelf --> pipe
  pipe --> streams["Core streams and index sets"]:::store
  prof["integrations.json site profile"]:::store --> socle["soc-dashboards"]:::proc
  srcs["sources.json + socle/dashboards.json"]:::store --> socle
  socle --> dash["OMNI - SOC dashboard"]:::ui
  streams --> det["Detections"]:::detect
  streams --> dash
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

The dashboard contract is checked offline (`soc-validate`, also in CI): a widget that reads a field none of its sources
produces, an unknown source, or a source-limited widget without `requires` is refused.

## Configuration

Site profile keys (`/etc/omni-siem/integrations.json`, full reference in
[Site configuration](../site-configuration.md#integrationsjson)):

| Key | Default | Description |
|---|---|---|
| `site.sources` | all sources | Built-in source families the site receives: `windows_security`, `sysmon`, `windows`, `inventory`, `m365`, `linux`, `fortiems`, `aruba`, `vsphere`, `bunkerweb`, `dns`, `interne_siem` (module sources are added automatically) |
| `site.features` | all features | SOC features: `detections`, `threat_intel`, `xdr`, `ueba`, `kev`, `soar`, `leaks`, `attack_graph`, `deploy_kit` |
| `site.dashboards.soc` | none | ID of an existing `OMNI - SOC` view to replace in place (same ID, same favorites) |
| `site.inputs` | `{}` | Graylog input ID to label, shown by the console's collection page |

Collector and receiver settings stay in `00-vars.env` (`NET_BEATS`, `VSPHERE_NET`, `NET_ARUBA`, `IP_EMS`, `EMS_PORT`,
`M365_*`, `LDAP_*`); see [Site configuration](../site-configuration.md#00-varsenv).

## What it installs

| Kind | Objects |
|---|---|
| Inputs | `Winlogbeat (Beats TLS 5044)`; Linux syslog TCP 1519; vSphere syslog TCP and UDP 1516; FortiClient [EMS](../glossary.md#ems) syslog over [TLS](../glossary.md#tls) 1518; Aruba syslog TCP and UDP 1520; [GELF](../glossary.md#gelf) HTTP `127.0.0.1:12201` (internal collectors) |
| Streams | `OMNI - Windows Security`, `OMNI - Sysmon`, `OMNI - Windows autres`, `OMNI - M365`, `OMNI - Linux`, `OMNI - vSphere`, `OMNI - FortiClient EMS`, `OMNI - Aruba`, `OMNI - BunkerWeb`, `OMNI - Interne SIEM` |
| Index sets (retention, daily indices) | `omni-winsec` (90), `omni-sysmon` (60), `omni-winother` (60), `omni-m365` (180), `omni-vsphere` (90), `omni-fortiems`, `omni-bunkerweb` (90) |
| Dashboard | `OMNI - SOC` (sixteen pages when every source is present: management, detections and alerts, collection and health, AD identity, privileged accounts, accounts and compliance, Windows hosts, hunting, network, [VPN](../glossary.md#vpn) and exposure, [ATT&CK](../glossary.md#attack), threat intelligence, Microsoft 365, Linux servers, antivirus, investigation) |
| Timers | `omni-m365-fetch.timer`, `omni-m365-activity.timer`, `omni-m365-fwd-audit.timer` |

The firewall opens each receiver only to the network configured for it in `00-vars.env`; an empty value opens nothing.

## Built-in sources

Expected silence is the `expected_minutes` value in `sources.json`, used by the console and the source watchdog.

| Source | `event_source` | Transport | Stream | Expected silence |
|---|---|---|---|---|
| Windows Security log | `windows_security` | Winlogbeat, Beats TLS 5044 | `OMNI - Windows Security` | 15 min |
| Sysmon | `sysmon` | Winlogbeat | `OMNI - Sysmon` | 15 min |
| Other Windows logs (System, PowerShell, Defender) | `windows` | Winlogbeat | `OMNI - Windows autres` | 60 min |
| Windows inventory | `inventory` | Winlogbeat, channel `OMNI-Inventaire` | `OMNI - Windows autres` | 24 h |
| Microsoft 365 and Entra ID | `m365` | [API](../glossary.md#api) collectors, GELF | `OMNI - M365` | 6 h |
| Linux servers | `linux` | rsyslog, syslog TCP 1519 | `OMNI - Linux` | 24 h |
| FortiClient EMS | `fortiems` | Syslog over TLS 1518 | `OMNI - FortiClient EMS` | 48 h |
| Aruba switches | `aruba` | Syslog 1520 | `OMNI - Aruba` | 4 h |
| VMware vSphere | `vsphere` | Syslog 1516 | `OMNI - vSphere` | 24 h |
| BunkerWeb [WAF](../glossary.md#waf) | `bunkerweb` | Filebeat, Beats 5044 | `OMNI - BunkerWeb` | 24 h |
| Domain controller [DNS](../glossary.md#dns) audit | `dns` | Winlogbeat, channel `DNSServer/Audit` | (Windows streams) | 24 h |
| Internal robots | various | GELF | `OMNI - Interne SIEM` | n/a |

### Windows endpoints and servers

[Winlogbeat](../glossary.md#winlogbeat) ships the Security, [Sysmon](../glossary.md#sysmon), PowerShell, Defender,
System, RDP, NTLM, AppLocker, DNS Server audit and Directory Service channels to the Beats input over TLS. Installation,
channels and event ID ranges are covered in [Endpoint agent kit](../agent-kit.md). The Windows pipelines
(`12-graylog-pipelines.sh`) normalize `event_id`, `event_source`, `event_action`, `event_category`, `user`, `host`,
`src_ip`, `dest_ip`, `process_*`, `command_line`, `logon_type_label` and `alert_tag`.

### Linux servers

`92-linux.sh` creates the syslog TCP 1519 receiver, the parsing of `sshd`, `sudo`, `su` and account management
messages, and the Linux detections (SSH failures, success after failures, unusual `sudo` to root, new user or SSH key,
change of a sensitive file seen by [auditd](../glossary.md#auditd)). Hosts are enrolled with `kit/install.sh`; see
[Endpoint agent kit](../agent-kit.md#linux-hosts).

### Microsoft 365 and Entra ID

Three collectors poll Microsoft APIs with an app registration and send normalized GELF to `127.0.0.1:12201`. Their
units start only when `/etc/default/omni-m365` exists.

| Unit | Schedule | Collects |
|---|---|---|
| `omni-m365-fetch.timer` | 3 min after boot, then every 5 min | Microsoft Graph sign-ins (`m365_type=signin`), directory audits (`audit`) and Identity Protection risk detections (`risk`) |
| `omni-m365-activity.timer` | 5 min after boot, then every 10 min | Office 365 Management Activity (Exchange, SharePoint, OneDrive): external forwarding rules, mailbox delegation, external sharing, plus file and sharing metadata ([details](../dlp/collection-microsoft-365.md)) |
| `omni-m365-fwd-audit.timer` | Mondays 06:30 | Snapshot of existing inbox rules that forward to an external address |

**Setup.**

1. In [Entra ID](../glossary.md#entra-id), register an application for the collector and create a client secret.
2. Grant application permissions with admin consent: Microsoft Graph `AuditLog.Read.All`, `Directory.Read.All`,
   `IdentityRiskEvent.Read.All` (optionally `IdentityRiskyUser.Read.All`), `User.Read.All` and
   `MailboxSettings.Read` (forward audit); Office 365 Management APIs `ActivityFeed.Read`.
3. Set `M365_TENANT_ID`, `M365_CLIENT_ID` and `M365_CLIENT_SECRET` in `00-vars.env`, then run, in order,
   `16-m365-input.sh` (input, index set `omni-m365`, stream, pipeline, alerts), `17-m365-fetcher.sh` (writes
   `/etc/default/omni-m365` at `0600`), `18-m365-activity.sh`, `64-m365-fwd-audit.sh` and `94-entra.sh` (adds the
   application credential and Conditional Access change detections).
4. Allow outbound HTTPS from the [SIEM](../glossary.md#siem) to `login.microsoftonline.com`, `graph.microsoft.com` and `manage.office.com`.

`/etc/default/omni-m365` keys: `M365_TENANT_ID`, `M365_CLIENT_ID`, `M365_CLIENT_SECRET`, `GELF_URL`
(`http://127.0.0.1:12201/gelf`), `BACKFILL_HOURS` (`24`, depth of the first run) and, for the activity collector,
`M365_INTERNAL_DOMAINS` (comma-separated domains considered internal). Cursors are kept in `/var/lib/omni-m365/`.

> [!NOTE]
> Risk detections stay empty without an Entra ID P2 (or equivalent) license and the `IdentityRiskEvent.Read.All`
> consent: the collector tolerates the `403` and the `m365_risque` detection simply never fires. Inbox forwarding set at
> mailbox level (not by rule) is not exposed by Graph and is not covered by the forward audit.

### VMware vSphere

`19-vsphere.sh` creates syslog TCP and UDP inputs on 1516, the `omni-vsphere` index set (90 daily indices), the
`OMNI - vSphere` stream and a best-effort pipeline that tags authentication failures, shell or SSH access, VM
deletion and configuration changes (lockdown, permissions). The firewall opens 1516 to `VSPHERE_NET`.

On each ESXi host:

```bash
esxcli system syslog config set --loghost='tcp://siem-01.corp.example:1516'
esxcli system syslog reload
esxcli network firewall ruleset set --ruleset-id=syslog --enabled=true
esxcli network firewall refresh
```

On vCenter, add the same destination (TCP, port 1516) in the appliance syslog settings. Prefer TCP: UDP loses messages
under load.

### Veeam Backup and Replication

No receiver is needed. On the Veeam server, the endpoint agent detects the `Veeam Backup` event log and adds that
channel to the local Winlogbeat configuration. The pipeline rule `omni-winother-10-veeam` sets
`event_source:veeam` and tags failed or warning jobs with `alert_tag:veeam_job_echec`, which drives the Veeam job
alert. Check on the server:

```powershell
Get-WinEvent -ListLog "Veeam Backup"
Get-WinEvent -LogName "Veeam Backup" -MaxEvents 5 | Format-List TimeCreated, LevelDisplayName, Message
```

### Other built-in sources

| Source | Script | Notes |
|---|---|---|
| FortiClient EMS | `90-fortiems.sh` | Syslog over TLS on `EMS_PORT` (1518) from `IP_EMS`; index set `omni-fortiems`; key=value format |
| Aruba switches | `93-aruba.sh` | Syslog 1520 from `NET_ARUBA`; parses the AOS-S event ID, subsystem and client address; device names from a lookup CSV |
| BunkerWeb WAF | `52-new-sources.sh` | Filebeat to the Beats input, routed by `event_source:bunkerweb`; index set `omni-bunkerweb` |
| Windows DNS audit | `91-dns.sh` | Adds detections on the `DNSServer/Audit` channel already collected from domain controllers (manual record changes, cache flush) |
| Certificate expiry | `windows/Get-OmniCertExpiry.ps1` | Event 9001 in the `OMNI-Certificats` channel, collected by Winlogbeat |
| Windows NPS | none | Events 6272 to 6274 arrive in the Security channel |

### Directory sign-in (LDAPS)

`33-ldaps-auth.sh` adds an Active Directory authentication backend to Graylog over [LDAPS](../glossary.md#ldaps)
(certificate verified, default role Reader) and keeps the local `admin` account as a fallback. Its keys (`LDAP_HOST`,
`LDAP_BIND_DN`, `LDAP_BIND_PASS`, `LDAP_REQUIRED_GROUP_DN`, `LDAP_PORT`, `LDAP_SEARCH_BASE`, `LDAP_CACERT`) are in
[Site configuration](../site-configuration.md#00-varsenv); the design is in [Security model](../security-model.md).

## Operating it

1. Declare the sources and features of the site in `site.sources` and `site.features`.
2. Check the contract offline and see which sources actually send data:

   ```bash
   cd /opt/omni-siem/repository
   python3 tools/omni-integrations.py soc-validate
   sudo -E python3 tools/omni-integrations.py soc-sources --api http://127.0.0.1:9000/api --days 7
   ```

3. Plan, then publish the dashboard (the backup directory receives a JSON copy of every replaced view):

   ```bash
   sudo -E python3 tools/omni-integrations.py soc-dashboards --api http://127.0.0.1:9000/api
   sudo -E python3 tools/omni-integrations.py soc-dashboards --api http://127.0.0.1:9000/api --apply --backup-dir /var/backups/omni-soc-$(date +%Y%m%d%H%M)
   ```

4. Run every widget and report empty ones:

   ```bash
   sudo -E python3 tools/omni-integrations.py soc-check --api http://127.0.0.1:9000/api
   ```

   Expected: `"failures": []`. Exit code 1 lists the failing widgets.
5. Roll back a publication:

   ```bash
   sudo -E python3 tools/omni-integrations.py restore-dashboards socle --api http://127.0.0.1:9000/api --backup-dir /var/backups/omni-soc-<stamp> --apply
   ```

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| A dashboard page is missing | Its source is not in `site.sources` and no active module provides it | Add the source, re-run `soc-dashboards --apply` |
| `14-graylog-dashboards.sh` does nothing | The site profile has a `site` key | Use `soc-dashboards` |
| `soc-check` reports empty widgets | Source declared but not sending | Check the input and the sender; or remove the source from `site.sources` |
| No Microsoft 365 events | `/etc/default/omni-m365` missing, secret expired, or consent missing | Re-run `17-m365-fetcher.sh`; renew the secret; grant consent |
| `m365_type:risk` always empty | No Entra ID P2 license or missing permission | See the note in [Microsoft 365 and Entra ID](#microsoft-365-and-entra-id) |
| No vSphere events | Port 1516 not open to the host network | Set `VSPHERE_NET`, run `06-firewall.sh` |
| Veeam events missing | Endpoint agent not run on the Veeam server since the log was created | Run the agent again on that server |

## Security notes

- Microsoft 365 credentials are in `00-vars.env` and `/etc/default/omni-m365`, both `0600` root. Use a dedicated app
  registration with application permissions read-only, and rotate its secret before expiry.
- Every syslog receiver is restricted by the managed firewall to the source network declared for it.
- Beats traffic is TLS with full certificate verification on the endpoints.

## Related

- [Integration modules](../modules.md)
- [Endpoint agent kit](../agent-kit.md)
- [Dashboards](../dashboards.md)
- [SOC console](../soc-console.md)
- [Detections](../detections.md)
- [Platform operations](../platform-operations.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="eset.md">Next: ESET PROTECT →</a></p>
