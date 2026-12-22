# Endpoint agent kit

> The signed, checksummed bundle that turns a Windows or Linux host into a log source: Sysmon and Winlogbeat with an
> audit baseline on Windows, rsyslog and auditd forwarding on Linux, published by the [SIEM](glossary.md#siem) itself under `/kit/`.

| | |
|---|---|
| **Audience** | Integrator · Endpoint admin · Platform admin |
| **Components** | `95-kit-deploy.sh`, `kit/install.ps1`, `kit/install.sh`, `kit/linux-omni.sh`, `windows/Install-OmniSiem-NinjaOne.ps1`, `windows/winlogbeat.yml`, `windows/sysmonconfig-*.xml`, `windows/audit-baseline.csv`, `windows/Deploy-*.ps1`, `tools/omni-v5-collecte/auditd/` |
| **Configuration** | `SIEM_FQDN`, `SIEM_IP`, `SITE_NAME`, `GRAYLOG_BEATS_CERT_FILE`, `BEATS_CA_FILE`, `WINLOGBEAT_VERSION`, `KIT_INSTALL_ROOT_CA`, `KIT_DIR`, `KIT_RESTART_UNITS` in `00-vars.env` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
  - [Deployment channels](#deployment-channels)
  - [What the Windows installer does](#what-the-windows-installer-does)
  - [Collected Windows channels](#collected-windows-channels)
  - [Event ID range rule](#event-id-range-rule)
  - [Data-loss telemetry on endpoints](#data-loss-telemetry-on-endpoints)
- [Configuration](#configuration)
- [Operating it](#operating-it)
  - [Publish the kit](#publish-the-kit)
  - [Windows hosts](#windows-hosts)
  - [Linux hosts](#linux-hosts)
  - [Verify on an endpoint](#verify-on-an-endpoint)
  - [Supporting Windows scripts](#supporting-windows-scripts)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Detections are only as good as the telemetry behind them. Windows audits very little by default, and a hand-copied
agent configuration drifts from host to host. The kit fixes both: one source of truth in the repository (`kit/` and
`windows/`), rendered for the site and published by the SIEM, then pulled by each endpoint over verified HTTPS with
every file checked against `SHA256SUMS`.

| Platform | Agent | Transport | Lands in |
|---|---|---|---|
| Windows workstations and servers | [Sysmon](glossary.md#sysmon) and [Winlogbeat](glossary.md#winlogbeat) OSS, local audit policy | Beats over [TLS](glossary.md#tls), port 5044 | `OMNI - Windows Security`, `OMNI - Sysmon`, `OMNI - Windows autres` |
| Linux servers | rsyslog forwarding and [auditd](glossary.md#auditd) rules | Syslog TCP 1519 | `OMNI - Linux` |

The installers are idempotent: run them as often as you like; they change something only when the target state
differs, and they print an `[OK]`/`[KO]` summary per component with exit code 0 or 1.

## How it works

```mermaid
flowchart LR
  repo["Repository: kit/, windows/"]:::store --> pub["95-kit-deploy.sh"]:::proc
  vars["00-vars.env: FQDN, site, CA, version"]:::store --> pub
  bins["Sysmon64.exe, winlogbeat-oss zip"]:::store --> pub
  pub --> kit["/var/www/siem-kit + SHA256SUMS"]:::store
  kit -->|"nginx https://SIEM/kit/"| ng["nginx"]:::ui
  ng --> win["Windows: install.ps1 or RMM or GPO"]:::src
  ng --> lin["Linux: install.sh"]:::src
  win -->|"Beats TLS 5044"| beats["Graylog Beats input"]:::ingest
  lin -->|"syslog TCP 1519"| sys["Graylog Linux input"]:::ingest
  beats --> det["Pipelines and detections"]:::detect
  sys --> det
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

**Publication.** `95-kit-deploy.sh` builds the kit in a sibling staging directory, never in place:

1. Copies `kit/install.sh`, `kit/install.ps1`, `kit/linux-omni.sh` and, from `windows/`,
   `Install-OmniSiem-NinjaOne.ps1`, `Get-OmniInventory.ps1`, `winlogbeat.yml`, `audit-baseline.csv` and the Sysmon
   configuration (`sysmonconfig-*.xml`). Binaries already present in the kit directory (`Sysmon64.exe`, the Winlogbeat
   OSS zip) are kept; they are not versioned in Git.
2. Copies the Beats certificate under the name `BEATS_CA_FILE`, after refusing any file that contains a private key or
   is not a PEM certificate.
3. Replaces the site markers (`__SIEM_FQDN__`, `__SIEM_IP__`, `__SITE_NAME__`, `__BEATS_CA_FILE__`,
   `__WINLOGBEAT_VERSION__`, `__KIT_INSTALL_ROOT_CA__`) in the served copies only, and fails if any marker remains.
4. Writes `agent.ps1`, an alias of `Install-OmniSiem-NinjaOne.ps1` kept for older [RMM](glossary.md#rmm) tasks.
5. Generates `SHA256SUMS` over every published file and checks it.
6. Swaps the directories atomically. The previous kit stays as `/var/www/siem-kit.previous.<timestamp>.<pid>` (the
   three most recent are kept), and running services that write inside the kit directory are restarted so their
   sandbox sees the new directory.

nginx serves the directory at `https://<SIEM_FQDN>/kit/` without directory listing.

### Deployment channels

All channels converge to the same state; they can coexist because they run the same configuration.

| Channel | What runs on the host | Best for |
|---|---|---|
| One-liner | `kit/install.ps1` (Windows) or `kit/install.sh` (Linux) downloaded from `/kit/` | Single hosts, pilots, servers outside the domain |
| RMM (NinjaOne or any tool that runs a script as SYSTEM) | `Install-OmniSiem-NinjaOne.ps1`, scheduled daily | Managed fleets, including non-domain and remote hosts |
| [GPO](glossary.md#gpo) | `Deploy-AuditGPO.ps1` (audit policy) and `Deploy-AgentsGPO.ps1` (scheduled task that runs `Deploy-SysmonWinlogbeat.ps1` from `NETLOGON\SIEM`) | Domain-joined fleets without an RMM, or offline networks |

> [!WARNING]
> Pick one channel per host for the Winlogbeat configuration. Two channels that write different `winlogbeat.yml`
> files restart Winlogbeat on every pass of either one.

### What the Windows installer does

`install.ps1` is a thin wrapper. It checks the prerequisites first (PowerShell 5.1 or later, 64-bit OS, TCP 5044 and
443 reachable on the SIEM, at least 1 GB free on `C:`), elevates through UAC when needed, downloads `SHA256SUMS` and
the core installer over HTTPS with normal certificate validation, checks the core's SHA-256, then runs it and returns
its exit code.

The core, `Install-OmniSiem-NinjaOne.ps1`, runs these steps:

| Step | Action |
|---|---|
| 0. Manifest | Downloads `SHA256SUMS` (valid HTTPS required). Installs the Beats [CA](glossary.md#ca) in the machine root store only when `KIT_INSTALL_ROOT_CA=1`, compared by thumbprint |
| 1. Audit policy | On workstations and member servers only (never on a domain controller, where the GPO is authoritative): `audit-baseline.csv` through `auditpol`, command line in event 4688, PowerShell script block logging (4104), advanced audit policy enforced, Security log grown to `SecurityLogMB` (never shrunk) |
| 2. Sysmon | Microsoft signature verified; configuration applied only when it changed |
| 2b. Event logs | Raises the Sysmon log to `SysmonLogMB` (256 MB, never lowered). Turns on the DriverFrameworks-UserMode log (off by default) and the Partition/Diagnostic log, and sizes both to `DeviceLogMB`. A channel that refuses the change is listed in the report and the others are still processed. Runs on every host, including domain controllers |
| 3. Winlogbeat | Elastic signature verified; never downgraded; new configuration validated with `winlogbeat test config` before it replaces the old one (kept as `.precedent`); restart only on change. On a Veeam server, the `Veeam Backup` channel is added automatically |
| 4. Health | Service running and a TCP connection to the SIEM on 5044 established. `winlogbeat test output` runs only as a diagnostic when no connection exists, because each test resets its connection and shows up as a drop on the SIEM |
| 5. Inventory | Creates the daily `OMNI-Inventory` scheduled task (02:00, SYSTEM) once, and emits a first inventory only when the task or the script is new |

Local log: `C:\ProgramData\OMNI-SIEM\install.log`. Exit code 0 when every component is `[OK]`, 1 otherwise (visible
in the RMM).

### Collected Windows channels

From `windows/winlogbeat.yml`. Most channels ignore events older than 72 hours. The inventory uses 26 hours. Security, Sysmon and the two device channels use 168 hours, so a laptop that was off the VPN for a long weekend still delivers its backlog.

| Channel | Event IDs | Use |
|---|---|---|
| `Security` | `1100-1104, 4624-4799, 4868-4900, 5136-5145, 6272-6274, 6416, 7045` | Log clearing, authentication, accounts and groups, Kerberos, directory access, [AD CS](glossary.md#ad-cs) including templates, directory changes and shares, NPS, external device recognised (6416) |
| `Microsoft-Windows-Sysmon/Operational` | all (filtering is done by the Sysmon configuration) | Process, network, registry, [LSASS](glossary.md#lsass) access, [DNS](glossary.md#dns) |
| `Microsoft-Windows-Partition/Diagnostic` | `1006` | A disk or USB stick was connected: model, serial number, bus, capacity |
| `Microsoft-Windows-DriverFrameworks-UserMode/Operational` | `2003, 2100, 2101` | Plug and removal of user-mode driver devices (phones, cameras, some readers); disabled by default, enabled by the installer |
| `Microsoft-Windows-PowerShell/Operational` | `4104` | Script blocks |
| `Microsoft-Windows-Windows Defender/Operational` | `1006, 1007, 1116-1119, 5001, 5007, 5010, 5012` | Detections, protection disabled or changed |
| `System` | `104, 1074, 6005, 6006, 6008, 7034, 7036, 7040, 7045` | Log cleared, shutdowns, service changes |
| `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` | `21, 22, 24, 25` | RDP sessions |
| `Microsoft-Windows-NTLM/Operational` | `8001-8004` | NTLM audit (only when NTLM auditing is enabled) |
| AppLocker (`EXE and DLL`, `MSI and Script`, `Packaged app-Execution`, `Packaged app-Deployment`) | `8003, 8004`, `8006, 8007`, `8021, 8022`, `8024, 8025` | Blocks and audit-mode "would have been blocked" only; allowed events are excluded |
| `OMNI-Certificats` | all | Certificates close to expiry (event 9001) |
| `OMNI-Inventaire` | all | Software (9101) and OS and patches (9102) |
| `Microsoft-Windows-DNSServer/Audit` | all | DNS configuration changes on domain controllers |
| `Directory Service` | `1311, 1388, 1925, 1988, 2042, 2087, 2088, 2886-2889, 3039-3041, 3074-3075` | Unsigned LDAP binds, channel binding, replication errors (domain controllers only) |

The output is `output.logstash` to `<SIEM_FQDN>:5044` with `ssl.verification_mode: full` and the CA file
`C:/Program Files/Winlogbeat/<BEATS_CA_FILE>`. A processor adds the site name (`SITE_NAME`) and the collector name to
every event. Channels that do not exist on a host (for example `Directory Service` on a workstation) are skipped with a
warning.

### Data-loss telemetry on endpoints

The kit reuses Sysmon, Winlogbeat and auditd; no extra agent is installed. Four settings make file movement visible.

| Signal | Where it is set | What it gives |
|---|---|---|
| Archive creation | Sysmon event 11, rule group `dlp_archive` (`.zip .7z .rar .tar .gz .tgz .cab .iso`) | Staging of data before it leaves; the event `RuleName` field carries `dlp_archive` for filtering on the SIEM |
| Archive noise | Sysmon exclusion rule that combines a noisy folder AND an archive extension | Browser caches, servicing, Office and OneDrive caches, agents and build tool folders are dropped for archives only; executables and scripts keep their coverage |
| DNS names | Sysmon event 22: the broad `.microsoft.com`, `.office.com` and `.live.com` exclusions were replaced by a list of noisy sub-domains and exact hosts. Graph, Teams and web mail hosts are no longer excluded | AI assistants, personal cloud storage, webmail and Graph, Teams or web mail traffic resolve again with the calling process. Expect more DNS events; update, telemetry and CDN hosts stay excluded |
| Devices | Security 6416, Partition/Diagnostic 1006, DriverFrameworks-UserMode | A device was plugged in, with its model and serial number |

Removable-media file access (event 4663) already comes from the `Removable Storage` audit subcategory. On servers it also
fires for a virtual optical drive read by the WMI provider host (`\Device\CdRom0\...`); filter object names that start
with `\Device\CdRom` when you build a removable-media detection.

Browsers are deliberately not added to Sysmon event 3 (high volume, and Sysmon never reports bytes), and the
clipboard event (24) stays off. Volumes come from the firewall logs instead.

**Local buffer.** While the SIEM is unreachable, events stay in the Windows log and Winlogbeat resumes at its bookmark.
Two limits apply: the log must not wrap (Sysmon is grown to 256 MB, the Security log to 2 GB) and the event must still be
younger than `ignore_older` (168 hours for the channels above). A laptop on a split-tunnel VPN reaches the SIEM only
while the tunnel is up. How long it can stay offline without losing events is therefore the shorter of two limits: the
time before the log wraps, and `ignore_older`.
**Catch-up burst.** The first run after a deployment, or after a laptop returns, sends everything still inside the 168-hour
window: up to a week of Security and Sysmon events per host at once, twice the former 72-hour backlog. Publish the kit wave by
wave through the RMM instead of to the whole fleet at the same time, and watch the input rate on the SIEM between waves.
A Group Policy that sets a smaller log size makes the installer and the policy fight on every run: set the same size in both.

**Linux.** `tools/omni-v5-collecte/auditd/91-omni-dlp.rules.example` holds prepared auditd rules (mounts, udev, archive
tools, optional directory reads). It is not loaded by default: `Deployer-auditd-omni-dlp.sh --appliquer` installs it,
after `--simuler` shows which rules would be dropped because a binary is missing, and `--retour` removes it.

### Event ID range rule

> [!IMPORTANT]
> Write event IDs as ranges, never as long flat lists. The Windows Event Log [API](glossary.md#api) limits the number of expressions in
> one query. Beyond about 22 conditions (a range counts as two) the query is invalid and Winlogbeat stops reading the
> whole channel, silently for the SIEM.

`tests/test_endpoint_kit.py` enforces this limit on every channel, checks that the Security ranges cover the
detection needs, that the ports match the server inputs and firewall, and that the rendered kit is complete, verified
and free of markers. Add a new event ID by widening a range or adding one, then run:

```bash
python3 -m pytest tests/test_endpoint_kit.py -q
```

## Configuration

`00-vars.env` keys read by `95-kit-deploy.sh` (see [Site configuration](site-configuration.md#00-varsenv)):

| Key | Default | Description |
|---|---|---|
| `SIEM_FQDN` | `${SIEM_HOSTNAME}.${SIEM_DOMAIN}` | Name in every URL and in the Winlogbeat output; must match the SIEM certificate |
| `SIEM_IP` | `10.0.0.10` | IPv4 address written into `install.sh` as the default syslog target |
| `SITE_NAME` | `site-01` | Site tag added to every Winlogbeat event (`[A-Za-z0-9._-]`) |
| `GRAYLOG_BEATS_CERT_FILE` | empty | Public certificate or CA that agents trust; empty keeps the file already in the kit |
| `BEATS_CA_FILE` | `<ROOT_CA_FILE>.pem` | Published name of that certificate (`.pem` or `.crt`); set it explicitly, the script's built-in fallback is a historical file name |
| `WINLOGBEAT_VERSION` | empty | `x.y.z`; empty means the version of the only Winlogbeat zip in the kit directory |
| `KIT_INSTALL_ROOT_CA` | `0` | `1` makes the Windows installer add the certificate to the machine root store |
| `KIT_DIR` | `/var/www/siem-kit` | Published directory |
| `KIT_RESTART_UNITS` | `1` | `0` publishes without restarting services that write in the kit |

Windows installer parameters:

| Script | Parameter | Default | Description |
|---|---|---|---|
| `install.ps1` | `-SiemFqdn` | rendered `SIEM_FQDN` | SIEM name |
| `install.ps1` | `-SkipAudit` | off | Do not touch the local audit policy |
| `install.ps1` | `-Simulation` | off | Change nothing; download and verify the kit in a temporary folder and validate the configuration |
| `Install-OmniSiem-NinjaOne.ps1` | `-BaseUrl` | `https://<SIEM_FQDN>/kit` | Kit URL; must match the rendered value |
| `Install-OmniSiem-NinjaOne.ps1` | `-WinlogbeatVersion` | rendered `WINLOGBEAT_VERSION` | Target version |
| `Install-OmniSiem-NinjaOne.ps1` | `-InstallDir` | `C:\Program Files\Winlogbeat` | Winlogbeat folder |
| `Install-OmniSiem-NinjaOne.ps1` | `-SecurityLogMB` | `2048` | Minimum Security log size |
| `Install-OmniSiem-NinjaOne.ps1` | `-SysmonLogMB` | `256` | Minimum Sysmon log size, the local buffer when the SIEM is unreachable |
| `Install-OmniSiem-NinjaOne.ps1` | `-DeviceLogMB` | `16` | Minimum size of the device channels (DriverFrameworks-UserMode, Partition/Diagnostic) |
| `Install-OmniSiem-NinjaOne.ps1` | `-SkipAudit`, `-Simulation` | off | As above |
| `Install-OmniSiem-NinjaOne.ps1` | `-KitPath`, `-StagingDir` | empty | Simulation only: read a local kit, choose the work folder |

Linux installer: `install.sh [<SIEM_IP>]`, default the rendered `SIEM_IP`, port 1519.

## Operating it

### Publish the kit

1. Download Sysmon (`Sysmon64.exe`) from Microsoft Sysinternals and the Winlogbeat **OSS** Windows zip from Elastic,
   and place them once in `/var/www/siem-kit/`. The OSS build is required: the default distribution refuses a
   non-Elastic output.
2. Set the keys above in `00-vars.env`, then publish:

   ```bash
   cd /opt/omni-siem/repository
   sudo bash 95-kit-deploy.sh
   curl -s https://siem-01.corp.example/kit/SHA256SUMS
   ```

   Expected: the script ends with the number of hashed artifacts, the path of the previous kit and the one-liners;
   `SHA256SUMS` lists every file.
3. Roll back a publication if needed:

   ```bash
   sudo mv /var/www/siem-kit /var/www/siem-kit.cancelled
   sudo mv /var/www/siem-kit.previous.<timestamp>.<pid> /var/www/siem-kit
   ```

### Windows hosts

**One host.** In an elevated PowerShell (the script elevates itself otherwise):

```powershell
irm https://siem-01.corp.example/kit/install.ps1 | iex
```

Try `-Simulation` first on a pilot by downloading the script and running `.\install.ps1 -Simulation`.

**RMM.** Create a PowerShell script from the published `Install-OmniSiem-NinjaOne.ps1` (or let the RMM download
`https://<SIEM_FQDN>/kit/agent.ps1`), run it as SYSTEM in 64-bit, scheduled daily on a pilot group, then on
workstations and servers. More often than daily brings nothing.

**GPO.** On a domain controller, as a domain admin:

1. Create `\\<domain>\NETLOGON\SIEM` and copy there `Sysmon64.exe`, the Sysmon configuration, the Winlogbeat OSS zip,
   the CA file and `Deploy-SysmonWinlogbeat.ps1`, plus the **rendered** `winlogbeat.yml` downloaded from `/kit/` (the
   repository copy still contains markers).
2. Create the audit GPO and link it to the workstation and server OUs and to Domain Controllers (directory access
   auditing exists only there):

   ```powershell
   .\Deploy-AuditGPO.ps1 -LinkTo "OU=Workstations,DC=corp,DC=example","OU=Domain Controllers,DC=corp,DC=example"
   ```

3. Create the agents GPO, first on a pilot OU:

   ```powershell
   .\Deploy-AgentsGPO.ps1 -LinkTo "OU=Pilot,DC=corp,DC=example"
   ```

   The `OMNI-SIEM-Agents` GPO pushes the SYSTEM scheduled task `OMNI-SIEM-Deploy`: at boot (5-minute delay) and
   daily at 12:00 with a random delay of up to 2 hours. Replacing a file in `NETLOGON\SIEM` updates the fleet within a
   day.

> [!CAUTION]
> The default `-LinkTo` OUs, share paths and CA file name inside these scripts belong to one deployment. Always pass
> `-LinkTo` (and `-Share` for `Deploy-SysmonWinlogbeat.ps1`), and check that the CA file name in the script matches
> `BEATS_CA_FILE`.

### Linux hosts

```bash
curl -fsSL https://siem-01.corp.example/kit/install.sh | sudo bash
```

Or pass the SIEM address explicitly: `curl -fsSL https://siem-01.corp.example/kit/install.sh | sudo bash -s -- 192.0.2.10`.

`install.sh` supports apt, dnf, yum and zypper. It checks TCP 1519 first, installs `rsyslog`, the audit package and
`logger` when missing, writes `/etc/rsyslog.d/60-omni-forward.conf` (authentication, `sudo`, `su`, `sshd`, account
management and audit messages, octet-counted TCP with a disk-assisted queue that retries forever), writes
`/etc/audit/rules.d/omni.rules` (watches on `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/`,
`/root/.ssh/` and `/etc/ssh/sshd_config`, keys `omni_passwd`, `omni_shadow`, `omni_sudoers`, `omni_sshkeys`), enables
the auditd syslog plugin and sends a test message tagged `omni-test`. If another file already forwards to the same
SIEM and port, it does not add a second forward (no duplicates). Nothing is reloaded when nothing changed.

`kit/linux-omni.sh <SIEM_IP>` is the earlier, Debian-only version of the same forward and audit rules, without the
prerequisite checks and summary. Prefer `install.sh`.

The SIEM side (receiver on 1519, parsing, detections) is described in
[Core platform](modules/core.md#linux-servers); the firewall opens 1519 to `NET_BEATS`.

### Verify on an endpoint

Windows:

```powershell
Get-Service Sysmon64, winlogbeat
Get-NetTCPConnection -RemotePort 5044 -State Established
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 3
auditpol /get /category:*
Get-Content "C:\ProgramData\OMNI-SIEM\install.log" -Tail 30
```

Expected: both services `Running`, one established connection to the SIEM, recent Sysmon events, success and failure
auditing on logon, account management and process creation.

Linux:

```bash
sudo auditctl -l | grep omni_
ss -tn | grep ':1519'
logger -p authpriv.info -t omni-test "kit check from $(hostname)"
```

On the SIEM, search the host name in `OMNI - Sysmon` or `OMNI - Linux` within a few minutes.

### Supporting Windows scripts

Other scripts in `windows/` add sources or deception around the kit; each one is described with its parameters in
[`windows/README-WINDOWS.md`](../windows/README-WINDOWS.md).

| Script | Purpose |
|---|---|
| `Get-OmniInventory.ps1` | Software, OS and patch inventory to the `OMNI-Inventaire` channel (run daily by the installer) |
| `Get-OmniCertExpiry.ps1`, `Install-OmniCertTasks-PKI.ps1`, `Sign-OmniSiemCsr.ps1` | Certificate expiry monitoring through the `OMNI-Certificats` channel and signing of the SIEM certificate request on the [PKI](glossary.md#pki) |
| `Activer-Audit-ADCS.ps1` | Full AD CS auditing on the certification authority (simulation by default) |
| `New-OmniCanary.ps1`, `Poser-Canaris-Fichiers.ps1` | [Honeytoken](glossary.md#honeytoken) account and canary files for [deception](glossary.md#deception) detections |
| `Invoke-ParcHygiene.ps1` | RMM script that removes unneeded software, updates the rest and installs Windows updates |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `95-kit-deploy.sh` fails on `WINLOGBEAT_VERSION` | No zip, or several zips, and no version set | Keep one zip or set `WINLOGBEAT_VERSION` |
| `95-kit-deploy.sh` refuses the certificate | File contains a private key or is not PEM | Publish the public CA certificate only |
| `install.ps1` stops at the prerequisites | TCP 5044 or 443 blocked, 32-bit OS, old PowerShell | Open the flows from the endpoint network (`NET_BEATS`, `WEB_NET`), upgrade |
| `install.ps1` fails on the download | SIEM certificate not trusted by Windows | Deploy the site CA by GPO or RMM; the installer never disables validation |
| `Integrite du coeur invalide` | Kit changed between the two downloads, or tampered | Re-run; if it persists, republish the kit and compare `SHA256SUMS` |
| Winlogbeat running, Security channel silent | Too many event ID expressions in a channel | Use ranges; see [Event ID range rule](#event-id-range-rule) |
| Winlogbeat restarts every day | Two channels write different configurations | Keep one channel per host |
| No Security events from RMM-managed hosts | Audit GPO not applied outside the domain scope | Use the RMM channel, which applies the audit baseline locally |
| GPO channel fails with a TLS error | CA file name in the share differs from `BEATS_CA_FILE` | Align the names |
| Linux host sends nothing | 1519 blocked or `rsyslog` not restarted | Check the `net` line of the summary; open 1519 to the host network |
| Linux events duplicated | Two forward files target the SIEM | Keep one; `install.sh` detects this case |
| Device channel empty | DriverFrameworks-UserMode is disabled by default | Run the installer, or `wevtutil sl Microsoft-Windows-DriverFrameworks-UserMode/Operational /e:true` |
| Sysmon events missing after a long offline period | Log wrapped or events older than `ignore_older` | Check `SysmonLogMB` and the channel `ignore_older` |
| Two channels fight over the Sysmon configuration | RMM and GPO publish different files | Publish the same Sysmon file on both channels |

## Security notes

- The kit holds public material only: `95-kit-deploy.sh` refuses a certificate file that contains a private key.
- Endpoints verify the SIEM certificate (HTTPS and Beats `verification_mode: full`); no script disables validation, and
  `install.ps1` refuses to run when a custom certificate validation callback is present in the session.
- Every downloaded file is checked against `SHA256SUMS`; Sysmon and Winlogbeat binaries must carry valid Microsoft and
  Elastic signatures.
- `KIT_INSTALL_ROOT_CA=1` adds a root certificate to every endpoint: enable it only when the site CA is not already
  distributed by GPO or RMM.
- See [Security model](security-model.md).

## Related

- [Core platform (socle)](modules/core.md)
- [Integration modules](modules.md)
- [Site configuration](site-configuration.md)
- [Detections](detections.md)
- [Troubleshooting](troubleshooting.md)

---
<p align="center"><a href="modules.md">← Previous: Integration modules</a> · <a href="README.md">Documentation hub</a> · <a href="updating.md">Next: Updating →</a></p>
