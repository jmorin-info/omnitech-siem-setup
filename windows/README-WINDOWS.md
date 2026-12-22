# windows/

Windows and Active Directory side of Omni SIEM: the endpoint agent configuration published in the kit, the Group
Policy deployment channel, the local audit baseline, and supporting scripts for certificates, inventory and deception.

The full procedure (publication, deployment channels, verification) is in
[Endpoint agent kit](../docs/agent-kit.md). This file is a reference of what each file does, where it runs and which
parameters it takes.

> [!CAUTION]
> Several scripts carry default values (OU paths, share paths, CA name, certificate template) from the deployment they
> were written for. Always pass your own values explicitly, and run the scripts that support it in simulation first.

## Files published in the kit

`95-kit-deploy.sh` copies these files to `/kit/` and replaces the site markers in the served copies.

| File | Purpose | Runs on | Parameters |
|---|---|---|---|
| `Install-OmniSiem-NinjaOne.ps1` | Core idempotent installer: checksum manifest, optional root CA, local audit policy (not on domain controllers), Sysmon, Winlogbeat, health check, daily `OMNI-Inventory` task (02:00). Also served as `agent.ps1`. Exit 0 or 1 | Any Windows host, as SYSTEM (RMM) or through `kit/install.ps1` | `-BaseUrl`, `-WinlogbeatVersion`, `-InstallDir` (`C:\Program Files\Winlogbeat`), `-SecurityLogMB` (`2048`), `-SysmonLogMB` (`256`), `-DeviceLogMB` (`16`), `-SkipAudit`, `-Simulation`, `-KitPath`, `-StagingDir` |
| `winlogbeat.yml` | Winlogbeat configuration: channels, event ID ranges, Beats TLS output to `<SIEM_FQDN>:5044` with full verification, site tag. Markers `__SIEM_FQDN__`, `__SITE_NAME__`, `__BEATS_CA_FILE__` | Endpoints (copied by the installer) | None; never copy the unrendered file to hosts |
| `sysmonconfig-*.xml` | Sysmon configuration (filtering is done here; Winlogbeat ships the whole Sysmon channel) | Endpoints | None |
| `audit-baseline.csv` | Advanced audit policy baseline in `auditpol /backup` format (one line per subcategory) | Read by the installer and by `Deploy-AuditGPO.ps1` | None |
| `Get-OmniInventory.ps1` | Writes installed software (event 9101) and OS and patch level (event 9102) as `key=value` messages to the `OMNI-Inventaire` log; feeds KEV matching and patch age on the SIEM | Endpoints, daily as SYSTEM (task created by the installer) | None |

## Group Policy channel

| File | Purpose | Runs on | Parameters |
|---|---|---|---|
| `Deploy-AuditGPO.ps1` | Creates or updates the `OMNI-AUDIT-Baseline` GPO: audit CSV in SYSVOL, command line in 4688, PowerShell script block and module logging, Security log 2 GB, advanced policy enforced; links it to the given OUs | A domain controller or admin host with the GroupPolicy and ActiveDirectory modules, as a domain admin | `-GpoName` (`OMNI-AUDIT-Baseline`), `-CsvPath` (`audit-baseline.csv` next to the script), `-LinkTo` (always set: your workstation and server OUs plus Domain Controllers) |
| `Deploy-AgentsGPO.ps1` | Creates the `OMNI-SIEM-Agents` GPO with the SYSTEM scheduled task `OMNI-SIEM-Deploy`: at boot (5-minute delay) and daily at 12:00 with up to 2 hours of random delay, running the deploy script from `\\<domain>\NETLOGON\SIEM`. Refuses to run if a required file is missing from the share | Same as above | `-GpoName` (`OMNI-SIEM-Agents`), `-LinkTo` (always set; start with a pilot OU), `-DeployScript` (`Deploy-SysmonWinlogbeat.ps1`) |
| `Deploy-SysmonWinlogbeat.ps1` | Installs or updates Sysmon and Winlogbeat OSS from the NETLOGON share, validates the configuration with `winlogbeat test config` before starting, configures service recovery. Log `C:\ProgramData\OMNI-SIEM\deploy.log`. Exit 0 or 1 | Endpoints, started by the GPO task (or an RMM) as SYSTEM | `-Share` (always set: `\\<domain>\NETLOGON\SIEM`), `-WinlogbeatVersion` (must match the zip in the share), `-InstallDir` |

Share content for the GPO channel: `Sysmon64.exe`, the Sysmon configuration, `winlogbeat-oss-<version>-windows-x86_64.zip`,
the rendered `winlogbeat.yml` downloaded from `/kit/`, the CA file, and `Deploy-SysmonWinlogbeat.ps1`. The CA file name
expected by the script must match `BEATS_CA_FILE`, the name used in the rendered `winlogbeat.yml`.

## Certificates and PKI

| File | Purpose | Runs on | Parameters |
|---|---|---|---|
| `Get-OmniCertExpiry.ps1` | Reports certificates that expire within the threshold as event 9001 in the `OMNI-Certificats` log (error below 15 days, warning otherwise). On a certification authority it reads the CA database (all issued, non-revoked certificates); elsewhere the `LocalMachine\My` store | The issuing CA, optionally critical servers; daily | `-WarnDays` (`60`) |
| `Install-OmniCertTasks-PKI.ps1` | One-shot setup on the CA: downloads `Get-OmniCertExpiry.ps1` and `Sign-OmniSiemCsr.ps1` from the kit, creates the `OMNI-Certificats` log, the daily `OMNI-CertExpiry` task (08:00, SYSTEM) and, when a signer account is given, the `OMNI-SiemCertSign` task (every 20 minutes). Requires Winlogbeat on the CA | The issuing CA, as administrator | `-BaseUrl` (always set: `https://<SIEM_FQDN>/kit`), `-InstallDir` (`C:\ProgramData\OMNI-SIEM`), `-WarnDays` (`60`), `-SignerUser`, `-SignerPassword` |
| `Sign-OmniSiemCsr.ps1` | Picks up the SIEM certificate request (`graylog.csr`) from an exchange share, submits it to AD CS with a Server Authentication template and drops `graylog-signed.crt` back in PEM. The private key never leaves the SIEM | A domain member with access to the CA and the share, ideally the CA; scheduled every 15 to 30 minutes under an account with Enroll rights | `-CertDir` (always set: the exchange share), `-Template` (set your Web Server template name) |
| `Activer-Audit-ADCS.ps1` | Enables full AD CS auditing: `AuditFilter` 127, template load auditing flag, and an audit ACE on the Public Key Services container (events 4898 to 4900 on the CA, 5136 on domain controllers). Saves the previous values first; requires a `certsvc` restart, to be planned | The issuing CA, as an AD CS and domain admin | `-CA` (always set: `<host>\<CA name>`), `-Appliquer` (apply; simulation otherwise), `-Retour` (restore the saved values and remove the ACE) |

## Deception

| File | Purpose | Runs on | Parameters |
|---|---|---|---|
| `New-OmniCanary.ps1` | Creates a canary (honeytoken) account: attractive name and description, random password never used, a decoy SQL SPN that traps Kerberoasting (event 4769), no privileged membership. The account name must match a line of `lookups/canary-accounts.csv` (then re-run `35-canary.sh`) | A domain controller or admin host with the ActiveDirectory module | `-SamAccountName` (`svc_sql_adm`), `-DisplayName`, `-Description`, `-OuPath` (always set), `-SpnHost` (always set), `-SpnPort` (`1433`) |
| `Poser-Canaris-Fichiers.ps1` | Places decoy files in file share folders with an audit ACE (read, success) so that opening one raises event 4663; access rights are not changed. Names must match `fichiers_canaris` in the AD detection site file. Simulation by default | A file server (local or UNC paths), with file system auditing enabled | `-Dossiers` (required), `-Noms` (pass your own names; never publish real canary names), `-Appliquer`, `-Retour`, `-Journal` (always set a local log path) |

> [!WARNING]
> A canary placed in a DFS-R replicated folder is replicated to every member of the group. Choose folders
> accordingly.

## Fleet hygiene

| File | Purpose | Runs on | Parameters |
|---|---|---|---|
| `Invoke-ParcHygiene.ps1` | Removes unneeded software, updates required software through `winget`, installs Windows updates. Never touches protected products (security agents, RMM, Sysmon, Winlogbeat, backup, supported .NET runtimes). Exit 0 OK, 1 error, 2 reboot required | Endpoints, as SYSTEM from an RMM | Configuration block at the top of the file: `$SIMULATION`, `$SCOPE` (`All`, `Uninstall`, `Update`, `Windows`), `$INCLUDE_DOTNET_EOL`, `$ALLOW_REBOOT`. First run: `$SIMULATION = $true` on one machine |

## archive/

Superseded scripts kept for history; the kit does not serve them.

| File | Replaced by |
|---|---|
| `archive/Deploy-SiemAgents-NinjaOne.ps1` | `Install-OmniSiem-NinjaOne.ps1` (Sysmon and Winlogbeat steps) |
| `archive/Set-OmniAudit-NinjaOne.ps1` | `Install-OmniSiem-NinjaOne.ps1` (audit policy step) |

## Conventions

- Scripts are Windows PowerShell 5.1 compatible, ASCII-only in the kit sources, and independent of the Windows display
  language (checked by `tests/test_endpoint_kit.py`).
- Event IDs in `winlogbeat.yml` are written as ranges; see
  [Event ID range rule](../docs/agent-kit.md#event-id-range-rule).
- `Activer-Audit-ADCS.ps1` and `Poser-Canaris-Fichiers.ps1` simulate unless `-Appliquer` is given and undo with
  `-Retour`. The GPO scripts and `New-OmniCanary.ps1` act immediately: run them on a pilot OU first.
