# Site configuration

> Every file that makes one Omni SIEM install specific to its site: what each setting does, its default, who reads it and
> what to re-run after a change.

| | |
|---|---|
| **Audience** | Platform admin · Integrator |
| **Components** | Provisioning scripts, robots, `omni-integrations`, `omni-site-detections`, systemd units |
| **Configuration** | `00-vars.env`, `/etc/omni-siem/integrations.json`, `/etc/omni-siem/detections.json`, `/etc/omni-siem/modules.d/`, `/etc/omni-siem/secrets/` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
  - [00-vars.env](#00-varsenv)
  - [Optional keys not in the example](#optional-keys-not-in-the-example)
  - [integrations.json](#integrationsjson)
  - [Module markers](#module-markers)
  - [Module secrets](#module-secrets)
  - [detections.json](#detectionsjson)
  - [Other site files](#other-site-files)
  - [Secrets inventory](#secrets-inventory)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

The repository holds code and examples only. Everything that belongs to one site lives outside Git, in four layers:

| Layer | File | Read by | Written by |
|---|---|---|---|
| Host and platform | `<checkout>/00-vars.env` | Installer, numbered scripts, robots, health check | You, or the SSH manager |
| [Modules](glossary.md#module) | `/etc/omni-siem/integrations.json` | `omni-integrations`, console, `omni-deploy`, robots | `omni-integrations`, or you |
| Module activation | `/etc/omni-siem/modules.d/<id>.enabled` | systemd unit conditions, `lib-modules.sh` | `omni-integrations modules apply --apply` |
| Site detections | `/etc/omni-siem/detections.json` | `tools/omni-site-detections.py` | You |

Some robots and services also have their own environment file under `/etc/default/` or `/etc/<component>/`. Those are
listed in [Other site files](#other-site-files) with a link to the page that owns them.

`<checkout>` is the canonical checkout, `/opt/omni-siem/repository`. Tools find it through `OMNI_SIEM_HOME` when it is
set.

> [!NOTE]
> All values on this page are the defaults of the `*.example` files in the repository. They are placeholders: replace
> every address, name and mailbox with your own.

## How it works

```mermaid
flowchart LR
  vars["00-vars.env"]:::store --> scripts["Numbered scripts"]:::proc
  vars --> robots["Robots and timers"]:::proc
  integ["integrations.json"]:::store --> cli["omni-integrations"]:::proc
  cli --> markers["modules.d markers"]:::store
  cli --> secrets["secrets/module/name"]:::store
  markers --> units["systemd unit conditions"]:::proc
  secrets -->|LoadCredential| units
  integ --> console["SOC console"]:::ui
  det["detections.json"]:::store --> sited["omni-site-detections"]:::detect
  sited --> graylog["Graylog rules and definitions"]:::detect
  scripts --> graylog
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

**`00-vars.env`** is a shell file. Bash scripts `source` it; Python tools parse it as `KEY=VALUE` lines. Most values are
copied into the system at install time (Graylog `server.conf`, nginx, nftables, unit files), so editing the file alone
changes nothing on a running host: re-run the script that owns the setting (see
[Apply a changed setting](#apply-a-changed-setting)).

**Mail settings** are resolved by the shared `omni_smtp` library in this order: the robot's own file (for example
`/etc/omni-alert-triage.env`), then the site `00-vars.env` (path from `OMNI_SITE_VARS`, otherwise
`$OMNI_SIEM_HOME/00-vars.env`). Fallbacks: `SMTP_HOST` falls back to `SMTP_RELAY`, `REPORT_*` keys to `SMTP_*`, and
`MAIL_RECIPIENTS`, `REPORT_RECIPIENTS` or `SOAR_MAIL_TO` to `ALERT_EMAIL`.

**Modules** are declared in `integrations.json`, activated by markers in `modules.d`, and get their credentials from
files under `/etc/omni-siem/secrets/`, passed to services with systemd `LoadCredential=`. See
[Integration modules](modules.md).

## Configuration

### 00-vars.env

Created from `00-vars.env.example` with `install -m 600`. Keys are grouped as in the example file.

**Identity and API**

| Key | Default | Description |
|---|---|---|
| `SIEM_HOSTNAME` | `siem-01` | Short host name |
| `SIEM_DOMAIN` | `corp.example` | DNS domain |
| `SIEM_FQDN` | `${SIEM_HOSTNAME}.${SIEM_DOMAIN}` | Name in the certificate and every URL |
| `SITE_NAME` | `site-01` | Site tag added to Winlogbeat events |
| `SIEM_TIMEZONE` | `Europe/Paris` | Host time zone set by `01-base.sh` |
| `GRAYLOG_API_URL` | empty | Graylog [API](glossary.md#api) URL; empty means detect [TLS](glossary.md#tls) on the local API |
| `GRAYLOG_API_CA` | `/etc/graylog/certs/<ROOT_CA_FILE>.crt` | [CA](glossary.md#ca) used to verify the Graylog API when it uses TLS; set it to your own root CA file |

**Endpoint kit** (see [Endpoint agent kit](agent-kit.md))

| Key | Default | Description |
|---|---|---|
| `GRAYLOG_BEATS_CERT_FILE` | empty | Public certificate or CA that agents trust; empty keeps `/var/www/siem-kit/<BEATS_CA_FILE>` |
| `BEATS_CA_FILE` | `<ROOT_CA_FILE>.pem` | File name of the CA in the kit |
| `WINLOGBEAT_VERSION` | empty | Empty means the version of the only Winlogbeat zip under `/kit/` |
| `KIT_INSTALL_ROOT_CA` | `0` | `1` makes the kit install the root CA on endpoints |

**[SOC](glossary.md#soc) console** (see [SOC console](soc-console.md))

| Key | Default | Description |
|---|---|---|
| `SOC_LOG_INDICES` | `omni-*,graylog_*` | Indices the console may search |
| `SOC_EXPECTED_SOURCES` | empty | Sources expected to send, as `source:minutes`, comma-separated |
| `SOC_ADMINS` | empty | Graylog accounts allowed to run [SOAR](glossary.md#soar) and push actions; empty disables them and the installer warns |

**Network** (applied by `01-base.sh`)

| Key | Default | Description |
|---|---|---|
| `SIEM_IP` | `10.0.0.10` | Host IPv4 address |
| `SIEM_PREFIX` | `24` | Prefix length |
| `SIEM_GW` | `10.0.0.254` | Gateway |
| `SIEM_IFACE` | `eth0` | Network interface |
| `APPLY_NETWORK` | `0` | `1` writes the netplan or ifupdown file; `0` only prints it |
| `DNS1` / `DNS2` | `10.0.0.53` / `10.0.0.54` | DNS servers |
| `NTP1` / `NTP2` | `10.0.0.53` / `10.0.0.54` | Time servers (chrony; `NTP1` preferred) |

**Firewall sources** (applied by `06-firewall.sh`; an empty value opens nothing)

| Key | Default | Description |
|---|---|---|
| `NET_ADMIN` | `10.0.0.0/16` | SSH (22) and fail2ban allowlist; the installer must run from here |
| `WEB_NET` | `10.0.0.0/16` | HTTPS (80, 443); empty means `NET_ADMIN` |
| `NET_BEATS` | `10.0.0.0/16` | Beats 5044 and Linux syslog 1519 |
| `IP_FAZ` | `10.0.0.100` | FortiAnalyzer syslog 1514 TCP/UDP |
| `VSPHERE_NET` | `10.0.0.0/16` | vSphere syslog 1516 TCP/UDP |
| `NET_ARUBA` | empty | Aruba syslog 1520 TCP/UDP |
| `IP_FORTIMANAGER` | empty | FortiManager syslog 1517 TCP/UDP |
| `IP_CENTREON` | `10.0.0.101` | Monitoring server, SNMP 161/udp |

**Stack secrets** (see [Secrets inventory](#secrets-inventory))

| Key | Default | Description |
|---|---|---|
| `GRAYLOG_ADMIN_PASS` | `CHANGEME` | Graylog `admin` password; set it yourself |
| `MONGO_ADMIN_PASS` | `CHANGEME` | MongoDB `admin` user; `install.sh --generate-secrets` fills it |
| `MONGO_GRAYLOG_PASS` | `CHANGEME` | MongoDB `graylog` user; generated |
| `OPENSEARCH_BOOTSTRAP_PASS` | `CHANGEME` | Used at install only; generated |

**Notifications**

| Key | Default | Description |
|---|---|---|
| `TEAMS_WEBHOOK_URL` | empty | Teams notification; re-run `13-graylog-alerts.sh` after setting it |
| `SMTP_RELAY` | `smtp.corp.example` | Mail relay |
| `SMTP_PORT` | `25` | Relay port |
| `SMTP_FROM` | `no-reply@example.com` | Sender |
| `ALERT_EMAIL` | `soc@example.com` | Default recipient of alerts and reports |
| `SMTP_STARTTLS` | `0` | `0` or empty never, `auto` when offered, `1` / `yes` / `required` mandatory |
| `OMS_MAJ_MAIL_TO` | empty | Recipient of update mails; empty means `ALERT_EMAIL` |
| `OMS_MAJ_MEM_MIN_MO`, `OMS_MAJ_VAR_MIN_MO`, `OMS_MAJ_SAUV_MIN_MO`, `OMS_MAJ_DISQUE_MAX_PCT` | 1024, 3072, 3072, 97 | Thresholds of the pre-update checks of `oms-maj-siem` (available memory, free space on `/var`, free space for the backup, maximum occupation of the backup volume after the backup); `./update.sh` reads the same values |
| `OMS_MAJ_MONGODUMP_FACTOR` | 2 | The backup space needed is the MongoDB directory size times this factor plus 1 GiB (`mongodump` writes uncompressed documents, the directory is compressed) |
| `GRAYLOG_PUBLIC_URL` | empty | Link base in mails; empty means `https://<SIEM_FQDN>` |

**SNMP** (`09-snmpd.sh`)

| Key | Default | Description |
|---|---|---|
| `SNMP_V3_USER` | `centreon` | SNMPv3 user (SHA authentication, AES privacy) |
| `SNMP_V3_AUTH_PASS` | empty | Authentication passphrase |
| `SNMP_V3_PRIV_PASS` | empty | Privacy passphrase |

**Sizing** (checked by the installer)

| Key | Default | Description |
|---|---|---|
| `OS_HEAP` | `12g` | OpenSearch JVM heap |
| `GL_HEAP` | `4g` | Graylog JVM heap |
| `MONGO_CACHE_GB` | `1` | MongoDB WiredTiger cache, at least 0.25 |
| `JOURNAL_SIZE` | `10gb` | Graylog disk journal size |

**Storage and backups** (see [Backup and restore](backup-and-restore.md))

| Key | Default | Description |
|---|---|---|
| `DATA_DISK` | empty | Whole blank disk to format as XFS; data is destroyed |
| `ALLOW_FORMAT_DATA_DISK` | `0` | Must be `1` when `DATA_DISK` is set |
| `THP_MODE` | `preserve` | Transparent huge pages: `preserve`, `enable` or `disable` |
| `DATA_MOUNT` | `/data` | Holds `opensearch/` and `graylog-journal/` |
| `BACKUP_DIR` | `/home/siem-backup` | Local backups and snapshot repository; preferably on a separate disk |
| `BACKUP_LOCAL_ONLY` | `0` | `1` suspends the SMB export of `30-backup-config.sh` |
| `RETENTION_DAYS` | `14` | Local backup retention, in days |
| `BACKUP_SNAPSHOT_TIMEOUT_SECONDS` | `3600` | Maximum wait for a snapshot, 1 to 86400 |

**Microsoft 365 and configuration backup**

| Key | Default | Description |
|---|---|---|
| `M365_TENANT_ID` | `CHANGEME` | Tenant of the collector app (`17`, `18`, `64`) |
| `M365_CLIENT_ID` | `CHANGEME` | App registration ID |
| `M365_CLIENT_SECRET` | `CHANGEME` | App secret |
| `BACKUP_PASSPHRASE` | `CHANGEME` | Encryption passphrase of `30-backup-config.sh`; generated if empty. Keep a copy in your vault: archives cannot be decrypted without it |

**LDAPS sign-in** (`33-ldaps-auth.sh`, `69-ad-response.sh`)

| Key | Default | Description |
|---|---|---|
| `LDAP_HOST` | `dc01.corp.example` | Domain controller queried over [LDAPS](glossary.md#ldaps) |
| `LDAP_BIND_DN` | `svc_siem@corp.example` | Bind account |
| `LDAP_BIND_PASS` | `CHANGEME` | Bind password |
| `LDAP_REQUIRED_GROUP_DN` | `CN=<SIEM_GROUP>,OU=<OU>,DC=corp,DC=example` | Group required to sign in |

**Reports** (`34-weekly-report.sh`, `45-monthly-report.sh`)

| Key | Default | Description |
|---|---|---|
| `REPORT_RECIPIENTS` | `soc@example.com` | Report recipients |
| `REPORT_FROM` | `no-reply@example.com` | Sender |
| `REPORT_SMTP` | `smtp.corp.example` | Relay |
| `REPORT_SMTP_PORT` | `25` | Relay port |

**SOAR** (`36-soar.sh`; see [Response and SOAR](response-and-soar.md))

| Key | Default | Description |
|---|---|---|
| `SOAR_TTL_HOURS` | `24` | Block duration of an address |
| `SOAR_MAX` | `500` | Maximum [blocklist](glossary.md#blocklist) size |
| `SOAR_WHITELIST` | `198.51.100.1,203.0.113.1` | Public addresses never blocked (your sites, partners) |
| `SOAR_MIN_HITS` | `5` | Minimum hits before a block |

**Analytics robots** (see [Detections](detections.md))

| Key | Default | Description |
|---|---|---|
| `COLLECT_GO_DARK_HOURS` | `26` | A managed host silent longer than this is "go-dark" (`39-collect-health.sh`) |
| `COLLECT_MANAGED_DAYS` | `14` | A host silent longer than this is treated as decommissioned |
| `GEO_HQ_LAT` / `GEO_HQ_LON` | `48.85` / `2.35` | Destination point of the flow map (`42-carte-cyber.sh`) |
| `GEO_HQ_NAME` | `<HQ_LABEL>` | Label of that point |
| `GEO_FLUX_WINDOW_MIN` | `10` | Aggregation window, minutes |
| `GEO_FLUX_MAX` | `160` | Maximum arcs drawn |
| `SCAN_WINDOW_M` | `60` | Scan detection window, minutes (`48-ndr-scan.sh`) |
| `SCAN_HOST_MIN` | `30` | Distinct destination hosts for a horizontal scan |
| `SCAN_PORT_MIN` | `25` | Distinct destination ports for a vertical scan |
| `SCAN_ALLOW_SRC` | `10.0.0.102` | Monitoring probes allowed to scan, comma-separated; never put a domain controller here |
| `NDR_BEACON_WHITELIST_SRC` | `10.0.0.103,10.0.0.104` | Sources excluded from [beaconing](glossary.md#beaconing) detection (VoIP, polling devices) |
| `EXFIL_WINDOW_M` | `60` | Volume [exfiltration](glossary.md#exfiltration) window, minutes |
| `EXFIL_BYTES_GB` | `1` | Threshold in GB sent |
| `EXFIL_TOP` | `50` | Source and destination pairs examined |
| `EXFIL_ALLOW_DEST` | `203.0.113.10` | Legitimate egress destinations |
| `EXFIL_ALLOW_SRC` | empty | Sources excluded |
| `LDAPRECON_ALLOW` | sample accounts | Service accounts excluded from LDAP reconnaissance detection (`49-ldap-recon.sh`); replace the samples |

**Additional sources** (`52-new-sources.sh`, `90-fortiems.sh`, `99-cert-orchestrator.sh`; the firewall opens their ports)

| Key | Default | Description |
|---|---|---|
| `IP_ESET` | `10.0.0.20` | ESET PROTECT syslog sender |
| `ESET_PORT` | `1515` | Listening port for ESET |
| `IP_NPS` | `10.0.0.21` | Windows NPS server (events via Winlogbeat) |
| `IP_BUNKERWEB` | `10.0.0.22` | BunkerWeb [WAF](glossary.md#waf); not read by any script |
| `IP_EMS` | `10.0.0.23` | FortiClient [EMS](glossary.md#ems) syslog over TLS |
| `EMS_PORT` | `1518` | Listening port for EMS |
| `IP_CERT` | `10.0.0.24` | Certificate orchestrator, GELF UDP 12201 |

**FortiGate DHCP** (`56-fortidhcp.sh`)

| Key | Default | Description |
|---|---|---|
| `FORTI_DHCP_ENABLED` | `1` | `0` makes the collector exit cleanly on sites without a reachable FortiGate |
| `FORTI_DHCP_HOST` | `10.0.0.254` | FortiGate address |
| `FORTI_DHCP_TOKEN` | `CHANGEME` | Read-only API token of a dedicated account |
| `FORTI_DHCP_PORT` | `4443` | Administration port |
| `FORTI_DHCP_TLS_VERIFY` | `0` | `1` checks the FortiGate certificate before the token is sent; `0` sends it without any check |
| `FORTI_DHCP_CA_FILE` | *(empty)* | PEM file of the authority that issued the certificate (or the certificate itself when self-signed); empty uses the system store |
| `FORTI_DHCP_TLS_NAME` | *(empty)* | Name or address expected in the certificate; empty uses `FORTI_DHCP_HOST` |

### Optional keys not in the example

| Key | Default | Description |
|---|---|---|
| `SOC_ORIGINS` | `<SIEM_FQDN>,<SIEM_IP>` | Allowed console origins, passed to the backend by `71-soc-console.sh` |
| `GRAYLOG_API_TOKEN` | none | Never stored in a file; pass it in the environment to the health check, status and module tools |
| `BACKUP_RETENTION_J` | `14` | Retention of `30-backup-config.sh` archives on the share, days |
| `BACKUP_LOCAL_RETENTION_J` | `3` | Local retention of those archives, days |
| `SMB_BACKUP_UNC`, `SMB_BACKUP_DIR`, `SMB_CRED_FILE` | site-specific | SMB target of `30` and `60`; the code defaults belong to another site, so always set them |
| `LDAP_PORT` | `636` | LDAPS port |
| `LDAP_SEARCH_BASE` | site-specific | Search base of `33`; always set it |
| `LDAP_CACERT` | none | CA file used to verify LDAPS |
| `FMG_IP` | site-specific | FortiManager address used by `63-fortimanager.sh`; set it to the same value as `IP_FORTIMANAGER` |
| `FMG_PORT` | `1517` | FortiManager syslog port |
| `GPP_ADMIN_ALLOW` | empty | Accounts excluded from the Group Policy Preferences detection, comma-separated (`50-enrich-lot3.sh`) |
| `KIT_DIR` | `/var/www/siem-kit` | Published kit directory (`95-kit-deploy.sh`) |
| `KIT_RESTART_UNITS` | `1` | `0` publishes the kit without restarting units |
| `OMNI_SIEM_HOME` | `/opt/omni-siem/repository` | Checkout used by tools and units |
| `OMNI_SITE_VARS`, `OMNI_VARS_FILE` | `$OMNI_SIEM_HOME/00-vars.env` | Alternative path of the site file for robots |
| `GRAYLOG_CONVERGE` | `0` | `1` lets the shared Graylog functions update objects that already exist; otherwise they only print the difference |

### integrations.json

`/etc/omni-siem/integrations.json` describes the site and its modules. Start from
`integrations/site-config.example.json`. `schema_version` is `1`.

| Key | Default | Description |
|---|---|---|
| `site.name` | none | Display name of the site |
| `site.modules` | absent | List of enabled module IDs. Absent means a legacy site: the pre-contract modules `fortigate`, `eset`, `watchguard`, `unifi` and `paloalto` stay active, `bitdefender` and `ninjaone` need explicit activation |
| `site.sources` | all | Source families shown and expected: `windows_security`, `sysmon`, `windows`, `inventory`, `watchguard`, `fortigate`, `m365`, `linux`, `fortimanager`, `eset`, `bitdefender`, `fortiems`, `aruba`, `vsphere`, `bunkerweb`, `dns`, `interne_siem`, `ninjaone` |
| `site.features` | all | Feature switches: `detections`, `threat_intel`, `xdr`, `ueba`, `kev`, `soar`, `leaks`, `attack_graph`, `deploy_kit` |
| `site.dashboards` | `{}` | Map of console key to Graylog view ID |
| `site.publish_dashboards` | `[]` | Optional catalog dashboards to publish (see [Dashboards](dashboards.md#consolidated-set)) |
| `site.retired_dashboards` | `[]` | Catalog dashboards no longer published; their view is renamed `<title> (ancien)` |
| `site.inputs` | `{}` | Map of Graylog input ID to label (80 characters maximum) |
| `site.location` | none | `{lat, lng, label}` of the site (label 80 characters maximum) |
| `integrations.<id>.parameters` | per module | Module parameters (addresses, zones, options) |
| `integrations.<id>.secrets` | per module | Map of secret name to file path |
| `integrations.<id>.inputs` | `{}` | Map of logical input key to Graylog input ID |
| `integrations.<id>.source_input` | none | Input carrying this module's logs |
| `integrations.<id>.dashboards` | `{}` | Module dashboards |

Without a `site` key, every feature and source is considered enabled. The allowed parameters of each module are in
its manifest; see [Integration modules](modules.md).

```json
{
  "schema_version": 1,
  "site": {
    "name": "<SITE_NAME>",
    "modules": ["fortigate"],
    "features": {"soar": false, "leaks": false},
    "location": {"lat": 48.85, "lng": 2.35, "label": "<HQ_LABEL>"}
  },
  "integrations": {
    "fortigate": {
      "parameters": {},
      "secrets": {"dhcp_api": "/etc/omni-siem/secrets/fortigate/dhcp_api"}
    }
  }
}
```

### Module markers

`omni-integrations modules apply --apply` writes `/etc/omni-siem/modules.d/<id>.enabled`, a JSON file with the module
`id`, the code `revision`, a digest of its parameters, the date and the transaction ID. Module transactions are kept
under `/var/lib/omni-siem-modules/transactions`. Module units carry a condition on their marker, so a disabled module's
timers never start. Do not create markers by hand.

When `/etc/omni-siem/modules.d` does not exist at all, `lib-modules.sh` treats every module as enabled (legacy
behavior). `omni-deploy` also reads the module list to skip files of disabled modules; see [Updating](updating.md).

### Module secrets

Each module secret is one file: `/etc/omni-siem/secrets/<module>/<name>`, mode `0600`, owner root. Services receive it
through systemd `LoadCredential=`, never through an environment variable.

| Module | Secret names |
|---|---|
| `bitdefender` | `api`, `push_entete`, `tls_cert`, `tls_key` |
| `fortigate` | `dhcp_api` |
| `ninjaone` | `api` (required), `graylog` |

The full list per module is in its manifest under `integrations/`.

### detections.json

`/etc/omni-siem/detections.json` adapts the versioned detection catalogue to the site. Start from
`objets-graylog/detections-site/site.exemple.json`. The tool is `tools/omni-site-detections.py`; another path can be set
with `OMNI_DETECTIONS_SITE`. Its state is kept in `/var/lib/omni-siem/site-detections-etat.json`.

| Key | Default | Description |
|---|---|---|
| `schema_version` | `1` | Format version |
| `notification` | `OMNI - Triage (mail critique)` | Title of the notification attached to the generated definitions |
| `sources.<family>` | stream titles of the core streams | `{"stream": "<stream title>"}`, or `null` when the source is not received: its detections are then not created. Families: `ninjaone`, `windows_security`, `windows_autres`, `sysmon`, `watchguard`, `m365`, `bitdefender` |
| `ti.actif` | `true` | Enables the threat intelligence rules |
| `parametres.ninja_scripts_connus` | sample names | Known [RMM](glossary.md#rmm) script names |
| `parametres.comptes_replication` | `["dc01$", "dc02$", ...]` | Accounts allowed to replicate the directory ([DCSync](glossary.md#dcsync) exclusions) |
| `parametres.hotes_tier0` | `["dc01", "dc02"]` | [Tier](glossary.md#tiering) 0 hosts |
| `parametres.reseaux_internes` | `["198.51.100.0/24"]` | Internal networks |
| `parametres.pays_attendus` | `["fra"]` | Expected sign-in countries (three-letter codes) |
| `parametres.exclusions_services`, `parametres.exclusions_taches` | sample paths | Service and scheduled task exclusions |
| `parametres.lecteurs_lsass_chemins`, `parametres.lecteurs_lsass_masques` | sample path, `["0x1410"]` | Legitimate [LSASS](glossary.md#lsass) readers (paths, access masks) |

Keep the file at mode `0600`. Parameters are compared in lower case. External zones are not set here: they come from `integrations.watchguard.parameters.external_zones`. Subcommands:
`valider`, `plan`, `appliquer-regles`, `rejeu`, `rejeu-ti`, `appliquer-definitions`, `verifier`, `mesure`, `retour`.
See [Detections](detections.md).

### Other site files

These files belong to one component. The owning page lists their keys.

| File | Purpose | Created by | Owner page |
|---|---|---|---|
| `/etc/omni-alert-triage.env` | Triage service: mail, thresholds, tokens | `38-alert-triage.sh`, or the installer with `--with triage` | [Triage and alerting](triage-and-alerting.md) |
| `/etc/omni-alert-triage-tiers.json` | Triage severity tiers | You | [Triage and alerting](triage-and-alerting.md) |
| `/etc/omni-soar/soar.env`, `exclusions-statiques.txt` | SOAR v2 settings and permanent exclusions | From the SOAR examples | [Response and SOAR](response-and-soar.md) |
| `/etc/default/omni-ad-response` | [AD](glossary.md#ad) account disable actuator | `69-ad-response.sh` | [Response and SOAR](response-and-soar.md) |
| `/etc/omni-v5-reponse/reponse.env`, `cibles-protegees` | Response layer and protected targets | Its `installer.sh` | [Response and SOAR](response-and-soar.md) |
| `/etc/default/omni-mobile`, `/etc/omni-mobile/` | Console backend settings, generated secrets, Graylog CA, push key | `71-soc-console.sh` | [SOC console](soc-console.md) |
| `/etc/default/omni-soc-admin-exec` | Console admin action executor | You | [SOC console](soc-console.md) |
| `/etc/oms-graph/config.yaml` | Attack path graph | `89-attack-graph.sh` | [Attack paths](attack-paths.md) |
| `/etc/oms-ml/config.yaml` | ML scoring | `77-ml-scoring.sh` | [Detections](detections.md) |
| `/etc/oms-xdr/oms-xdr.env` | Correlation engine environment (from `oms-xdr/deploy/oms-xdr.env.example`) | You | [Detections](detections.md) |
| `/etc/omni-v5-ad/site.json` | AD detection layer site data | You | [Detections](detections.md) |
| `/etc/default/omni-ti-feeds` | [IOC](glossary.md#ioc) feeds | `66-threatintel.sh` | [Threat intelligence](threat-intelligence.md) |
| `/etc/default/omni-v5-ti-fetch`, `/etc/omni-v5-ti/` | [TI](glossary.md#ti) fetcher, exclusions, feed key | Deployment manifest, you | [Threat intelligence](threat-intelligence.md) |
| `/etc/default/omni-leak` | Leak monitoring terms and keys | `70-leak-github.sh`, `72-leak-darkweb.sh` | [Threat intelligence](threat-intelligence.md) |
| `/etc/default/omni-m365` | Microsoft 365 collectors | `17`, `18`, `64` | [Integration modules](modules.md) |
| `/etc/default/omni-watchdog` | Silent source watchdog | `74-source-watchdog.sh` | [Platform operations](platform-operations.md) |
| `/etc/default/omni-siem-coherence` | Coherence check | You | [Platform operations](platform-operations.md) |
| `/etc/oms-snap-siem.conf` | Snapshot job | Deployment manifest | [Backup and restore](backup-and-restore.md) |
| `/root/.smb-siem-backup.cred`, `/root/.smb-siem.cred` | SMB credentials for exports | You | [Backup and restore](backup-and-restore.md) |
| `/etc/graylog/omni-integrity.key` | [HMAC](glossary.md#hmac) key of the integrity register | `60-integrity.sh` | [Backup and restore](backup-and-restore.md) |
| `/etc/default/omni-console-update` | One-click update settings | You, from `mobile/systemd/omni-console-update.default.example` | [Updating](updating.md) |
| `/etc/omni-siem/instance.json` | Install record | Installer | [Installation](installation.md) |
| `/var/lib/omni-siem/install-state.json` | Installer progress | Installer | [Installation](installation.md) |

> [!WARNING]
> The `oms-xdr` service reads `oms-xdr/config.yaml` from inside the checkout. Editing it makes the tracked tree dirty
> and blocks updates; see [Updating](updating.md#troubleshooting).

### Secrets inventory

| Secret | Stored in | Notes |
|---|---|---|
| `GRAYLOG_ADMIN_PASS` | `00-vars.env` | Graylog keeps only its SHA-256 (`root_password_sha2`) |
| `MONGO_ADMIN_PASS`, `MONGO_GRAYLOG_PASS` | `00-vars.env` | The Graylog user is also in `mongodb_uri` in `server.conf` (mode `0640`, root:graylog) |
| `OPENSEARCH_BOOTSTRAP_PASS` | `00-vars.env` | Used during install only |
| Graylog `password_secret` | `/root/.graylog_password_secret` (`0600`) | Needed to restore Graylog; back it up |
| TLS private key | `/etc/nginx/ssl/graylog.key` (`0600`), copy `/etc/graylog/server/certs/graylog-pkcs8.key` (`0640` root:graylog) | |
| MongoDB keyfile | `/etc/mongod.keyfile` (`0400` mongodb) | |
| SNMP, Microsoft 365, `LDAP_BIND_PASS`, `BACKUP_PASSPHRASE`, `TEAMS_WEBHOOK_URL`, `FORTI_DHCP_TOKEN` | `00-vars.env` | |
| Console `MOBILE_SECRET`, `MOBILE_PUSH_SECRET` | `/etc/default/omni-mobile` (`0640` root:omni-console) | Generated by the console installer |
| Triage tokens | `/etc/omni-alert-triage.env` (`0600`) | |
| Module credentials | `/etc/omni-siem/secrets/<module>/<name>` (`0600`) | Passed with `LoadCredential=` |
| `GRAYLOG_API_TOKEN` | Environment only | Never written to disk by the tools |

## Operating it

### Edit 00-vars.env

1. Use the SSH manager (configuration menu) or edit the file directly:

   ```bash
   sudoedit /opt/omni-siem/repository/00-vars.env
   ```

   The manager keeps a backup in `/var/lib/omni-siem-manager/config-backups` before each write.
2. Check the mode:

   ```bash
   stat -c '%a %U' /opt/omni-siem/repository/00-vars.env
   ```

   Expected: `600 root`.

### Apply a changed setting

| Setting changed | Apply with | Check |
|---|---|---|
| `NET_ADMIN`, `WEB_NET`, `NET_BEATS`, `IP_*`, `NET_ARUBA`, `VSPHERE_NET`, `ESET_PORT`, `EMS_PORT` | `sudo bash 06-firewall.sh` | `sudo nft list table inet omni_siem` |
| `SOC_ADMINS`, `SOC_LOG_INDICES`, `SOC_EXPECTED_SOURCES`, `SOC_ORIGINS` | `sudo bash 71-soc-console.sh` | `systemctl is-active omni-mobile-api` |
| `TEAMS_WEBHOOK_URL` | `sudo bash 13-graylog-alerts.sh` (needs the triage notification outside a fresh install) | Notification listed in Graylog |
| `SMTP_RELAY`, `SMTP_PORT`, `SMTP_FROM` | `13-graylog-alerts.sh` skips SMTP once configured: edit the `transport_email_*` lines in `/etc/graylog/server/server.conf`, then `sudo systemctl restart graylog-server` | Send a test notification |
| `ALERT_EMAIL` | Edit the `OMNI - Mail equipe IT` notification in Graylog; robots read the new value on their next run | Test notification |
| `GL_HEAP` | Edit `-Xms`/`-Xmx` in `/etc/default/graylog-server`, restart `graylog-server` | `ps -o args -C java` |
| `OS_HEAP` | Edit `-Xms`/`-Xmx` in the OpenSearch `jvm.options`, restart `opensearch` | Cluster health |
| `MONGO_CACHE_GB` | Edit `cacheSizeGB` in `/etc/mongod.conf`, restart `mongod` | `systemctl is-active mongod` |
| `RETENTION_DAYS`, `BACKUP_SNAPSHOT_TIMEOUT_SECONDS` | Read at each run by the backup script | Next run in `/var/log/siem-backup.log` |
| Robot settings (SOAR, scan, exfiltration, reports, collection health) | Read at the next timer run | `journalctl -u <unit>` |
| `SNMP_V3_*` | `sudo bash 09-snmpd.sh` | SNMP query from the monitoring server |

> [!CAUTION]
> Do not re-run `01` to `05` on a production host to apply a setting. They reinstall packages, rewrite `server.conf`
> or the vhost, and `05-nginx-tls.sh` drops the console routes.

### Enable a module

```bash
cd /opt/omni-siem/repository
sudo python3 tools/omni-integrations.py modules plan
```

Then deposit its secrets and apply as described in [Integration modules](modules.md). To deposit one secret by hand:

```bash
sudo install -d -m 700 /etc/omni-siem/secrets/fortigate
sudo install -m 600 /dev/null /etc/omni-siem/secrets/fortigate/dhcp_api
sudoedit /etc/omni-siem/secrets/fortigate/dhcp_api
```

### Apply site detections

```bash
cd /opt/omni-siem/repository
sudo python3 tools/omni-site-detections.py valider
sudo python3 tools/omni-site-detections.py plan
```

Expected: `valider` reports no error; `plan` lists the rules and definitions that would change. Apply with
`appliquer-regles` and `appliquer-definitions`, check with `verifier`, and undo with `retour`. See
[Detections](detections.md).

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| A change in `00-vars.env` has no effect | The value was copied into the system at install time | Apply it with the owning script or file, see [Apply a changed setting](#apply-a-changed-setting) |
| A module's timers never start | No marker in `modules.d`, or the module is not in `site.modules` | `omni-integrations modules plan`, then apply |
| All modules run on a new site | `/etc/omni-siem/modules.d` does not exist, so the legacy rule enables everything | Apply the modules once so the directory exists |
| A service fails with a missing credential | Secret file absent or wrong mode | Create `/etc/omni-siem/secrets/<module>/<name>` at `0600` |
| Mails not delivered from a robot | Robot file overrides the site value, or STARTTLS mismatch | Check the robot file first, then `SMTP_STARTTLS` |
| Backups or integrity exports go to the wrong share | `SMB_*` keys not set, so a code default is used | Set `SMB_BACKUP_UNC`, `SMB_BACKUP_DIR`, `SMB_CRED_FILE` |
| FortiManager logs dropped | `FMG_IP` and `IP_FORTIMANAGER` differ | Set both to the same address, re-run `06` and `63` |
| Updates blocked by a dirty tree | A site edit inside the checkout (for example `oms-xdr/config.yaml`) | Move site values to files outside the checkout |

## Security notes

- Keep `00-vars.env` at `0600` root. It contains every stack password and several API tokens.
- Module secrets belong in `/etc/omni-siem/secrets/`, never in `integrations.json` or an environment file.
- `GRAYLOG_API_TOKEN` is passed through the environment only; do not add it to any file.
- Site files are outside Git and outside the update scope: `omni-update` never overwrites them, and the configuration
  backup (`30-backup-config.sh`) and the daily backup include `/etc/omni-siem`, `/etc/default/omni-mobile`,
  `/etc/omni-mobile` and `/etc/nftables.d`.
- See [Security model](security-model.md).

## Related

- [Installation](installation.md)
- [Integration modules](modules.md)
- [Updating](updating.md)
- [Detections](detections.md)
- [Backup and restore](backup-and-restore.md)

---
<p align="center"><a href="installation.md">← Previous: Installation</a> · <a href="README.md">Documentation hub</a> · <a href="modules.md">Next: Integration modules →</a></p>
