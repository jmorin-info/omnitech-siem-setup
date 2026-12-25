# Installation

> Install a new Omni SIEM site from scratch on one Linux host, check each step, and end with a verified core SOC.

| | |
|---|---|
| **Audience** | Platform admin · Integrator |
| **Components** | `install.sh`, `tools/install-platform.py`, numbered provisioning scripts, `omni-siem` package, `tools/omni-manager.py` |
| **Configuration** | `00-vars.env` (from `00-vars.env.example`), `stack-versions.env`, `/etc/omni-siem/instance.json` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Install from the package channel](#install-from-the-package-channel)
- [Adopt an existing checkout](#adopt-an-existing-checkout)
- [Container variant](#container-variant)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)
- [Provisioning scripts reference](#provisioning-scripts-reference)
- [Release engineering](#release-engineering)

## Overview

A new site is installed by one entry point, `install.sh`, which runs `tools/install-platform.py`. An existing host is never
reprovisioned: it is updated through its own single entry point, `update.sh` (read-only plan first), described in
[Updating](updating.md#0-plan-the-whole-update-single-entry-point). The installer reads
the [site configuration](glossary.md#site-configuration) file `00-vars.env`, checks the host, prints a plan, and on
`--apply` runs the core provisioning scripts in a fixed order. It installs the `core-soc` profile:

- [MongoDB](glossary.md#mongodb), [OpenSearch](glossary.md#opensearch) and [Graylog](glossary.md#graylog), all bound to
  127.0.0.1, at the exact versions pinned in `stack-versions.env`;
- an [nginx](glossary.md#nginx) [TLS](glossary.md#tls) front end, an [nftables](glossary.md#nftables) table that only
  admits the site networks, and the Windows Beats [input](glossary.md#input);
- the data model ([index sets](glossary.md#index-set), [streams](glossary.md#stream)),
  [lookup tables](glossary.md#lookup-table), four normalization [pipelines](glossary.md#pipeline), base
  [event definitions](glossary.md#event-definition), the `OMNI - SOC` [dashboard](glossary.md#dashboard);
- the [SOC](glossary.md#soc) console at `/soc/` with its backend, and a daily backup timer;
- a final verification.

The core profile does **not** install vendor collectors that need credentials (Microsoft 365, endpoint and firewall
consoles), the analytics layers ([UEBA](glossary.md#ueba), ML, [XDR](glossary.md#xdr) correlation,
[attack paths](glossary.md#attack-path)),
[SOAR](glossary.md#soar), active scans, or the encrypted configuration backup. These are extensions and
[modules](glossary.md#module) you add afterwards, one by one; see [Integration modules](modules.md) and the
[Provisioning scripts reference](#provisioning-scripts-reference).

There are two ways to get the code on the host. Both end in the same canonical checkout,
`/opt/omni-siem/repository`:

| Channel | When to use it |
|---|---|
| Git clone | Default. Run `install.sh` from the clone. |
| Signed `.deb` package | You want the `omni-siem` command and signed APT updates of the tooling. The package seeds the checkout with `omni-siem init`; it never touches a running install. See [Install from the package channel](#install-from-the-package-channel). |

> [!IMPORTANT]
> The installer is for a new host only. It refuses to run when a Graylog, MongoDB or OpenSearch install is already
> present, or when `/etc/omni-siem/instance.json` exists. To bring an existing site under the canonical path, see
> [Adopt an existing checkout](#adopt-an-existing-checkout).

## How it works

```mermaid
flowchart LR
  vars["00-vars.env"]:::store --> plan["install.sh --plan"]:::proc
  plan -->|blockers| fix["Fix host or config"]:::respond
  fix --> plan
  plan -->|no blockers| apply["install.sh --apply"]:::proc
  apply --> stack["01-05: base, MongoDB, OpenSearch, Graylog, nginx"]:::store
  stack --> net["06-07: firewall, inputs"]:::ingest
  net --> content["10-14: model, enrichment, pipelines, detections, dashboard"]:::detect
  content --> console["71: SOC console"]:::ui
  console --> backup["08: backup timer"]:::store
  backup --> verify["verify-installation.py"]:::proc
  verify --> instance["/etc/omni-siem/instance.json"]:::store
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

`install.sh` only runs `python3 ./tools/install-platform.py "$@"`. Without arguments it prints the plan; nothing is
written.

**Plan.** The installer loads `00-vars.env`, checks the platform and the configuration, and prints a JSON plan with
`mode`, `profile`, `platform`, `source_revision`, `steps`, `blockers`, `warnings`, `source_fingerprint`,
`external_components` and `database_policy`. Any blocker stops `--apply`.

**Apply.** Requires root and `00-vars.env` at mode `0600`. Each phase runs as a child process with
`OMNI_FRESH_INSTALL=1` and `umask 022`. Progress is saved in `/var/lib/omni-siem/install-state.json` after each phase.
`--resume` continues an interrupted install only if the source revision, the configuration hash, the extras and the
source fingerprint are unchanged; completed phases are skipped and the verification always runs again.

**Phases.** They run in this order:

| # | Phase | Script | Result |
|---|---|---|---|
| 1 | base | `01-base.sh` | Host name, packages, Network Time Protocol (NTP) with chrony, sysctl, transparent huge pages (THP), fail2ban, unattended upgrades, data disk |
| 2 | preflight | `00-preflight.sh` | PASS/WARN/FAIL report; any FAIL stops the install |
| 3 | mongodb | `02-mongodb.sh` | MongoDB, replica set `rs0`, users `admin` and `graylog`, held packages |
| 4 | opensearch | `03-opensearch.sh` | Single-node OpenSearch, security plugin off, local bind, [snapshot](glossary.md#snapshot) path |
| 5 | graylog | `04-graylog.sh` | Graylog server, local [API](glossary.md#api), disk journal, mail (SMTP) transport |
| 6 | proxy | `05-nginx-tls.sh` | nginx vhost, private key, certificate signing request, temporary self-signed certificate |
| 7 | firewall | `06-firewall.sh` | Table `inet omni_siem` with policy drop |
| 8 | inputs | `07-inputs.sh` | `Winlogbeat (Beats TLS 5044)`; FortiAnalyzer syslog 1514 TCP/UDP when the `fortigate` module is active |
| 9 | model | `10-graylog-model.sh` | Index sets, field type profile, streams |
| 10 | enrichment | `11-graylog-enrichment.sh` | Lookup tables, GeoIP and reputation lists |
| 11 | pipelines | `12-graylog-pipelines.sh` | Windows Security, Sysmon, other Windows and FortiGate pipelines |
| 12 | detections | `13-graylog-alerts.sh` | SMTP settings, the IT team mail notification, base event definitions |
| 13 | dashboards | `14-graylog-dashboards.sh` | Dashboard `OMNI - SOC` |
| 14 | console | `71-soc-console.sh` | `/soc/` console, `omni-mobile-api` backend, nginx routes |
| 15 | backups | `08-backup.sh` | `siem-backup.timer` (daily) |
| 16 | verification | `tools/verify-installation.py` | Pass/fail JSON report |

With `--with triage`, the installer writes a neutral `/etc/omni-alert-triage.env` and adds a `triage` phase
(`38-alert-triage.sh`) just before `detections`. See [Triage and alerting](triage-and-alerting.md).

**Success.** The installer writes `/etc/omni-siem/instance.json` (`schema_version`, `source_root`, `source_revision`,
`profile`, `installed_at`) and prints `Core SOC installation completed. Open https://<SIEM_FQDN>/soc/ .`

## Configuration

All site settings are described in [Site configuration](site-configuration.md). The installer itself needs these.

**Required keys.** `SIEM_FQDN`, `SIEM_HOSTNAME`, `SIEM_DOMAIN`, `SIEM_IP`, `SIEM_PREFIX`, `SIEM_GW`, `SIEM_IFACE`,
`DNS1`, `DNS2`, `NTP1`, `NTP2`, `NET_ADMIN`, `NET_BEATS`, `OS_HEAP`, `GL_HEAP`, `MONGO_CACHE_GB`, `JOURNAL_SIZE`,
`DATA_MOUNT`, `BACKUP_DIR`, `RETENTION_DAYS`, `SMTP_RELAY`, `SMTP_FROM`, `ALERT_EMAIL`.

**Secrets.** `GRAYLOG_ADMIN_PASS`, `MONGO_ADMIN_PASS`, `MONGO_GRAYLOG_PASS`, `OPENSEARCH_BOOTSTRAP_PASS`: at least
12 characters each and never containing `CHANGEME`.

**Validation rules** (each failure is a blocker):

| Check | Rule |
|---|---|
| Addresses | `SIEM_IP`, `SIEM_GW`, `DNS1`, `DNS2` are IPv4 addresses |
| Networks | `NET_ADMIN`, `NET_BEATS` and `WEB_NET` (may be empty) are valid subnets |
| Admin access | The SSH client running the installer is inside `NET_ADMIN` |
| Data disk | `DATA_DISK` set requires `ALLOW_FORMAT_DATA_DISK=1` |
| THP | `THP_MODE` is `preserve`, `enable` or `disable` |
| Backup timeout | `BACKUP_SNAPSHOT_TIMEOUT_SECONDS` is between 1 and 86400 |
| Memory | `OS_HEAP` and `GL_HEAP` match `<n>g` or `<n>m`; `MONGO_CACHE_GB` is at least 0.25; both heaps plus the MongoDB cache plus 3 GB fit in RAM |
| Host | At least 15 GiB of RAM visible (the message asks for 16 GB); amd64 with AVX; kernel not in the 6.19 to 7.0.13 range (on Ubuntu, read from `/proc/version_signature`) |
| OS | Ubuntu 22.04 or 24.04, Debian 12 or 13; Ubuntu 26.04 only with `--experimental-ubuntu-2604`; RPM systems are refused |
| Source tree | No local change to tracked files, unless `--allow-local-changes` |

The full support matrix is in [Compatibility](compatibility.md).

**Installer flags.**

| Flag | Effect |
|---|---|
| (none) or `--plan` | Read-only plan |
| `--apply` | Run the phases |
| `--resume` | Continue an interrupted apply with the same source and configuration |
| `--with triage` | Add the alert triage phase |
| `--generate-secrets` | Fill missing technical secrets in `00-vars.env`; cannot be combined with the other modes |
| `--experimental-ubuntu-2604` | Allow Ubuntu 26.04 |
| `--allow-local-changes` | Accept local edits; a snapshot is saved under `/var/lib/omni-siem/install-sources/<fingerprint>/` (`manifest.json`, `local.patch`) |

**Pinned stack** (`stack-versions.env`):

| Key | Default | Description |
|---|---|---|
| `GRAYLOG_SERIES` | `7.2` | Graylog repository series |
| `GRAYLOG_PACKAGE_VERSION` | `7.2.2-1` | Exact `graylog-server` package |
| `OPENSEARCH_PACKAGE_VERSION` | `2.19.7` | Exact `opensearch` package |
| `MONGODB_PACKAGE_VERSION` | `8.0.38` | Exact `mongodb-org` packages |

## Operating it

Run every command as an admin user with `sudo`, from a workstation inside `NET_ADMIN`.

### 1. Check the prerequisites

```bash
grep -o -w avx /proc/cpuinfo | head -1
free -g | awk '/Mem:/{print $2" GiB"}'
uname -r
. /etc/os-release && echo "$ID $VERSION_ID"
```

Expected: `avx`, at least 16 GiB, a kernel outside 6.19 to 7.0.13, and a supported OS from
[Compatibility](compatibility.md).

### 2. Prepare the host

1. Give the host a fixed IPv4 address and create the [DNS](glossary.md#dns) A record (and PTR) of `<SIEM_FQDN>`.
2. Attach a separate data disk if you want one. Leave it blank and unpartitioned: `01-base.sh` formats it as XFS only
   in that case, and only when `ALLOW_FORMAT_DATA_DISK=1`.
3. Make sure outbound HTTPS reaches `repo.mongodb.org`, `artifacts.opensearch.org`, `packages.graylog2.org` and
   GitHub.
4. Install Git:

```bash
sudo apt-get update && sudo apt-get install -y git python3
```

### 3. Clone the repository

```bash
sudo git clone https://github.com/jmorin-info/omnitech-siem-setup.git /opt/omni-siem/repository
cd /opt/omni-siem/repository
sudo install -m 600 00-vars.env.example 00-vars.env
git status --short
```

Expected: `git status --short` prints nothing. `00-vars.env` is ignored by Git.

### 4. Fill in 00-vars.env and run the preflight

1. Let the preflight suggest host values:

   ```bash
   sudo bash 00-preflight.sh --gen-vars
   cat 00-vars.autodetect.env
   ```

   It suggests `SIEM_IFACE`, `SIEM_GW`, `DATA_DISK`, `OS_HEAP` (RAM/3, between 2 and 31 GB) and `GL_HEAP` (RAM/8,
   between 2 and 8 GB). Copy what applies into `00-vars.env`; the installer never reads the autodetect file.
2. Edit `00-vars.env`: identity, network, firewall sources, SMTP, sizing and storage. Set `GRAYLOG_ADMIN_PASS`
   yourself. See [Site configuration](site-configuration.md).
3. Run the report:

   ```bash
   sudo bash 00-preflight.sh
   ```

   Expected: no `[FAIL]` line. `[WARN]` lines about the IP address not yet in place, or about ports already in use, need
   a decision before you continue.

### 5. Generate the technical secrets

```bash
sudo ./install.sh --generate-secrets
```

Expected output:

```json
{"generated_keys": ["MONGO_ADMIN_PASS", "MONGO_GRAYLOG_PASS", "OPENSEARCH_BOOTSTRAP_PASS"], "values": "kept only in 00-vars.env; existing credentials preserved"}
```

Only empty values or values containing `CHANGEME` are replaced. The command refuses to run on a host that already has
an install. `GRAYLOG_ADMIN_PASS` is never generated.

### 6. Review the plan

```bash
sudo ./install.sh --plan
```

Expected: `"blockers": []`, the 16 steps listed above, and warnings you have read. A shortened example:

```json
{
  "mode": "plan",
  "profile": "core-soc",
  "platform": "ubuntu:24.04",
  "blockers": [],
  "warnings": [],
  "steps": ["base", "preflight", "mongodb", "..."],
  "external_components": ["..."]
}
```

### 7. Apply

```bash
sudo ./install.sh --apply
```

To add the alert triage service in the same run, use `sudo ./install.sh --apply --with triage`. If the run stops,
fix the cause and continue with `sudo ./install.sh --resume`. Do not edit tracked files or `00-vars.env` between the two
runs, or the resume is refused.

Quick checks you can run after each phase, or later:

| Phase | Check | Expected |
|---|---|---|
| base | `hostnamectl --static; chronyc sources; sysctl vm.max_map_count` | FQDN, a selected source (`^*`), `262144` |
| mongodb | `systemctl is-active mongod` | `active` |
| opensearch | `curl -s http://127.0.0.1:9200/_cluster/health` | `"status":"green"` or `"yellow"` |
| graylog | `curl -s http://127.0.0.1:9000/api/system/lbstatus` | `ALIVE` |
| proxy | `sudo nginx -t; curl -skI https://<SIEM_FQDN>/` | `syntax is ok`; HTTP 200 or a redirect to the login page |
| firewall | `sudo nft list table inet omni_siem` | Rules for 22, 80/443 and 5044 limited to your networks |
| inputs to dashboards | Graylog web UI | Input `Winlogbeat (Beats TLS 5044)` running; streams and dashboard `OMNI - SOC` present |
| console | `systemctl is-active omni-mobile-api; curl -sk https://<SIEM_FQDN>/soc/ -o /dev/null -w '%{http_code}\n'` | `active`, `200` |
| backups | `systemctl list-timers siem-backup.timer` | Next run at 02:30 (plus up to 10 minutes) |

### 8. Replace the temporary certificate

`05-nginx-tls.sh` leaves a key and a certificate signing request (CSR) for your [PKI](glossary.md#pki):
`/etc/nginx/ssl/graylog.key` (mode `0600`) and `/etc/nginx/ssl/graylog.csr`, with the FQDN, host name and IP address
as subject alternative names. Until you replace it, browsers and Beats agents see a self-signed certificate valid for
365 days.

1. Have your [CA](glossary.md#ca) sign `/etc/nginx/ssl/graylog.csr` and save the chain as `/tmp/graylog.crt`.
2. Install it for nginx and for the Beats input:

   ```bash
   sudo install -m 644 /tmp/graylog.crt /etc/nginx/ssl/graylog.crt
   sudo nginx -t && sudo systemctl reload nginx
   sudo install -m 640 -o root -g graylog /tmp/graylog.crt /etc/graylog/server/certs/graylog.crt
   ```

3. Restart the `Winlogbeat (Beats TLS 5044)` input in the Graylog web UI (System, Inputs).

> [!WARNING]
> Do not re-run `05-nginx-tls.sh` to change the certificate. It rewrites the vhost and removes the console routes; run
> `71-soc-console.sh` again if that happened.

### 9. Publish the console

The `console` phase already published `/soc/`. Re-publish after a console change with:

```bash
cd /opt/omni-siem/repository && sudo bash 71-soc-console.sh
```

Before that, set `SOC_ADMINS` in `00-vars.env` to the Graylog accounts allowed to run SOAR and push actions; with an
empty value the installer only warns. See [SOC console](soc-console.md).

### 10. Use the SSH admin manager

`tools/omni-manager.py` is a menu-driven front end for day-to-day tasks. The menus are in French.

```bash
sudo python3 /opt/omni-siem/repository/tools/omni-manager.py
```

| Main menu entry | What it does |
|---|---|
| Status | Shows the active revision and the install state |
| Configure | Edits `00-vars.env` by group (identity and API, network and access, memory and storage, SMTP) and its secrets |
| Install | Runs the installer plan, apply or resume |
| Updates | Wraps `omni-update` (see [Updating](updating.md)) |
| Modules | Plans and applies the WatchGuard, UniFi and Palo Alto modules |
| Console | Re-publishes `/soc/` (runs `71-soc-console.sh`) |
| Catalogue | Lists the available scripts and components |
| History | Lists past jobs |
| Deployment | Runs `omni-deploy` and the health check |

Every write asks for the confirmation word `OUI`. One operation runs at a time (`operation.lock`). Each job is
recorded with secrets redacted in `/var/lib/omni-siem-manager/jobs/<uuid>.json`; configuration backups are kept in
`/var/lib/omni-siem-manager/config-backups`. Options: `--state-dir`, `--updater-state-dir`, and `--inventory`, which
prints the catalogue as JSON without a terminal.

### 11. Add the first modules

Enable the sources you have, one at a time, with `omni-integrations`. For each module: plan, deposit its secrets,
apply, check the data. See [Integration modules](modules.md).

### 12. Run the acceptance checks

```bash
cd /opt/omni-siem/repository
sudo python3 tools/verify-installation.py --output /root/omni-verify.json
sudo python3 tools/omni-healthcheck.py --config /opt/omni-siem/repository/00-vars.env
```

Expected: the verification prints a JSON report with `"passed": true` and exits 0. It checks the five core services,
the exact package versions, MongoDB authentication as primary of `rs0`, the OpenSearch status, the Graylog API, the
inputs, the four core streams, the pipeline rules and connections, two reference detections, the `OMNI - SOC`
dashboard, `nginx -t`, the `/soc/` assets (byte-identical to the checkout), the `/m/api/vapid` endpoint and the backup
timer. The health check exits 1 on any critical finding. See [Platform operations](platform-operations.md).

Then, from a workstation:

1. Open `https://<SIEM_FQDN>/` and sign in as `admin`.
2. Open `https://<SIEM_FQDN>/soc/`.
3. Point one Windows host at the Beats input with the [Endpoint agent kit](agent-kit.md) and check that its events
   reach the `OMNI - Windows Security` stream.

## Install from the package channel

The project publishes signed packages: `omni-siem_<version>_all.deb` for Debian and Ubuntu, and
`omni-siem-<version>-0.<n>.rc.noarch.rpm`. The package installs a launcher, not the platform:

| Path | Content |
|---|---|
| `/usr/bin/omni-siem` | Entry point |
| `/usr/lib/omni-siem/launcher.py` | Launcher |
| `/usr/share/omni-siem/source` | Read-only copy of the repository at the release revision |
| `/usr/share/doc/omni-siem/copyright` | License |

Packages never modify the active checkout, `00-vars.env` or the databases. On RPM systems the package only provides
the tooling; server provisioning is refused. The `.deb` depends on `python3 (>= 3.9)`, `git`, `bash` and
`ca-certificates`.

### Verify the signing key

The release key is an RSA 4096 primary key used only for certification, with a separate signing subkey. Its
fingerprint is recorded in [`distribution/keys/policy.json`](../distribution/keys/policy.json) and in
[`distribution/keys/README.md`](../distribution/keys/README.md). Replace `<CHANNEL_BASE_URL>` with the published
channel address.

```bash
curl -fsSLo /tmp/omni-siem.asc <CHANNEL_BASE_URL>/keys/omni-siem-release.asc
gpg --show-keys --with-colons /tmp/omni-siem.asc | cut -d: -f1 | grep -E '^(pub|sec|ssb)$'
gpg --show-keys --with-colons /tmp/omni-siem.asc | awk -F: '$1=="fpr"{print $10; exit}'
```

Expected: exactly one `pub` line, no `sec` or `ssb` line, and a fingerprint equal to the one in `policy.json`. Stop if
any of these differs.

### Add the repository

APT (Ubuntu, Debian):

```bash
sudo install -d -m 755 /etc/apt/keyrings
sudo install -m 644 /tmp/omni-siem.asc /etc/apt/keyrings/omni-siem.asc
sudo curl -fsSLo /etc/apt/sources.list.d/omni-siem.sources <CHANNEL_BASE_URL>/omni-siem.sources
sudo apt-get update && sudo apt-get install -y omni-siem
```

The published `omni-siem.sources` file contains:

```text
Types: deb
URIs: <CHANNEL_BASE_URL>/apt
Suites: testing
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/omni-siem.asc
```

DNF:

```bash
sudo rpm --import /tmp/omni-siem.asc
sudo curl -fsSLo /etc/yum.repos.d/omni-siem.repo <CHANNEL_BASE_URL>/omni-siem.repo
sudo dnf install -y omni-siem
```

The `.repo` file sets `gpgcheck=1`, `repo_gpgcheck=1` and `sslverify=1`. Pre-releases are published in the `testing`
suite only; `stable` refuses them.

### Use the omni-siem command

The default checkout is `/opt/omni-siem/repository`. Put `--root <path>` before the command to use another one.

| Command | Effect |
|---|---|
| `omni-siem version` | Package version and revision |
| `omni-siem status` | Package revision compared with the active checkout |
| `omni-siem init --plan` / `--apply` | Create the checkout from the packaged copy at the exact release commit, with `origin` set to the public clone URL, and create `00-vars.env` (mode `0600`) from the example; refused if the directory exists |
| `omni-siem install ...` | Run `tools/install-platform.py` with the same flags as `install.sh` |
| `omni-siem configure` / `update` | Open `tools/omni-manager.py` |
| `omni-siem adopt ...` | Run `tools/adopt-installation.py --to <root>` |
| `omni-siem modules ...` | Run `omni-integrations` |
| `omni-siem catalogue` | Print the catalogue (`omni-manager.py --inventory`) |
| `omni-siem health` | Run the health check against the checkout `00-vars.env` |
| `omni-siem agent ...` | Run the Linux agent installer (see [Endpoint agent kit](agent-kit.md)) |

A package-based install is then:

```bash
sudo omni-siem init --apply
sudoedit /opt/omni-siem/repository/00-vars.env
sudo omni-siem install --generate-secrets
sudo omni-siem install --plan
sudo omni-siem install --apply
```

Upgrade the tooling later with `sudo apt-get install --only-upgrade omni-siem`. This does not update the checkout; see
[Updating](updating.md).

## Adopt an existing checkout

Older sites run from a checkout in a home directory, for example a legacy checkout under `/root`. Adoption copies it to
the canonical path without touching the databases.

```bash
sudo python3 tools/adopt-installation.py --plan
sudo python3 tools/adopt-installation.py --from <OLD_CHECKOUT> --plan
sudo python3 tools/adopt-installation.py --from <OLD_CHECKOUT> --apply
```

- Without `--from`, candidates are searched under `/home`, `/root`, `/opt` and `/srv` only.
- The destination defaults to `/opt/omni-siem/repository` (`--to` to change it) and must not exist.
- Blockers include local changes to tracked files, a missing `00-vars.env`, and references to the old path from cron,
  nginx or Logstash that the tool cannot manage.
- Each run is a [transaction](glossary.md#transaction) under `/var/lib/omni-siem-adoption/<tx>/`, with private
  `command-*.log` files. `--rollback <tx>` undoes it; `--recover <tx>` finishes or reverts an interrupted one. A final
  status of `rollback_incomplete` needs manual review.
- The old copy is kept.

Services installed before adoption may still call scripts from the old path. `tools/migrer-chemin-canonique.sh`
(plan by default, `--apply` to write) repoints them with a `50-depot-reference.conf` drop-in per service and archives
what it replaces under `/var/backups/omni-siem`. It reads `OMNI_SIEM_HOME`, `MIGRATION_ANCIEN` (old path) and
`MIGRATION_ARCHIVES`.

## Container variant

`docker/` contains a Compose bundle for labs and small sites: MongoDB 8.0.38, OpenSearch 2.19.7 and Graylog 7.2.2.

```bash
cd /opt/omni-siem/repository/docker
cp .env.example .env && chmod 600 .env
docker compose config --quiet
bash deploy.sh up
```

`deploy.sh` also accepts `down`, `status`, `logs` and `restore`. A restore requires `CONFIRM_RESTORE=YES`,
`SOURCE_MONGODB_SERIES=8.0` and `SOURCE_GRAYLOG_SERIES=7.2`. The `analytics` profile mounts a site file through
`OMS_CONFIG_HOST` (seen as `/app/site-config.yaml`). Details: [`docker/README-DOCKER.md`](../docker/README-DOCKER.md).

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Blocker about the SSH client network | Your session comes from outside `NET_ADMIN` | Connect from an admin network or correct `NET_ADMIN`; the firewall would lock you out otherwise |
| Blocker about memory | Heaps plus MongoDB cache plus 3 GB exceed RAM, or RAM under 15 GiB | Lower `OS_HEAP` / `GL_HEAP` or add memory |
| Blocker about AVX | Virtual CPU model hides AVX (MongoDB needs it) | Set the VM CPU type to host passthrough or a model with AVX |
| Blocker about the kernel | Kernel in the 6.19 to 7.0.13 range | Boot another kernel series |
| Blocker about local changes | Edited tracked files | Commit elsewhere or revert; or use `--allow-local-changes` knowingly |
| `--resume` refused | Source revision, configuration or extras changed since the first run | Restore the previous state, or start a new host |
| Installer refuses an existing install | Stack packages or `instance.json` present | Use [adoption](#adopt-an-existing-checkout) and [Updating](updating.md) instead |
| OpenSearch never becomes green or yellow | Heap too large, data path not writable, `vm.max_map_count` not applied | `journalctl -u opensearch`; check `DATA_MOUNT/opensearch` ownership |
| Snapshots fail with access denied | `BACKUP_DIR` not traversable by the `opensearch` user | Keep `BACKUP_DIR` at mode `0751`; see [Backup and restore](backup-and-restore.md) |
| `/soc/` returns 404 after a certificate change | `05-nginx-tls.sh` was re-run and dropped the console routes | `sudo bash 71-soc-console.sh` |
| Verification fails on `https:` checks after installing a PKI certificate | It trusts `/etc/nginx/ssl/graylog.crt` as its CA; a leaf-only file cannot anchor the chain on older Python | Put the full chain, including the root, in that file |
| Re-running `13-graylog-alerts.sh` dies about the triage notification | Outside a fresh install it expects `OMNI - Triage (mail critique)` | Install triage first (`38-alert-triage.sh`) |
| Verification reports FortiAnalyzer inputs or the FortiGate stream missing | The `fortigate` module is disabled, but the check is unconditional | Expected on such sites; ignore those checks |

## Security notes

- Every stack service binds to 127.0.0.1; only nginx (443, redirect on 80), SSH and the enabled log inputs are
  reachable, from the networks in `00-vars.env`.
- `00-vars.env` holds secrets: keep it at mode `0600`, owned by root, and out of Git (it is ignored). Use
  `--generate-secrets` rather than inventing passwords.
- `/root/.graylog_password_secret` is required to restore Graylog; back it up with your configuration.
- `02-mongodb.sh` passes the MongoDB passwords on the `mongosh` command line during the install; run it on a host with
  no other interactive users.
- The release key fingerprint must match `policy.json` before you trust any package.
- See [Security model](security-model.md) for the trust boundaries.

## Related

- [Compatibility](compatibility.md)
- [Site configuration](site-configuration.md)
- [Integration modules](modules.md)
- [SOC console](soc-console.md)
- [Updating](updating.md)
- [Backup and restore](backup-and-restore.md)

## Provisioning scripts reference

The repository root holds 102 numbered scripts `NN-*.sh`. Their names are referenced by the installer, the manager
catalogue, other scripts and some systemd units, so they are never renamed. Retired scripts (15, 22, 31, 44) are kept
under `tools/ponctuel/` and their numbers are not reused; 20 and 23 to 25 were never assigned.

> [!CAUTION]
> Never run numbered scripts in a loop or with a wildcard. Some purge data, change retention or recreate objects.
> Only the full file name identifies an operation; nine prefixes are shared (38, 39, 40, 48, 49, 84, 85, 86, 97).

Category: **core** runs from the installer; **extension** is optional and added per site; **one-off** is a single
operation or tool; **destructive** deletes data. "Re-run" is the idempotence declared in the script header, not a tested
guarantee. Most extensions read `00-vars.env` and need the Graylog API.

Five extension scripts accept `--plan` (`52-new-sources.sh`, `61-supervision-robots.sh`, `73-detection-ad.sh`,
`92-linux.sh`, `92-linux-beats.sh`): the run reads Graylog by GET, prints what it would create or replace and writes
nothing. Each request a real run would send appears as `[plan] withheld: METHOD /path`, each step as
`[~] plan, not done: ...`; `61-supervision-robots.sh --plan` compares its two embedded robots with the installed ones.
Without argument these scripts behave as before; any other argument is refused (exit code 2) before anything is read.
For these five, "Re-run: yes" is tested: against a fake Graylog, a second run sends no write.

The three dashboard scripts (`14-graylog-dashboards.sh`, `82-graylog-analytics-dashboard.sh`,
`84-dashboards-triage-site.sh`) never delete a dashboard. Run without argument on a site that already has theirs, they
stop with exit code 3 and change nothing. `--plan` shows what would be created and renamed, read-only. `--replace`
creates the new dashboard, then renames the previous one `<title> (ancien)`, which stays visible until someone removes
it by hand; the new dashboard has a new identifier, so browser bookmarks must be updated.

| Script | Purpose | Category | Re-run |
|---|---|---|---|
| `00-preflight.sh` | Read-only host analysis (CPU, RAM, disks, network, DNS, ports) | core | yes (read-only) |
| `01-base.sh` | System preparation, NTP, sysctl, THP, fail2ban, data disk | core | yes |
| `02-mongodb.sh` | MongoDB, replica set `rs0`, authentication | core | not declared |
| `03-opensearch.sh` | Single-node OpenSearch, snapshot repository path | core | not declared |
| `04-graylog.sh` | Graylog server, journal, SMTP transport | core | not declared; mail subject prefix is hard-coded |
| `05-nginx-tls.sh` | nginx TLS front end, key, CSR, temporary certificate | core | rewrites the vhost; re-run 71 after it; CSR organization is hard-coded |
| `06-firewall.sh` | nftables table `inet omni_siem` | core | yes |
| `07-inputs.sh` | Beats TLS 5044 input; FortiAnalyzer syslog 1514 if the module is active | core | yes |
| `08-backup.sh` | Daily backup: `mongodump`, snapshot, configuration archive | core | yes |
| `09-snmpd.sh` | SNMPv3 read-only agent for monitoring | extension | not declared; location and contact are hard-coded |
| `10-graylog-model.sh` | Index sets, field type profile, streams | core | yes |
| `11-graylog-enrichment.sh` | Lookup tables (Windows events, failure codes, privileged groups) | core | yes |
| `12-graylog-pipelines.sh` | Normalization and detection pipelines, common field schema | core | yes |
| `13-graylog-alerts.sh` | SMTP, notifications, base event definitions | core | needs triage (38) outside a fresh install; mail links to a hard-coded host |
| `14-graylog-dashboards.sh` | Dashboard `OMNI - SOC` | core | creates the dashboard when it is missing; stops if it exists; `--plan`; `--replace` renames the previous one `… (ancien)`, never deletes |
| `16-m365-input.sh` | Microsoft 365 GELF HTTP 12201 input, index set, stream | extension | yes |
| `17-m365-fetcher.sh` | Microsoft Graph collector (5-minute timer) | extension | yes |
| `18-m365-activity.sh` | Exchange, SharePoint, OneDrive audit (Management Activity API) | extension | yes |
| `19-vsphere.sh` | ESXi and vCenter syslog 1516, index set, pipeline | extension | yes |
| `21-alert-hygiene.sh` | Anti-storm layer on event definitions; re-run after each 13 | extension | yes |
| `26-graylog-objets-manuels.sh` | Recreates manually created definitions from `objets-graylog/` | one-off | yes; plan by default, `--apply` to write, never modifies an existing object |
| `27-harden-services.sh` | systemd hardening drop-ins for `omni-*` and `oms-*` services | extension | yes |
| `28-vpn-remip-ti.sh` | Detection: SSL VPN login from a malicious address | extension | yes |
| `29-drift-check.sh` | Repository versus host drift check with alert | extension | yes |
| `30-backup-config.sh` | Encrypted configuration backup, SMB export, restore test (timer 03:15) | extension | not declared; SMB default is site-specific |
| `32-disk-guard.sh` | Data disk guard every 6 hours | extension | not declared |
| `33-ldaps-auth.sh` | Graylog sign-in through [LDAPS](glossary.md#ldaps) | extension | yes; search base default is site-specific |
| `34-weekly-report.sh` | Weekly report (Monday 08:00) | extension | yes |
| `35-canary.sh` | Canary [AD](glossary.md#ad) account and its detection | extension | yes |
| `36-soar.sh` | Lightweight SOAR blocking service | extension | yes |
| `37-mitre-attack.sh` | [ATT&CK](glossary.md#attack) mapping and risk score | extension | yes |
| `38-alert-triage.sh` | Alert [triage](glossary.md#triage) service | extension (installer `--with triage`) | yes |
| `38-vuln-scan.sh` | [KEV](glossary.md#kev) catalogue and patch age | extension | yes |
| `39-alert-digest.sh` | Weekday alert [digest](glossary.md#digest) at 08:00; needs 38-alert-triage | extension | yes |
| `39-collect-health.sh` | Collection coverage and silent hosts | extension | yes |
| `40-purge-logs.sh` | Purges log index content, keeps configuration | **destructive** | no; manual only, after a backup, needs `CONFIRM=OUI`; exit code 1 when a deletion is refused; restarts Graylog on any exit |
| `40-ueba-ndr.sh` | [UEBA](glossary.md#ueba) and [NDR](glossary.md#ndr) robots | extension | yes |
| `41-retention-iso.sh` | Noise reduction pipeline; its retention part is superseded by 83 and only applied with `RETENTION_ISO_FORCE=1`; writes the retention policy read from Graylog to `/var/lib/omni-siem/retention-policy.md` | extension | yes |
| `42-carte-cyber.sh` | Live flow map served under `/kit/` | extension | yes |
| `43-ndr-dns.sh` | DNS tunnel and [exfiltration](glossary.md#exfiltration) detection | extension | yes |
| `45-monthly-report.sh` | Monthly executive report | extension | not declared |
| `46-self-health.sh` | Self-monitoring of the analytics robots | extension | not declared |
| `47-detections-extra.sh` | Complementary detections pipeline | extension | yes |
| `48-m365-fail-codes.sh` | Microsoft 365 sign-in failure code labels | extension | yes |
| `48-ndr-scan.sh` | Internal network scan detection | extension | yes |
| `49-enrich-lots.sh` | Off-hours and account class enrichment | extension | yes |
| `49-expo-port-class.sh` | Internet exposure and risky port class | extension | yes |
| `49-ldap-recon.sh` | LDAP reconnaissance detection | extension | yes; sample allowlist must be replaced |
| `50-enrich-lot3.sh` | GPP, Kerberos RC4, local admin additions | extension | yes |
| `51-enrich-lot4.sh` | WMI lateral movement, shadow credentials, [AD CS](glossary.md#ad-cs) abuse | extension | yes |
| `52-new-sources.sh` | ESET PROTECT, BunkerWeb and NPS sources | extension | yes; `--plan` |
| `53-purge-clean.sh` | Purges data and alert history, keeps configuration | **destructive** | no; manual only, after a backup, needs `CONFIRM=OUI` |
| `54-post-purge-repopulate.sh` | Repopulates dashboards after a purge | one-off | yes |
| `55-vaultwarden.sh` | Vaultwarden source: stream, pipeline, detections | extension | yes |
| `56-fortidhcp.sh` | IP, MAC and host name from the FortiGate DHCP API | extension | yes |
| `56-static-hosts.sh` | Host names for fixed IP addresses (lookup `omni-static-hosts`, FortiGate stage 7) | extension | yes |
| `57-mitre-coverage.sh` | Generates the ATT&CK Navigator layer in the repository | one-off (tool) | yes |
| `58-identity-correlation.sh` | Canonical `identity` field for all sources | extension | yes |
| `59-file-audit.sh` | Sensitive file access audit (4663, 5145) | extension | yes |
| `60-integrity.sh` | Daily chained [HMAC](glossary.md#hmac) integrity register | extension | yes; SMB default is site-specific |
| `61-supervision-robots.sh` | Versions the self-health and collect-health robots | extension | yes; `--plan` |
| `62-auto-security-updates.sh` | Hardened unattended security updates, never reboots | extension | yes |
| `63-fortimanager.sh` | FortiManager syslog 1517 source | extension | yes; `FMG_IP` default is site-specific |
| `64-m365-fwd-audit.sh` | Audit of existing mail forwarding rules | extension | yes |
| `65-mobile-pwa.sh` | First console version; superseded by 71 | extension (legacy) | yes |
| `66-threatintel.sh` | abuse.ch [IOC](glossary.md#ioc) feeds into lookup tables | extension | yes |
| `67-detection-coverage.sh` | Detections for ATT&CK coverage gaps | extension | yes |
| `68-iso-evidence.sh` | Monthly [ISO 27001](glossary.md#iso-27001) evidence pack | extension | yes |
| `69-ad-response.sh` | AD account disable actuator with guards | extension | yes |
| `70-leak-github.sh` | Leak monitoring on GitHub | extension | yes; set the search terms for your site |
| `71-soc-console.sh` | SOC console, backend and nginx routes | core | yes; preserves the console configuration |
| `72-leak-darkweb.sh` | Leak and dark web monitoring | extension | yes; set the search terms for your site |
| `73-detection-ad.sh` | [Kerberoasting](glossary.md#kerberoasting) detection | extension | yes; `--plan` |
| `74-source-watchdog.sh` | Silent source detection | extension | yes |
| `75-console-hardening.sh` | Security headers for the console | extension | yes |
| `76-detection-cmdline.sh` | SAM hive theft, log clearing | extension | yes |
| `77-ml-scoring.sh` | `oms-ml` anomaly and false positive scoring | extension | yes |
| `78-detection-tuning.sh` | Alert on security service stops | extension | yes |
| `79-interne-indexset.sh` | Dedicated index set for the internal SIEM stream | one-off | yes |
| `80-detection-extra2.sh` | High-fidelity ATT&CK detectors | extension | yes |
| `81-fp-allowlist.sh` | Benign pattern allowlist | extension | yes |
| `82-graylog-analytics-dashboard.sh` | Dashboard `OMNI - Analytics` | extension | creates the dashboard when it is missing; stops if it exists; `--plan`; `--replace` renames the previous one `… (ancien)`, never deletes |
| `83-retention-consolidee.sh` | Raises the number of kept indices only | one-off | yes; plan by default, `--apply` to write; exit 3 if an index set is skipped |
| `84-dashboards-triage-site.sh` | Triage and multi-site dashboard | extension | creates the dashboard when it is missing; stops if it exists; `--plan`; `--replace` renames the previous one `… (ancien)`, never deletes |
| `84-kerberoast-dedup.sh` | Kerberos alert deduplication | one-off | yes (simulation by default) |
| `85-detection-extra3.sh` | Sysmon high-fidelity detectors | extension | yes |
| `85-detections-backlog.sh` | ATT&CK backlog detections | extension | yes |
| `86-detections-backlog2.sh` | Second ATT&CK backlog batch | extension | yes |
| `86-services-versioning.sh` | Versions certificate check, renewal and post-boot robots | extension | yes |
| `87-detection-extra4.sh` | Privilege escalation and lateral movement | extension | yes |
| `87-m365-late-arrival.sh` | Microsoft 365 detections evaluate records by arrival time (audit delay up to ~2 h) | extension | yes |
| `87-retire-dead-incident-alert.sh` | Switches off (and keeps) the old critical-incident definition that can no longer fire, once its replacement runs | extension | yes (plan by default) |
| `88-deception-honeytokens.sh` | [Deception](glossary.md#deception) layer | extension | yes (simulation by default) |
| `89-attack-graph.sh` | `oms-graph` exposure graph | extension | yes |
| `90-fortiems.sh` | FortiClient [EMS](glossary.md#ems) syslog TLS 1518 | extension | yes |
| `91-dns.sh` | Domain controller DNS detections | extension | yes |
| `92-linux.sh` | Linux syslog 1519 receiver and detections | extension | yes; `--plan` |
| `92-linux-beats.sh` | Routes Linux hosts shipping journald through Filebeat to the Linux stream (`LINUX_BEATS_HOSTS`) | extension | yes; `--plan` |
| `93-aruba.sh` | Aruba switch syslog 1520 | extension | yes |
| `94-entra.sh` | Complementary [Entra ID](glossary.md#entra-id) detections | extension | yes |
| `95-kit-deploy.sh` | Publishes the enrollment kit under `/kit/` with checksums | extension | yes |
| `96-correlation.sh` | Multi-source correlation (network segment, user) | extension | yes |
| `97-enrich-alerts.sh` | Enriches alert content | one-off | yes |
| `97-multisite-soar.sh` | FortiGate site dimension and SOAR feed | extension | yes; site codes are hard-coded |
| `98-index-templates.sh` | Mapping limits for high-volume indices | one-off (tool) | yes; not applied by default |
| `99-cert-orchestrator.sh` | Certificate orchestrator source (GELF UDP 12201) | extension | not declared, no plan mode; do not re-run for code updates |

Three units call numbered scripts by path: `omni-backup-config.service` (30), `omni-disk-guard.service` (32) and
`omni-iso-evidence.service` (68). Any renumbering must update them, their `50-depot-reference.conf` drop-ins, the
installer phase list and the manager catalogue in the same change.

Other root files: `install.sh` (installer entry point), `lib-graylog.sh` and `lib-platform.sh` (shared functions),
`lib-modules.sh` (module checks), `lib-plan.sh` (plan mode of the scripts that accept `--plan`), `stack-versions.env`, `run-tests.sh` (offline tests and link check), `scan-depot.sh`
(commit scanner), `generer-manifeste.sh` / `synchro-manifeste.sh` / `manifeste-deploye.txt` (the
[deployment manifest](glossary.md#deployment-manifest), see [Updating](updating.md)) and `verif-post-reboot.sh`
(read-only post-reboot check).

## Release engineering

For maintainers who build and publish the package channel. The signing key policy is in
[`distribution/keys/README.md`](../distribution/keys/README.md).

1. Build from a clean tree, into a new directory outside the checkout:

   ```bash
   python3 tools/build-release.py --output /tmp/omni-release --format deb --format rpm
   ```

   It writes the packages, `release.json` and `SHA256SUMS`.

2. Publish signed repositories (plan without `--apply`):

   ```bash
   OMNI_SIGNING_PASSPHRASE_FILE=/run/secrets/omni-signing \
   python3 tools/publish-repositories.py --artifacts /tmp/omni-release --output /tmp/omni-channel \
     --gpg-home /tmp/omni-gnupg --fingerprint <SUBKEY_FINGERPRINT> \
     --base-url <CHANNEL_BASE_URL> --suite testing --apply
   ```

   Output: `signed-release/`, `site/apt`, `site/dnf`, `site/keys`, `omni-siem.sources`, `omni-siem.repo` and
   `publication.json`. APT metadata is valid for 30 days, so it must be refreshed.

3. Check the result with `python3 tools/verify-hosted-repository.py --site <SITE_DIR> --release <RELEASE_DIR>`.

CI workflows: `Repository checks`, `Distribution packages`, `Signed package repositories` (publishes, and refreshes
the metadata every Tuesday at 06:17 UTC through `tools/release-channel.py --mode refresh`) and `Ubuntu 26.04 fresh VM`.
CI imports only the signing subkey (`tools/import-release-key.py`, `--cleanup` afterwards). Release history is in
[`distribution/RELEASE-NOTES.md`](../distribution/RELEASE-NOTES.md).

---
<p align="center"><a href="compatibility.md">← Previous: Compatibility</a> · <a href="README.md">Documentation hub</a> · <a href="site-configuration.md">Next: Site configuration →</a></p>
