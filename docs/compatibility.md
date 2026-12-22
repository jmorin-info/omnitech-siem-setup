# Compatibility

> Which servers, software versions, site sizes and endpoints Omni SIEM supports, how the tooling adapts to each site, and how to check a site in one command.

| | |
|---|---|
| **Audience** | Platform admin · Integrator |
| **Components** | `tools/omni-doctor.py`, `deploye/lib/omni-siem/omni_site.py`, `lib-platform.sh`, `.github/workflows/ci.yml` |
| **Configuration** | `00-vars.env`: `GRAYLOG_API_URL`, `GRAYLOG_API_CA`, `SIEM_HOSTNAME`, `SIEM_FQDN`, `DATA_MOUNT`, `BACKUP_DIR`, `OS_HEAP`, `GL_HEAP` |

## Contents

- [Overview](#overview)
- [Support matrix](#support-matrix)
- [Site sizes](#site-sizes)
- [Console browsers](#console-browsers)
- [Endpoint operating systems](#endpoint-operating-systems)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Omni SIEM runs on very different sites: a dedicated server with an encrypted data volume and a TLS-enabled Graylog
API, or a shared virtual machine where Graylog listens in plain HTTP on the loopback interface behind nginx, with no
dedicated volume and other applications next to it. The same robots, installers and tools must behave correctly on
both without any site name, address or path written in the code.

Three rules make that possible:

1. **Every site value comes from the site.** The Graylog API URL, its CA (certificate authority) bundle, the host name
   used in GELF (Graylog Extended Log Format) events, the data path and the mail settings are read from `00-vars.env`,
   then from the local installation (`server.conf`, `/etc/fstab`), and only then from a neutral default.
2. **Optional components are optional.** A site without a dedicated data volume, disk encryption, Logstash or a backup
   target is a valid site: robots skip the matching checks instead of raising alerts.
3. **One command tells you where a site stands.** `omni-doctor` checks the platform, the stack, the configuration and
   the deployed robots, read-only, and prints a fix for every finding that is not OK.

## Support matrix

Status meanings: **production** runs a production site today; **tested** passes the offline suites in CI;
**experimental** needs an explicit opt-in; anything else is **unsupported** and the installer refuses it.

### SIEM server

| Platform | Status | System Python | systemd | Notes |
|---|---|---|---|---|
| Ubuntu 24.04 LTS | production | 3.12 | 255 | Recommended for new sites. |
| Debian 13 | production | 3.13 | 257 | MongoDB packages from the Debian 12 (bookworm) repository. |
| Debian 12 | tested | 3.11 | 252 | Offline suites only. |
| Ubuntu 22.04 LTS | tested | 3.10 | 249 | Offline suites only; standard support ends in April 2027. |
| Ubuntu 26.04 | experimental | 3.14 | — | Requires `install.sh --experimental-ubuntu-2604` (sets `OMNI_EXPERIMENTAL_UBUNTU_2604=1`); uses the MongoDB packages for Ubuntu 24.04. See [Ubuntu 26.04 acceptance](#ubuntu-2604-acceptance). |
| Any other distribution or release | unsupported | — | — | `lib-platform.sh` stops with `Unsupported platform`. |

> [!NOTE]
> Ubuntu 26.04 was installed end to end on an isolated virtual machine (16 GiB, two vCPUs, kernel `7.0.0-43-generic`
> with upstream level 7.0.14): all installation phases, acceptance checks, three modules, synthetic collection, console
> sign-in and a backup with an OpenSearch snapshot succeeded. MongoDB publishes no package for that release, which is
> why it stays experimental.

### Minimum versions

| Component | Minimum | Production series | Why |
|---|---|---|---|
| Python (`/usr/bin/python3`) | 3.10 | 3.12, 3.13 | Robots and tools use 3.10 syntax; Ruff checks it (`target-version = "py310"`). |
| systemd | 247 | 255, 257 | Hardening drop-ins use `ProtectClock=` and `LoadCredential=`. |
| Graylog | 7.2 | 7.2 | 7.1 ran in production until November 2026 and is not tested with the current code. |
| OpenSearch | 2.19 | 2.19 | Older 2.x series are reported as not validated. |
| MongoDB | 8.0 | 8.0 | 7.0 is not validated with Graylog 7.2. |
| Linux kernel (with MongoDB 8.0) | outside 6.19 – 7.0.13 | distribution LTS kernels | MongoDB 8.0 is incompatible with kernels 6.19 through 7.0.13; Ubuntu kernels are judged on their upstream level (`/proc/version_signature`). |

`omni_update/compat.json` lists the exact package combinations validated together; `omni-doctor` reports a combination
that is not listed as information, not as a failure.

### CI coverage

`.github/workflows/ci.yml` runs the offline suites, without any Graylog server, on four pairs:

| Runner | Python | Represents |
|---|---|---|
| `ubuntu-22.04` | 3.10 | Ubuntu 22.04 |
| `ubuntu-24.04` | 3.11 | Debian 12 |
| `ubuntu-24.04` | 3.12 | Ubuntu 24.04 |
| `ubuntu-24.04` | 3.13 | Debian 13 |

The same workflow runs ShellCheck and Ruff (`tools/ci-lint.sh`), the secrets scan, the deployment manifest check and a
full deployment plan in a scratch root.

### Ubuntu 26.04 acceptance

The experimental flag keeps the pinned versions and every real check; it is not a vendor support commitment. The
manually started workflow `.github/workflows/ubuntu-vm.yml` runs `tools/test-ubuntu-vm.sh`, which qualifies one commit
on a disposable virtual machine and never contacts a production SIEM:

1. Downloads the official Ubuntu 26.04 amd64 cloud image and checks its SHA-256 against the published sum.
2. Boots it with QEMU/KVM (16 GiB, two vCPUs with AVX, 60 GiB virtual disk) and transfers a Git bundle of the commit,
   without local Git configuration, private `00-vars.env` or production credential.
3. Writes a fictitious lab configuration, generates local secrets and runs the whole `core-soc` profile.
4. Checks services, package versions, MongoDB authentication and the `rs0` primary, the Graylog API, inputs, streams,
   rules, pipeline connections, detections and the SOC dashboard.
5. Checks HTTPS with a verified certificate, compares the published console assets with their sources by SHA-256, and
   signs in and out of the console with a real session.
6. Installs the WatchGuard, UniFi and Palo Alto content packs, sends their UDP fixtures, checks the indexed fields and
   routing, and runs each module's saved search through the Graylog API (job complete, six widget results, injected
   messages present).
7. Runs the installed backup job (MongoDB archive, configuration archive, OpenSearch snapshot `SUCCESS`) and the
   dedicated MongoDB backup robot, including a `graylog.*` restore into a child instance bound to a private Unix socket.

The report `ubuntu-2604-acceptance` holds the commit, kernel, image fingerprint and check results, without message
bodies or secrets. The result is positive only if installation **and** every check succeed; a prerequisite, download,
boot or test failure is always a failure. To reproduce on a dedicated Linux host with KVM, 16 GiB of RAM and 20 GiB
free, install QEMU, `cloud-image-utils`, `genisoimage`, Git, OpenSSH, curl and Python, then run
`bash tools/test-ubuntu-vm.sh` from a clean clone (the script refuses to overwrite a previous `ubuntu-vm-report.json`;
set `OMNI_VM_REPORT` to a new path).

> [!NOTE]
> An acceptance run qualifies one image, one kernel and one commit. It does not certify other Ubuntu variants,
> hypervisors or production loads; fixtures do not replace real device logs, and the lab mail relay does not validate
> a site relay. Microsoft 365, SEAL, SOAR responses, full restores and the analytics extensions need their own
> configuration and acceptance. `tools/test-integration-vm.py` writes data and requires the lab identity and marker: it
> is not a diagnostic for an existing SIEM.

## Site sizes

`omni-doctor` classifies the server by memory and checks that the Java heaps and the MongoDB cache leave room for the
operating system and co-hosted services.

| Tier | RAM | Typical use | Recommended heaps |
|---|---|---|---|
| Below minimum | < 15 GiB | Not supported | — |
| Small | 15 – 30 GiB | One site, shared virtual machine | OpenSearch 5g, Graylog 2g (16 GiB) |
| Medium | 30 – 62 GiB | One site, dedicated server | OpenSearch 10g, Graylog 3g (32 GiB) |
| Large | ≥ 62 GiB | Large site or long retention | OpenSearch up to 31g, Graylog up to 8g |

The rules behind the table:

- OpenSearch heap ≈ one third of the RAM, never above 31g (compressed object pointers).
- Graylog heap ≈ one eighth of the RAM, between 2g and 8g.
- OpenSearch heap + Graylog heap + MongoDB WiredTiger cache must stay below RAM − 2 GiB (failure) and should stay below
  75 % of the RAM (warning).
- `OS_HEAP` and `GL_HEAP` in `00-vars.env` are read at installation only; `omni-doctor` reports when the applied JVM
  options no longer match them.

## Console browsers

The SOC console is a web application served by nginx over HTTPS with a strict Content Security Policy. Use a current
release of a Chromium-based browser, Firefox or Safari with JavaScript enabled. Internet Explorer is not supported.
See [soc-console.md](soc-console.md) for the pages and the offline mode.

## Endpoint operating systems

| Kit | Targets | Requirements |
|---|---|---|
| Windows (Winlogbeat, Sysmon, audit policy) | Windows 10, Windows 11, Windows Server 2016 – 2025, French or English | Windows PowerShell 5.1 (PowerShell 7 is not required); x86-64 only (the kit ships the `windows-x86_64` Winlogbeat archive) |
| Linux (`tools/install-linux-agent.py`) | Debian, Ubuntu, RHEL-compatible distributions | systemd and `apt-get` or `dnf`; rsyslog forwards over TCP to the SIEM syslog input (port 1519 by default) |
| Linux auditd rules (`tools/omni-v5-collecte/auditd/`) | Same as above | `auditd` with the syslog plug-in; rsyslog is installed when missing (recent minimal Debian ships journald only) |

> [!TIP]
> Windows rules match event IDs and event data fields, which Windows does not translate, so French and English
> installations produce the same results.

## How it works

Every robot and tool resolves site values through one library, `omni_site.py`, deployed as
`/usr/local/lib/omni-siem/omni_site.py`. Shell scripts that cannot import it (`lib-platform.sh`, `oms-maj-siem`,
`omni-postboot-check`) apply the same rules, and the test suite checks that both implementations agree.

```mermaid
flowchart LR
  env["OMNI_GRAYLOG_URL<br/>(environment)"]:::src
  vars["00-vars.env<br/>GRAYLOG_API_URL, DATA_MOUNT,<br/>SIEM_HOSTNAME"]:::src
  conf["server.conf<br/>http_bind_address,<br/>http_enable_tls"]:::store
  fstab["/etc/fstab<br/>data volume, dm-crypt"]:::store
  lib["omni_site.py<br/>lib-platform.sh"]:::proc
  robots["Robots and tools<br/>API URL + CA, GELF host,<br/>data checks"]:::detect
  doctor["omni-doctor<br/>read-only diagnosis"]:::ui
  env --> lib
  vars --> lib
  conf --> lib
  fstab --> lib
  lib --> robots
  lib --> doctor
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

### Graylog API resolution

The first rule that yields a value wins:

1. `OMNI_GRAYLOG_URL` in the environment (one-off override).
2. `GRAYLOG_API_URL` in `00-vars.env`. A URL without the `/api` suffix gets it.
3. The local listener in `/etc/graylog/server/server.conf`: with `http_enable_tls = true`,
   `https://<SIEM_FQDN>:<port>/api` (the certificate names the FQDN); otherwise `http://127.0.0.1:<port>/api`.
4. `http://127.0.0.1:9000/api`.

HTTPS requests trust `GRAYLOG_API_CA` when it is set, otherwise the system trust store. Robots that probe the loopback
listener (for example the coherence sentinel) keep the scheme of `server.conf`, so a plain-HTTP site is never called in
HTTPS. `lib-platform.sh` accepts plain HTTP on the loopback interface only.

### What differs between sites

| Aspect | Dedicated server | Shared virtual machine | How the tooling adapts |
|---|---|---|---|
| Graylog API | HTTPS on the FQDN, internal CA | HTTP on `127.0.0.1`, TLS on nginx only | Resolution order above; `omni-doctor` flags a scheme that contradicts `server.conf` |
| Data path | Dedicated volume in `/etc/fstab`, dm-crypt mapping | Plain directory | Mount and encryption checks run only when `DATA_MOUNT` is declared in `/etc/fstab`; the mapping name comes from the fstab source `/dev/mapper/<name>` |
| GELF host field | `SIEM_HOSTNAME` | `SIEM_HOSTNAME` | Read from `00-vars.env`, short host name as fallback |
| Logstash, custom Java trust store | Present | Absent | `oms-maj-siem` repairs them only when they exist |
| Supervised services | Full list (security agent, RMM agent, nftables…) | Subset | `oms-maj-siem` checks the services installed on the site only |
| Co-hosted applications | None | Database, password manager, other nginx sites | `omni-doctor` lists them and fails when one holds a SIEM port |
| Backup target | `BACKUP_DIR` on a separate disk | Optional | `omni-doctor` warns when `BACKUP_DIR` is set but missing |
| System locale | French or English | French or English | Robots and parsers force `C.UTF-8`; the locale must exist |
| Modules | Historical mode (every installed module active) | Explicit `site.modules` list | `omni-doctor` checks that `modules.d` markers match the list |

### Ports used by an all-in-one site

| Port | Service |
|---|---|
| 80, 443 | nginx (console, Graylog web interface, endpoint kit) |
| 9000 | Graylog web interface and REST API |
| 9200, 9300 | OpenSearch HTTP and transport |
| 27017 | MongoDB |
| 12201 | GELF HTTP input (robots) |
| 5044 | Beats input (Winlogbeat) |
| 1514 | FortiAnalyzer syslog input (only when the `fortigate` module is active) |
| 1519 | Linux rsyslog input (only when `92-linux.sh` is installed) |
| 8090 | Console backend `omni-mobile-api` (loopback) |
| 1521, 1522, 1523 (UDP) | WatchGuard, UniFi and Palo Alto modules (only when the module is active) |

A co-hosted application must not listen on these ports.

### Firewall rules for module inputs

`tools/render-firewall.py` renders the `inet omni_siem` nftables table and never applies it. A module input port
gets an `accept` rule only when both conditions hold:

1. the module is active on the site (`site.modules` in `/etc/omni-siem/integrations.json`, or the historical
   module set when the file has no `site.modules`);
2. its source network `NET_<MODULE>` (for example `NET_WATCHGUARD`) is set in `00-vars.env`.

Otherwise the rendered table carries a comment such as `# module unifi: udp 1522 closed (NET_UNIFI not set)`.
Ports already opened by a historical source setting (`IP_FAZ`, `IP_ESET`, `IP_FORTIMANAGER`) are not duplicated.

```bash
set -a; . /opt/omni-siem/repository/00-vars.env; set +a
python3 /opt/omni-siem/repository/tools/render-firewall.py > /tmp/omni_siem.nft   # review, then install-firewall.py
```

## Configuration

| Key | Default | Description |
|---|---|---|
| `GRAYLOG_API_URL` | empty: derived from `server.conf` | Base URL of the Graylog REST API; `/api` is appended when missing. |
| `GRAYLOG_API_CA` | empty: system trust store | PEM bundle of the CA that signed the Graylog certificate. |
| `SIEM_HOSTNAME` | short host name | Host field of the GELF events sent by the robots. |
| `SIEM_FQDN` | `${SIEM_HOSTNAME}.${SIEM_DOMAIN}` | Name in the Graylog certificate; used for HTTPS when the API URL is derived. |
| `DATA_MOUNT` | `/data` | Data path; checked as a volume only when declared in `/etc/fstab`. |
| `BACKUP_DIR` | empty | Backup target; should sit on a disk distinct from the data. |
| `SITE_LABEL` | empty: `SITE_NAME` | Name in mail subjects, senders and report headers: `SIEM <SITE_LABEL>`. |
| `NET_<MODULE>` | empty: port closed | Source network allowed to reach the input of an active module (`NET_WATCHGUARD`, `NET_UNIFI`, `NET_PALOALTO`…). |
| `OMNI_RESTORE_DRILL_PRODUCTION_HOSTS`, `_ADDRESSES`, `_DOMAINS` | empty: the drill refuses to run | Environment variables (or `/etc/omni-siem/restore-drill.json`) naming the production server, so the restore drill never runs on it. |
| `OS_HEAP`, `GL_HEAP` | `4g`, `2g` in `00-vars.env.example` | JVM heaps written at installation. |
| `OMNI_SITE_VARS` | `/opt/omni-siem/repository/00-vars.env` | Environment variable: another site file (tests, migrations). |
| `OMNI_GRAYLOG_URL` | unset | Environment variable: forces the API URL for one run. |
| `OMNI_EXPERIMENTAL_UBUNTU_2604` | `0` | Environment variable: `1` allows the installer on Ubuntu 26.04. |

See [site-configuration.md](site-configuration.md) for every other setting.

## Operating it

### Check a site

1. Run the diagnosis as root on the SIEM server:

   ```bash
   sudo python3 /opt/omni-siem/repository/tools/omni-doctor.py
   ```

2. Read the findings. `OK` and `INFO` need no action, `WARN` deserves a look, `FAIL` breaks robots or updates:

   ```text
   == Graylog API
     [OK  ] Graylog API http://127.0.0.1:9000/api (source: GRAYLOG_API_URL)
     [OK  ] GET http://127.0.0.1:9000/api/system/lbstatus -> 200
   == Storage
     [INFO] Data path /data: directory (no dedicated data volume: robots skip the mount checks)
   ...
   Result: WARN - 17 ok, 5 info, 1 warn, 0 fail
   ```

3. Apply the `fix:` line printed under each `WARN` or `FAIL`, then run the diagnosis again.

| Option | Effect |
|---|---|
| `--json` | Machine-readable report (same findings). |
| `--offline` | No HTTP probe, files and commands only. |
| `--vars FILE` | Read another `00-vars.env`. |

The exit code is `0` without failure and `1` when at least one check fails, so the command fits in a monitoring probe.

### What the diagnosis checks

| Section | Checks |
|---|---|
| Configuration | `00-vars.env` readable, `SIEM_FQDN` and `GRAYLOG_ADMIN_PASS` set |
| Platform | OS status in the matrix, kernel against MongoDB 8.0, Python ≥ 3.10, systemd ≥ 247 |
| Stack | Graylog, OpenSearch and MongoDB series, validated combination, OpenSearch cluster health |
| Graylog API | Resolved URL and source, scheme and port against `server.conf`, name resolution, CA file, `GET /system/lbstatus` on the URL and on the loopback |
| Console | HTTPS listener and its addresses |
| Modules | Historical or explicit mode, `modules.d` markers |
| Storage | Data path state, OpenSearch disk usage, snapshot repository, backup target |
| Sizing | RAM tier, heaps and MongoDB cache against RAM, drift from `OS_HEAP`/`GL_HEAP` |
| Ports and co-hosted services | SIEM ports held by another process, other listeners, other nginx sites |
| Locale | System locale, `C.UTF-8` available |
| Robots | Deployed robots that still carry another site's identifiers, failed `omni-*`/`oms-*` units, update timer without series pinning |

### Run the offline suites on a workstation

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
bash run-tests.sh
bash tools/ci-lint.sh   # needs requirements-lint.txt
```

The suites need neither `/etc/omni-siem` nor a Graylog server; they also pass as an unprivileged user with `LANG=C.UTF-8`
and `TZ=UTC`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Robots log `WRONG_VERSION_NUMBER` or `record layer failure` | `GRAYLOG_API_URL` uses `https://` but Graylog listens in plain HTTP | Set `GRAYLOG_API_URL="http://127.0.0.1:9000/api"` or leave it empty. |
| Robots log `CERTIFICATE_VERIFY_FAILED` | Internal CA not trusted | Set `GRAYLOG_API_CA` to the CA PEM file. |
| API calls return the HTML of the web interface | URL without `/api` in a tool that does not normalize it | Add `/api` to `GRAYLOG_API_URL`. |
| `STOCKAGE SIEM DEGRADE` alert on a site without a dedicated volume | Robot deployed before the site-aware version | Redeploy the robots; the check now runs only for volumes declared in `/etc/fstab`. |
| Installer stops with `Unsupported platform` | OS release outside the matrix | Use Ubuntu 24.04 LTS or Debian 13. |
| Installer stops on the kernel check | Kernel between 6.19 and 7.0.13 with MongoDB 8.0 | Boot the distribution LTS kernel or 7.0.14+. |
| `omni-doctor` reports `Locale C.UTF-8 missing` | Minimal image without locales | Install the `locales` package and generate `C.UTF-8`. |
| `omni-doctor` fails on a SIEM port | Co-hosted application on that port | Move the application or change its listener. |

## Security notes

- `omni-doctor` is read-only: it reads files, runs query commands (`dpkg-query`, `ss`, `systemctl list-units`) and
  sends `GET` requests to local listeners. It never prints passwords or tokens.
- Plain HTTP to the Graylog API is accepted on the loopback interface only; any other plain-HTTP URL is reported.
- `omni_site.py` never executes `00-vars.env`: it parses the shell syntax the file uses (quotes, `${VAR}` composition,
  inline comments) and the test suite checks the result against `bash`.

## Related

- [site-configuration.md](site-configuration.md): every site setting.
- [updating.md](updating.md): moving to a validated series.
- [testing.md](testing.md): test suites and how to add tests.
- [troubleshooting.md](troubleshooting.md): cross-cutting symptoms.

---
<p align="center"><a href="architecture.md">← Previous: Architecture</a> · <a href="README.md">Documentation hub</a> · <a href="installation.md">Next: Installation →</a></p>
