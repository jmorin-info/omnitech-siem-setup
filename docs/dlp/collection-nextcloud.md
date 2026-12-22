# Nextcloud collection for data-loss detection

> What the reverse-proxy logs already reveal about a Nextcloud server, and the optional audit log that fills the gaps.

| | |
|---|---|
| **Audience** | Platform admin · Nextcloud administrator · Security reviewer |
| **Components** | Web application firewall access log (`OMNI - BunkerWeb` stream), Nextcloud `admin_audit` app, rsyslog, Linux input (TCP 1519) |
| **Configuration** | Nextcloud `config.php` audit keys, `/etc/rsyslog.d/`, `/etc/omni-siem/secrets/dlp/` |

## Contents

- [Overview](#overview)
- [What the WAF logs already give](#what-the-waf-logs-already-give)
- [What the audit app adds](#what-the-audit-app-adds)
- [Read-only checks](#read-only-checks)
- [Enabling the audit log](#enabling-the-audit-log)
- [Forwarding the audit log](#forwarding-the-audit-log)
- [Optional read-only service account](#optional-read-only-service-account)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Nextcloud is a file-sharing service reachable from the Internet. Two sources describe who takes files out of it:

1. The access log of the web application firewall in front of it, which is already collected.
2. The Nextcloud audit app, which logs file reads, share creation and public-link creation **per user**.

Collect (1) first, it needs nothing on the server. Add (2) only when per-user attribution is required.

## What the WAF logs already give

The firewall access log is parsed by the `omni-bunkerweb-05-parse` rule and stored in the `OMNI - BunkerWeb`
stream. Fields available per request:

| Field | Meaning |
|---|---|
| `waf_vhost` | Virtual host, for example `cloud.example.com` |
| `src_ip` | Client address as seen by the proxy |
| `http_method`, `http_url`, `http_status` | Request line and response code |
| `http_bytes` | Response body size in bytes (what the client downloaded) |
| `http_referer`, `http_user_agent` | Client context; sync clients and browsers differ |
| `waf_src_externe`, threat-intelligence fields | Set for public source addresses |
| `alert_tag` | `waf_block` for denied requests |

Useful URL shapes:

| Path | Meaning | Visible user |
|---|---|---|
| `/remote.php/dav/files/<user>/<path>` | WebDAV read or sync | The user name is in the URL |
| `/remote.php/webdav/<path>` | Legacy WebDAV | The user is not in the URL |
| `/s/<token>` | Public share page | Anonymous |
| `/index.php/s/<token>/download` | Public share download | Anonymous |
| `/index.php/apps/files/ajax/download.php`, `/index.php/apps/files/?dir=` | Web interface zip download and browsing | Session cookie only |

What this supports: volume of bytes per source address and per path family, downloads from public links, downloads
from new source addresses, abnormal numbers of `GET` with status 200 or 206 on WebDAV.

What it cannot do:

- Attribute a public-link download to a person (the token is the only key).
- Name the shared file for a public link, or tell which user created the link.
- Attribute `/remote.php/webdav/` requests to a user.
- See requests that never cross the proxy (internal clients that reach the server directly).

## What the audit app adds

The `admin_audit` app writes one JSON line per event to its own log file (or to syslog): file read and write
with the user and path, share created or removed, public link created, user and group changes, login and failed
login. It fills the gaps listed above (who reads a file, who created a link, who used the legacy WebDAV path), at the cost of one log line per file operation. Measure the volume before you enable it.

> [!NOTE]
> Message texts and the exact configuration keys depend on the Nextcloud version. Read a few lines from the
> server before writing parsing rules, and check the key names with the commands below.

## Read-only checks

Run these as the web server user, from the Nextcloud directory. They change nothing.

```bash
cd /var/www/nextcloud
sudo -u www-data php occ status
sudo -u www-data php occ app:list --output=json | head -c 4000
sudo -u www-data php occ config:app:get admin_audit logfile
sudo -u www-data php occ config:system:get log_type
sudo -u www-data php occ config:system:get logfile
sudo -u www-data php occ config:system:get loglevel
sudo -u www-data php occ config:system:get log_type_audit
sudo -u www-data php occ config:system:get logfile_audit
```

A key that is not set prints nothing and returns a non-zero exit code: that is an answer, not an error.

```bash
ls -l /var/log/nextcloud/ /var/www/nextcloud/data/*.log 2>/dev/null
df -h /var/log
systemctl is-active rsyslog; rsyslogd -v | head -1
ls /etc/rsyslog.d/
```

To see the shape of existing lines without copying content out of the server:

```bash
tail -n 3 /var/log/nextcloud/audit.log | cut -c1-300
```

## Enabling the audit log

Plan the change, then run it in a maintenance window if the application policy requires one. Enabling an app is
not disruptive, but it adds one write per audited operation.

```bash
sudo -u www-data php occ app:enable admin_audit
sudo -u www-data php occ config:system:set log_type_audit --value=file
sudo -u www-data php occ config:system:set logfile_audit --value=/var/log/nextcloud/audit.log
```

Roll back:

```bash
sudo -u www-data php occ config:system:delete logfile_audit
sudo -u www-data php occ config:system:delete log_type_audit
sudo -u www-data php occ app:disable admin_audit
```

Before enabling, save the current values printed by the read-only checks. If your version does not know the
`*_audit` keys, `admin_audit` writes to the main log instead; in that case filter its lines (they carry the app
name) before forwarding.

## Forwarding the audit log

The SIEM already listens for Linux syslog on TCP 1519 (`kit/linux-omni.sh` configures the sender). A second file
is forwarded with the `imfile` module and a distinct program name:

```text
# /etc/rsyslog.d/61-nextcloud-audit.conf
module(load="imfile" PollingInterval="10")

input(type="imfile"
      File="/var/log/nextcloud/audit.log"
      Tag="nextcloud-audit:"
      Severity="info"
      Facility="local6"
      PersistStateInterval="200"
      reopenOnTruncate="on")

if ($programname == "nextcloud-audit") then {
    action(type="omfwd" target="siem.example.com" port="1519" protocol="tcp"
           TCP_Framing="octet-counted" KeepAlive="on" action.resumeRetryCount="-1"
           queue.type="LinkedList" queue.filename="omni_nc_audit" queue.saveOnShutdown="on")
    stop
}
```

Check the syntax, then reload:

```bash
rsyslogd -N1
systemctl restart rsyslog
logger -t nextcloud-audit "forwarding test"
```

Roll back by deleting `/etc/rsyslog.d/61-nextcloud-audit.conf` and restarting rsyslog; the state file under
`/var/spool/rsyslog` can stay.

The lines arrive in the `OMNI - Linux` stream. They are stored unparsed until a normalization rule maps them to
the data-loss schema; the audit file must be readable by the rsyslog user (group `adm` or an ACL, never world-readable).

```mermaid
flowchart LR
  U[Users and sync clients]:::src --> W[WAF reverse proxy]:::ingest
  W --> N[Nextcloud]:::src
  W -->|access log| S[(OMNI - BunkerWeb)]:::store
  N -->|audit.log| R[rsyslog imfile]:::ingest
  R -->|TCP 1519| L[(OMNI - Linux)]:::store
  S --> D[Download and share detections]:::detect
  L --> D
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

## Optional read-only service account

The sharing API returns the shares **of the authenticated user**. A non-administrator account therefore cannot
list everyone's shares, and an administrator account is more privilege than a collector should hold. For that
reason the audit log is the recommended source of share events, and the account below is optional: it only
serves to read the shares of a few designated service folders.

1. Create a dedicated user with no administrator or sub-administrator role and no group beyond the folders it must read.
2. Create an app password for it under **Settings > Security > Devices & sessions** and give the collector only that token. Set a long random account password that nobody knows, or restrict the account to the collector's source address.
3. Store the app password on the SIEM host, root-only, and reference it by file name from the collector:

   ```bash
   install -d -m 0700 /etc/omni-siem/secrets/dlp
   install -m 0600 /dev/null /etc/omni-siem/secrets/dlp/nextcloud-ocs.token
   ```

4. Test with a read-only request (GET only):

   ```bash
   curl -sS -H 'OCS-APIRequest: true' -u "svc-dlp:$(cat /etc/omni-siem/secrets/dlp/nextcloud-ocs.token)" \
        'https://cloud.example.com/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json' | head -c 400
   ```

5. Roll back by deleting the user in Nextcloud and the secret file.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Nothing in `OMNI - Linux` after the change | rsyslog cannot read `audit.log` | Check group and mode; `rsyslogd -N1`; look at `journalctl -u rsyslog` |
| Audit lines also in the main log | Key names differ in this version | Re-run the read-only checks and adapt the keys |
| Public-link downloads without a user | Expected for the WAF source | Use the audit log to find who created the link |
| Duplicate lines after a log rotation | `imfile` re-reads a rotated file | Keep `reopenOnTruncate` and rotate with `copytruncate` or `postrotate` reload |

## Security notes

- Use an app password, never an account password, and keep it in a root-only file.
- Collectors are GET-only: the data-loss module observes and never acts on a share.
- The audit file contains user names and file paths: restrict its permissions and keep the retention aligned with
  the staff information notice.

## Related

- [File-server collection](collection-file-servers.md)
- [Agent kit](../agent-kit.md)
- [Security model](../security-model.md)

---
<p align="center"><a href="../README.md">Documentation hub</a></p>
