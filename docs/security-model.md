# Security model

> What Omni SIEM protects, against whom, and the controls that keep the monitoring platform itself from becoming the weakest link.

| | |
|---|---|
| **Audience** | Security reviewer · Platform admin |
| **Components** | nginx, nftables, systemd sandboxing, `omni-integrity`, `omni-integrity-verify`, `omni-drift-check`, `omni-siem-coherence`, `scan-depot.sh` |
| **Configuration** | `NET_ADMIN`, `WEB_NET`, `LDAP_*`, `SOC_ADMINS`, `/etc/omni-siem/`, per-service files under `/etc/` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Threat model](#threat-model)
- [Network exposure](#network-exposure)
- [Authentication and authorization](#authentication-and-authorization)
- [Service sandboxing](#service-sandboxing)
- [Secrets handling](#secrets-handling)
- [Log integrity](#log-integrity)
- [Encryption at rest](#encryption-at-rest)
- [Drift and coherence monitoring](#drift-and-coherence-monitoring)
- [Guarded automation](#guarded-automation)
- [Personal data](#personal-data)
- [Compliance mapping](#compliance-mapping)
- [Troubleshooting](#troubleshooting)
- [Related](#related)

## Overview

A [SIEM](glossary.md#siem) concentrates the most sensitive telemetry of an organization and holds credentials for many
systems. An attacker who controls it can read everything, blind the defenders by deleting or silencing logs, and abuse
its response actions. Omni SIEM is therefore designed so that:

1. nothing is reachable that does not need to be;
2. a bug in one service does not give control of the host;
3. tampering with logs or configuration is detectable;
4. automated actions cannot be turned against the organization;
5. secrets never leave the server, and never enter the repository.

## How it works

```mermaid
flowchart LR
    subgraph EDGE["Edge"]
        NFT["nftables<br/>per-source allow rules, policy drop"]
        NGX["nginx<br/>TLS, headers, CSP, rate limits"]
    end
    subgraph AUTH["Identity"]
        LDAP["Graylog LDAPS<br/>default role Reader"]
        CAPI["Console login<br/>rate limited, SOC_ADMINS"]
    end
    subgraph HOST["Host"]
        SBX["systemd sandboxing<br/>no capabilities, read-only FS"]
        SEC["Secrets<br/>0600 root files"]
    end
    subgraph WATCH["Tamper evidence"]
        INT["omni-integrity<br/>HMAC hash chain"]
        DRF["omni-drift-check<br/>omni-siem-coherence"]
    end
    subgraph ACT["Guarded actions"]
        SOAR["omni-soar<br/>exclusions, limits, expiry"]
    end
    NFT --> NGX --> LDAP
    NGX --> CAPI
    SBX --> SEC
    INT --> DRF
    CAPI --> SOAR

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class NFT,NGX ingest
    class LDAP,CAPI ui
    class SBX,SEC store
    class INT,DRF detect
    class SOAR respond
```

## Threat model

| Threat | Example | Main controls |
|---|---|---|
| Remote attacker on the network | Exploits the web interface or an input | Default-deny firewall, loopback-only services, TLS, rate limits, no Internet exposure by default |
| Malicious log content | Crafted fields aimed at the console or the language-model triage | Strict console [CSP](glossary.md#csp) without inline script, output encoding, triage decisions limited to "mail or not" |
| Compromised Omni service | Remote code execution in a robot | systemd sandboxing: no capabilities, read-only file system except declared paths |
| Malicious or careless insider | Deletes or edits logs, disables detections | [HMAC](glossary.md#hmac) integrity chain with an off-box copy, drift and coherence watchdogs, least-privilege Graylog roles |
| Silenced source | An attacker stops the log agent of a host | Source freshness watchdog (`omni-source-watchdog`), collection health robot |
| Abuse of automated response | Spoofed traffic makes SOAR block a partner | Exclusion lists, minimum hit counts, size limit, expiry, simulation mode |
| Theft of disks or backups | Disk replaced or lost | Optional [LUKS](glossary.md#luks) encryption of the data volume, encrypted backup archives |
| Secret leak through the repository | Token committed by mistake | `.gitignore`, pre-commit scan, documentation gate |

Out of scope: physical access to a running, unlocked server, and compromise of the hypervisor or of the root account.
Root on the SIEM host is fully trusted.

## Network exposure

- The host firewall is an [nftables](glossary.md#nftables) table `inet omni_siem` with a default `drop` policy, rendered
  from the site configuration by `tools/render-firewall.py`. Each input port is open only to the network or address
  declared for that source; SSH only to `NET_ADMIN`; HTTPS only to `WEB_NET`. Tables owned by other tools are kept.
- Graylog, OpenSearch, MongoDB and every Omni service listen on `127.0.0.1`. The complete port list is in
  [Architecture](architecture.md#network-and-ports).
- nginx terminates TLS, redirects HTTP to HTTPS and adds security headers (CSP, `X-Frame-Options`,
  `X-Content-Type-Options: nosniff`, `Referrer-Policy`, HSTS) to the console locations (`75-console-hardening.sh`).
- nginx rate-limit zones (`/etc/nginx/conf.d/omni-ratelimit.conf`): `omni_auth` at 30 requests per minute for
  authentication endpoints and `omni_api` at 5 requests per second for the console API, answering `429` beyond.

> [!CAUTION]
> Never add `0.0.0.0/0` to `WEB_NET` or `NET_ADMIN`. Publishing the SIEM interface on the Internet exposes the whole
> monitoring estate to password spraying and to every future Graylog vulnerability.

## Authentication and authorization

| Surface | Mechanism | Notes |
|---|---|---|
| Graylog UI and API | [LDAPS](glossary.md#ldaps) against the directory (`33-ldaps-auth.sh`), certificate verified against the site [CA](glossary.md#ca) | Read-only bind account (`LDAP_BIND_DN`); default role Reader; optional required group `LDAP_REQUIRED_GROUP_DN`. The local `admin` account remains as a break-glass account |
| SOC console | Graylog session validated by `omni-mobile-api` | Login attempts limited per client address (5 attempts per 15 minutes) in addition to the nginx zone |
| Console administration | `SOC_ADMINS` list | Administration actions are simulated first, need explicit authorization and are audited |
| SSH | Administration from `NET_ADMIN` only (firewall rule) | Prefer key-based authentication and disable password logins in `sshd_config` |

Grant analysts the least privilege that fits their role: Reader for consultation, dedicated roles for detection
engineers, administrator only for platform admins. See [SOC console](soc-console.md) for the console roles.

## Service sandboxing

`27-harden-services.sh` installs a `hardening.conf` drop-in for each `omni-*` and `oms-*` unit:

- empty `CapabilityBoundingSet` (not even `CAP_DAC_OVERRIDE`), so a compromised robot cannot read files root owns;
- read-only file system and read-only `/root`, with `ReadWritePaths` limited to measured writes. Profiles:

| Profile | Writable paths |
|---|---|
| STD | `/var/lib` (robot state) |
| WEB | STD + `/var/www/siem-kit`, group `www-data` |
| LOOKUP | STD + `/etc/graylog/lookup` (threat-intelligence and DHCP CSV files) |
| DOCS | STD + the ISO evidence output directory |
| BACKUPS | STD + `/var/backups/siem` |

- no kernel tunables or modules, and a system-call filter.

`omni-alert-triage`, `omni-soar` and `omni-mobile-api` ship their own drop-ins. `omni-backup-config` and
`omni-cert-renew` are not sandboxed because they mount a CIFS share or reload nginx; treat them as privileged.

The drop-ins are reversible: deleting `hardening.conf` and running `systemctl daemon-reload` restores the previous unit.

## Secrets handling

| Secret | Location | Mode |
|---|---|---|
| Site passwords (Graylog, MongoDB, OpenSearch, LDAP bind, backup passphrase) | `/opt/omni-siem/repository/00-vars.env` | `0600` root |
| Per-service tokens (triage, SOAR, collectors, modules) | `/etc/<service>/` or `/etc/default/omni-*` | `0600` or `0640` with a dedicated group |
| TLS private keys, MongoDB key file, Graylog password secret | `/etc/` | root only |
| Integrity HMAC key | `/root/` | root only |

- `install.sh --generate-secrets` creates missing technical secrets locally and keeps existing values.
- The SSH administration menu enters secrets masked and redacts known secrets from its logs.
- Module manifests reference secrets **by path**; secrets never appear in `integrations.json`.
- The repository contains only templates with placeholders (`CHANGEME`). `scan-depot.sh` runs as `pre-commit` and
  `commit-msg` hooks and blocks secret patterns. See [SECURITY.md](../SECURITY.md) for the leak procedure.

## Log integrity

A SIEM administrator can delete documents without leaving a trace in OpenSearch. `60-integrity.sh` adds open-source
tamper evidence:

1. **Daily register** (`omni-integrity`): for every index, the document count, size and UUID are written to a manifest.
2. **Hash chain**: each manifest includes the hash of the previous one and is signed with HMAC-SHA256 using a root-only
   key. Any retroactive rewrite breaks the chain.
3. **Off-box copy**: manifests are copied to a share outside the SIEM, so an insider cannot rewrite history on both sides.
4. **Attestation**: each run emits an event with `event_source:siem_integrity`; `omni-integrity-verify` re-verifies the
   chain and raises an event on a break.

Combine this with read-only Graylog roles for everyone who does not administer the platform.

## Encryption at rest

The installer does not encrypt disks; encryption is a separate, deliberate operation. The recommended layout is:

| Item | Recommendation |
|---|---|
| Container | LUKS2 on the data volume (`DATA_MOUNT`), `aes-xts-plain64`, 512-bit key, argon2id key derivation |
| Unlock | Keyslot bound to the [TPM](glossary.md#tpm) (`systemd-cryptenroll --tpm2-device=auto`, PCR 7) for unattended boot |
| Recovery | A recovery passphrase in a separate keyslot, stored only in the organization's password vault |
| Header | `cryptsetup luksHeaderBackup`, encrypted and stored off-box. `30-backup-config.sh` also archives the header nightly |

> [!WARNING]
> A corrupted LUKS header makes the volume unrecoverable even with the passphrase. Keep an off-box header backup and
> test the recovery passphrase after every hardware change.

This protects against disk theft, disposal and a stolen powered-off server. It does not protect a running server.

## Drift and coherence monitoring

| Timer | Checks | Output |
|---|---|---|
| `omni-drift-check` (weekly) | Snapshot repository and last success, recent backups, declared firewall ports missing from nftables, deployed executables differing from the repository, threat-intelligence lookups answering, versioned pipeline rules missing, uncommitted files | One GELF event per gap (`event_source=siem_drift`, `alert_tag=drift_ecart`) |
| `omni-siem-coherence` (every 5 minutes) | Saturated field-data cache or breakers, repeatedly failing definitions, dropped notifications, blocklist frozen or not read by the firewalls, Security log silent while Sysmon arrives | Coherence events and alerts |

Both are read-only. See [Platform operations](platform-operations.md) for their alerts.

## Guarded automation

- Automated blocking applies only to public addresses, after a minimum number of hits (`SOAR_MIN_HITS`), never to
  addresses in the exclusion lists (`SOAR_WHITELIST` and automatic exclusions), with a maximum list size (`SOAR_MAX`)
  and an expiry (`SOAR_TTL_HOURS`). New detections feed SOAR in simulation first.
- Identity and endpoint actions (account disabling, isolation) are recommendations validated by a human.
- The language-model layer of triage, when enabled, only decides whether a mail is sent. It never triggers an action.

See [Response and SOAR](response-and-soar.md).

## Personal data

Logs contain personal data (account names, addresses, access events) and fall under [GDPR](glossary.md#gdpr) or the
local equivalent:

- define retention per index set from legal and security needs, and document it (see
  [Platform operations](platform-operations.md));
- restrict access with roles; the console can redact identities on shared screens;
- record every external processor in the record of processing, including the language-model API if triage uses it;
- never copy real alerts into tickets, repositories or tests.

## Compliance mapping

Omni SIEM supports, among others, these [ISO 27001](glossary.md#iso-27001):2022 Annex A controls. The evidence
generator `68-iso-evidence.sh` (`omni-iso-evidence`, monthly) writes an evidence pack into
`docs/archives/preuves-iso/` on the server; packs are not committed.

| Control | Topic | How Omni SIEM contributes |
|---|---|---|
| A.5.7 | Threat intelligence | TI feeds, KEV, ATT&CK mapping |
| A.5.23 | Cloud services | Microsoft 365 and Entra ID monitoring |
| A.5.24 to A.5.27 | Incident management | Incident correlation, risk scoring, triage and routing, weekly and monthly reports |
| A.5.28 | Collection of evidence | Retained raw messages, integrity chain |
| A.8.2, A.8.3, A.5.18 | Privileged access | Monitoring of administrative accounts and privileged groups |
| A.8.7 | Malware protection | EDR and antivirus events, Defender tampering detections |
| A.8.8 | Technical vulnerabilities | Software inventory crossed with KEV (`omni-vuln-scan`) |
| A.8.9 | Configuration management | Daily configuration backup, drift check |
| A.8.12 | Data leakage prevention | Exfiltration, DNS tunneling, external sharing detections |
| A.8.13 | Information backup | Backup job monitoring, snapshots with restore tests |
| A.8.15 | Logging | Central collection, per-source retention, tamper evidence |
| A.8.16 | Monitoring activities | Detections, dashboards, UEBA, silent-source detection |
| A.8.17 | Clock synchronization | NTP on every host, consistent timestamps |
| A.8.20 to A.8.22 | Network security | Firewall traffic, segmentation, beaconing |

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| LDAPS login fails for everyone | Directory CA missing from the Graylog trust store, or bind password expired | Import the root CA into the trust store used by Graylog; update `LDAP_BIND_PASS` and rerun `33-ldaps-auth.sh` |
| Console answers `429` | Rate-limit zone reached | Wait, or check for a script polling the API; do not raise the limits without a reason |
| `siem_integrity` reports a broken chain | A manifest or index changed after signing | Follow your evidence-handling procedure: preserve the off-box copy, then investigate who changed what |
| A robot fails with `Read-only file system` | It writes outside its sandbox profile | Add the path to its profile in `27-harden-services.sh` after review, never remove the sandbox |
| `/data` not mounted after a hardware change | TPM measurements changed | Unlock with the recovery passphrase, then re-enroll the TPM keyslot |

## Related

- [Architecture](architecture.md#trust-boundaries)
- [SECURITY.md](../SECURITY.md)
- [Backup and restore](backup-and-restore.md)
- [Response and SOAR](response-and-soar.md)

---
<p align="center"><a href="soc-interactions.md">← Previous: SOC interactions</a> · <a href="README.md">Documentation hub</a> · <a href="troubleshooting.md">Next: Troubleshooting →</a></p>
