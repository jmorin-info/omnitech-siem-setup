# Threat intelligence

> How Omni SIEM downloads public indicator feeds, matches them against firewall, endpoint and DNS events in real time, and hunts back 90 days.

| | |
|---|---|
| **Audience** | SOC analyst · Detection engineer · Platform admin |
| **Components** | `omni-v5-ti-fetch.service` / `.timer`, pipeline "OMNI v5 - TI enrichissement", lookup tables `omni-v5-ti-*`, `tools/omni-v5-ti/v5_ti_build.py`, `tools/omni-v5-ti/v5_ti_retro.py`, legacy `omni-ti-feeds.timer` |
| **Configuration** | `/etc/default/omni-v5-ti-fetch`, `/etc/omni-v5-ti/threatfox.key`, `/etc/omni-v5-ti/exclusions.txt` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Feeds and lookup tables](#feeds-and-lookup-tables)
- [Enrichment fields](#enrichment-fields)
- [Detections fed by threat intelligence](#detections-fed-by-threat-intelligence)
- [Retro-hunt](#retro-hunt)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

An indicator of compromise (IOC) is only useful if it is checked against what the network
actually does. Omni SIEM refreshes five public feeds every two hours into Graylog lookup
tables, and pipeline rules stamp `ti_*` fields on every FortiGate, Sysmon or ESET message whose
IP, domain, URL or file hash is listed. Detections then decide which matches deserve an alert:
an inbound connection from a scanner that the firewall already denied is context, an outbound
connection *allowed* to a botnet controller is an incident.

## How it works

```mermaid
flowchart LR
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
  F[Feodo Tracker / ThreatFox / URLhaus /<br/>MalwareBazaar / Tor exit list]:::src --> X[omni-v5-ti-fetch<br/>every 2 h at :17]:::proc
  X --> T[(CSV lookup tables<br/>/etc/graylog/lookup/ti/)]:::store
  T --> P[Pipeline stage 19<br/>OMNI v5 - TI enrichissement]:::proc
  M[FortiGate / Sysmon / ESET messages]:::src --> P
  P --> E[ti_* fields on the message]:::proc
  E --> D[OMNI v5 - TI definitions]:::detect
  T --> R[v5_ti_retro.py<br/>90-day retro-hunt]:::detect
```

Safeguards in the fetcher:

- atomic writes (temporary file then rename in the same folder): Graylog never reads a half-written table;
- a minimum size per source; a source below it is rejected and its last valid version kept, so a
  table is never emptied by a failed download;
- shared infrastructure (code hosting, CDNs, file-sharing, URL shorteners) and the 20,000 most
  popular domains (Tranco list) are removed from the domain and host tables, because an IOC on
  such a platform cannot be judged at the DNS level; exact URLs stay in the URL table;
- the abuse.ch key is read from a root-only file at run time and never logged or passed on a command line.

## Feeds and lookup tables

| Feed | Content | Refresh | Lookup table |
|---|---|---|---|
| Feodo Tracker | Botnet C2 IP addresses (recommended and standard lists) | every run | `omni-v5-ti-ip` |
| ThreatFox | IPs, IP:port, domains, URLs and hashes with confidence | full export every 6 h, daily API delta in between | `omni-v5-ti-ip`, `omni-v5-ti-domaine`, `omni-v5-ti-hachage` |
| URLhaus | Online malware distribution URLs (recent 30 days) | every run | `omni-v5-ti-urlhaus-hote`, `omni-v5-ti-urlhaus-url` |
| MalwareBazaar | Malware sample hashes (recent export, kept 90 days) | every run | `omni-v5-ti-hachage` |
| Tor Project | Exit node list | every run | `omni-v5-ti-ip` |

Each table value is a `|`-separated record: source, type, malware family, confidence
(`haute`, `moyenne`, `faible`, `info`), ports, first-seen date, reference.

> [!NOTE]
> Without an abuse.ch key only Feodo Tracker and the Tor list are downloaded; the ThreatFox,
> URLhaus and MalwareBazaar definitions then stay silent. abuse.ch and the Tor Project publish
> these lists for free; register for an abuse.ch Auth-Key and follow each provider's terms of use.

### Legacy layer

`omni-ti-feeds.timer` (daily 05:15) still maintains the older table `ti-c2-ip.csv` used by the
"OMNI - Threat Intel IOC" pipeline and by the SSL-VPN malicious-login rule. It needs its own
`ABUSECH_AUTH_KEY`; without it, only a handful of Feodo addresses remain. The v5 tables supersede
it; its retirement is planned once the remaining rule reads `omni-v5-ti-ip`.
A source that does not answer keeps the previous table and is named in the run summary; the run still
exits 0 unless `OMNI_TI_FAIL_ON_ERROR=1` is set in `/etc/default/omni-ti-feeds`, in which case it exits 1
and the unit shows as failed.

## Enrichment fields

| Field | Set on | Meaning |
|---|---|---|
| `ti_match` | all matches | The value found in a table (IP, domain, URL or hash) |
| `ti_source` | all matches | `feodo`, `threatfox`, `urlhaus`, `malwarebazaar`, `tor` |
| `ti_type`, `ti_malware`, `ti_ref` | all matches | IOC type, malware family, feed reference |
| `ti_confiance` | all matches | Feed confidence |
| `ti_ioc_date` | all matches | First-seen date (`YYYY-MM-DD`), empty when the feed gives none |
| `ti_contexte` | DNS, web, file and ESET matches | `dns`, `web`, `eset_web`, `execution`, `fichier`, `eset` |
| `ti_direction` | FortiGate IP matches | `sortant` (internal host to listed IP) or `entrant` (listed IP to the site) |
| `ti_ioc_ports`, `ti_port_match` | FortiGate IP matches | Ports listed with the IOC, and whether the destination port is one of them |
| `ti_tag` | all matches | Always `omni_v5_ti` |

## Detections fed by threat intelligence

| Definition (prefix `OMNI v5 - TI :`) | Priority | Logic |
|---|---|---|
| connexion sortante AUTORISEE vers un C2 Feodo | 3 | Outbound FortiGate session to a Feodo address that was not denied |
| hachage malveillant EXECUTE sur un poste | 3 | Sysmon 1/7 hash in the hash table |
| connexion sortante autorisee vers une IP:port malveillante | 2 | ThreatFox/URLhaus IP with the listed port, medium or high confidence |
| connexion vers un C2 Feodo BLOQUEE | 2 | Outbound attempt denied by the firewall (infected host trying) |
| resolution DNS d'un domaine ThreatFox | 2 | Sysmon 22 or FortiGate DNS log, medium or high confidence |
| acces a un hote ou une URL URLhaus en ligne | 2 | DNS, web filter or ESET web access to an online URLhaus host or URL |
| hachage malveillant vu hors execution | 2 | Hash seen in a file event or an ESET detection |
| trafic sortant autorise vers un noeud de sortie Tor | 2 | Internal host reaching a Tor exit node (NTP excluded) |
| trafic entrant accepte depuis un noeud de sortie Tor | 1 | Inbound session from Tor accepted (informational) |

Inbound matches denied by the firewall (scanners) are enrichment only and never alert.
New or repaired TI definitions go through burn-in (`OMNI_RODAGE_REGLES`, see
[Detections](detections.md#burn-in-rollout-of-new-detections)).

## Retro-hunt

`tools/omni-v5-ti/v5_ti_retro.py` searches the retained messages (default 90 days) for the
current indicators, because `ti_*` fields exist only on messages processed after the rules
were installed. Findings are re-injected as `event_source:ti_retro` in the internal index and
reviewed by an analyst; they never trigger a mail by themselves.

## Configuration

| Key (`/etc/default/omni-v5-ti-fetch`) | Default | Description |
|---|---|---|
| `OMNI_V5_TI_LOOKUP` | `/etc/graylog/lookup/ti` | Output folder for the CSV tables |
| `OMNI_V5_TI_STATE` | `/var/lib/omni-v5-ti` | State (90-day store, Tranco list, optional SOAR list) |
| `OMNI_V5_TI_LOG` | `/var/log/omni-v5-ti/fetch.log` | Run log |
| `OMNI_V5_TI_KEYFILE` | `/etc/omni-v5-ti/threatfox.key` | abuse.ch Auth-Key (root only) |
| `OMNI_V5_TI_GELF` | `http://127.0.0.1:12201/gelf` | Status events (`event_source:ti_fetch`) |
| `OMNI_V5_TI_JOURS` | `30` | Window kept in the enrichment tables |
| `OMNI_V5_TI_JOURS_STORE` | `90` | Window kept for the retro-hunt |
| `OMNI_V5_TI_TF_FULL_H` | `6` | Hours between two full ThreatFox exports |
| `OMNI_V5_TI_SOAR_FEODO` | `0` | `1` publishes high-confidence Feodo addresses to a separate SOAR list (never the live blocklist) |

Site-specific exclusions (one value per line) go to `/etc/omni-v5-ti/exclusions.txt`
(template `tools/omni-v5-ti/exclusions.exemple.txt`).

A hash that a feed attributes to malware but that belongs to a genuine operating-system binary (a feed once listed the
SHA-256 of the Windows `regsvr32.exe`, raising one critical alert per workstation) is handled by a narrower list,
`/etc/omni-v5-ti/exclusions-systeme.csv` (template `tools/omni-v5-ti/exclusions-systeme.exemple.csv`). A line is kept only
when it carries signed evidence: a SHA-256, a file name, the publisher `Microsoft Windows`, the signature status `Valid` and
the date of the check, all obtained with `Get-AuthenticodeSignature` on a clean host. A refused line is ignored, counted in
the `ti_fetch` status event (`ti_excl_systeme_refus`) and named in the log; the other lines still apply. The hash is then
removed from the enrichment tables whichever feed carries it, and the feed itself stays fully in use.

## Operating it

1. Check the last run:
   ```bash
   systemctl list-timers omni-v5-ti-fetch.timer
   sudo tail -n 20 /var/log/omni-v5-ti/fetch.log
   ```
2. Dry run without writing tables: `sudo /usr/local/sbin/omni-v5-ti-fetch --simuler`.
3. Count today's matches by source in Graylog: `_exists_:ti_source` grouped by `ti_source` and `ti_direction`.
4. Roll back the TI layer (pipeline, rules, tables, definitions; the key is kept):
   `sudo bash tools/omni-v5-ti/retour.sh`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| A source shows "rejected, previous version kept" | Download below the minimum size | Check connectivity to the provider; the previous table stays in use |
| ThreatFox, URLhaus, MalwareBazaar disabled | No Auth-Key | Put the key in `/etc/omni-v5-ti/threatfox.key` (mode 600) |
| `ti_*` fields present but no alert ever | Only inbound denied matches (normal), or a context field missing | Group by `ti_direction`/`ti_contexte`; run the validator |
| Graylog logs one warning per message | A rule reads a lookup table that does not exist | Recreate the table or disconnect the rule |
| A popular site flagged | Platform abuse listed by a feed | Add the domain to `exclusions.txt`; it is already filtered if in the Tranco top 20,000 |

## Security notes

> [!WARNING]
> Never block on threat intelligence alone without review: feeds contain shared hosting
> addresses. The optional Feodo SOAR list is off by default and separate from the live blocklist.

- The key file is root-only and never printed; URLs containing it are never logged.
- Enrichment only adds fields; it never drops or rewrites the original message.

## Related

- [Detections](detections.md)
- [Triage and alerting](triage-and-alerting.md)
- [Response and SOAR](response-and-soar.md)

---
<p align="center"><a href="detections.md">← Previous: Detections</a> · <a href="README.md">Documentation hub</a> · <a href="triage-and-alerting.md">Next: Triage and alerting →</a></p>
