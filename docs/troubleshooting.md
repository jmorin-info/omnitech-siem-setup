# Troubleshooting

> Symptom, likely cause and fix for the problems seen most often across collection, indexing, alerting, the console, backups and response.

| | |
|---|---|
| **Audience** | Platform admin · SOC analyst · Integrator |
| **Components** | All |
| **Configuration** | `00-vars.env`, `/etc/omni-siem/`, Graylog and OpenSearch settings |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [First reflexes](#first-reflexes)
- [Collection: a source stops sending](#collection-a-source-stops-sending)
- [Indexing: messages lost or invisible](#indexing-messages-lost-or-invisible)
- [Alerting: too many or too few](#alerting-too-many-or-too-few)
- [Console and authentication](#console-and-authentication)
- [Backups, capacity and response](#backups-capacity-and-response)
- [After a purge](#after-a-purge)
- [Graylog API pitfalls](#graylog-api-pitfalls)
- [Related](#related)

## Overview

This page is cross-cutting. Each component guide also ends with its own troubleshooting table; start here when you do
not know which component is at fault. Commands run as root on the SIEM host unless stated otherwise.

## How it works

Work along the event path and stop at the first stage that fails:

```mermaid
flowchart LR
    A["1. Source sends?"] --> B["2. Port open and input running?"]
    B --> C["3. Pipeline parses and routes?"]
    C --> D["4. Indexed without failures?"]
    D --> E["5. Definition matches?"]
    E --> F["6. Triage mails or digests?"]

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class A src
    class B ingest
    class C proc
    class D store
    class E detect
    class F respond
```

## First reflexes

```bash
# Overall health, read-only
python3 /opt/omni-siem/repository/tools/omni-healthcheck.py

# Failed Omni units and timers
systemctl --failed --no-legend | grep -E 'omni-|oms-'
systemctl list-timers 'omni-*' 'oms-*' --no-pager

# Journal of one collector or robot
journalctl -u omni-m365-fetch -n 50 --no-pager

# Cluster state and indexing failures (loopback only)
curl -s http://127.0.0.1:9200/_cluster/health?pretty
```

Is a host still sending? Search `source:<hostname>` over the last 15 minutes in Graylog or in the console.

## Collection: a source stops sending

| Symptom | Likely cause | Fix |
|---|---|---|
| Windows **Security** channel silent while other channels arrive | Event ID list too long in `winlogbeat.yml` (more than about 23 expressions gives `ERROR_EVT_INVALID_QUERY`) | Use ranges (`4624-4799`), never a flat list; redeploy the [agent kit](agent-kit.md) |
| A host no longer appears at all | Agent stopped, or port 5044 blocked | On the host: `Get-Service winlogbeat`; `Test-NetConnection <SIEM_FQDN> -Port 5044`; check `NET_BEATS` |
| Firewall logs carry only one UTM type | Security profiles not attached to the firewall policies | Attach the profiles; see the reference snippets in `fortigate/` |
| Firewall `source` is an address instead of the device name | Normalization rule not in the pipeline | Rerun `12-graylog-pipelines.sh`; check that the source-host rule is connected |
| Events "in the future" or shifted | Timestamp not taken from the device time | The pipeline sets `timestamp` from `eventtime`; check the rule is connected and the device clock (NTP) |
| vSphere messages present but without `host` or `event_action` | A pipeline stage set to `match either` with a single conditional rule blocks the rest | Keep normalization rules in the same stage |
| Microsoft 365 volume very low | Collector failing, or cursor not replayed after a purge | `journalctl -u omni-m365-fetch -u omni-m365-activity`; reset the cursor in `/var/lib/omni-m365/state.json` |
| ESET input empty while the console sends | Port redirection 514 to `ESET_PORT` missing, or syslog disabled in ESET PROTECT | Check the redirection on the network path and the ESET syslog export |
| ESET messages received but not parsed | Non-JSON format or syslog prefix kept | The pipeline strips everything before the first `{`; enable JSON output in ESET |
| Web or vault logs land in the "Windows other" stream | Filebeat sources share Beats 5044 and are routed by `filebeat_event_source` | Set `filebeat_event_source` in the Filebeat configuration of that source |
| `src_hostname` empty on internal firewall logs | DHCP attribution collector failing | `systemctl status omni-fortidhcp-fetch.timer`; check its read-only token; set `FORTI_DHCP_ENABLED='0'` on a site without it |
| A source is silent and nobody noticed | Silent-source detection not tuned | `omni-source-watchdog` watches per-source freshness and `omni-collect-health` flags hosts silent for `COLLECT_GO_DARK_HOURS`; the console lists the sources in `SOC_EXPECTED_SOURCES` |

## Indexing: messages lost or invisible

| Symptom | Likely cause | Fix |
|---|---|---|
| Indexer failures above 0 (Graylog: System, Indexer failures) | A typed field rejected, for example `src_ip` set to `N/A` or `ip:port` | Fix it at the source or in the pipeline; never relax the mapping |
| Search empty while logs arrive | Index ranges not recalculated after a manual operation | `curl -u admin -X POST <GRAYLOG_API_URL>/system/indices/ranges/rebuild` |
| A source older than its retention disappeared | Expected: retention per index set | See [Platform operations](platform-operations.md) for the retention table |
| OpenSearch red right after a restart | Normal for a few minutes while shards recover | Wait; migration errors during that window are harmless if indexing failures stay empty |

## Alerting: too many or too few

| Symptom | Likely cause | Fix |
|---|---|---|
| Storm of identical mails | Grace period too short, no grouping key, or service failures counted as brute force | Rerun `21-alert-hygiene.sh` (grace of at least 60 minutes, keys per account or address, service logon types excluded) |
| Every alert arrives by mail, not only critical ones | A definition notifies mail directly instead of the triage notification | Point mailing definitions at the triage notification created by `38-alert-triage.sh` |
| No mail at all | Triage notification removed, `omni-alert-triage` down, or SMTP relay unreachable | `systemctl status omni-alert-triage`; check `SMTP_RELAY`, `SMTP_PORT`, `SMTP_STARTTLS` |
| Chat channel receives nothing | The webhook flow is throttled or broken; Graylog still receives `202` | Check the run history on the chat platform side, not in Graylog |
| A detection never fires | The stream does not route the source, or a grouping key has no field specification | Check the stream rules; every key needs a matching field specification |
| One incident counted several times | Duplicate kill-chain correlation | Check `omni-incident-correlate` and `oms-xdr` deduplication |
| Recurring false positives | Detection too broad | Add a targeted exclusion in the pipeline or a site false-positive signature in `/etc/omni-siem/fp-signatures.json`; see [Triage and alerting](triage-and-alerting.md) |

## Console and authentication

| Symptom | Likely cause | Fix |
|---|---|---|
| `invalid credentials` for a directory account | Port 636 blocked between the SIEM and the domain controllers, so the LDAPS backend was not created | Open 636, then `bash 33-ldaps-auth.sh` |
| Directory login refused for an administrator | Wrong group DN in `LDAP_REQUIRED_GROUP_DN` | Get the exact DN with `ldapsearch … memberOf`; the group may be outside `CN=Users` |
| `503 Authentication service unavailable` for everyone | The root CA that signs the domain controller certificates is missing from the Graylog trust store, often after a PKI renewal | Import the new root into the trust store used by Graylog and restart Graylog in a maintenance window |
| Console unreachable or `JSON.parse` loop | TLS or `http_publish_uri` misconfigured | `http_publish_uri` must use the FQDN; the CA must be in the Graylog trust store |
| Console shows stale data with a banner | Backend or OpenSearch unavailable; the console falls back to cache | `systemctl status omni-mobile-api`; see [SOC console](soc-console.md) |

## Backups, capacity and response

| Symptom | Likely cause | Fix |
|---|---|---|
| Configuration backup fails on the share | CIFS mount refused or port 445 blocked | Check the credentials file (mode `0600`) and the firewall path; set `BACKUP_LOCAL_ONLY="1"` only as a temporary measure |
| The data volume fills up | Abnormal volume from one source | `omni-disk-guard` alerts at 80 %; find the source, then review retention |
| Logstash restarts in a loop after an update | The package update removed the `logstash-output-gelf` plugin | `JRUBY_OPTS="-J-Xmx2g" logstash-plugin install logstash-output-gelf`; `oms-maj-siem` does it automatically |
| Bursts of `connection reset` on the Beats input | An RMM health script runs `winlogbeat test output` on the fleet | Harmless; filter the message in `log4j2.xml` if needed |
| The firewall does not read the blocklist over HTTPS | The site root CA is missing from the firewall | Import the CA on the firewall |
| SOAR does not protect the VPN portal | Traffic to the appliance itself is not filtered by forward policies | Use a local-in policy on the firewall |
| A certificate is close to expiry | – | `omni-cert-check` alerts; `omni-cert-renew` renews the console certificate when configured |

See [Backup and restore](backup-and-restore.md) and [Response and SOAR](response-and-soar.md) for details.

## After a purge

| Symptom | Detail | Fix |
|---|---|---|
| Everything looks empty over 24 hours or 7 days | Expected: history was deleted and agents do not replay it | Look at a window starting after the purge |
| Dashboards empty right after a purge | Derived widgets wait for robots to run again | `53-purge-clean.sh` chains `54-post-purge-repopulate.sh` (range rebuild, Microsoft 365 re-fetch, robot runs) |
| UEBA, NDR or vulnerability views partly empty | Baselines need fresh data | Wait for data to accumulate |

> [!WARNING]
> `53-purge-clean.sh` deletes indexed messages. Run it only deliberately, never from a loop, and only after a snapshot.

## Graylog API pitfalls

- Entities are matched by title in the provisioning scripts: renaming an entity in the UI makes the next run create a
  duplicate. Rename through the API by identifier.
- Event definitions are paginated; use `event_def_exists`, `event_def_id` or `all_event_defs` from `lib-graylog.sh` instead of a single request.
  When a page cannot be read (HTTP error, answer without a list) they fail instead of returning a short list, and an installer stops
  with "event definitions could not be listed" rather than creating duplicates: check the Graylog API, then run it again.
- Graylog 7 wraps some API answers in an envelope and may answer `202` before the action completes; the helpers retry
  and unwrap.

## Related

- [Platform operations](platform-operations.md)
- [Security model](security-model.md#troubleshooting)
- [Site configuration](site-configuration.md)

---
<p align="center"><a href="security-model.md">← Previous: Security model</a> · <a href="README.md">Documentation hub</a> · <a href="testing.md">Next: Testing →</a></p>
