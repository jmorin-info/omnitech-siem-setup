# Attack paths

> oms-graph rebuilds, from logon telemetry the SIEM already collects, how an attacker holding one workstation could reach the crown jewels, and tells you which single fix removes the most routes.

| | |
|---|---|
| **Audience** | SOC analyst · Security architect · Platform admin |
| **Components** | `oms-graph` (Python package in `oms-graph/`) · `oms-graph.timer` (daily analysis) · `oms-graph-respond.timer` (every 15 minutes, audit only) · installer `89-attack-graph.sh` · console page **Attack paths** |
| **Configuration** | `/etc/oms-graph/config.yaml` · artifact `/var/lib/omni-mobile/attack-graph.json` |

![Attack-path map in the SOC console](assets/screenshots/attack-paths.png)

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [The model](#the-model)
- [What the analysis computes](#what-the-analysis-computes)
- [Reading the map](#reading-the-map)
- [Remediation guidance](#remediation-guidance)
- [Graduated response](#graduated-response)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Most domain compromises follow the same pattern: a user workstation is compromised, an administrator's credentials are found in its memory because that administrator once logged on there, and those credentials open the next host, up to a domain controller. Alerts tell you when this happens; an exposure graph tells you **before**, by showing which credential exposures make it possible.

oms-graph is **passive and defensive**:

- It needs no directory probe and no agent: it reads Windows logon events already indexed in OpenSearch.
- It never changes anything. Its outputs are a JSON artifact for the console and informational GELF events.
- It turns the graph into a short to-do list: tiering violations (root causes), chokepoints (where one fix cuts many routes) and decoy placements.

## How it works

```mermaid
flowchart LR
  win["Windows security logs<br/>4624 · 4672 · 4769"]:::src
  os[("OpenSearch<br/>omni-* indices")]:::store
  an["oms-graph analyze<br/>daily timer"]:::proc
  art[("attack-graph.json")]:::store
  console["SOC console<br/>Attack paths page"]:::ui
  gelf["GELF :12201<br/>event_source=attack_path"]:::ingest
  resp["oms-graph respond<br/>every 15 min, audit only"]:::respond
  decoys[("Decoy register<br/>deception-decoys.csv")]:::store

  win --> os --> an
  decoys --> an
  an --> art --> console
  an -->|"--push"| gelf
  art --> resp
  resp -->|"sentinel_response"| gelf

  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

1. `oms-graph.timer` starts `oms-graph.service` 12 minutes after boot, then every 24 hours. Exposure changes slowly; a daily run is enough.
2. The service runs `python -m oms_graph.run analyze --push --config /etc/oms-graph/config.yaml`, which queries OpenSearch over the configured window (14 days by default).
3. It builds the graph, computes the analysis, reads the decoy register to mark placements already covered, and adds a data-exposure lens from Kerberos service tickets.
4. It writes `/var/lib/omni-mobile/attack-graph.json`, read by the console (`GET /m/api/attack-graph`), and with `--push` sends each foothold-to-jewel path as an informational GELF message.

## The model

The graph has two kinds of edges, both derived from Windows security events:

| Edge | Source event | Meaning |
|---|---|---|
| **HasSession** (`account → host`) | 4624 with logon type 2, 10 or 11 (console, RDP, cached interactive) | The account's credentials are exposed on this host: whoever controls the host can harvest them. |
| **AdminTo** (`account → host`) | 4672 (special privileges assigned) | The account administers this host: whoever holds the account controls the host. |

Propagation follows the attacker: **control a host ⇒ harvest every account with a session on it; hold an account ⇒ control every host it administers.** A breadth-first search from each foothold, up to `max_path_hops` steps, yields every reachable jewel and the shortest route to it. With `stop_at_jewels: true`, a reached jewel is a terminus, so a domain controller is never reported as a chokepoint of itself and blast radii do not saturate.

Node types come from configuration:

- **Footholds**: hosts whose name contains one of the `footholds` substrings (typically user workstation prefixes such as `ws-`). They are where an intrusion most likely starts.
- **Crown jewels**: hosts matching a `crown_jewels` entry, each with a label and a tier. **Tier 0** means control of the domain (domain controllers, PKI, hypervisors, backups, the EDR console that can push tasks to domain controllers). **Tier 1** means business data and services.
- **Account classes**: `privileged` and `management` by prefix or exact name; everything else is `user`.

Noise reduction:

- Machine accounts (`*$`), system and virtual accounts (`SYSTEM`, `DWM-*`, `UMFD-*`, `IUSR`, service instances…) are never traversed.
- An account that administers more than `ubiquitous_admin_hosts` hosts (RMM, sync, deployment accounts) would link everything to everything. It is removed from lateral paths and reported separately as a **single point of failure**.

## What the analysis computes

| Output | Question it answers |
|---|---|
| `stats` | Size of the graph: hosts, accounts, jewels, footholds, footholds reaching Tier 0, distinct routes, tiering violations, shortest path. |
| `jewel_groups` / `jewel_exposure` | For each jewel (grouped by label): how many footholds reach it and in how few hops. |
| `routes` / `path_graph` | The distinct routes, aggregated (footholds grouped by first relay, jewels by label), ready to draw. |
| `tier_violations` | Tier 0 administrators with an interactive session outside Tier 0: the root cause of most routes. |
| `chokepoints` | Accounts and hosts that sit on the most foothold-to-jewel pairs, with a suggested fix. |
| `blast_radius` | If this entity is compromised, how many hosts and which jewels become reachable. |
| `foothold_risk` | Workstations closest to Tier 0 and the privileged sessions that make them so. |
| `single_points_of_failure` | Ubiquitous management accounts (administrators of more than `ubiquitous_admin_hosts` hosts). |
| `decoy_recommendations` | Where a decoy credential would intercept the most routes, marked `already_covered` when the register already lists it. |
| `data_exposure` | Accounts that requested Kerberos service tickets (event 4769) for a jewel: a data-access view distinct from the control graph. |

## Reading the map

The **Attack paths** page shows the summary cards, then the map, then the ranked lists.

- **Columns** follow the route: footholds on the left, identities and relay hosts in the middle, crown jewels on the right. A column header labels each band.
- **Nodes**: workstation groups (blue squares, labelled with the workstation or the number of workstations), privileged accounts (red), standard accounts (grey), relay hosts (blue), Tier 0 jewels (red diamonds), Tier 1 jewels (amber diamonds). Chokepoints are drawn larger.
- **Edges**: a dashed amber line is a **session** (credentials exposed on that host); a solid red line is **admin rights**.
- **Target chips** above the map filter the routes to one jewel group; the number is the shortest path in hops.
- **Click a node** to highlight every route through it; click the background to reset.

Read a route from left to right as a sentence: *"From any of these 4 workstations, an attacker harvests `adm-alice` (who logged on there), and `adm-alice` administers the domain controllers."*

Below the map:

- **Tiering violations — root cause**: each Tier 0 administrator, the jewels it administers and the hosts where its credentials are exposed (workstations first).
- **Chokepoints — fix here first** and **Most exposed workstations**: click an entry for the graduated-response preview of that entity.

## Remediation guidance

Fix in this order; each step removes routes for every foothold at once.

1. **Tiering violations.** A Tier 0 account must never log on interactively outside Tier 0. Use dedicated admin workstations, deny interactive and RDP logon of Tier 0 accounts on workstations and servers by policy (`Deny log on locally`, `Deny log on through Remote Desktop Services`), and add those accounts to *Protected Users*.
2. **Chokepoints.** For an account: split its rights, remove local administrator rights it does not need, or convert a service account to a group managed service account. For a host: remove administrators that do not belong there and stop privileged logons on it.
3. **Single points of failure.** Ubiquitous management accounts need a privileged access solution, credential rotation and logon restrictions; they are reported separately because a compromise is immediate everywhere.
4. **Exposed workstations.** Clear cached credentials and stop privileged helpdesk logons on them (use remote tools that do not leave reusable credentials).
5. **Decoys.** Place a decoy credential on the recommended workstation so the first attempt to reuse it raises a high-confidence alert.

The next daily run shows the effect: fewer routes, longer shortest path, violations gone. Sessions remain in the window for `window` days, so a fix appears fully after one window.

## Graduated response

`oms-graph respond` combines a triggered decoy (or a simulated compromise) with the graph context and proposes a graded plan:

| Grade | Condition | Proposed steps |
|---|---|---|
| Critical | The entity reaches a jewel, or is a chokepoint with a blast radius of 10 hosts or more | Isolate the source host, block the source IP through the SOAR feed, disable the account and reset its password (account steps are recommendations only) |
| High | A decoy fired, or blast radius of 5 hosts or more, or a chokepoint | Isolate the source host, reset the account password (recommendation) |
| Moderate | Anything else | Watch the entity |

`oms-graph-respond.timer` runs `respond --push` 14 minutes after boot and then every 15 minutes: it grades triggered decoys from the last `trigger_window` and audits each plan as GELF (`event_source=sentinel_response`). **It never executes anything.** The console's response preview runs `respond --simulate <entity> --json`, also without execution.

> [!CAUTION]
> Real execution needs four locks at once: `response.dry_run: false`, the matching `auto_<action>: true`, the environment variable `OMNI_SENTINEL_ARM=1`, and the `--execute` flag on a manual run. Identity actions (disable account, reset password) always remain recommendations, and any target containing a `comanaged_markers` string is forced into dry-run.

## Configuration

`89-attack-graph.sh` installs `oms-graph/config.yaml` to `/etc/oms-graph/config.yaml` only if that file does not exist, so site edits survive updates. Replace the shipped jewel and foothold patterns with your own naming.

```yaml
crown_jewels:
  - { match: "dc0",        label: "Domain controllers", tier: 0 }
  - { match: "srv-backup", label: "Backup server",      tier: 0 }
  - { match: "srv-sql",    label: "Finance database",   tier: 1 }
footholds: ["ws-"]
```

| Key | Default | Description |
|---|---|---|
| `opensearch.url` / `opensearch.index` | `http://127.0.0.1:9200` / `omni-*` | Where logon events are read. |
| `gelf.host` / `gelf.port` / `gelf.proto` | `127.0.0.1` / `12201` / `http` | GELF input for `attack_path` and `sentinel_response` events. |
| `state_dir` | `/var/lib/oms-graph` | Working directory. |
| `window` | `14d` | Observation window for edges (override with `--window`). |
| `graph.session_logon_types` | `["2", "10", "11"]` | 4624 logon types that expose credentials (console, RDP, cached interactive). |
| `graph.ubiquitous_admin_hosts` | `35` | Above this number of administered hosts, an account is a single point of failure, excluded from lateral paths. |
| `graph.max_path_hops` | `6` | Maximum propagation depth. |
| `graph.stop_at_jewels` | `true` | Do not propagate through a reached jewel. |
| `system_accounts` | `SYSTEM`, `ANONYMOUS LOGON`, `LOCAL SERVICE`, `NETWORK SERVICE`, `IUSR`, `-` and localized names | Accounts never traversed. |
| `system_account_patterns` | `*$*`, `dwm-*`, `umfd-*`, `iusr*`, `mssql*`, … | Case-insensitive wildcards for virtual accounts. |
| `classes.privileged` | prefixes `adm-`, `adm_`, `admin-`, `a-`; exact `administrator`, `krbtgt`, … | Privileged account class (drawn red). |
| `classes.management` | prefixes `svc_`, `svc-`, `msol_`, `aad_`, `adsync`, … | Management and service account class. |
| `crown_jewels` | *(site specific)* | List of `{match, label, tier}`: lower-case host-name substring, display label, tier 0 or 1. |
| `footholds` | *(site specific)* | Host-name substrings of likely initial footholds. |
| `response.dry_run` | `true` | Global dry-run for `respond`. |
| `response.auto_isolate_ninjaone` / `response.auto_block_fortigate` | `false` / `false` | Per-action arming (still requires `OMNI_SENTINEL_ARM=1` and `--execute`). |
| `response.comanaged_markers` | *(site specific)* | Target substrings always forced into dry-run. |
| `response.fortigate.soar_url` / `soar_hits` | `http://127.0.0.1:8088/block` / `10` | IP blocks are delegated to the SOAR feed (no firewall credentials here). |
| `response.ninjaone.*_env` | `OMS_NINJA_URL`, `OMS_NINJA_CLIENT_ID`, `OMS_NINJA_SECRET` | Names of the environment variables holding the RMM API settings. |
| `response.triggers` | `decoy_identity`, `decoy_kerberoast`, `canary_token` | Detections that trigger grading. |
| `response.trigger_window` | `24h` | Look-back for triggers. |
| `output.top` | `12` | Entries per ranking (chokepoints, blast radius, workstations). |
| `output.routes` | `16` | Maximum aggregated routes (console map and GELF). |
| `output.decoy_registry` | `/etc/graylog/lookup/deception-decoys.csv` | Decoys already in place. |
| `output.artifact` | `/var/lib/omni-mobile/attack-graph.json` | JSON read by the SOC console. |
| `output.push_threshold_hops` | `3` | Path length threshold used when pushing paths as GELF. |

GELF path events carry `_exposure_from`, `_exposure_jewel`, `_exposure_label`, `_exposure_hops` and `_exposure_chain`. They describe posture, so they have **no** `alert_tag` and never raise a recurring alert.

## Operating it

1. Install or update (idempotent: virtual environment, configuration if absent, systemd units, routing of the new event sources to the internal SIEM stream):

   ```bash
   bash 89-attack-graph.sh
   ```

2. Edit `/etc/oms-graph/config.yaml`: crown jewels, footholds, account classes.
3. Run an analysis by hand and read the summary:

   ```bash
   cd /opt/omni-siem/repository/oms-graph
   .venv/bin/python -m oms_graph.run analyze --config /etc/oms-graph/config.yaml
   ```

   Without `--push`, nothing is sent to Graylog; the artifact is still written.
4. Check the timers:

   ```bash
   systemctl list-timers 'oms-graph*'
   journalctl -u oms-graph.service --since today
   ```

5. Preview the response to a hypothetical compromise (tabletop exercise):

   ```bash
   .venv/bin/python -m oms_graph.run respond --simulate ws-fin-042 --config /etc/oms-graph/config.yaml
   ```

> [!TIP]
> After a hardening change, run step 3 again rather than waiting for the timer, and compare *Distinct routes* and *Shortest path* on the console.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Console shows *unavailable* on **Attack paths** | Artifact missing or unreadable | Run `89-attack-graph.sh`, then the analysis by hand; check `output.artifact` and file permissions. |
| The analysis logs that no edge was extracted and exits with code 2 | OpenSearch unreachable or no 4624/4672 events in the window | Check `opensearch.url`, the Windows collection, and that logon events are indexed. |
| No route at all | Jewel or foothold patterns do not match your host names | Compare `crown_jewels.match` and `footholds` with real host names (lower case, substring). |
| Everything links to everything | A management account is below `ubiquitous_admin_hosts` | Lower the threshold so the account is reported as a single point of failure instead. |
| A fixed violation is still shown | Old sessions are still inside `window` | Wait one window, or run with a shorter `--window` to confirm. |
| Decoy recommendation already in place | Register not updated | Add the decoy to `output.decoy_registry`. |

## Security notes

- The analysis is read-only. It queries OpenSearch and writes a local JSON file; the response timer only audits.
- The artifact lists privileged accounts and where their credentials are exposed: it is sensitive. Keep it readable only by the console backend; the console shows it to authenticated users only.
- Do not commit site jewel and foothold names to a public fork; keep them in `/etc/oms-graph/config.yaml`.
- Execution of response actions is locked by four independent switches; identity actions are never automated.

## Related

- [SOC console](soc-console.md): the **Attack paths** page and the entity file.
- [Response and SOAR](response-and-soar.md): graduated response and the SOAR blocklist.
- [Documentation hub](README.md)

---
<p align="center"><a href="soc-console.md">← Previous: SOC console</a> · <a href="README.md">Documentation hub</a> · <a href="response-and-soar.md">Next: Response and SOAR →</a></p>
