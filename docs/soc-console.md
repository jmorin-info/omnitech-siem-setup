# SOC console

> A responsive, installable web console that turns the SIEM's correlated incidents, detections and exposure data into a fast triage workspace for a small SOC team.

| | |
|---|---|
| **Audience** | SOC analyst · SOC administrator · Platform admin |
| **Components** | `omni-mobile-api` (Python backend, `127.0.0.1:8090`) · static assets in `/var/www/siem-soc` · nginx routes `/soc/` and `/m/api/` · `tools/deploy-console.py` |
| **Configuration** | `/etc/default/omni-mobile` · state under `/var/lib/omni-mobile/` |

![Overview page, dark theme](assets/screenshots/overview.png)

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Pages](#pages)
- [Analyst workflows](#analyst-workflows)
- [Site pages and widgets](#site-pages-and-widgets)
- [SOC indicators](#soc-indicators)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Installable app and offline use](#installable-app-and-offline-use)
- [Authentication and roles](#authentication-and-roles)
- [Administration space](#administration-space)
- [Content Security Policy design](#content-security-policy-design)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Graylog is the system of record for logs, streams and detections. The console is the analyst's daily workspace on top of it: one place to see what needs attention, qualify it, pivot to the evidence and close it, from a desktop or a phone.

It answers three questions quickly:

1. **What do I handle first?** The incident queue groups duplicate correlated incidents (same rule, same entities) and sorts them by open state, severity and recency.
2. **Is this real?** Every incident links to its entities, the ATT&CK technique guide, the 360° entity file and the matching Graylog search.
3. **How exposed are we?** The attack-path, ATT&CK and health pages show posture, not just alerts.

The console never replaces Graylog permissions or tuning. It reads OpenSearch with the backend's own scope, writes only its own state files (incident decisions, notes, watchlist, roles, audit), and delegates every other change to the service that owns it (triage, SOAR, Graylog API).

> [!NOTE]
> Pages depend on their data sources and optional services. An empty indicator does not prove that a source is monitored: check **Health & Collection** first.

## How it works

```mermaid
flowchart LR
  user["Analyst browser<br/>or installed app"]:::ui
  nginx["nginx :443<br/>/soc/ static · /m/api/ proxy<br/>rate limit 5 r/s"]:::ingest
  api["omni-mobile-api<br/>127.0.0.1:8090"]:::proc
  os[("OpenSearch<br/>omni-* indices")]:::store
  gl["Graylog API<br/>login · detections"]:::src
  state[("/var/lib/omni-mobile<br/>cases · watchlist · roles · audit")]:::store
  graph["oms-graph timer<br/>attack-graph.json"]:::detect
  triage["omni-alert-triage :8089<br/>false-positive rules"]:::detect
  soar["omni-soar :8088<br/>blocklist"]:::respond

  user -->|HTTPS| nginx --> api
  api --> os
  api --> gl
  api <--> state
  graph --> api
  api --> triage
  api --> soar

  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

- **Front end.** Static HTML, CSS and JavaScript in `mobile/soc/` (no build step), published to `/var/www/siem-soc` and served under `/soc/`. Charts use a vendored `chart.min.js` in the classic display and the dependency-free SVG module `app-charts.js` in the minimalist display, and graphs use Cytoscape; the libraries load on first use, so the login screen and first paint never wait for them.
- **Backend.** `mobile/omni-mobile-api.py`, a threaded Python HTTP server bound to `127.0.0.1:8090` and run by the `omni-mobile-api` systemd unit. nginx proxies `/m/api/` to it with a 5 requests/second per-client limit (burst 50).
- **Reads.** Aggregations and searches against the `omni-*` indices. Slow reads are cached in memory: a plain time-to-live cache (`MOBILE_CACHE_TTL`, 30 s by default) and, for the heaviest ones (SOC indicators, health, entity browser), a stale-while-revalidate cache that answers at once and recomputes in the background. A warm-up thread computes them after start.
- **Writes.** Incident decisions and notes (`cases.json`), the entity watchlist, push subscriptions, roles, appearance and the audit log are JSON files written atomically under `/var/lib/omni-mobile/`.
- **Live updates.** `/m/api/stream` is a server-sent events feed; the header shows the age of the last successful refresh and the auto-refresh cadence (30 s, 60 s or paused).

## Pages

Navigation is grouped in four sections. On a phone, the bottom bar gives Home, Incidents, SOAR and Operations, and **More** opens the full menu.

| Section | Page | What it is for |
|---|---|---|
| Monitoring | **Overview** | Threat level, a *To handle* strip (critical and high incident groups, untriaged groups, silent hosts, SOAR blocks), KPI cards with week-over-week trend, 24 h activity, tactics, top detections and sources, proactive posture. Every card is clickable. |
| | **Incidents** | The correlated incident queue (oms-xdr), grouped and triaged in place. See [Triage the incident queue](#triage-the-incident-queue). |
| | **Detections** | Tagged detection events with tactic, source and technique filters, CSV export, and a one-click false-positive rule. |
| | **Indicators** | SOC indicators over 90 days (volumes, time to qualify, false-positive ratio, coverage). |
| Investigation | **Entities** | Browse and search accounts and hosts by risk score; open the 360° entity file (timeline, investigation pivot, endpoint and network context, attack-path exposure). |
| | **ATT&CK** | Observed techniques per tactic, colored by severity. |
| | **ATT&CK graph** | Entities linked to the techniques they triggered; filter by tactic, minimum volume or entity. |
| | **Attack paths** | Exposure of the crown jewels computed by oms-graph. See [Attack paths](attack-paths.md). |
| | **Playbooks** | Response guide per detection: what it is, what to check, remediation, lasting fix. |
| | **DLP** | Observation-only view of the data-leakage layer: readiness, AI services, storage and sharing, named look-ups with a recorded reason, read-only settings. See [OMNI-DLP administration](dlp/OMNI-DLP-ADMINISTRATION.md#soc-console-page). |
| Visibility | **Modules** | Site-specific pages and widgets built from Graylog streams (administrators compose them). |
| | **Endpoint (EMS)**, **Network & Infra**, **World map**, **Leaks & Dark Web** | Connector views; each shows *unavailable* rather than zero when its source is not configured or a read fails. |
| Operations | **Health & Collection** | Cluster state, per-source freshness, silent hosts, integrations and Graylog inputs. Inputs stopped on purpose (duplicates, migrations) are labelled *stopped* and never reported as silent. |
| | **SOAR** | Public IPs currently blocked by the SOAR engine, history and unblock requests. |
| | **Response and interactions** | Graduated response requests and approvals, temporary actions, user confirmations, user reports, crisis drafts and IT feedback, served by the response service under `/m/reponse/`. Shown only when that service answers. See [Response and SOAR](response-and-soar.md). |
| | **SIEM operations** | Updates, snapshots, backups, disks, failed units and certificate of the SIEM host; drives the header status. A failed periodic job (started by a timer) counts as *watch*, a failed permanent service as *critical*. |
| | **Deployment**, **Report** | Agent enrollment helpers and a printable summary. |
| | **Administration** | SOC administrators only. See [Administration space](#administration-space). |

The data-leakage page (`#p=dlp`) is observation only; see the [OMNI-DLP technical design](dlp/OMNI-DLP-TECHNICAL-DESIGN.md).

![Incident queue, dark theme](assets/screenshots/incidents.png)

## Analyst workflows

### Triage the incident queue

The queue reads `GET /m/api/case-groups`: every correlated incident of the last `SOC_CASE_WINDOW_DAYS` days (14 by default, at most `SOC_CASE_MAX` = 500 incidents), grouped by rule and sorted entity list. The summary line always states the window, the number of incidents and groups, and warns when the limit truncates the window, so a long backlog is never hidden behind a fixed page size.

1. Pick a filter chip: **To handle** (default), **Critical + high**, **Untriaged**, **Mine**, **Closed**, **All**. Type in the filter box to match a title, entity, technique or assignee. Filters, query and sort order (**priority**, **most recent**, **volume**) persist in the browser.
2. For an obvious case, act from the row: **Take** assigns the group to you and sets it *in progress*; **Close: false positive** asks for a second click to confirm.
3. Otherwise open the group. The drawer shows entities (each with a Graylog link), the decision state, a note box, the analysis, the remediation, the ATT&CK action guide and every occurrence.
4. Record a decision: **Take**, **Close: false positive**, **Close: true positive (handled)**, **Add note**, **Assign**, or **Reopen**. A note typed in the box is attached to the action. Closing applies the verdict to every open incident of the group.
5. Move on with **Next** or <kbd>j</kbd>, or copy a direct link to the group (`/soc/#p=incidents&case=<id>`) for a colleague.

![Incident drawer with decision buttons and action guide](assets/screenshots/incident-drawer.png)

For a burst of identical noise, tick several rows (or press <kbd>x</kbd>), add a reason once, and use the bulk bar to take or close them together. Bulk updates accept up to 500 incident identifiers per request.

Every decision is stored per incident in `cases.json` with a history entry (who, when, what) and feeds the false-positive reduction model when the ML layer is enabled.

> [!TIP]
> The **Incidents** badge and the browser tab title count open critical and high groups. When a new hot group appears, or an existing one grows, the console shows a toast with an **Open** button.

### Find anything

<kbd>Ctrl</kbd>/<kbd>Cmd</kbd> + <kbd>K</kbd> (or <kbd>/</kbd> outside the incident page) opens the global search. It matches pages and commands, open incident groups, accounts, hosts and IPs (entity search), and offers a log search over the last two days. Use <kbd>↑</kbd> <kbd>↓</kbd> and <kbd>Enter</kbd>.

IP-like input (`198.51.100.23`, `10.12`) is turned into an exact address or CIDR query on IP fields; other input is a prefix match on users and hosts.

### Investigate an entity

Click any entity chip. The entity file opens with risk score and factors, a unified timeline, an investigation pivot (related hosts, accounts, detections), endpoint and network context when those connectors exist, and the entity's position on attack paths. **Watch** adds it to the watchlist shown on the overview. Reads that fail show an error with **Retry** instead of an endless spinner.

### Read the posture

Start the day on **Overview**: the *To handle* strip lists exactly what is pending. Then check **Health & Collection** for silent sources, and **Attack paths** weekly for new tiering violations.

## Site pages and widgets

The **Modules** page (section **Visibility**) lets SOC administrators compose views from logs the site already collects. The settings belong to the site: they live outside the repository, in `SOC_MODULES_DIR/config.json` (`/var/lib/omni-mobile/modules/config.json` by default), and a code update never replaces them.

### Create a page

1. Sign in as a SOC administrator and open **Modules** > **Configure pages and widgets**.
2. Choose **Create a page**, or a preset: **WatchGuard**, **UniFi**, **Palo Alto** or **Vulnerabilities**. A preset prepares widgets; it installs neither a collector nor a content pack.
3. Give a title and a description, then choose the time range (1 to 30 days) and the **minimum role**. A new page is visible to administrators only by default.
4. Select at least one **Graylog stream** from the server list.
5. Review the optional filters: normalized sources (`event_source`), integration identifiers (`omni_integration_id`) and an extra Lucene expression. They narrow the stream scope; they never widen it.
6. Add, rename, remove or reorder widgets, and link one or more native **Graylog dashboards**. Presets propose every catalog dashboard whose name matches the product.
7. Enter a reason, click **Simulate the change**, review the result, then **Publish these settings**.

The simulation validates the configuration and shows the change; it does not prove that logs match the filters. With `SOC_ADMIN_DRY_RUN=1`, publishing changes nothing. A concurrent change is refused: reopen the editor to load the latest revision. Writes go through the same controls as the rest of the administration space (role, origin, network, CSRF token, reason, audit log), and every read checks the page's minimum role on the server.

### Widget types

| Type | Result |
|---|---|
| Counter | Exact number of messages that match the page filters. |
| Timeline | Hourly volume up to two days, daily beyond. |
| Field breakdown | Top values of an aggregatable field (at most 50), with their volumes. |
| Logs | Latest messages (date, source, content), at most 20. |

A configuration holds at most 20 pages and 12 widgets per page. Every query keeps the selected streams, the time range and the `SOC_LOG_INDICES` scope; partial or failed answers are shown as **unavailable**, never as zero. No script, query URL or arbitrary index can be added to a widget. A text field may need its `keyword` sub-field to be aggregatable.

The catalog reads streams and dashboards with the service token named by `SOC_GRAYLOG_TOKEN_FILE` (at most 100 dashboards). A token limited to event definitions can receive empty lists with HTTP 200: share the relevant streams and dashboards with the service account, read-only, and check the result with that account. A dashboard link opens the native Graylog view; Graylog widgets are not converted into console widgets.

### What happens when a machine is added

The path is: **agent or syslog → Graylog input → normalization → stream and index set → console search and widgets**.

- A new machine that sends to an already selected stream appears in the widgets as soon as its messages are indexed and match the filters.
- A new stream must be added to the page; a new index prefix must also be allowed in `SOC_LOG_INDICES`.
- A device that sends nothing is not discovered by widgets: configure its agent or syslog forwarding, and check its reception in Graylog first.
- Declare the sources whose silence must raise a warning in `SOC_EXPECTED_SOURCES` (see [Expected sources](#expected-sources)); a widget page does not watch silence on its own.

> [!NOTE]
> Installing a module never publishes a page to users. The administrator chooses the scope and the roles first. The configuration backups of `08-backup.sh` and `30-backup-config.sh` include `/var/lib/omni-mobile`; add a custom `SOC_MODULES_DIR` to the site backup if you move it.

## SOC indicators

The **Indicators** page measures the SOC from data the platform really records, and states what cannot be measured yet. The same computation runs in the console and on the command line: the backend loads `tools/omni-soc-kpi.py` (path in `SOC_KPI_TOOL`) and passes it its own OpenSearch search function.

| Indicator | Source | Definition |
|---|---|---|
| Alert volume | `gl-events*`, `alert: true` | Per severity (`priority`), per source stream, per detection and per day; non-alert events counted apart. |
| MTTD (mean time to detect) | Graylog events | Processing time minus source event time. Exact for single-message detections; for aggregations the delay is bounded by the window (lower and upper bounds). Negative delays (clock drift) are excluded and counted. |
| Time to take, time to close | `cases.json` (`history[]`, `closed_ts`) | First dated action, and closure, minus the incident time. A *human* value excludes automated actors (`--auto-actor-regex`). |
| Alert to SOAR block | `event_source: siem_soar` | Block time minus the last alert with the same IP in the previous 24 hours. |
| False positives | `event_source: alert_triage` | Decisions caused by a false-positive rule; noise below the threshold and language-model rejections are reported apart. |
| ATT&CK coverage | Event definitions | Techniques cited by **enabled** definitions (identifier or mapped `alert_tag`), techniques without an active definition, active definitions without alerts. |

Durations are reported with count, mean, median, 90th percentile, minimum and maximum. A failed search (timeout, shard failure, missing aggregation) stops the computation: it is never shown as zero.

- **Console.** `GET /m/api/soc-kpi?days=N` (1 to 90, default 30) is restricted to analysts and administrators (readers receive `403`). The result is cached and refreshed in the background. A missing tool answers `503 kpi_unavailable`; a computation error answers `502`. ATT&CK coverage needs `SOC_GRAYLOG_TOKEN_FILE`; without it, coverage is shown as unavailable.
- **Command line.** The tool is read-only: `_search` requests on OpenSearch, optional `GET` calls to the Graylog API, state files read but never written.

```bash
cd /opt/omni-siem/repository
python3 tools/omni-soc-kpi.py --days 30                      # Markdown on standard output
python3 tools/omni-soc-kpi.py --days 7 --format json         # JSON
python3 tools/omni-soc-kpi.py --days 30 --graylog-api https://127.0.0.1:9000/api \
    --graylog-cacert <GRAYLOG_API_CA> --graylog-token-file /etc/omni-mobile/graylog-admin.token \
    --json-out /tmp/kpi.json --md-out /tmp/kpi.md
```

Main options: `--opensearch` (default `http://127.0.0.1:9200`), `--log-index` (`omni-*`), `--cases-file`, `--admin-dir`, `--mitre-csv`, `--tz` (`Europe/Paris`), `--since` / `--until`, `--graylog-definitions` / `--graylog-streams` (offline JSON exports instead of API calls).

> [!TIP]
> Time to take is only meaningful when analysts qualify incidents from the console with their own account: use **Take** in the incident queue, which records a dated *in progress* entry.

## Keyboard shortcuts

Press <kbd>?</kbd> in the console for the same list.

| Keys | Action |
|---|---|
| <kbd>Ctrl</kbd>/<kbd>Cmd</kbd> + <kbd>K</kbd> | Global search: pages, incidents, entities, logs |
| <kbd>/</kbd> | Incidents: focus the queue filter · elsewhere: global search |
| <kbd>1</kbd> … <kbd>9</kbd> | Open the Nth page of the menu |
| <kbd>j</kbd> / <kbd>k</kbd> | Incidents: next / previous group (also inside the drawer) |
| <kbd>x</kbd> | Incidents: select the group for a bulk action |
| <kbd>t</kbd> | Take the group (assign to me, in progress) |
| <kbd>f</kbd> / <kbd>v</kbd> | Drawer: focus **Close: false positive** / **true positive**; <kbd>Enter</kbd> confirms |
| <kbd>n</kbd> | Drawer: write a note |
| <kbd>r</kbd> | Refresh the data |
| <kbd>Esc</kbd> | Close the search, a drawer or the help panel |
| <kbd>Enter</kbd> / <kbd>Space</kbd> | Activate the focused row, cell or card |

Every control is reachable with <kbd>Tab</kbd>, has an accessible name, and keeps a visible focus ring.

## Installable app and offline use

The console is a Progressive Web App (PWA): browsers offer **Install**, and phones can add it to the home screen. On mobile, the layout switches to a bottom navigation bar.

![Incident queue on a 390 px wide phone](assets/screenshots/mobile-incidents.png)

The service worker (`sw.js`) works as follows:

- **Application shell.** Pages, scripts and styles listed in `sw.js` are cached under a versioned cache name (`soc-v<N>-<date>`). Each deployment bumps that version and the `?v=` query strings in `index.html`; the browser then offers **Reload** for the new version.
- **Update from an older version.** `/soc/` is served with `Cache-Control: no-cache` and navigations are network-first (5 s), so a browser that still has the previous worker receives the new `index.html` and its new `?v=` URLs straight away. The old worker finds those URLs missing from its cache, fetches them from the network, and the page is consistent (unchanged URLs hit the old cache and have identical content, because every modified file gets a new stamp). The new worker installs in the background (all shell files are pre-cached, otherwise it does not install and the old one stays), waits, and the update bar offers **Reload**; accepting it, or closing every tab, activates it and deletes the old shell cache. A tab left open on the old page while another tab activated the new worker also shows the update bar. An asset with an unknown `?v=` is served from the network but never stored, so a page and a worker of different versions cannot leave a mixed cache behind.
- **Libraries.** The heavy libraries and textures (`chart.min.js`, `cytoscape.min.js`, `globe.gl.min.js`, the globe images) are stored at their first use in a separate cache that a version change does not empty; they are not part of the shell.
- **Read cache.** Successful reads of the main API routes (overview data, incidents, case groups, entities, attack graph…) are kept for 24 hours. Offline, the console shows them with a **Cached data** label and their date.
- **Writes need a connection.** Decision buttons are disabled offline.
- **Purge.** Logging out, or any `401` answer, deletes the read cache and forgets the incident search text; signing in deletes the read cache before the first reads of the new account (the console opens anyway after 1.5 s if the browser storage does not answer). An answer that left before a purge and comes back after it is not stored. Administration responses are never cached.

Push notifications use Web Push (VAPID keys) and are limited to SOC administrators.

## Authentication and roles

Authentication is delegated to Graylog: the login form posts to `/m/api/login`, which validates the credentials against the Graylog API. Directory accounts work when Graylog is connected to the directory over LDAPS.

- **Session.** A stateless HMAC-signed cookie `oms_session` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/m`), valid `MOBILE_SESSION_TTL` seconds (12 hours by default).
- **Logout** revokes the token server-side (signature kept in a revocation list until it expires) and clears the cookie, so a copied cookie stops working at once.
- **Brute-force limit.** `MOBILE_LOGIN_MAX` attempts (5) per `MOBILE_LOGIN_WINDOW` seconds (900) per client, on top of the nginx limit on the login route.
- **API responses** carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

Roles are checked by the server on every request; hiding a menu entry never grants or removes a right.

| Role | Rights |
|---|---|
| Reader (`lecteur`) | Read every page. No writes (decisions, notes, false positives and watchlist are refused). |
| Analyst (`analyste`) | Reader + incident decisions and notes, false-positive rules from **Detections**, watchlist. |
| Administrator (`administrateur`) | Analyst + the **Administration** space, SOAR requests, push notifications. |

Accounts listed in `SOC_ADMINS` are administrators and cannot be changed from the console. Other explicit roles live in `roles.json` under `SOC_ADMIN_DIR`. An authenticated account without an explicit role gets `SOC_DEFAULT_ROLE` (`analyste` by default, `lecteur` allowed, never `administrateur`). Administrators cannot change their own role.

> [!IMPORTANT]
> Console reads use the backend's OpenSearch scope; they do not inherit each user's Graylog stream permissions. Grant console access only to people allowed to see all SOC data, and use page roles in **Modules** for finer control.

## Administration space

The **Administration** entry appears for SOC administrators only. Every action follows the same circuit:

1. **Simulate.** The server computes the effect (before, after, consequences, refusal reason) without changing anything. The simulation is audited.
2. **Confirm** with a reason (at least 4 characters).
3. **Execute.** Normal-impact actions run immediately. High-impact actions are queued in **Approvals** and must be approved by **another** administrator within `SOC_ADMIN_APPROVAL_TTL` (24 hours). The request is revalidated and its effect recomputed before execution. The only self-service high-impact actions are the environment update and its rollback, which require typing the first 12 characters of the target revision.

With `SOC_ADMIN_DRY_RUN=1`, every action is simulated and audited but never applied. A single administrator cannot approve their own high-impact requests unless `SOC_ADMIN_SELF_APPROVE=1` (not recommended).

| Tab | Action | Impact | Mechanism |
|---|---|---|---|
| Access | Grant reader or analyst, remove an explicit role | normal | `roles.json` (atomic write) |
| Access | Grant or remove administrator | high | `roles.json` |
| False positives | Add a rule: entity `key=value` (`src_ip`, `user`, `host`, `upn`, `dest_ip`, `source`; value of 3+ characters), optional tag or title fragment, 1–90 days, justification (10+ characters) | normal | triage API `POST /fp`; justification kept in `fp-meta.json` |
| False positives | Remove the rules of an entity | normal | triage API `DELETE /fp` |
| SOAR | Unblock an IP | normal | request queue processed by `omni-soc-actions` |
| SOAR | Block a public IPv4 manually (refused if excluded) | high | SOAR API `POST /block` |
| SOAR | Add or remove a static exclusion (public IPv4 or CIDR /16 or narrower) | high | privileged executor `omni-soc-admin-exec` |
| SOAR | Settings: `SOAR_MODE`, `SOAR_MIN_HITS`, `SOAR_MIN_HITS_PAYS_NORMAL`, `SOAR_TTL_HOURS`, `SOAR_MAX` | high | executor → `/etc/omni-soar/soar.env` |
| Detections | Enable a Graylog event definition | normal | Graylog API `schedule` |
| Detections | Disable a Graylog event definition | high | Graylog API `unschedule` |
| Settings | Triage thresholds and recipients (`MAIL_SCORE_THRESHOLD`, `GRAY_SCORE_THRESHOLD`, `TRIAGE_DEDUP_SECONDS`, `FP_DEFAULT_TTL_DAYS`, `KILLCHAIN_COUNT`, `KILLCHAIN_WINDOW`, `MAIL_RECIPIENTS`) | high | executor → `/etc/omni-alert-triage.env` |
| Supervision | Restart an allow-listed service (empty list by default) | high | executor |
| Updates | Check now (read-only fetch, plan, tests) | normal | `omni-console-update-check.path` |
| Updates | Update the environment; roll back the last update | high, self-service | executor → `omni-console-update.service` |
| Appearance | Name, subtitle, logo, colors, default theme; reset | normal | `appearance.json` and logo under `SOC_APPEARANCE_DIR` |

**Appearance.** The logo must be PNG, JPEG or WebP, at most 512 KB and 16–1024 px per side; the server checks the binary signature and dimensions, refuses SVG, records a SHA-256 fingerprint and serves the file with its exact MIME type, `nosniff` and a `default-src 'none'; sandbox` policy. Colors are seven existing CSS variables in `#rrggbb` form; a change is refused if a text/background pair it touches drops below the WCAG AA contrast ratio of 4.5:1. The default theme applies to users who have not picked one.

**Audit log.** Every simulation, request, approval, rejection, execution and refusal is appended to `audit.jsonl` (time, account, role, client IP, action, target, reason, before, after, result), chained with SHA-256 so the **Log** tab can detect the first altered line, and copied as GELF (`event_source: soc_admin`) to `SOC_ADMIN_GELF_URL`. The executor also keeps the last ten `*.bak-soc-<timestamp>` backups next to each file it changes. **Prepare rollback** is offered on every reversible execution.

Out of scope: account creation and passwords (Graylog or the directory), the Graylog pipeline allowlist file, and the triage LLM layer.

## Interface design and front-end files
The December 2026 redesign keeps the page identifiers (`#p=...`) and the menu entries, and moves every style out of `index.html` into dedicated sheets. All of them are plain files named `app-<topic>.css|js`, loaded without a build step, and every one must be listed in the `SHELL` array of `sw.js` and carry the same `?v=` string in `index.html`.
| File | Role |
|---|---|
| `app-tokens.css` | Single source of colours, severity scale (critical, high, medium, low, info), colour-blind-safe chart palette, spacing, radius and type scales, and the shared components (`ui-btn`, `ui-pill`, `ui-state`, `ui-table`). |
| `app-base.css` | The former inline `<style>` of `index.html`, unchanged in order of the cascade. |
| `app-professional.css` / `app-professional.js` | Theme blocks (dark and light) that must equal the defaults of the appearance API; menu grouping and, in the minimalist display, the merged menu: five entries (ATT&CK, External threats, Response, Indicators, Platform) open their pages as tabs, the page links stay in the menu (class `ep-sub`) so routes, the palette and the help are unchanged. |
| `app-shell.css` | Compact page header, search field, the *To handle* strip and the shared detail drawer (Close button, Back, Escape closes one layer at a time). |
| `app-epure.css` / `app-epure.js` | Minimalist direction (shell, overview, detections, drawer, confirmation dialog, empty states). Every rule is prefixed with `:not([data-ui="classic"])` (section 7 of `app-tokens.css` too), so the local *Classic display* setting (`window.socUi`, set in `app-theme.js` before the first paint) switches the whole sheet off; only the account menu rules are always on. The script builds the account menu and `window.socEmpty(host, {title, text, action})`. |
| Minimalist pages (lot E2) | Overview: the "To handle" lines (`socTodoGo`) open the filtered page and show the age of the oldest item (`oldest_todo`), the Sentinel card is moved under "More details" by `app-epure.js`. Incidents (`app-cases.js`): one row per situation, filters `new`, `mine` and `closed` and the sort list under "More filters". Detections (`app.js`): `GET /m/api/detections?group=1` (grouped, default of the API) with a grouped / flat switch; the classic display and the mobile application `/m/` pass `group=0`. Entities: eight per column, main reason of the risk score (`risk.main`: `ml`, `ueba` or `detection`). Empty states use `window.socEmpty`. |
| `app-charts.css` / `app-charts.js` | Minimalist charts (`window.socChart.area` and `.columns`): thin line with a light gradient area, three or four horizontal grid lines, abbreviated numbers (1.2 k), local hours, direct label of the last point and of the maximum, one blue accent for a single series and meaning tokens (`--ok`, `--sev-critical`) only for success and failure, tooltip on hover, touch and keyboard (arrows, Home, End, Escape) with the exact value, `role="img"` with a trend summary, `window.socEmpty` for an empty series, motion off under `prefers-reduced-motion`. Every rule is prefixed with `:not([data-ui="classic"])`; the classic display keeps Chart.js and the former bars. Also restyles the HTML bars (overview ranking, DLP bars, country bars, risk components) in one accent. |
| Minimalist integration (22 December 2026) | `window.socChart.bars` draws ranked bars whose width is SVG geometry (it survives the common drawer and the strict CSP); the DLP breakdowns, the EMS event types, the Aruba subsystems and client IPs and the `terms` widgets use it, the `timeseries` widgets use `socChart.area`. `window.socTrend.covers(firstDate, days)` (in `app-epure.js`) decides whether a trend may be shown: the first date of data must precede the start of the previous period; `GET /m/api/kpi-trend` therefore also returns `data_from` (first timestamp of the `omni-*` indices, read once an hour). Without a comparison period the DLP overview says so, the indicators page says so, the report and the overview show nothing. On 390 px the detections page keeps the type switch and the search (period, display, reset and CSV sit behind *More filters*) and an incident row is two fixed rows. The classic display keeps the production *To handle* list and detections header and is redrawn on `soc:ui`. |
| `app-epure-e5.css` / `app-epure-e5.js` | Batch E5 of the minimalist direction (ATT&CK matrix and paths, leaks, blocks, playbooks, interactions, indicators, report, administration). The script wraps `renderMatrix`, `renderTwin`, `renderLeaks`, `renderSoar` and `renderReport`: the original runs first, then (outside the classic display) a light layer adds the state sentence, trends and one-line rows; on `soc:ui` the original is replayed and the added nodes are hidden. Every rule of the sheet is prefixed with `:not([data-ui="classic"])`; the report sheet is restyled on screen only. |
| `app-dlp.css` / `app-dlp.js` | DLP page, built with `createElement` and `textContent`, no hard-coded colour. In the minimalist display it uses the shared components (`window.socEmpty`, `window.socDrawer`, `window.socAsk`) and keeps the previous renderer for the *Classic display* (every new rule of the sheet is prefixed with `:not([data-ui="classic"])`). |
| `app-cases.css` / `app-cases.js` | Incident queue, incident panel and entity file. |
| `app-admin.css` / `app-admin.js` | Administration space and the shared confirmation dialog (`window.socAsk`) and date helper (`window.socTime`). |
| `app-platform.css` / `app-platform.js` | Platform tabs in the minimalist display (see *Platform tabs* below). Every rule is prefixed with `:not([data-ui="classic"])`, except the one that hides the elements reserved to the minimalist display by default. |
| `app-exploit.css` / `app-exploit.js` | Operations pages: SIEM operations and health cards, with the same loading, empty and error states. |
| `app-interactions.js` | Response and interactions page. Its proposal form can be prefilled by `window.socRespond({account, host, ip, incident, reason})`; the outbox tab is shown to administrators only. |
Rules that keep the front end safe and testable:
- No inline script and no external resource; click handlers are `data-on*` attributes using the restricted grammar of `app-csp.js`, and every name they call must be a global function, a `window.x` assignment or a getter in `app-handlers.js` (`tests/test_console_handlers.py` checks this).
- Buttons are distinguished by effect (primary, neutral, danger), spelled out in full. Every action with an effect asks for one uniform confirmation, shows a busy state, and keeps the form filled in after a refusal from the server.
- Every figure states what it counts and over which period; a truncated list says "top N of M".
- Syntax of every script is checked with `bash tools/check-js-syntax.sh` (`NODE=<path> bash tools/check-js-syntax.sh [file...]`); the CI lint job runs it, and the matching pytest case is skipped when Node is absent.
### Platform tabs (minimalist display)
`app-platform.js` wraps `renderHealth`, `renderOps`, `renderEms`, `renderNetwork` and `renderDeploy`. The original renderer always runs first (so the classic display is the production markup); in the minimalist display the script then redraws the same container from the same data, and redraws again on the `soc:ui` and `soc:lang` events. Every tab has the same anatomy:

1. a status sentence (`Everything is running`, or `N items to check`) followed by the deviations only, each one a button that scrolls to its line or opens the drawer;
2. three or four master figures with no frame (the colour is used only when the figure is itself a deviation; counts above one million are abbreviated and the exact value is in the tooltip and the drawer);
3. sections of component lines (name, state, last activity, value). Deviations are listed first and coloured on their state only; the rest is neutral text folded under one sentence such as "16 integrations up to date". A line opens the common drawer (`window.socDrawer`) with every field of the former page (senders, log types, fields, thresholds, install commands, hashes, messages).

Silent hosts are sorted by age, most recent silence first; those silent for under 48 hours stay visible with the action "Check" (drawer: open the host dossier, copy the name), the older ones are folded and offered for decision. The Environment tab (`app-modules.js`) adds the same sentence and folds the integration catalog; its widgets lose their frame. Empty states use `window.socEmpty`. The charts of these pages (EMS event types, Aruba subsystems) are plain lists, to be plugged into the shared chart component.

### DLP views
The DLP page is read-only (`GET` only, no action of any kind on people or systems); the single write is the optional qualification of a signal (`POST /m/api/dlp/case`, off unless `DLP_CASES_ENABLED` is set, see [qualification](dlp/OMNI-DLP-ADMINISTRATION.md#qualifying-signals)). It offers *Signals* (sorted by a computed priority), *People*, *Files* and a signal sheet listing the member events, next to the aggregate views. The named routes are `GET /m/api/dlp/signals`, `/signal`, `/people`, `/files` and `/rules`; they use the same guard as the investigation (analyst listed in `DLP_ANALYSTS`, otherwise administrator), require a typed reason for every named look-up, and write one entry per look-up to the chained consultation journal (actions `dlp_consult_signals`, `dlp_consult_signal`, `dlp_consult_people`, `dlp_consult_files`). The reason is never kept by the front end: every page, filter, tab or signal sheet asks for a new one. Signals and observed activities are counted separately.

In the minimalist display the page is organised around what needs action:
- **Tabs**: *Overview*, *Signals*, *People* and *Files* on the first line; *AI*, *Sharing*, *Investigation* and *Settings* sit behind *More* (same views, same routes). The *About this page* button of the page header carries the explanations that used to stay on screen (observation only, local time, priority versus engine severity, confidence, sort order, the rule for named views).
- **Overview**: a *To handle* block (signals worth a look, people by priority, silent sources or invalid site files), four master figures (signals, worth a look, activities, people) with the trend against the previous period, the five most triggered rules, and two folds (*See the detail*, *Sources and rules*). The trend comes from a second aggregate call, `GET /m/api/dlp/overview?days=<twice the period>`, minus the current period; it is skipped for 90 days and when the signal list is capped. The overview and the trend call never return a name or a path.
- **Named lists** (signals, people, files): one line per row (priority, rule, who, what, destination, when). Sensitivity, confidence, the full path and every other field are in the drawer. A list with no row shows `window.socEmpty` with a *Reset filters* action when a filter is active.
- **Drawers** are layers of `window.socDrawer`. That component redraws all its layers on every stack change, so the page keeps the DOM of each layer and puts it back in its slot after each redraw (`data-dlp-slot`); closing a layer returns to the one below with its content and scroll position.
- The access rules are unchanged: a named route still needs the analyst role, a reason typed or entered in the shared dialog (`#dlpAskMotif`, 10 characters minimum) and is journalled.
## Content Security Policy design

The console is served with a strict policy: `script-src 'self'`, no inline script and no inline event handler. Interactivity therefore goes through a small dispatcher:

- HTML uses `data-onclick`, `data-onchange`, `data-oninput`, `data-onkeydown`… attributes whose value is a restricted call expression, for example `data-onclick="socCaseAct('take')"`.
- `app-csp.js` parses that expression (function calls separated by `;`, string and number literals, `this`, `event`, `document.getElementById('x').value`) and calls only functions exposed on `window`. Nothing is evaluated as code.
- Event delegation honours `event.stopPropagation()`, so nested controls behave as with native handlers.
- Appearance colors are applied with `document.documentElement.style.setProperty` (CSSOM), which needs no `style-src` relaxation.

When adding a control: declare a global function, reference it from a `data-on*` attribute, and never add `onclick=` or a `<script>` block.

## Configuration

Settings are read from `/etc/default/omni-mobile` (path overridable with `MOBILE_CONFIG`) and the process environment. Restart `omni-mobile-api` after a change.

| Key | Default | Description |
|---|---|---|
| `MOBILE_BIND` / `MOBILE_PORT` | `127.0.0.1` / `8090` | Listen address of the backend (keep it on loopback behind nginx). |
| `MOBILE_SECRET` | *(must be set)* | HMAC key for session cookies. Use a long random value; changing it logs everyone out. |
| `MOBILE_SESSION_TTL` | `43200` | Session lifetime in seconds. |
| `MOBILE_LOGIN_MAX` / `MOBILE_LOGIN_WINDOW` | `5` / `900` | Login attempts allowed per client and window (seconds). |
| `MOBILE_CACHE_TTL` | `30` | Default read cache in seconds; `0` disables it. |
| `MOBILE_WARM_IDLE_S` | `7200` | The background warm-up of the heaviest pages stops when nobody has used the console for this many seconds (the next visit computes cold); `0` keeps warming around the clock. |
| `MOBILE_REDACT` | *(empty)* | `1` pseudonymizes accounts, hosts and IPs consistently in read responses (demonstrations, screenshots). |
| `GRAYLOG_API` | `http://127.0.0.1:9000/api` | Graylog API used for login and detections. |
| `GRAYLOG_CACERT` | *(site CA path)* | CA bundle used to verify the Graylog API certificate. |
| `OPENSEARCH` | `http://127.0.0.1:9200` | OpenSearch endpoint for all reads. |
| `SOC_LOG_INDICES` | `omni-*,graylog_*` | Indices searched by the global log search. |
| `SOC_CASE_WINDOW_DAYS` | `14` | Incident queue window (1–60 days). |
| `SOC_CASE_MAX` | `500` | Maximum incidents read for the queue (50–2000); the page warns when it truncates. |
| `SOC_KPI_TOOL` | `<OMNI_REPO_DIR>/tools/omni-soc-kpi.py` | Indicator tool loaded by the **Indicators** page (the native install embeds a copy under `/opt/omni-siem/console/tools/`). |
| `SOC_KPI_TZ` | `Europe/Paris` | Time zone of the SOC indicators. |
| `SOC_EXPECTED_SOURCES` | *(variable absent: historical list)* | Freshness thresholds as `source:minutes` pairs (one CSV line); an explicitly empty value declares no source. Sources enabled by the site profile are added. See [Expected sources](#expected-sources). |
| `SOC_ORIGINS` | `SIEM_FQDN`, `SIEM_IP` and the Graylog host | Allowed `Origin` host names for writes. |
| `SOC_ADMINS` | *(empty)* | Comma-separated Graylog accounts that are always administrators. |
| `SOC_DEFAULT_ROLE` | `analyste` | Role of authenticated accounts without an explicit role (`analyste` or `lecteur`). |
| `SOC_ADMIN_DIR` | `/var/lib/omni-mobile/admin` | Roles, approvals and audit log. |
| `SOC_APPEARANCE_DIR` | `/var/lib/omni-mobile/appearance` | Appearance settings and logo. |
| `SOC_MODULES_DIR` | `/var/lib/omni-mobile/modules` | Site pages and widgets. |
| `SOC_ADMIN_INTERNAL_ONLY` | `1` | Accept administration writes only from `SOC_ADMIN_NETS`. |
| `SOC_ADMIN_NETS` | RFC 1918, loopback, `fc00::/7` | Client networks allowed for administration writes. |
| `SOC_ADMIN_WRITES_PER_5MIN` | `30` | Administration writes per account per 5 minutes. |
| `SOC_ADMIN_APPROVAL_TTL` | `86400` | Lifetime of a pending high-impact request, in seconds. |
| `SOC_ADMIN_DRY_RUN` | `0` | `1` simulates every administration action. |
| `SOC_ADMIN_SELF_APPROVE` | `0` | `1` lets a lone administrator approve their own requests (not recommended). |
| `SOC_ADMIN_RESTARTABLE` | *(empty)* | Services the **Supervision** tab may restart. |
| `SOC_ADMIN_GELF_URL` | `http://127.0.0.1:12201/gelf` | GELF copy of the audit log. |
| `SOC_GRAYLOG_TOKEN_FILE` | *(empty)* | Graylog token file; without it the **Detections** tab is read-only and empty. |
| `SOC_TRIAGE_URL` / `SOC_TRIAGE_ENV` | `http://127.0.0.1:8089` / `/etc/omni-alert-triage.env` | Triage API and settings file. |
| `SOC_SOAR_URL` / `SOC_SOAR_ENV` | `http://127.0.0.1:8088` / `/etc/omni-soar/soar.env` | SOAR API and settings file. |
| `SOC_SITE_CONFIG` | `/etc/omni-siem/integrations.json` | Site profile: visible pages, sources, features. |
| `MOBILE_CASES_FILE` | `/var/lib/omni-mobile/cases.json` | Incident decisions, notes and history. |
| `SOC_DOSSIER_EXPORT` | *(off)* | `GET /m/api/entity-dossier?u=<entity>&kind=user\|host\|ip&days=1..90&lang=fr\|en` returns the entity dossier (risk, detections, timeline, sources) as a Markdown attachment to join to a ticket. Same data as the entity page, any signed-in role, rate-limited like the search, every export written to the audit journal (`export` / `entity_dossier`). Text taken from the logs is escaped in the file. With it the entity dossier of the console shows an *Export* button; the server announces it as `console_features` in `GET /m/api/site`. |
| `DLP_CASES_ENABLED` / `MOBILE_DLP_CASES_FILE` | *(off)* / `dlp-cases.json` next to the incident file | Qualification of DLP signals (see the DLP administration guide). With it the signal list shows a *Case* column and filter and the Settings view a *Qualification* card. |
| `MOBILE_WATCH_FILE` | `/var/lib/omni-mobile/watchlist.json` | Entity watchlist. |
| `MOBILE_SUBS_FILE` | `/var/lib/omni-mobile/subscriptions.json` | Push subscriptions. |
| `MOBILE_REVOKED_FILE` | `revoked-sessions.json` next to the subscriptions file | Revoked session signatures (pruned at expiry). |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_FILE` / `VAPID_SUBJECT` | *(empty)* / `/etc/omni-mobile/vapid_private.pem` / *(site contact)* | Web Push keys. |
| `OMNI_REPO_DIR` | `/opt/omni-siem/repository` | Repository checkout used for lookups and helper tools. |
| `OMS_GRAPH_CFG` | `/etc/oms-graph/config.yaml` | oms-graph configuration used by the response preview. |

The attack-path artifact is read from `/var/lib/omni-mobile/attack-graph.json`.

## Operating it

### Install the console on an existing SIEM

A new site gets the console from `sudo bash install.sh --apply`. On an existing SIEM, from an up-to-date checkout:

```bash
sudo bash tools/install-console.sh   # plan only: routes to add and assets to publish
sudo bash 71-soc-console.sh          # install missing parts and publish (reads 00-vars.env)
```

The console is served by nginx on port 443 under `/soc/`; port 9000 serves Graylog only, so a working Graylog page does not mean the console is installed.

- **Assets.** Every public file of `mobile/soc/` is copied to `/var/www/siem-soc` (scripts, libraries, map images, icons, manifest, service worker).
- **nginx.** Missing routes are added to `/etc/nginx/sites-enabled/graylog` (another vhost: `NGINX_SITE=/path/to/vhost`) inside a managed block, without replacing existing locations or access rules. The previous file is backed up, `nginx -t` validates the change, and the file is restored if validation or reload fails.
- **Backend.** When `omni-mobile-api` does not exist yet, it is installed under `/opt/omni-siem/console` with a dedicated system account `omni-console`, locally generated secrets and `/etc/default/omni-mobile`. The embedded indicator tool and lookups stay readable even when the initial clone sits in a protected home directory. A managed backend records `backend.json`; a later publication checks its fingerprint, backs up the old code, activates the new one, checks health and restores the old code on failure. A locally modified backend blocks activation.
- **Existing custom service.** Its code and configuration stay in place. Check `systemctl cat omni-mobile-api`: a repository update does not necessarily change its `ExecStart`.

Authentication uses the existing Graylog accounts; LDAPS is not a prerequisite. A TLS Graylog API needs its FQDN and CA (`SIEM_FQDN`, `GRAYLOG_API_CA`).

### Deploy or update the console

1. Run the offline tests from the repository checkout:

   ```bash
   OMNI_TEST_PYTHON=/opt/omni-siem/test-venv/bin/python bash run-tests.sh
   ```

2. Back up what you replace:

   ```bash
   B=/var/backups/siem/console-before-$(date +%Y%m%d-%H%M)
   mkdir -p "$B" && cp -p /opt/omni-siem/repository/mobile/omni-mobile-api.py "$B/"
   tar -C /var/www -czf "$B/siem-soc.tgz" siem-soc
   ```

3. Preview the plan, then publish the static assets (the service worker is written last, so clients never see a new shell pointing at missing files):

   ```bash
   python3 tools/deploy-console.py          # plan: routing change and asset count
   python3 tools/deploy-console.py --apply  # publish /var/www/siem-soc and validate nginx
   ```

4. If the backend changed, restart it and check it:

   ```bash
   systemctl restart omni-mobile-api && systemctl is-active omni-mobile-api
   ```

5. Open `/soc/`, accept **Reload**, and check that the header shows a recent update time.

> [!IMPORTANT]
> Every front-end change must bump `VERSION` in `mobile/soc/sw.js` and the `?v=` strings in `mobile/soc/index.html`, otherwise installed clients keep the previous shell.

Administrators can also run the whole update from **Administration > Updates**, which adds a plan, candidate tests, automatic rollback on failure and an audit trail. The one-click update accepts a backend run from the configured checkout, local port 8090 and the standard web roots `/var/www/siem-soc` and `/var/www/siem-mobile`; a separate application copy, another port or custom aliases block the automatic plan, and the manual procedure above applies. See [Updating](updating.md).

After any publication, check the services, `/soc/`, the assets and the API with the commands of [Troubleshooting](#troubleshooting), accept **Reload**, and, as a SOC administrator, run one simulation in **Modules** and find its trace in **Administration > Log**.

### Set the site identity and the log scope

Edit only the variables you need in `/etc/default/omni-mobile`, then run `sudo systemctl restart omni-mobile-api`. New installations write the site values from `00-vars.env`; an existing file is preserved.

```ini
SIEM_FQDN=siem.corp.example
SIEM_IP=192.0.2.10
SOC_ORIGINS=siem.corp.example,192.0.2.10
SOC_LOG_INDICES=omni-*,graylog_*
SOC_ADMINS=alice
```

- `SIEM_FQDN` and `SIEM_IP` feed the **Deployment** page; no reference-site value is ever used as a fallback.
- `SOC_ORIGINS` lists the host names or IPs allowed for browser writes, without scheme or path. When the console is also reached through another name (reverse proxy, firewall publication), add it, defaults included, otherwise administration writes are refused ("origin missing or refused" in the audit log).
- `SOC_ADMINS` must name at least one Graylog account. Without it, nobody sees the administration space, push notifications or SOAR approvals; `omni-deploy verify` warns with `console:administrateurs` and `tools/omni-console-check.py` fails.
- `SOC_LOG_INDICES` bounds the indices used by search and global views. Patterns need an explicit prefix ending with `-` or `_`; `*`, `_all`, system prefixes and paths are refused. Add the site's own prefixes, for example `omni-*,graylog_*,corp-*`.

In Docker, set `SIEM_IP` and `SOC_LOG_INDICES` in `docker/.env` (`SERVER_NAME` provides the FQDN and the allowed origin), then run `docker compose up -d console`.

### Expected sources

`SOC_EXPECTED_SOURCES` declares the only sources whose silence must be reported, with the maximum delay without logs in minutes:

```ini
SOC_EXPECTED_SOURCES=watchguard:120,unifi:240,paloalto:120
```

Names match the `event_source` field (lowercase letter first, then letters, digits, `-` or `_`), each source once, with a whole number of minutes between `1` and `43200`. An invalid value stops the backend at start-up without echoing the value. An explicitly empty value (`SOC_EXPECTED_SOURCES=`) declares no expected source, which is what new native and Docker installations write; a missing variable keeps the historical list for existing sites. Natively, set it in `00-vars.env` before installing, or in `/etc/default/omni-mobile` afterwards; in Docker, in `docker/.env`. The setting watches log arrival only: it creates no input, firewall rule or device configuration.

### Give the console a Graylog service token

The **Detections** tab of the administration space and the **Modules** catalog call the Graylog API with a dedicated token.

1. In Graylog, create a service user (for example `soc-console`) limited to reading and editing event definitions, and share the streams and dashboards used by **Modules** with it, read-only.
2. Create an access token for that user and store it in `/etc/omni-mobile/graylog-admin.token`, readable by the service account only (native profile: `root:omni-console`, mode `640`). Never commit it.
3. Set `SOC_GRAYLOG_TOKEN_FILE=/etc/omni-mobile/graylog-admin.token` and restart `omni-mobile-api`.

### Privileged executor

The backend is confined and writes only under `/var/lib/omni-mobile`. Actions that change `/etc/omni-soar/*` or `/etc/omni-alert-triage.env`, or restart a service, are dropped in `SOC_ADMIN_DIR/exec/pending` and applied by `omni-soc-admin-exec` (root, oneshot, started by a path unit and a 5-minute catch-up timer; files in `mobile/` and `mobile/systemd/`). Without the executor, such requests stay *sent to the executor*; the **Supervision** tab shows its last run. Its restart allow-list, `SOC_EXEC_RESTARTABLE` in `/etc/default/omni-soc-admin-exec` (template `mobile/systemd/omni-soc-admin-exec.default.example`), is empty by default and must contain every service listed in `SOC_ADMIN_RESTARTABLE`.

> [!NOTE]
> On a new installation where the backend runs as `omni-console`, `/etc/omni-alert-triage.env` is usually not readable by that account: the **Settings** tab says so, and adding false-positive rules fails until the triage token is available.

### nginx rate-limit zones

The vhost relies on two `limit_req` zones, `omni_api` (used by `location /m/api/`) and `omni_auth` (Graylog login), declared in `/etc/nginx/conf.d/omni-ratelimit.conf` (source `deploye/nginx/omni-ratelimit.conf`, installed by `omni-deploy`). On a new server, deploy that file before reusing such a vhost, otherwise `nginx -t` fails. `/var/www/siem-mobile/sw-retire.js`, which retires the former `/m/` service worker, exists only on historical sites and is not in the repository: keep it when reinstalling such a site. `location /m/api/` must keep `proxy_set_header X-Real-IP $remote_addr;`, which the administration network restriction relies on.

### Docker variant

The console is a separate Compose service; the front end stays `https://<SERVER_NAME>/soc/` on port 443 and Graylog port 9000 is published on loopback for diagnosis. Do not run the native nginx or systemd scripts in this variant.

```bash
cd docker
docker compose ps
docker compose logs --tail=80 console nginx
docker compose config --quiet
```

The entrypoint writes its private configuration to the data volume with the container user's rights, and accepts secrets from the environment or `*_FILE` files. Plain HTTP is allowed only to the internal service name `graylog`; the browser always uses HTTPS. An OpenSearch error answers `502` or `503`: it never means "no logs". See [Installation](installation.md) for the Compose stack.

### Daily checks

- Header: **SIEM operational** and an update age under a minute.
- **Overview > To handle**: empty, or every item assigned.
- **Health & Collection**: no new silent source.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Not Found` on `/soc/` | Assets not published, nginx route missing, or URL with `:9000` | Use the URL without `:9000`; run `tools/deploy-console.py` (plan), then `--apply`. |
| Page loads but stays blank, or scripts answer `404` | Only part of the assets was copied | Publish every asset (`app-boot.js`, `app-loader.js`, `app.js`, icons, libraries) with `tools/deploy-console.py --apply`. |
| `502 Bad Gateway` on `/m/api/` | `omni-mobile-api` stopped or not listening on `127.0.0.1:8090` | `systemctl status omni-mobile-api`; `journalctl -u omni-mobile-api -n 50`. Republishing static files does not fix the backend. |
| `401` from the API without signing in | Expected for a protected route | Sign in with a valid Graylog account. |
| Sign-in refused with a TLS error | Backend does not trust the Graylog API certificate | Fix `GRAYLOG_CACERT` and the API host name; never disable TLS validation. |
| Page answers but charts stay empty | Source, pipeline or field missing | Check the source in **Health & Collection**; HTTP 200 does not prove that data arrives. |
| Old interface after an update | Service worker still serves the previous shell | Accept **Reload**, or close every console tab; check that `sw.js` `VERSION` changed. |
| **Session expired** right after login | Clock skew, `MOBILE_SECRET` changed, or cookie blocked | Check server time and the secret; the cookie path is `/m`. |
| A page shows **unavailable** | Backend read failed or connector not configured | Use **Retry**; check `journalctl -u omni-mobile-api` and the connector page in **Health & Collection**. |
| Incident queue says *truncated* | More than `SOC_CASE_MAX` incidents in the window | Close noise in bulk, tune the source rule, or lower `SOC_CASE_WINDOW_DAYS`. |
| Administration buttons refused with *network* | Client IP outside `SOC_ADMIN_NETS` | Connect from an internal network; check the reverse proxy passes the real client IP to nginx. |
| **Detections** tab empty in Administration | No Graylog token | Set `SOC_GRAYLOG_TOKEN_FILE`. |
| First load of **Indicators** or **Health** is slow after a restart | Cold cache | Wait for the warm-up (about a minute); later reads are served from cache. |
| **Indicators** shows *unavailable* | `SOC_KPI_TOOL` missing, or an OpenSearch search failed | Check the path in `/etc/default/omni-mobile`; rerun the tool on the command line to see the failing search. |
| **Modules** catalog lists no stream or dashboard | Service token valid but nothing shared with its account | Share the streams and dashboards with the service user, read-only. |

Diagnostic commands:

```bash
systemctl status nginx omni-mobile-api --no-pager
nginx -t
nginx -T 2>/dev/null | grep -E 'location|siem-soc|8090'
ls -l /var/www/siem-soc/index.html /var/www/siem-soc/app-boot.js
curl -fsS http://127.0.0.1:8090/m/api/vapid
journalctl -u omni-mobile-api -n 50 --no-pager
```

## Security notes

- The backend listens on loopback only; nginx terminates TLS and applies rate limits (`/m/api/` 5 r/s per client, stricter on login).
- Session cookies are `HttpOnly`, `Secure`, `SameSite=Strict`; logout revokes the token server-side.
- Every write requires an authenticated role and a same-origin `Origin` header (or, failing that, `Referer`); a write without either is refused. Browsers always send it for the console's own requests. Administration writes additionally require the `X-SOC-CSRF` token bound to the session, `Content-Type: application/json`, a size limit, an internal client network and a per-account rate limit.
- When a reverse proxy sits in front of nginx, trust only that proxy for `X-Forwarded-For` (`real_ip_recursive`), and never add the proxy address to `SOC_ADMIN_NETS`: all relayed traffic, Internet included, would look internal.
- Inputs are validated against allow-lists and bounds; no shell command is built from user input; files are written atomically.
- The strict Content Security Policy blocks injected script even if a value escapes HTML encoding.
- Administration responses are not pseudonymized (`MOBILE_REDACT` does not apply) and are never cached by the service worker.

## Related

- [Attack paths](attack-paths.md): the exposure engine behind the **Attack paths** page.
- [Dashboards](dashboards.md): the Graylog views the console links to.
- [Response and SOAR](response-and-soar.md): what the SOAR page and blocks do.
- [Documentation hub](README.md)

---
<p align="center"><a href="dashboards.md">← Previous: Dashboards</a> · <a href="README.md">Documentation hub</a> · <a href="attack-paths.md">Next: Attack paths →</a></p>
