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

- **Front end.** Static HTML, CSS and JavaScript in `mobile/soc/` (no build step), published to `/var/www/siem-soc` and served under `/soc/`. Charts use a vendored `chart.min.js` and graphs use Cytoscape; both load on first use, so the login screen and first paint never wait for them.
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
| Visibility | **Modules** | Site-specific pages and widgets built from Graylog streams (administrators compose them). |
| | **Endpoint (EMS)**, **Network & Infra**, **World map**, **Leaks & Dark Web** | Connector views; each shows *unavailable* rather than zero when its source is not configured or a read fails. |
| Operations | **Health & Collection** | Cluster state, per-source freshness, silent hosts, integrations and Graylog inputs. Inputs stopped on purpose (duplicates, migrations) are labelled *stopped* and never reported as silent. |
| | **SOAR** | Public IPs currently blocked by the SOAR engine, history and unblock requests. |
| | **Response and interactions** | Graduated response requests and approvals, temporary actions, user confirmations, user reports, crisis drafts and IT feedback, served by the response service under `/m/reponse/`. Shown only when that service answers. See [Response and SOAR](response-and-soar.md). |
| | **SIEM operations** | Updates, snapshots, backups, disks, failed units and certificate of the SIEM host; drives the header status. A failed periodic job (started by a timer) counts as *watch*, a failed permanent service as *critical*. |
| | **Deployment**, **Report** | Agent enrollment helpers and a printable summary. |
| | **Administration** | SOC administrators only. See [Administration space](#administration-space). |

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
- **Read cache.** Successful reads of the main API routes (overview data, incidents, case groups, entities, attack graph…) are kept for 24 hours. Offline, the console shows them with a **Cached data** label and their date.
- **Writes need a connection.** Decision buttons are disabled offline.
- **Purge.** Logging out, or any `401` answer, deletes the read cache. Administration responses are never cached.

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
| `MOBILE_REDACT` | *(empty)* | `1` pseudonymizes accounts, hosts and IPs consistently in read responses (demonstrations, screenshots). |
| `GRAYLOG_API` | `http://127.0.0.1:9000/api` | Graylog API used for login and detections. |
| `GRAYLOG_CACERT` | *(site CA path)* | CA bundle used to verify the Graylog API certificate. |
| `OPENSEARCH` | `http://127.0.0.1:9200` | OpenSearch endpoint for all reads. |
| `SOC_LOG_INDICES` | `omni-*,graylog_*` | Indices searched by the global log search. |
| `SOC_CASE_WINDOW_DAYS` | `14` | Incident queue window (1–60 days). |
| `SOC_CASE_MAX` | `500` | Maximum incidents read for the queue (50–2000); the page warns when it truncates. |
| `SOC_KPI_TZ` | `Europe/Paris` | Time zone of the SOC indicators. |
| `SOC_EXPECTED_SOURCES` | *(built-in list)* | Freshness thresholds as `source:minutes` pairs (one CSV line); sources enabled by the site profile are added. |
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
| `MOBILE_WATCH_FILE` | `/var/lib/omni-mobile/watchlist.json` | Entity watchlist. |
| `MOBILE_SUBS_FILE` | `/var/lib/omni-mobile/subscriptions.json` | Push subscriptions. |
| `MOBILE_REVOKED_FILE` | `revoked-sessions.json` next to the subscriptions file | Revoked session signatures (pruned at expiry). |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_FILE` / `VAPID_SUBJECT` | *(empty)* / `/etc/omni-mobile/vapid_private.pem` / *(site contact)* | Web Push keys. |
| `OMNI_REPO_DIR` | `/opt/omni-siem/repository` | Repository checkout used for lookups and helper tools. |
| `OMS_GRAPH_CFG` | `/etc/oms-graph/config.yaml` | oms-graph configuration used by the response preview. |

The attack-path artifact is read from `/var/lib/omni-mobile/attack-graph.json`.

## Operating it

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

Administrators can also run the whole update from **Administration > Updates**, which adds a plan, candidate tests, automatic rollback on failure and an audit trail.

### Daily checks

- Header: **SIEM operational** and an update age under a minute.
- **Overview > To handle**: empty, or every item assigned.
- **Health & Collection**: no new silent source.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Not Found` on `/soc/` | Assets not published or nginx route missing | Run `tools/deploy-console.py` (plan), then `--apply`. |
| Old interface after an update | Service worker still serves the previous shell | Accept **Reload**, or close every console tab; check that `sw.js` `VERSION` changed. |
| **Session expired** right after login | Clock skew, `MOBILE_SECRET` changed, or cookie blocked | Check server time and the secret; the cookie path is `/m`. |
| A page shows **unavailable** | Backend read failed or connector not configured | Use **Retry**; check `journalctl -u omni-mobile-api` and the connector page in **Health & Collection**. |
| Incident queue says *truncated* | More than `SOC_CASE_MAX` incidents in the window | Close noise in bulk, tune the source rule, or lower `SOC_CASE_WINDOW_DAYS`. |
| Administration buttons refused with *network* | Client IP outside `SOC_ADMIN_NETS` | Connect from an internal network; check the reverse proxy passes the real client IP to nginx. |
| **Detections** tab empty in Administration | No Graylog token | Set `SOC_GRAYLOG_TOKEN_FILE`. |
| First load of **Indicators** or **Health** is slow after a restart | Cold cache | Wait for the warm-up (about a minute); later reads are served from cache. |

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
