# Dashboards

> Omni SIEM publishes its Graylog dashboards from a versioned catalog, filtered by the sources each site actually collects, so every tab answers one question quickly and never shows a widget for data the site does not have.

| | |
|---|---|
| **Audience** | SOC analyst · Platform admin · Integrator |
| **Components** | `integrations/socle/dashboards.json` · `integrations/sources.json` · `integrations/palette.json` · `omni_integrations/socle.py` · `tools/omni-integrations.py` |
| **Configuration** | `/etc/omni-siem/integrations.json` → `site.sources`, `site.features`, `site.dashboards` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Reading paths](#reading-paths)
- [Consolidated set](#consolidated-set)
- [Catalog reference](#catalog-reference)
- [Configuration](#configuration)
- [Colors](#colors)
- [Trends and expected zeros](#trends-and-expected-zeros)
- [Performance](#performance)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Hand-built dashboards drift: a widget gets copied, a query is widened "for now", a tab grows until OpenSearch gives up. Omni SIEM avoids that
by treating dashboards as code:

- **One catalog** (`integrations/socle/dashboards.json`) describes every tab and widget, with the sources it depends on.
- **One contract** (`soc-validate`) refuses, offline, a widget that reads a field no required source produces, a title that announces a
  time window the widget does not use, or an aggregation on a rare field without a selective query.
- **One generator** (`soc-dashboards`) publishes the native Graylog 7 view for a site, keeping only the tabs and widgets whose sources the
  site enables. It never widens a widget to every stream to "make it work".
- **One control** (`soc-check`) runs the published view tab by tab, as the web interface does, and reports errors, empty widgets and slow tabs.

The catalog ships two historic dashboards, both titled `OMNI - SOC`, and a consolidated set of seven optional ones (see [Consolidated set](#consolidated-set)):

| Key | Published | For |
|---|---|---|
| `soc` | By default | Small and mid-size sites: 16 tabs, each kept only when its sources are enabled. |
| `soc-complet` | Only when the site binds it (`opt_in`) | Sites with many sources: 31 tabs, including tabs dedicated to specific integrations. Three tabs are shared with `soc` through `include`. |
| `v2-*` | Only when the site lists them in `site.publish_dashboards` (`opt_in`) | The consolidated set: one dashboard per subject, every tab of `soc-complet` kept once. |

Integration modules (for example WatchGuard or Bitdefender) publish their own views from `integrations/<module>/manifest.json` with the
`dashboards` command. They follow the same rules (plan first, backup, visible copy, restore by ID).

## How it works

```mermaid
flowchart LR
  SRC["sources.json<br/>capabilities and fields"]:::src
  CAT["socle/dashboards.json<br/>tabs and widgets"]:::src
  PAL["palette.json<br/>console colors"]:::src
  SITE["/etc/omni-siem/integrations.json<br/>site.sources · site.features"]:::ingest
  VAL{{"soc-validate<br/>offline contract"}}:::detect
  GEN["soc-dashboards<br/>filter · layout · colors"]:::proc
  BK[("backup dir<br/>state.json · view-ID.json")]:::store
  GL["Graylog view<br/>OMNI - SOC"]:::ui
  OLD["visible copy<br/>title (ancien YYYYMMDD)"]:::ui
  CHK["soc-check<br/>tab by tab"]:::detect
  RST["restore-dashboards<br/>by view ID"]:::respond
  SRC --> VAL
  CAT --> VAL
  PAL --> GEN
  VAL --> GEN
  SITE --> GEN
  GEN --> BK
  GEN --> OLD
  GEN --> GL
  GL --> CHK
  BK --> RST
  RST --> GL
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

1. **Filter.** Each page and widget declares `requires` (sources from `sources.json`, or SOC features such as `detections`, `threat_intel`,
   `xdr`). A page or a widget is published when at least one of its required capabilities is enabled; a page left without widgets is dropped.
2. **Scope.** A widget reads the streams of its sources (`scope: sources`, the default), every stream (`scope: all`, for collection health),
   the Graylog events stream (`scope: events`) or the Graylog system events stream (`scope: system`). When a source has no dedicated stream on the site, the widget searches every stream but
   is narrowed with `event_source:(…)`, so it never shows data from other sources. A widget that nothing on the site can feed is omitted.
3. **Layout.** Pages imported from a historical view keep their positions (`keep_positions`); other pages are laid out on the 12-column grid.
4. **Identity.** Widget and search IDs are stable (UUIDv5 of catalog, dashboard, page and widget numbers), so a regeneration replaces the same
   view in place and links to it keep working.
5. **Colors.** Tables and lists get highlighting rules, and breakdown charts get fixed colors, from `palette.json` (see [Colors](#colors)).
6. **Publish.** The current view and its search are saved to the backup directory. If any tab or widget would disappear or be renamed, a
   visible copy of the current view is published first, titled `<title> (ancien <YYYYMMDD>)`. Then a new search is posted (Graylog searches
   are immutable) and the view is updated in place, keeping its owner.

> [!NOTE]
> The Graylog web interface only runs the active tab. A dashboard is as fast as its slowest tab, not as the sum of its tabs; the performance
> rules below are therefore enforced per tab.

## Reading paths

Every tab title starts with the audience it serves. Tabs are ordered by path, so a reader never has to scan past tabs meant for someone else.

| Prefix | Audience | Question it answers | Examples (`soc-complet`) |
|---|---|---|---|
| `Direction ·` | Management | How exposed are we, in a few numbers? | Synthèse |
| `SOC ·` | Analyst on duty | What must be handled now? | Alertes à trier, Incidents corrélés, Identité AD, Comptes à privilèges, Réseau et pare-feu, Investigation |
| `Chasse ·` | Threat hunter | What is unusual, even without an alert? | Pistes de chasse, Comportements (UEBA / NDR), ATT&CK, Menaces (threat intel), Identités unifiées |
| `Exploitation ·` | Platform admin | Is collection complete, and is the estate compliant? | Santé de la collecte, Collecte par source, Comptes et conformité, Vulnérabilités, Sauvegardes, Certificats |
| `Intégration ·` | Integration owner | Is this specific product healthy and what does it see? | Aruba (switchs), Serveurs Linux, FortiClient EMS, WAF BunkerWeb |

Widget titles state the time window when it differs from the tab default, in the form `(24 h)` or `(7 j)`; the contract checks that the
window announced in the title is the one the widget computes. Widgets whose title contains `détail` are message lists. Descriptions say what
the number means and where to dig: another tab, a console page such as `/soc/#p=incidents`, `/soc/#p=entities`, `/soc/#p=attack` or
`/soc/#p=health`, or the tab search bar (for example `host:dc01` or `user:alice` filters every widget of the Investigation tab).

> [!TIP]
> Graylog tab titles have no description field. The dashboard description (shown in the view list) carries the reading guide.

## Consolidated set
Several dashboards had grown around the same data: the same count of failed sign-ins, of silent hosts or of blocked addresses sat in three or four of them, each with its own window. The consolidated set answers each question in one place. Seven opt-in catalog dashboards replace them; every tab of `soc-complet` appears once, merged or moved, never dropped, and a table says where each historic widget went (see [Proof table](#proof-table)).
| Key | Title | Subject |
|---|---|---|
| `v2-ensemble` | `OMNI · Vue d'ensemble` | Executive figures, what to handle now, investigation, hunting, noise of the alerts |
| `v2-identites` | `OMNI · Identités` | Active Directory, privileged accounts, Microsoft 365, unified identities, account life cycle |
| `v2-reseau` | `OMNI · Réseau et accès distant` | Firewall, VPN and exposure, per-site view, flows, switches, WAF, FortiClient EMS |
| `v2-postes` | `OMNI · Postes et serveurs` | Endpoint activity, hunting, start-up and crashes, memory, workstation network |
| `v2-dlp` | `OMNI · DLP` | Data-leak detection (observation only): signals, people and files, flows, AI assistant |
| `v2-collecte` | `OMNI · Santé de la collecte` | Collection coverage, silent hosts, robots, inputs and senders, SIEM health |
| `v2-infra` | `OMNI · Infrastructure et cloud` | Vulnerabilities, backups, certificates, vSphere, Linux servers, antivirus and NPS |
Rules the set follows, all checked by `tests/test_dashboards_consolidated.py` and `tests/test_dashboards_migration.py`:
- the first tab of each dashboard is a `Direction ·` tab with the few figures that matter, and those figures are removed from the detail tabs;
- a widget appears once in the set (same type, field, query, window and sources); the few figures that existed in several places were kept where they are read first;
- a dashboard has at most nine tabs and twenty widgets per tab;
- every tab says how to filter it: typing `user:<account>` or `host:<machine>` in the search bar of a tab filters all its widgets, and a click on a table value opens the Graylog action menu;
- a count that is normally zero carries `may_be_empty` with the reason, so `soc-check` reports `expected-empty` instead of a failure; it is only set where another widget of the same tab, on a source the tolerated widget reads, shows that the source flows;
- tabs follow the reading order `Direction`, `SOC`, `Chasse`, `Exploitation`, `Intégration`, and a description that names a tab, a dashboard or a console page names one that exists.
The widgets that had no definition in the repository (workstation performance and network stability, analytics, triage, multi-site, DLP) are now catalog widgets: they pass the same offline contract, and their fields are declared.
### Proof table
`integrations/socle/dashboards-v2-migration.json` lists every widget of the historic dashboards with what became of it in the consolidated set. It is part of the offline contract: `soc-validate` fails when a widget of `soc` or `soc-complet` has no row.
| Fate | Meaning | Checked |
|---|---|---|
| `carried` | The same measure exists in the set, under the tab and title given in `to`. | One target; for catalog rows, same type, fields, series, query and window. |
| `merged` | The question is answered by the widgets given in `to`; `note` says how to read them. | Targets exist; with `window: tab`, the targets follow the time selector of their tab, so the historic window is one click away. |
| `retired` | Left out on purpose; `note` says why. | No target, a reason. |

Rows whose `from` is a catalog key are compared with the catalog. The other rows come from the views that only existed in Graylog on the reference site (read with GET requests on the `snapshot` date); the table records how many widgets each view had, and the plan compares them with the live views (see `unmapped_widgets` below). `soc-complet` is carried entirely: none of its widgets is retired. The generic `soc` dashboard is not: 37 of its widgets (WatchGuard, inventory and normalized-action variants) have no equivalent in the set, so a site that displays `soc` keeps it.

### Activate the set
Nothing changes in Graylog until the site opts in. Both historic dashboards stay available the whole time: an old view is never deleted, only renamed `<title> (ancien)` once its replacement exists.
1. Preview. Add to `site` in `/etc/omni-siem/integrations.json`, then run the plan (GET requests only):
   ```json
   {"site": {"publish_dashboards": ["v2-ensemble", "v2-identites", "v2-reseau", "v2-postes", "v2-dlp", "v2-collecte", "v2-infra"],
             "modules": ["dlp"], "retired_dashboards": []}}
   ```
   ```bash
   python3 tools/omni-integrations.py soc-dashboards --api <GRAYLOG_API_URL> --ca <CA_FILE> --username admin --token-env GRAYLOG_ADMIN_PASS
   ```
   The plan lists the dashboards to create and `renames`: each old view that a published dashboard `replaces`, with its new title.
   `unmapped_widgets` lists the widgets of those views that the proof table does not know, for example a widget added by hand since the table was written: decide what becomes of each before publishing. An empty list means every widget on screen today has a row.
   `v2-dlp` needs the DLP source, which a site enables with `"modules": ["dlp"]` (or the `dlp` integration) in `site`, never through `site.sources`; a published dashboard that has no tab for the site stops the plan with the sources it needs.
2. Publish with a new backup directory, then check tab by tab (`soc-check`) as in [Operating it](#operating-it).
3. To set the historic catalog dashboards aside too, list `soc` and `soc-complet` in `site.retired_dashboards` before publishing. The vulnerability, backup, certificate, vSphere, Linux, antivirus and NPS tabs exist only in `v2-infra`, so `soc-complet`, which six dashboards declare in `covers`, can be retired only when all six are published: the plan refuses otherwise. No dashboard covers the generic `soc`: it may only be listed together with `soc-complet`, to keep it unpublished, and the plan refuses when the view titled `OMNI - SOC` shows the tabs of `soc` rather than those of `soc-complet`. Without `retired_dashboards`, `soc` keeps being published under its own title. `tools/verify-installation.py` (check `graylog:soc-dashboard`) then accepts any published catalog dashboard other than the DLP one, because `OMNI - SOC` becomes `OMNI - SOC (ancien)`.
4. Roll back with `restore-dashboards socle --backup-dir <dir> --apply`: renamed views get their title back and the created dashboards are deleted.
> [!WARNING]
> The older generators (`82-graylog-analytics-dashboard.sh`, `84-dashboards-triage-site.sh`, `tools/dashboards/creer-dashboards-*.py`, and any script kept outside the repository that publishes one of the replaced views by title) create a view under the old title. Do not run them after the activation: they would bring the old title back next to the renamed one. (`14-`, `82-` and `84-` no longer delete anything: on a site that still has their dashboard they stop, and their `--replace` option keeps the previous one as `<title> (ancien)`.)
## Catalog reference

### Dashboard keys

| Key | Required | Description |
|---|---|---|
| `key` | Yes | Stable identifier, used by `site.dashboards` bindings. |
| `title` | Yes | View title in Graylog. |
| `opt_in` | No | `true`: published only when the site binds the key (`site.dashboards`) or lists it in `site.publish_dashboards`. |
| `covers` | No | Keys of catalog dashboards whose widgets this one holds, declared only for a dashboard carried entirely (the proof table checks both); such a dashboard can only be retired (`site.retired_dashboards`) when every dashboard that covers it is published or bound. |
| `replaces` | No | Titles of views that this dashboard supersedes; they are renamed `<title> (ancien)` when it is published. |
| `summary`, `description` | No | Short summary for listings; reading guide shown with the view. |
| `pages` | Yes | Ordered tabs. |

### Page keys

| Key | Description |
|---|---|
| `title` | Tab title, prefixed with its reading path. |
| `requires` | Sources or features; the page is kept when one of them is enabled. |
| `range` | Default window in seconds for the tab (default `86400`). |
| `stream_titles` | Streams of an imported page, by title; widgets may override them. |
| `fields` | Fields observed on those streams, allowed for the page widgets by the contract. |
| `keep_positions` | Keep the `pos` of each widget instead of the automatic layout. |
| `include`, `as` | Reuse a page of another catalog dashboard (`{"include": "soc", "title": "<page>", "as": "<new title>"}`). |

### Widget keys

| Key | Description |
|---|---|
| `title` | Unique within the page. A window in parentheses must match the effective `range`. |
| `type` | `count` (single number), `terms` (breakdown or table), `timeline` (histogram), `messages` (message list). |
| `requires`, `scope` | Sources the widget needs; `sources` (default), `all`, `events` or `system`. |
| `query` | Graylog query, combined with the source narrowing. Mandatory for breakdowns on rare fields such as `alert_tag`. |
| `field`, `split`, `split_limit`, `limit` | Breakdown field, timeline split and row limits. |
| `series` | `count()`, `card(f)`, `latest(f)`, `max(f)`, `min(f)`, `avg(f)`, `sum(f)`. |
| `sort_by`, `sort_dir` | Table sort: one of the `series`, `asc` or `desc` (default: first series, descending). |
| `fields`, `show_message_row`, `limit` | Columns, full message row and page size of a `messages` widget. |
| `range` | Window in seconds, overriding the page default. |
| `viz` | `numeric`, `table`, `bar`, `line`, `area`, `pie`, `heatmap`, `scatter`. |
| `pos` | `[col, row, width, height]` on the 12-column grid. |
| `description` | What the widget measures and where to dig. |
| `may_be_empty` | Reason an empty result is normal (for example "no critical detection over 7 days"); `soc-check` then reports `expected-empty`, or `field-absent` when a field the widget uses was never indexed. |
| `trend` | Single-number `count` widgets only: `lower`, `higher` or `neutral`, the direction that is good news. Adds the comparison with the previous period (see [Trends](#trends)). |

## Configuration

Dashboards read the site section of `/etc/omni-siem/integrations.json`.

| Key | Default | Description |
|---|---|---|
| `site.sources` | absent | Sources the site collects (`windows_security`, `sysmon`, `fortigate`, `m365`, …, see `integrations/sources.json`). |
| `site.features` | absent | SOC features deployed on the site (`detections`, `threat_intel`, `xdr`, `ueba`, `kev`, …). |
| `site.publish_dashboards` | `[]` | Keys of optional (`opt_in`) dashboards to create without binding an existing view; a view of the same title is replaced in place. |
| `site.retired_dashboards` | `[]` | Keys of catalog dashboards the site no longer publishes; their view is kept and renamed `<title> (ancien)`. Cannot be bound or published. |
| `site.dashboards` | `{}` | Binding of a catalog key to an existing view ID, for example `{"soc-complet": "<VIEW_ID>"}`; the view is then replaced in place. |
| `integrations.<module>` | absent | Enabling a module also enables its source for the socle (for example a firewall module enables its firewall widgets). |

> [!IMPORTANT]
> A site without a `site` section keeps the legacy behaviour (every capability considered enabled) and `soc-dashboards --apply` refuses to
> publish. Declare `site.sources` first; `soc-sources` proposes a list from the data actually received.

Example for a Windows-only site with a WatchGuard firewall module:

```json
{
  "schema_version": 1,
  "integrations": {"watchguard": {"source_input": "<INPUT_ID>", "dashboards": {}}},
  "site": {
    "sources": ["windows_security", "sysmon", "windows", "inventory"],
    "features": ["deploy_kit", "detections", "threat_intel"],
    "dashboards": {"soc": "<VIEW_ID>"}
  }
}
```

## Colors

Dashboards use the console palette so that a severity has the same color everywhere. `integrations/palette.json` holds:

| Section | Content |
|---|---|
| `colors` | `critical` `#fb3b53`, `high` `#f5a623`, `medium` `#3b82f6`, `low` `#94a3b8`, `ok` `#34d399`, `failure` `#f87171`, `intel` `#a78bfa`, `info` `#22d3ee`. |
| `values` | Field value → level, for example `severity: critical → critical`, `event_action: deny → high`, `allow → ok`, `triage_decision`, `priority`, `alert_tag` tags. |
| `thresholds` | Numeric rules, for example certificate days left `≤ 30` high and `≤ 15` critical, risk scores `≥ 40` high and `≥ 70` critical. |

For each tab, the generator adds a highlighting rule for every palette field shown in the tab, and fixes the series colors of timelines
split on a palette field (for example firewall actions). `load_palette` refuses an unknown level or a color that is not `#rrggbb` in lower case.

## Trends and expected zeros

### Trends

A number with `trend` shows how it moved since the previous period of the same length: yesterday for a 24-hour widget, the previous week
for a 7-day widget. The generator uses the mechanism of the Graylog web interface itself: next to the widget search type (named `chart`), it
adds a copy named `trend` whose time range is `{"type": "offset", "source": "search_type", "id": "<chart id>"}`, maps both to the widget,
and sets `visualization_config` to `{"trend": true, "trend_preference": "LOWER"}` (or `HIGHER`, `NEUTRAL`). Graylog colors the delta green
when it moves in the preferred direction.

The catalog enables trends on the `Direction ·` and `SOC ·` tabs only, for counts and distinct counts over 7 days or less: `lower` for
security signals, `neutral` for volumes. Each trend runs one extra query, so hunting, operations and integration tabs do not carry them.

### Expected zeros

Many security signals are zero on a healthy day: account lockouts, Office starting a shell, impossible travel, failed backups. These widgets
carry `may_be_empty` with the reason, and `soc-check` reports them as `expected-empty` instead of failures. An empty widget whose field was never indexed is reported apart, as `field-absent` with `missing_fields` (one GET on `/system/fields`): that is a source or a collection step that is not there, not a quiet week. It counts as a failure unless the widget carries `may_be_empty`, and the report totals them in `field_absent`. A widget without `may_be_empty`
that stays empty points to a broken query or a missing source, and fails the check.

> [!TIP]
> Before marking a widget `may_be_empty`, search its query over a longer window. Zero over 7 days for an event that every estate produces
> (for example account lockouts) usually means the event is not audited or not forwarded.

## Performance

OpenSearch abandons a query after 60 seconds, and Graylog runs all the widgets of a tab in one request: one slow widget fails the whole tab.
The catalog follows these rules, most of them enforced by the contract or the tests:

| Rule | Why |
|---|---|
| Breakdowns on rare fields (`alert_tag`, `v5_tag`, threat intel fields) carry `_exists_:<field>`. | Without it, the aggregation scans every message of the window. |
| No leading wildcard on long text fields; search words of `message` instead. | `ScriptBlockText:*FromBase64String*` scans every script block; `message:(frombase64string OR encodedcommand)` uses the index. |
| Restrict a widget to the stream that holds its data (`stream_titles`) and to the events that carry it (`event_id:(4624 OR 4634)` for session activity). | A 7-day host inventory over every Windows stream reads tens of millions of documents. |
| Use a classification field rather than a name pattern (`account_class:admin`, not `user:adm\-*`). | Prefix queries on keyword fields are expensive over 30 days. |
| Windows longer than 14 days only on narrow queries. | Breakdowns over 30 days of a high-volume stream approach the timeout. |
| Keep the tab default at 24 hours unless the question needs more. | The identity tab went from 12 s to 1.5 s by moving from 7 days to 24 hours. |

`soc-check` prints the time of every tab and lists tabs above 20 seconds in `slow_tabs`. On a reference site ingesting 20 to 30 million
events a day, the complete dashboard went from 288 seconds for all tabs, with two tabs failing on the timeout, to 162 seconds on a cold
cache and 89 seconds warm, with no failing tab. Adding the trends brought the warm total to about 130 seconds at peak volume, still with no
failing tab. The slowest tab, collection by source (20 to 32 seconds), intentionally aggregates every stream over 24 hours.

## Operating it

### Preview, publish and verify

1. Validate the catalog offline:

   ```bash
   python3 tools/omni-integrations.py soc-validate
   ```

   Expected output: a JSON summary (`revision`, `dashboards`, `widgets`, `console_pages`). Any contract problem stops with the list of offending widgets.

2. Preview the plan (GET requests only):

   ```bash
   python3 tools/omni-integrations.py soc-dashboards --api <GRAYLOG_API_URL> --ca <CA_FILE> --username admin --token-env GRAYLOG_ADMIN_PASS
   ```

   For each dashboard: `action` (`create` or `update`), target view, tabs, widget count, `omitted` (widgets filtered out by the site sources)
   and `vanishing` (tab / widget titles the current view has and the new one will not).

3. Publish with a backup directory that does not exist yet:

   ```bash
   BK=/var/backups/siem/dashboards-avant-$(date +%Y%m%d-%H%M)
   python3 tools/omni-integrations.py soc-dashboards --api <GRAYLOG_API_URL> --ca <CA_FILE> --username admin \
     --token-env GRAYLOG_ADMIN_PASS --apply --backup-dir "$BK/soc"
   ```

   Add `--keep-copy` to keep a visible copy even when nothing disappears. `state.json` lists every action, including the copy (`created`, `copy_of`).

4. Verify, tab by tab:

   ```bash
   python3 tools/omni-integrations.py soc-check --api <GRAYLOG_API_URL> --ca <CA_FILE> --username admin --token-env GRAYLOG_ADMIN_PASS
   ```

   Exit code `0` when no widget is in `error`, `empty` or `drift`. The `timing` entry gives `tabs`, `total_seconds` and `slow_tabs`.

### Roll back

```bash
python3 tools/omni-integrations.py restore-dashboards socle --api <GRAYLOG_API_URL> --ca <CA_FILE> --username admin \
  --token-env GRAYLOG_ADMIN_PASS --backup-dir "$BK/soc"            # preview
python3 tools/omni-integrations.py restore-dashboards socle ... --backup-dir "$BK/soc" --apply
```

Replaced views get their saved definition back (by ID, with a republished search) and created views, including the visible copy, are deleted.
Delete an old visible copy by hand once nobody needs it.

### Add a widget

1. Pick the tab whose question the widget answers; if none fits, the widget probably belongs to another reading path.
2. Add one line to the page `widgets` in `integrations/socle/dashboards.json`: `title`, `type`, `requires`, a selective `query`, `range` if it
   differs from the tab, `pos`, and a `description` that says what the value means and where to dig.
3. If the widget reads a new field, declare it for its source in `integrations/sources.json` (or in the page `fields` of an imported page).
4. Increase the catalog `revision`, then run `soc-validate` and the test suite (`bash run-tests.sh`).
5. Publish on a test site, run `soc-check`, and make sure the tab stays under 20 seconds.

> [!CAUTION]
> Never edit a published catalog view by hand in Graylog: the next publication replaces it, and `soc-check` reports it as `drift`. Copy it
> under another title for personal experiments.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `soc-dashboards --apply` refuses: declare the site sources | No `site` section in the site configuration. | Run `soc-sources`, then add `site.sources` and `site.features`. |
| `field never produced by its required sources` | The widget reads a field its sources do not produce. | Fix the field, or declare it for the source in `sources.json`. |
| `title announces … s but the widget covers … s` | Title window and `range` differ. | Change the title or the `range`; the title must tell the truth. |
| `aggregation on a sparse field without a selective query` | Breakdown on `alert_tag` or a feature field without `query`. | Add `_exists_:<field>` or a narrower query. |
| A whole tab shows errors | One widget exceeded the OpenSearch timeout. | Run `soc-check`, then time the widgets of that tab and apply the [performance](#performance) rules. |
| `drift` in `soc-check` | The view was edited by hand, or the site sources changed. | Re-run `soc-dashboards --apply`. |
| `Graylog connection or TLS verification failed` | The API URL does not match the certificate names, or the CA file is wrong. | Use the host name present in the certificate and the issuing CA in `--ca`. |
| A widget is `field-absent` | A field it uses is in no index: the source, or the collection step that writes the field, is not deployed. | Deploy the source, or accept the state until it is; `missing_fields` names the fields. |
| A widget is always `empty` | No matching data on the site, or a value that never occurs (for example a localized log level). | Check the value in a search; if zero is the expected state, set `may_be_empty`. |

## Security notes

- Previews (`soc-dashboards` without `--apply`, `soc-validate`) only send GET requests; `soc-check` runs searches but writes no view.
- Publication requires an explicit `--apply` and a new backup directory (`mode 0700`); it never overwrites an existing backup.
- The generator never deletes a view. A view losing tabs or widgets is always preserved as a visible copy first.
- Credentials come from the environment variable named by `--token-env`; they are never written to the backup directory or printed.
- The catalog is public: descriptions use placeholders (`host:<host>`, `user:<account>`), never real names.

## Related

- [Triage and alerting](triage-and-alerting.md): where the detections shown in the SOC tabs come from.
- [SOC console](soc-console.md): the pages the widget descriptions link to.
- [Modules](modules.md): integration modules and their own views.
- [Site configuration](site-configuration.md): every key of `/etc/omni-siem/integrations.json`.
- [Glossary](glossary.md)

---
<p align="center"><a href="triage-and-alerting.md">← Previous: Triage and alerting</a> · <a href="README.md">Documentation hub</a> · <a href="soc-console.md">Next: SOC console →</a></p>
