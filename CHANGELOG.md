# Changelog

All notable changes to Omni SIEM are recorded here. The format follows
[Keep a Changelog 1.1](https://keepachangelog.com/en/1.1.0/): newest first, grouped by delivery, with **Added**,
**Changed**, **Fixed** and **Removed** sections. Historical deliveries are identified by date; the signed distribution
started with the pre-release `0.1.0-rc.1`. Detailed history before December 2026 is in the Git log and in earlier
revisions of this file.

## [Unreleased]
Code audit, collection robots (23 December 2026): `omni-ti-feeds` builds the C2 address lookup from two sources and, when one of them failed while the other answered, rewrote the lookup with the remaining source alone, silently dropping the indicators of the other; the previous entries are now kept while a source is failing, and the run says which one (`no_result` is still a valid empty answer). `omni-fortidhcp-fetch` wrote the DHCP host name, which the client chooses, between quotes without checking it, so a name containing a quote and a line break added a row of its choice to the address attribution lookup; the lookup now only receives valid addresses and one-line text, and is replaced atomically. `omni-integrity --verify` stopped with exit code 1 and no `integrity_state` event when a link of the chain was not valid JSON or lacked a field; such a link is now reported as a compromised chain (exit 2, event `compromis`). Tests: `tests/test_robots_feed_lookup_integrity.py`.
Code audit, SEAL SLA poller (23 December 2026): a run without `--apply` is documented as changing nothing but moved a corrupt state file aside; it now leaves the file in place and says so (the next real run sets it aside). A state entry that is not an object made every run fail; it is now treated as a breach never seen. Tests: `tests/test_seal_sla_poller.py`.
Code audit, alert triage (23 December 2026): an alert is acknowledged ("queued") before it is processed; when the processing raised (for example a non-numeric threshold in the environment file), the only trace was one line on the service error output and the alert, critical or not, was lost. The worker now records the failure in the SIEM (`triage_decision` = `erreur`, with the alert title and the exception) and in the decision counters. The triage state and the learned false-positive rules were read as empty when the file existed but could not be parsed, then overwritten: such a file is now kept as `<name>.corrupt-<time>`, reported on the error output and in the SIEM. Tests: `tests/test_triage_worker_failure_and_state.py`.
Code audit, console API (23 December 2026): the confirmation page of a signed mail link (`GET /m/api/quick`) wrote the signed entity and tag into an inline script as plain JSON; the entity comes from log data (an account name chosen by whoever fails a sign-in, for example), so a value containing `</script>` closed the block and ran markup of its choice in the browser of the analyst who opened the link. The embedded JSON now escapes `<`, `>`, `&` and the JavaScript line separators. Sign-in: a directory backend that does not answer (stopped, timeout, 5xx) is no longer treated as a refused password: `POST /m/api/login` answers 503 `auth_unavailable` and does not count toward the per-address lockout (five attempts during a backend restart locked the address for 15 minutes, and a read timeout closed the connection with no answer). The push secret is compared in constant time and only against strings; the search and DLP consultation rate limits count one account whatever the letter case typed at sign-in. Tests: `tests/test_console_login_and_quick_page.py`.
Code audit, privileged console helpers (23 December 2026): `omni-soc-actions` and `omni-soc-admin-exec` run with full rights in directories the console service can write to, and wrote their result file, heartbeat and audit journal (and changed ownership) through whatever was at the expected path, so a symbolic link planted there redirected a root write outside the console directory. They now create these files with `O_NOFOLLOW` (exclusive creation, ownership changed without following links), refuse to run when one of their directories is a link, and ignore a request file that is a link. The requester and approver names taken from a request file, the reason and `SUDO_USER` are reduced to one printable line before they reach the SOAR static exclusion list (`omni-soar-debloquer --exclure`, `exclusion_add`): a line break in a name added a free line, for example an exclusion of every address. Tests: `tests/test_privileged_helpers_links.py`.
Code audit, correlation engine (23 December 2026): `oms-xdr` logged "Signal S_PORTSCAN_NET en échec: Configured stream alias is missing" and sent an `xdr_health` event on every 5-minute cycle because the `netscan` stream alias is declared empty while the active scan is switched off. A signal whose alias is declared with an empty value is now skipped (no query, no warning, no health event) and named once in the cycle summary line; an alias that is missing from the configuration, and any search error, still fail the signal with the warning and the health event. A failed read of the user/host session maps, which silently disabled every `bridge: user_host` rule for the cycle, is now logged and listed in the health event as `sessions:user_host`. The deduplication state is written atomically (temporary file, fsync, rename); a state file that cannot be parsed is kept as `incident_state.json.corrupt-<time>` with an error line instead of being read as empty without a trace; a rule with an unknown severity no longer stops the whole cycle (the incident is reported and skipped). `oms_xdr.netscan`: a failed or unparsable scan is no longer compared to the baseline as an empty scan (every known port reported closed, baseline emptied, every host new on the next run); the baseline is kept and the run exits 1. Tests: `oms-xdr/tests/test_disabled_stream_and_state.py`.
Console finishing pass 2 (23 December 2026): the entity dossier follows the minimalist grammar (header with identity, fused score and its main reason, borderless master figures on one line, authentication map as ranked bars, one action row for Watch, Propose a response and Graylog, quiet section titles); drawers share one title, section-title and footer grammar (footer buttons form an even grid on a phone); the report table shows incident titles again (Graylog stores the short message as `message`, the API read `short_message`; `get_incidents` gains `headline`, `get_report` fills `title` from it); the environment page shows local time and a usable phone toolbar; English labels for the header, matrix legend, tooltips and the environment page, singular and plural forms; the globe legend is readable in the light theme; the service worker no longer keeps an unknown versioned asset in its shell cache and a page offers a reload when another tab activated the new version.
Minimalist console, final pass (23 December 2026): the indicators page uses borderless tables with right-aligned tabular figures and labels both bounds of the detection delay; `GET /m/api/soc-kpi` adds `alertes.flux_sans_nom` (number of distinct alerts carrying a stream whose name could not be read) because an alert can carry several streams and the per-stream sum exceeded the alert total; on a phone incident and detection titles use the full width on two lines and the page help button stays beside the title; the entity file keeps an opaque sticky header and its five investigation tiles fit the drawer; light theme: the active map period, graph technique labels, blocked-address descriptions and attack-path filters are readable; response page error text and spacing.
Streamlined console, pages (22 December 2026): the overview keeps a threat level, a clickable "To handle" list with the age of the oldest item, four headline figures and two blocks (the Sentinel posture moves under "More details"); incidents become one dense row per situation with the secondary filters under "More filters"; detections are listed grouped with a counter, first and last occurrence and samples in the drawer, with a flat-list switch (the classic display and the mobile application still request `group=0`); entities show the main reason for their risk score; singular/plural labels are exact. `risk.main` is added to the entities list.
Console data for the streamlined console (22 December 2026): the detections list groups identical detections (rule, account, entity, host) with count, first and last occurrence and samples (`group=0` keeps the flat list; the CSV gains `occurrences` and `first_seen_utc`), the overview has trends for critical situations, total detections and silent hosts and the age of the oldest item to handle (`oldest_todo`), and « Services en échec » no longer shows 01/02/2001 (a bare `2` was read as a date).
Update-tooling review M2 (23 December 2026): the backup-space estimate of `oms-maj-siem` was the MongoDB directory size plus 1 GiB, although `mongodump` writes documents without compression while the directory is compressed; it is now the directory size times `OMS_MAJ_MONGODUMP_FACTOR` (default 2) plus 1 GiB, still never below `OMS_MAJ_SAUV_MIN_MO`. On the two sites measured the dump is under 5 % of the directory, so the estimate stays an upper bound and does not block a run that used to pass (floor 3072 MiB unchanged on the main SIEM). `hostplan.py` (`./update.sh`) now reads the same site variables with the same defaults (`OMS_MAJ_MEM_MIN_MO` for the os layer, `OMS_MAJ_VAR_MIN_MO` as a new `/var` check, `OMS_MAJ_SAUV_MIN_MO`, `OMS_MAJ_DISQUE_MAX_PCT`, the factor), so its preflight agrees with what the robot will accept.
Update-tooling review M1 (23 December 2026): on a fresh installation `36-soar.sh` hardened `omni-soar` with `ProtectSystem=strict` but never opened `/var/log/omni-soar`, so the decision journal could not be written. The installer now also writes the `20-journal-decisions.conf` drop-in (identical to `deploye/systemd`), creates `/var/log/omni-soar` and `/etc/omni-soar` (mode 0700), creates `soar.env` (mode 0600, `SOAR_MODE=simulation` unless the site configuration already sets a mode) and an empty `exclusions-statiques.txt` when they do not exist, installs `omni-soar-debloquer`, `omni-soar-exclusions` and `omni-soar-simulation` from `deploye/sbin` and the exclusions service and timer, and enables the exclusions timer. A fresh install therefore starts in simulation until the exclusions are reviewed (without `soar.env` the robot defaulted to blocking). Existing files are never overwritten, the daily report timer is not installed. The GELF `host` of `omni-soar`, `omni-soar-expire` and `omni-soar-debloquer` is read from `SIEM_HOSTNAME` in the site configuration (machine short name otherwise) instead of a literal host name; on the running SIEM the value is the same.
Review fix (23 December 2026, finding 15): `omni-ad-disable` put the account name typed on the command line into an LDAP filter (`sAMAccountName=...`) and the reason into a GELF JSON without checking either. The name must now match `^[A-Za-z0-9._-]{1,20}$` and is refused (exit 2, nothing contacted) otherwise, and the reason loses control characters, quotes and backslashes and is cut at 200 characters. The dry-run default, the `ARM=1` double lock and the protected-account list are unchanged; the copy in `69-ad-response.sh` is identical.
Review fix (23 December 2026, finding 8): 13 of the 15 robots embedded in a numbered installer with a body different from `deploye/sbin` (`omni-m365-fetch`, `omni-drift-check`, `omni-weekly-report`, `omni-geo-flux`, `omni-monthly-report`, `omni-ndr-scan`, `omni-ndr-exfil`, `omni-ueba-geo-newcountry`, `omni-self-health`, `omni-leak-ransomwarelive`, `omni-source-watchdog`, `omni-cert-renew`, `omni-postboot-check`) now carry exactly the published body (rewritten with `tools/reconcile-installer-robot.py`, only the heredoc body changes), so re-running one of these installers installs the current robot instead of an older one. Twelve of the published copies are byte-identical to the files running on the SIEM; `omni-weekly-report` is ahead of the running one (paged alert definitions, not yet deployed). Two pairs stay in `tests/robot-pairs-baseline.txt` because the installer is ahead of, or differs on purpose from, the published copy and the choice is the operator's: `08-backup.sh` (the installer carries the native backup with a snapshot deadline, the published `siem-backup.sh` is the older shell script that runs today) and `49-ldap-recon.sh` (the installer exempts the endpoint-management service account from the LDAP reconnaissance detection, the published copy does not). Any new difference fails `tests/test_robot_pairs_guard.py`.
Review fix (23 December 2026, finding 10): the console read `cases.json`, `watchlist.json` and `subscriptions.json` with a blanket `except` that returned an empty document, and the next save replaced the whole history with it. A missing file is still the first run; a file that is not valid JSON or has the wrong type is now moved to `<name>.corrupt-<time>` (and reported on stderr) before the console starts again from empty, so nothing is lost; a read error that is not "missing" (permissions, I/O) is raised instead of being overwritten. The three writers use a temporary name of their own (the subscriptions writer shared a fixed one between threads).
Review fix (23 December 2026): the SEAL SLA poller read a state file that existed but could not be parsed (or was not a JSON object) as an empty state and overwrote it at the end of the run, losing the tracked breaches. A missing file is still an empty state; a corrupt one is now moved to `state.json.corrupt-<time>` with an error log line before the tracking restarts from empty (current breaches are emitted once more); a file that cannot be read at all (permissions, disk) stops the run with exit code 1 and is left untouched. Both copies of the poller stay identical.
Robot and search performance (23 December 2026): measured on the production SIEM, the console warm-up thread (every 4 minutes, day and night) and the source watchdog were the heaviest repeating OpenSearch readers. The warm-up now pauses after `MOBILE_WARM_IDLE_S` (default 2 h) without any console request; the input overview reads its 7-day window rounded to the hour with the shard request cache and counts the last 24 h in a separate two-day query (the old 24 h filter inside the 7-day aggregation prevented any caching); `os_search` takes a private `_request_cache` marker that is never sent to OpenSearch. The source watchdog (every 15 minutes) looks first at the last two days for the watched sources only and goes back 30 days only for the sources it did not see, with the same last-seen result (about 6.2 s to 1.6 s per run).
Weekly detection validation (23 December 2026): `omni-detection-validate.service` ended in failure with exit code 2 since the run that followed the tightening of the legacy-authentication definition to a 12-minute receive window (`... AND gl2_receive_timestamp:>=now-12m`). The in-memory fixture evaluator did not know the receive timestamp Graylog sets on every message, so the replayed IMAP4 case produced no event and the definition was reported as broken (critical) although the definition itself is sound. The evaluator now derives `gl2_receive_timestamp` and `timestamp` from the age of the synthetic document and resolves `now`, `now-12m`, `now+1h` style bounds; a regression test replays the fixture on the narrowed production query.
Relevance review (23 December 2026): the password-spray signals (`S_SPRAY_WIN`, `S_LOGON_SUCCESS_IP`) no longer key on the loopback address. It is shared by every host, so one failed local sign-in per workstation looked like one source trying dozens of accounts, and every local unlock looked like a success from that same source; this kept a critical "spray then success" situation open for weeks. Test: `oms-xdr/tests/test_loopback_signals.py`. Not deployed: the rules file is read by `oms-xdr` only after a deliberate update.
Review fix A3 (22 December 2026): `omni-deploy.py unlock` and `omni-update.py unlock` treated a lock file with no readable process id as an orphan and removed it, but a lock is created before its pid is written, so an `unlock` run in that window deleted the lock of a live run. They now remove a lock only when a pid was read and that process is gone; an empty or unreadable file is reported and kept (there is no force option), and a lock that disappears between the check and the removal is not an error. `lock_holder` keeps its contract, now documented: `(None, False)` means unknown, not orphan.
Review fix A2 (22 December 2026): `all_event_defs` (`lib-graylog.sh`, used by dozens of installers) told an empty page from a failed one by nothing: an HTTP error or an error body on page 2 stopped the loop quietly with a list cut at 100, and a failed page 1 gave an empty list, so the alerts beyond were created again as duplicates. It now returns 1 with a message on stderr and prints nothing when a page fails, is not JSON, has no `event_definitions` list or the catalogue exceeds 100 pages, and keeps reading until an empty page when the answer has no `total`. New helpers `event_def_exists` and `die_defs` and a changed `event_def_id` (return code 2) make the callers stop; every caller was reviewed (pipes, command substitutions, `set -e`) and a test forbids a bare `all_event_defs`. The weekly report (installer copy and `omni-weekly-report`) no longer swallows the error: the mail carries a warning and still goes out.
Review fix A1 (22 December 2026): when `oms-maj-siem` is cut short after it stopped Graylog and Logstash (signal, 3 h unit timeout, error), its exit trap now also starts again, in stack order (`mongod`, `opensearch`, `graylog-server`, `logstash`), the services that exist on the site and were active before, logs it and sends the usual "A VERIFIER" mail, besides holding the packages again; before, those services stayed down until someone noticed (syslog UDP lost on a small site). Nothing is started when the run stopped nothing (`--simuler`, `--apres-boot`, refused argument, failed check or backup) or ends with its planned reboot; the normal course is unchanged. Offline tests with command stubs cover a kill during `apt`, a kill during the stop, a service that does not come back and the modes that stop nothing.
Review fix (22 December 2026): a stray literal `\n` in a comment of `oms-maj-siem` split the description of the backup-space threshold; the comment is now on two lines (no code change).
Install and update tooling (22 December 2026): new read-only entry point `./update.sh` (`tools/omni-platform-update.py`) that profiles the host, checks per layer the memory, disk, backup space, locks and checkout state it needs and prints the ordered commands with their rollback; `oms-maj-siem` and `oms-snap-siem` refuse unknown arguments before any side effect (a stray `--help` used to start a real run), `oms-maj-siem` checks memory and disk space (including the projected occupation of the backup volume) before stopping anything, re-holds the pinned packages on any exit and skips `autoremove` after a failed upgrade; a module rollback restores each timer to the state recorded before the apply instead of disabling running collectors, and the journal is written before the first change; the deploy and update locks tell a live process from an orphan lock and gain an `unlock` command; the updater and stack-upgrade API checks follow `http_enable_tls` and the bind address of `server.conf` instead of assuming plain HTTP; installers read the alert definitions page by page (a fixed page created duplicates once the catalogue outgrew it); `tools/reconcile-installer-robot.py` and a baseline test stop installers from reinstalling older copies of the SOAR, beacon and collect-health robots.
Code review fixes (22 December 2026): `53-purge-clean.sh` now requires `CONFIRM=OUI`, verifies the Graylog certificate instead of using `-k` and deletes nothing for an index set whose active index is unknown; the console free-text search caps the window at 90 days, sets a 10 s OpenSearch timeout, refuses leading wildcards and is limited to 60 searches per user per minute (new installs also add an nginx `limit_req` on `/m/api/search`); the updater environment reader keeps values in single quotes that contain `$` or a backtick, so the post-upgrade Graylog checks no longer fail for such a password.
Code review fixes, triage and SEAL SLA poller (22 December 2026): the alert triage purge of velocity counters kept only 2-value entries while the writer stores 3, so every counter was erased and the kill-chain (4 distinct alert types on one key) never fired; it now fires and sends "Incident corrélé" mails. The SEAL SLA poller no longer treats a failed, timed-out or partial OpenSearch read as "no breach" (tracked breaches are kept, exit code 1) and records a breach in its state only when the GELF marker was sent; both copies are identical.
Review fixes to the console redesign (21 December 2026): the network page reports exact totals instead of the 10,000 query
ceiling, the top bar and menu fit a 1440 px screen (collapsible Reports and Administration groups), the DLP overview shows
every day of the period and one summary line per state, the health page reads the DLP index for the expected `dlp` source,
the KPI page names unresolved streams and lists every alert level, false-positive and page-removal confirmations use the
shared confirmation box, and all dates use one local form with seconds.
Third review pass (21 December 2026): the DLP signal sheet no longer fails (the member-event window is sent in the index time format and the sheet links to the exact Graylog search), the signal list fits 1440 px, incident closing actions are told apart by effect with assignee suggestions, signals and techniques show readable names, loopback sources are qualified, the entity drawer rows show date and related entities, and the KPI page groups unresolved streams and explains the detection-time bounds. Service worker `soc-v25-2026122105`.

DLP named look-ups (22 December 2026): a reason is required for every look-up, including a page, a filter, a tab or a signal sheet opened from a result; the console no longer keeps the reason for five minutes and the API ignores `X-DLP-Reuse`. Service worker `soc-v26-2026122201`.
Collection health robot (22 December 2026): the hourly last-seen query no longer reads the first-seen date of every host (only for silent hosts, in a second small query), uses a day-rounded window so the shard request cache serves older indices, waits up to 180 s (`COLLECT_ES_TIMEOUT`) and retries once; it had exceeded its 60 s limit during search-engine memory pauses.
SOAR blocklist safety (22 December 2026, code review item 9): the service, the hourly expiry and the unblock tool now share one `flock` lock (`/var/lib/omni-soar/blocklist.lock`) and one atomic write (temporary file, fsync, rename) for the state and the published feed; an unreadable, empty or non-object `blocklist.json` is refused instead of being read as an empty list, so it can no longer empty the published blocklist (service: HTTP 500 and a journal line; expiry and unblock tool: non-zero exit, nothing written); a corrupt metadata file is set aside as `.corrupt-<time>`; the installer copy of `omni-soar-expire` in `36-soar.sh` carries the same version.
Seven work streams delivered together: platform, detections, dashboards, SOC console, response and interactions,
compatibility, and repository with documentation.

### Added
- oms-xdr narration: default model `qwen3:8b` with the reasoning mode off, bounded answer length, configurable `keep_alive`; `think` is only sent when the site sets it.
- **SOC console redesign** (December 2026): one design-token sheet and five shared severity levels; compact page headers; figures that state what they count and over which period; a shared detail drawer; one confirmation dialog for every action with an effect, with busy state and forms kept after a refusal; French and English labels for new text. New files: stylesheets `app-shell.css`, `app-cases.css`, `app-admin.css`, `app-exploit.css` and script `app-exploit.js`; the inline stylesheet of `index.html` moved to `app-base.css`; static test of click handler names (`tests/test_console_handlers.py`) and JavaScript syntax check (`tools/check-js-syntax.sh`, wired into the CI lint job). Service worker `soc-v22-2026122101`.
- **SOC console, minimalist charts** (22 December 2026, branch only): one dependency-free SVG module (`app-charts.js`, styles in `app-charts.css`) draws the hourly detection curve of the overview, the authentication timelines of the entity dossier and the DLP daily histogram in the minimalist display: thin line, light gradient area, three or four quiet grid lines, abbreviated numbers and local hours, direct label of the last value and of the maximum, no legend for a single series, one blue accent (success and failure keep their meaning tokens), tooltip on hover, touch and keyboard with the exact value, text alternative that states the trend, shared empty state, no motion under `prefers-reduced-motion`. The horizontal bars (overview rankings, DLP, countries, risk components, endpoint and network lists) get one accent and a thin pill track. The classic display keeps Chart.js and the former bars unchanged; Chart.js is no longer loaded in the minimalist display. Render tests with empty, single, zero, invalid and very large series (`tests/test_console_charts.py`, Node harness `tests/fixtures/charts_harness.js`).
- **SOC console, minimalist shell** (22 December 2026, branch only): the menu is merged into eleven entries (ATT&CK, External threats, Response, Indicators and Platform open their former pages as tabs; every `#p=` route still works), the top bar keeps search, SIEM status and refresh and moves theme, language, density, refresh rate, notifications, help and sign-out into one account menu, the shared drawer and confirmation dialog get the quiet style, empty states are one word and one action (`window.socEmpty`), and the breadcrumb only shows on deep pages. A local *Classic display* setting (account menu or the *More* sheet) restores the previous look without a reload.
- **SOC console, minimalist console assembled** (22 December 2026, branch only): the shell, overview, incidents, detections, entities, DLP, Platform, pilotage and chart batches are merged on one branch with the published main. A trend is shown only when the previous period is covered by data (`GET /m/api/kpi-trend` also returns `data_from`; a 30-day rise of several hundred percent over 8 days of history is no longer shown). The remaining distributions (DLP breakdowns, EMS event types, Aruba subsystems and client IPs, Environment widgets) use the shared chart module (`socChart.bars`, `socChart.area`). On a phone the detections page folds its secondary filters and incident rows keep two fixed rows; the icon-only About button has an accessible name. The classic display keeps the published To handle list and detections header.
- **SOC console, minimalist DLP page** (22 December 2026, branch only): the page opens on what needs action (signals worth a look, people by priority, silent sources) with four master figures and their trend against the previous period, then the most triggered rules; *AI*, *Sharing*, *Investigation* and *Settings* move behind a *More* tab; named lists show one line per signal, person or file and keep the detail in the shared drawer; explanations move to *About this page*; empty states, drawers and the reason dialog use the shared components. Named routes, roles, the typed reason and the consultation journal are unchanged, and the *Classic display* keeps the previous rendering.
- **SOC console, Platform tabs** (22 December 2026, branch only): in the minimalist display the six Platform tabs (Health and collection, SIEM operations, Environment, Deployment, Endpoint EMS, Network and infrastructure) open with one status sentence ("Everything is running" or "N items to check") and only the deviations, each one clickable; three or four master figures without a frame (large numbers are abbreviated, so they no longer overflow on a phone); one line per component with its name, state, last activity and value, where only a deviation is coloured and what goes well is grouped and folded ("16 integrations up to date"); silent hosts sorted by age with the newest silences first and a clear action; details in the common drawer and empty states in the common component. New `app-platform.js` / `app-platform.css` wrap the existing render functions, so the classic display is unchanged and nothing is removed from the data shown. The failed-services line of SIEM operations is a count and is never read as a date (it used to show 01/01/2001 or 01/02/2001).
- **SOC console, minimalist pages, batch E5** (22 December 2026, branch only): ATT&CK (matrix, attack paths), external threats (leaks), response (blocks, playbooks, interactions), indicators, report and administration follow the minimalist direction. Each page opens with one sentence of state and at most four headline figures (with the trend against the previous period when the data exists), then one line per item. The matrix uses a single accent in four intensity steps, shows techniques without detection in neutral (hideable) and becomes a list per tactic on a phone. Active blocks come first (who, why, expires in, unblock) and the history is folded; the unblock control, its role gate and its confirmation are unchanged. The indicators page folds the method tables and derives the previous alert period from a doubled window (no API change). Administration rows keep their actions; long notes move to tooltips. The report sheet keeps its white print layout. New `app-epure-e5.css` and `app-epure-e5.js` wrap the existing renderers and are switched off by the classic display.
- **DLP page rebuilt** around *Signals*, *People*, *Files* and a signal sheet with its member events (`GET /m/api/dlp/{signals,signal,people,files,rules}`, same access guard, typed reason and consultation journal as before); the rule event now carries file, path, host, classification and member events. Still observation only.
- **Response and interactions page**: prefillable proposal form (`window.socRespond`) and an administrator-only outbox tab; incident queue, entity file, operations pages, administration space and overview reworked on the shared components.
- **OMNI-DLP engine** (written and tested offline, not deployed): normalize, classify, identity and correlate as one Python package run by a `oneshot` service every five minutes, read-only toward the platform indices, GELF output with one connection per message to a dedicated input. Evaluates the eleven catalogue rules the two V1 sources can compute (DLP-007, 013, 014, 015, 016, 017, 022 partial, 033, 034, 035, 036) with the design's confidence model, ceilings, adaptive baselines and late re-correlation (`dlp_supersedes`); every other rule is reported as not evaluated, with the reason. `--simuler` reads real data and prints counts only. Opt-in module `dlp` (`integrations/dlp`, `tools/omni-dlp-module.py` with validate, plan, apply, verify, rollback and uninstall for the input, the `dlp` index set, the stream and burn-in event definitions). Passivity scanner extended to the new code. See `docs/dlp/OMNI-DLP-ENGINE.md`.
- **File audit rules**: read, delete and permission-change access kinds now match the AccessList code or its rendered label (`ReadData`, `Lecture données`, `DELETE`, `WRITE_DAC`; rights compared case-sensitively so `DeleteChild` never matches). Mass-delete alert threshold raised from 30 to 60, since one deletion now counts twice (4663 DELETE and 4660). The rule test evaluator supports parenthesised OR groups.
- **M365 activity collector**: one HTTP connection per GELF message again (`Connection: close`). Reusing a keep-alive connection against a GELF HTTP input with bulk receiving concatenated request bodies past the 64 KiB frame limit, and the input dropped them after answering 202. Regression test with a local HTTP server.
- **DLP page in the SOC console** (read only): `GET /m/api/dlp/{status,overview,ai,storage,admin,investigate,consultations}`, page `mobile/soc/app-dlp.js` with five views (overview, artificial intelligence, storage and sharing, investigation, settings), explicit empty state while the `dlp_` index does not exist, named look-ups closed by default (accounts in `DLP_ANALYSTS`, console administrators while the list is empty) with a reason typed for every look-up and a chained consultation journal (`dlp-consult.jsonl`, fail-closed, refused attempts traced, never copied to the general index), period-bounded figures, stale-answer protection in the front end, no action of any kind. Documentation: `docs/dlp/OMNI-DLP-ADMINISTRATION.md`.
- **OMNI-DLP architecture** (design only, nothing deployed). A reference design for detection-only data-leakage monitoring: evidence levels N1-N4, a confidence model, a passive guarantee and an ISO 27001 A.8.12 mapping. It comes with the rule catalogue (DLP-001 to DLP-037), JSON Schemas for the catalogue, events, destinations, classification, exceptions and site configuration, and offline tests. See `docs/dlp/OMNI-DLP-TECHNICAL-DESIGN.md` and `docs/dlp/OMNI-DLP-ADMINISTRATION.md`.
- **Response and interactions** (`omni-v5-reponse` 2.0, simulation only): eight playbooks on three levels (verify,
  reversible containment, strong containment) linked to the oms-xdr rules, one-click approval from the console with
  separation of duties, temporary actions with automatic undo or reminder, user confirmation "was this you?" with
  asymmetric trust, user reporting form, crisis drafts, IT feedback sheet (KEV, tiering, recurring incidents),
  simulated outbox, SHA-256 chained audit with a GELF copy, fail-closed switches. Console page
  `mobile/soc/app-interactions.js`. Documentation: `docs/response-and-soar.md`, `docs/soc-interactions.md`.
- **Detections**: per-rule burn-in in triage (`OMNI_RODAGE_REGLES`, prefix and end date; a critical alert never goes
  to burn-in) and a v6 layer in burn-in (DCShadow T1207, host firewall disabled T1562.004, mass account disabling or
  deletion T1531, remote service creation T1569.002, BITS jobs T1197).
- **SOC console**: grouped incident queue (`GET /m/api/case-groups`, window `SOC_CASE_WINDOW_DAYS`, cap
  `SOC_CASE_MAX`, truncation stated), persistent filters and sorting, bulk qualification (500 incidents per request),
  decision drawer with notes, history, ATT&CK guide and direct links, hot-group toasts, keyboard shortcuts and a
  global search over incidents, entities and logs.
- **Dashboards**: core catalog revision 5 with reading paths (`Direction ·`, `SOC ·`, `Chasse ·`, `Exploitation ·`,
  `Intégration ·`), native trend indicators, console palette (`integrations/palette.json`), per-tab timing in
  `soc-check`, and a visible copy "<title> (ancien YYYYMMDD)" before any view loses or renames a tab or widget.
- **Compatibility**: shared site library `deploye/lib/omni-siem/omni_site.py` (reads `00-vars.env` without executing
  it, resolves the Graylog API URL and CA, the GELF host and the data volume), read-only diagnosis
  `tools/omni-doctor.py`, CI matrix `.github/workflows/ci.yml` (Ubuntu 22.04 and 24.04, Python 3.10 to 3.13, lint,
  secrets, manifest, deployment plan), manual Ubuntu 26.04 VM workflow, `SITE_LABEL` for mail and report headers.
- **Backup**: monthly restore test of the largest eligible index by `oms-snap-siem --test-restauration` (first
  Wednesday, bounded by `TEST_MENSUEL_MAX_GO` and `TEST_MENSUEL_DISQUE_MAX_PCT`).
- English documentation set under `docs/`: a documentation hub, 21 guides in reading order, one page per integration
  module, a glossary, and a hero `README.md` with brand banners (`docs/assets/brand/`) and synthetic screenshots
  (`docs/assets/screenshots/`). `README.fr.md` is a short French overview.
- Documentation gate `tools/check-docs.py`, run by `run-tests.sh`: link and anchor resolution, navigation footers,
  fenced code languages, Mermaid class definitions, rejection of internal data (hashed deny-list plus an optional local
  list) and of non-English prose.
- Site-configurable false-positive signatures for triage: `deploye/lib/omni-siem/omni_fp_v4.py` reads
  `/etc/omni-siem/fp-signatures.json` (example in `triage/fp-signatures.example.json`) and reloads it when it changes.
  No file means no signature.
- Deployment of files that were present on servers but missing from the repository: the Graylog and Logstash systemd
  drop-ins, the nginx rate-limit zones (`omni-ratelimit.conf`), the logrotate rules of `omni-soar` and `oms-snap-siem`.
- `tools/ponctuel/oms-regroupe-index-20261114.py`: one-off index-set regrouping tool, dry-run by default.

### Changed
- **Endpoint kit** (takes effect when the kit is published, unlike the OMNI-DLP entry above): Security, Sysmon and the two device channels keep 168 hours of backlog (`ignore_older`), the Sysmon log is raised to `SysmonLogMB`, the DriverFrameworks-UserMode and Partition/Diagnostic logs are turned on and sized (`DeviceLogMB`), a Sysmon archive-creation group, narrower DNS exclusions (Graph, Teams and web mail hosts visible again) and device events 6416 and 1006 are added. A fresh install sends a one-time catch-up burst: publish wave by wave. See `docs/agent-kit.md`.
- **Microsoft 365 activity collector**: timestamps without a suffix are read as UTC, guest accounts (`#ext#`) count as external, a malformed record is skipped instead of stopping the run, and a blob is marked as seen only after it was read and sent.
- **Platform**: `best_compression` index templates for the largest index sets (FortiGate, Windows Security, Sysmon,
  other Windows logs; effective at the next rotation); `omni-m365-fetch` retries GELF sends and transient Graph
  errors; `omni-source-watchdog` gets a longer timeout and one retry.
- **Detections**: oms-xdr deduplicates incidents per rule and entity over 720 minutes, ignores empty entities and
  bounds its state to seven days.
- **SOC console**: browser writes require a same-origin `Origin` (or `Referer`) header; logout revokes the session
  server-side; API answers carry `Cache-Control: no-store` and `nosniff`; heavy reads use a stale-while-revalidate
  cache with warm-up; charts load on first use; English labels and accent-button contrast fixed.
- **Compatibility**: seven robots, `oms-maj-siem`, `oms-snap-siem`, `32-disk-guard.sh` and `lib-platform.sh` read site
  values (API scheme and port from `server.conf`, `DATA_MOUNT`, `SIEM_HOSTNAME`, disk-guard thresholds) instead of
  reference-site constants; Python floor lowered to 3.10; `tools/render-firewall.py` opens a module port only when the
  module is active and `NET_<MODULE>` is set; `omni-restore-drill` refuses to run without the production identifiers.
- `generer-manifeste.sh` rewritten: strict mode, stable sorted output without a date, `--verifier` mode, console assets
  and nginx snippets mapped to their real targets.
- Executable bit set on every script with a shebang; removed from modules without one.
- `CONTRIBUTING.md`, `SECURITY.md` and the issue and pull-request templates rewritten in English. Sub-project
  documents (`seal/`, `oms-xdr/`, `oms-ml/`, `oms-graph/`, `docker/`) are English only, with documentation-safe
  examples.

### Fixed
- Endpoint kit: `windows/winlogbeat.yml` collects the diagnostic channels the endpoint performance and network dashboards expect (boot performance, application crashes, wired/Wi-Fi link and network profile changes, DHCP lease failures).
- Microsoft 365 detections never fired: audit records arrive 30 to 100 minutes late, after the 15 or 30 minute window had been searched. `87-m365-late-arrival.sh` widens the event-time window and evaluates each record once, by arrival time.
- Integrity chain: the off-host copy mount now runs outside the unit sandbox (`ExecStartPost=+`); the system call filter had been killing `mount` since the hardening.
- FortiGate: fixed IP addresses get a host name from a site table (`56-static-hosts.sh`, lookup `omni-static-hosts`), after the DHCP table.
- Linux hosts shipping journald through Filebeat are routed to the Linux stream instead of the Windows one (`92-linux-beats.sh`).
- DLP module tool: the check for other streams capturing DLP messages now evaluates each stream as a whole (AND/OR matching type, input binding, fields absent from DLP messages); AND streams bound to another input were reported by mistake and blocked `plan`/`apply`.
- AD CS detection no longer fires on the CA's own CRL and certificate publication; RAT/RMM (T1219) and Run key
  (T1547.001) detections are case-insensitive.
- Console entity search (wildcard on an IP field made every search fail); entity file and timeline show an error with
  **Retry** instead of an endless spinner.
- Dashboards: 42 message lists restored, field and query errors corrected, slow widgets rewritten.
- `26-graylog-objets-manuels.sh` works with jq 1.6 (Ubuntu 22.04); `omni-self-health` no longer reports a missing data
  volume on sites without one; `modules verify` no longer fails when `ninjaone` is active.
- Documentation gate: every Mermaid flowchart declares the shared classes; no legacy document remains.

### Removed
- Superseded French and duplicated English documents (`docs/architecture/`, `docs/sources/`, `docs/reference/`,
  `docs/securite-conformite/`, `docs/archives/`, `docs/demarrage/`, `docs/detection/`, `docs/exploitation/`,
  the console deployment, console modules and Ubuntu 26.04 qualification pages, French twins of sub-project documents, dated audit and
  status reports). Their content now lives in the English guides; Git history keeps the originals.
- Site-specific documents that do not belong in a public repository: the deception seeding plan, the internal
  incident procedure, the SEAL reconnaissance report, the oms-xdr project brief, and the console screenshots of the
  reference installation (`docs/captures/`).
- Generated ISO evidence packs are no longer tracked; `docs/archives/preuves-iso/` stays as the output directory.

## 2026-12-05

### Added
- Attack paths: aggregated routes, tiering violations and a column-based map in the SOC console.

### Fixed
- Threat intelligence: an indicator date is used only when it is valid.
- Certificate check: no false failure when the certificate is healthy.

## 2026-11-28 to 2026-11-30: module contract and new integrations

### Added
- Module contract v2: one manifest per module (sources, inputs, collectors, site parameters with a schema, secrets by
  path, produced fields, detections, dashboards, console pages, checks, rollback, compatibility, dependencies) and the
  lifecycle `omni-integrations modules list|validate|plan|apply|verify|rollback|uninstall`.
- Activation through `site.modules`: markers in `/etc/omni-siem/modules.d/<id>.enabled`, a shell guard
  (`lib-modules.sh`) and conditioned systemd units. A site without `site.modules` keeps every module active.
- Modules `bitdefender` (GravityZone Event Push receiver and read-only JSON-RPC polling, EDR and MDR correlations) and
  `ninjaone` (RMM inventory and alerts), both in preview; `fortigate` and `eset` declared as legacy modules; example
  site profiles under `integrations/profiles/`.
- Site-scoped detections (`tools/omni-site-detections.py`, `objets-graylog/detections-site/`): a detection is created
  only when its source is declared, and scheduled only when its fields, witness events and site parameters are present
  and its replay stays under five triggers a day.
- Site-aware agent kit, dashboards and console pages; full SOC pages for the core platform.

### Changed
- Provisioning scripts skip FortiGate and ESET parts when the module is inactive. `omni-deploy` does not install the
  files of an inactive module; `omni-update plan` lists `modules_changed`.
- WatchGuard module moved to manifest v2 with an identical content pack.

### Fixed
- FortiManager raw input and operation, dashboard site parameters, module timers (apply, disable, overlap), console
  loading states, Bitdefender installation, site-scoped robots, and runtime services in the agent kit.

## 2026-11-27: SIEM v5 layers

### Added
- Additive detection layers in burn-in: Active Directory and Microsoft 365 detections, keyed threat-intelligence feeds
  (Feodo Tracker, ThreatFox, URLhaus, MalwareBazaar when an abuse.ch key is present), Directory Service, AppLocker and
  LAPS collection, and human-validated incident response in simulation only.
- Triage v5 with neutral defaults: burn-in handling, KEV enrichment and a daily digest section for detections in burn-in.
- Adoption of an existing installation, optional index sets and local Graylog API access.

## 2026-11-23 to 2026-11-26: signed distribution

### Added
- Signed pre-releases `0.1.0-rc.1` to `0.1.0-rc.5`: `.deb` and `.rpm` packages, source archive, signed APT and RPM
  repositories, single-certificate trust validation, public-only release key.
- SOC console administration: update detection on the repository, appearance settings (name, subtitle, logo), modular
  console pages per site, world map time windows.

## 2026-11-19 to 2026-11-22: portable installation and administration

### Added
- Phased installation for Debian and Ubuntu with centralized stack versions; Ubuntu 26.04 qualified as experimental.
- SSH administration menu `tools/omni-manager.py`: site configuration with masked secret entry, install and resume,
  prepared updates with rollback, console publication, modules and history.
- Transactional deployment of Omni components (`omni-deploy`) with health checks, backups and automatic rollback;
  update of the code from Git at a pinned revision with conflict detection and resume after interruption.
- Native content-pack modules for WatchGuard, UniFi and Palo Alto.
- Native MongoDB backup (`omni-mongo-backup`), restore drill on an isolated machine, backup inventory, continuous
  detection validation, SOC indicators page.
- Internal documentation link check (`tools/check-doc-links.py`).

### Fixed
- LUKS header and MongoDB key file included in configuration backups; missed snapshot nights caught up
  (`Persistent=true`); case-insensitive Sysmon wildcards; detections without a stream reconnected.

## 2026-11-11 to 2026-11-12: core refresh

### Added
- Pinned stack update series with a weekly guarded update window (`oms-maj-siem`).
- Nightly incremental OpenSearch snapshots with a weekly restore test (`oms-snap-siem`).
- Correlation layer v3, false-positive signatures, high-severity batching and a daily alert digest.
- Coherence watchdog `omni-siem-coherence` (every 5 minutes).
- SOC console v3: installable PWA, offline mode, push notifications for SOC administrators, strict content security
  policy (`script-src 'self'`, no inline script).
- SOAR blocklist with automatic exclusions, 24-hour expiry and a daily HTML report.

### Changed
- `scan-depot.sh` blocks commits containing secrets (pre-commit and commit-msg hooks); `synchro-manifeste.sh` copies only
  the files listed in the manifest after a SHA-256 comparison.

## 2026-06-11 to 2026-06-22: initial platform

### Added
- Initial single-node platform: Graylog, OpenSearch and MongoDB with TLS, normalization pipelines, per-source index
  sets and retention, event definitions mapped to MITRE ATT&CK.
- Behavioral analytics robots (UEBA geo-velocity and volume, NDR beaconing, DNS, exfiltration, lateral movement,
  scans), incident correlation, source freshness watchdog, integrity chain and encrypted data volume.
- Machine-learning layer `oms-ml` (anomaly scoring and false-positive reduction) and the first SOC console.

[Unreleased]: https://github.com/jmorin-info/omnitech-siem-setup/compare/v0.1.0-rc.5...HEAD
