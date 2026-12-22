# One-off scripts (history)

This directory holds **single-use** scripts: dated fixes, false-positive reduction passes, migrations and rollbacks tied
to an incident. Each was written for a specific situation on a production deployment and is **kept for traceability**
(ISO/IEC 27001 A.8.32, change management): it records what was changed, why, and how to roll it back.

They are **not** part of installation or updates. Do not rerun them without a review: most act on Graylog entities that
have changed since. Numbered provisioning scripts stay at the repository root (see the
[provisioning scripts reference](../../docs/installation.md#provisioning-scripts-reference)).

Each shell script moves to the repository root when it starts (`cd "$(dirname "$0")/../.."`) and reads `00-vars.env`
like the numbered scripts. Those that say so run as a dry run by default and write only with `APPLY=1`.

## Inventory and status

Status observed on 2026-11-21 on a production deployment, read-only (Graylog API and OpenSearch with GET, installed
packages). "Not verified" means the effect could not be confirmed without a write or a deeper analysis.

| Script | Date | Purpose | Observed status |
|---|---|---|---|
| `deploy-audit-fixes-2026-07-17.sh` | 2026-07-17 | Deployment of the alerting and correlation audit fixes | Not verified |
| `upgrade-graylog-715.sh` | 2026-07-17 | Graylog upgrade from 7.1.3 to 7.1.5 | Superseded: Graylog 7.2 installed |
| `seal-alert-tri.sh` | 2026-07-21 | Triage matrix of the application connector detections (disable, remove mail) | Not verified |
| `seal-add-acc008.sh` | 2026-07 | Creation of the application connector detection ACC-008 | Applied: definition present |
| `seal-qa-triage-gate.patch` | 2026-07 | Triage mail cut-off for the application connector test site | Applied: logic present in `triage/omni-alert-triage` |
| `fp-tuning-2026-09.sh` | 2026-09 | False-positive reduction, pass 1 (Tor and Spamhaus, LSASS, remote-access tools, test site) | Applied: Tor query filtered on `action:accept` |
| `fp-tuning2-2026-09-23.sh` | 2026-09-23 | Pass 2 (Entra Connect, connector event EVT-001, vCenter) | Applied: EVT-001 non-alerting, aggregated vCenter detection present |
| `fp-tuning3-2026-09-23.sh` | 2026-09-23 | Pass 3 (Microsoft 365 legacy authentication, informational SOAR event) | Applied: "Authenticated SMTP" excluded, SOAR event non-alerting |
| `fp-tuning4-2026-09-23.sh` | 2026-09-23 | Pass 4 (off-hours `adm-*` logons, Microsoft 365 MFA registration) | Applied: both definitions non-alerting |
| `deploy-ameliorations-2026-09-23.sh` | 2026-09-23 | Triage, geographic robot, event 4698 rule | Partly observed: 4698 definitions present; the rest not verified |
| `fix-tor-detection-groupby.sh` | 2026-09 | Removal of `ti_reputation` from the grouping of the SSL-VPN and Tor detection | Applied: grouping `user, remip` |
| `revert-index-rotation-legacy.sh` | 2026-09 | Return to legacy daily rotation after premature deletions | Applied |
| `reclaim-shards-reindex.sh` | 2026-09 | Consolidation of nearly empty indices by reindexing | Compatible state: one index per targeted prefix |
| `oms-regroupe-index-20261114.py` | 2026-11-14 | Regrouping of small index sets into shared ones (Graylog API and OpenSearch). Reads `GRAYLOG_API_URL`, `GRAYLOG_ADMIN_USER`, `GRAYLOG_ADMIN_PASS`, `OPENSEARCH_URL`, `GRAYLOG_CA` and `REGROUPEMENT_JOURNAL` from the environment; dry run unless `--appliquer` is given | Applied once on a production deployment |

## Retired scripts

Provisioning scripts or tools that were replaced, archived here on 2026-11-22 without renaming so that history, logs and
dated documents still match. Before archiving, a search confirmed that no systemd unit, deployed executable
(`/etc/systemd/system`, `/usr/local/sbin`, `/etc/cron*`) or other script calls them; only comments mention them.
Do not rerun them.

| Script | Retired | Replaced by | Note |
|---|---|---|---|
| `15-rapport-hebdo.sh` | 2026-11-22 | `34-weekly-report.sh` (`omni-weekly-report.timer`, Monday 08:00) | Remove `/etc/cron.weekly/omni-siem-rapport` if it is still present, or the weekly report is sent twice |
| `22-alert-routing.sh` | 2026-06-27 (archived 2026-11-22) | `38-alert-triage.sh` | Reduced to a deprecation message |
| `31-retention-iso.sh` | 2026-11-22 | `83-retention-consolidee.sh` | Its values contradict the current retention policy |
| `44-incidents.sh` | 2026-06-28 (archived 2026-11-22) | `oms-xdr` | Only disabled `omni-incident-correlate` |
| `sync-deploye.sh` | 2026-11-12 (archived 2026-11-22) | `synchro-manifeste.sh`, `generer-manifeste.sh` | Reduced to a redirect error message |

## Rules for this directory

- A one-off script carries its date in its name or header and describes its context, effect and rollback.
- It is idempotent and, if it changes a running platform, dry-run by default.
- Once applied, it is not modified again, except to fix a path after a repository reorganization.
