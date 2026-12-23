# Updating

> How to see what is out of date on an Omni SIEM host and update each layer (repository code, deployed files, stack
> packages, OS packages, Python environments, detection content) with a plan first and a rollback path.

| | |
|---|---|
| **Audience** | Platform admin |
| **Components** | `update.sh`, `tools/omni-platform-update.py`, `tools/omni-update-status.py`, `tools/omni-update.py`, `tools/omni-deploy.py`, `tools/omni-stack-upgrade.py`, `tools/omni-console-update.py`, `tools/omni-pydeps.py`, `oms-maj-siem`, `omni-version-watch` |
| **Configuration** | `manifeste-deploye.txt`, `/etc/default/omni-console-update`, `/etc/apt/preferences.d/oms-siem-series`, `omni_update/compat.json`, `python-locks/` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

An install has several layers that change at different speeds. Each has its own tool, and every tool shows a plan
before it writes anything. `./update.sh` is the single entry point to prepare any of them: it profiles the host, checks
the margins each layer needs and prints the ordered commands with their rollback. It is read-only.

| Layer | Detect (read-only) | Apply | Roll back | Automatic |
|---|---|---|---|---|
| Repository code | `omni-update-status.py --layer code`; `omni-update.py fetch`, then `plan` | `omni-update.py stage`, then `apply-code`; or the console one-click update | `omni-update.py rollback` / `recover`; console rollback | `omni-console-update-check.timer`, once installed |
| Deployed files (robots, units, console, nginx) | `omni-deploy.py deploy <components>` (plan) | `omni-deploy.py deploy <components> --apply` | `omni-deploy.py rollback <tx> --apply` | Automatic rollback on failure |
| Stack (Graylog, OpenSearch, MongoDB, Logstash) | `omni-update-status.py --layer stack`; `omni-stack-upgrade.py plan` | `omni-stack-upgrade.py apply --execute --confirm` | `omni-stack-upgrade.py rollback`; MongoDB restore by hand | `omni-version-watch` (daily watch); `oms-maj-siem` patches within the pinned series |
| OS packages | `omni-update-status.py --layer os` | `unattended-upgrades` (security), `oms-maj-siem` (weekly) | Reinstall the previous version | `apt-daily-upgrade.timer`; `oms-maj-siem.timer` (Sunday 04:30) |
| Python environments | `omni-pydeps.py audit`; `--layer python` | Reinstall from the lock file | Restore the copy of the [venv](glossary.md#venv) | None |
| Detection content and modules | `--layer content [--graylog]` | `omni-integrations`, numbered scripts | Module uninstall; configuration backup | None |
| Prerequisites | `--layer health` | Not applicable | Not applicable | Backup timers |

A code update never changes the stack, the OS packages, the Python environments, the site configuration or the
Graylog objects. Each of those is a separate, explicit step.

The tools live in `tools/` and use the `omni_update/` and `omni_deploy/` Python packages (standard library only).

## How it works

```mermaid
flowchart LR
  remote["Public Git repository"]:::src -->|"fetch (HTTPS)"| cache["Updater cache"]:::store
  cache --> plan["omni-update plan"]:::proc
  plan --> stage["stage (read-only release)"]:::store
  stage --> apply["apply-code"]:::proc
  apply --> checkout["Canonical checkout"]:::store
  checkout --> deploy["omni-deploy plan / apply"]:::proc
  deploy --> targets["/usr/local, /etc/systemd, /var/www, nginx"]:::store
  deploy --> health["Health check"]:::detect
  console["SOC console: one-click update"]:::ui --> queue["Root queue"]:::store
  queue --> runner["omni-console-update run-queue"]:::proc
  runner --> checkout
  runner --> deploy
  stack["omni-stack-upgrade"]:::respond --> pkgs["Stack packages"]:::store
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

### omni-update: repository code

`tools/omni-update.py` updates the files of the checkout that are code, as one
[transaction](glossary.md#transaction).

- **fetch** downloads a reference (default `main`) over anonymous HTTPS into a bare cache,
  `/var/lib/omni-siem-updater/repository.git`, under `refs/omni/candidates/<sha>`. Git runs with `LC_ALL=C`, no
  prompt and a 300-second timeout. Failures are classified: `ref_not_found`, `authentication_required`,
  `repository_not_found`, `network_unavailable`, `unsafe_repository`, `host_key_unverified`, `git_error`. The output
  gives `target`, `installed_code_revision`, `descends_from_installed` and `next`.
- **plan** is offline and read-only. The target must descend from the installed revision. It lists `code_files`,
  `preserved_or_manual_files`, `conflicts` (managed files changed locally), `migration_review_required`,
  `can_apply_code`, `modules_changed` and `modules_next_step`.
- **stage** takes a full 40-character SHA and writes a read-only release in `releases/<sha>/` (files `0444` or `0555`)
  with `<sha>.json`.
- **apply-code** takes the update lock, verifies the stage, checks syntax (Python AST, JSON, `bash -n`), backs up every
  file it replaces in `backups/<tx>/files/` with `transaction.json`, copies atomically, and writes `current.json`
  (`source_root`, `source_head`, `code_revision`, `transaction`). On failure it restores automatically.
- **rollback** reverts the latest transaction only, and refuses if the files changed afterwards. **recover** finishes
  the rollback of a transaction left in status `applying`.

**Managed code** is a fixed list: the console backend, triage and digest robots, the manager, `omni-integrations`,
`omni-update`, the console deploy and install tools, `verify-installation.py`, the KPI tool, `71-soc-console.sh`, the update tool
chain itself (`update.sh`, `omni-platform-update.py`, `omni-update-status.py`, `omni-deploy.py`,
`omni-stack-upgrade.py`, `omni-pydeps.py`, `omni-console-update.py`), and everything under `manager/`, `mobile/soc/`,
`mobile/www/`, `oms-xdr/oms_xdr/`, `oms-ml/oms_ml/`, `oms-graph/oms_graph/`, `omni_update/`, `omni_deploy/`,
`omni_integrations/` and `integrations/`. `deploye/` and `manifeste-deploye.txt` are not managed: a host updated by overlay
does not receive new robots from `apply-code`.

**Never touched**: files ending in `.env`, `.yaml`, `.yml`, `.csv`, `.key`, `.pem`, `.pfx`, `.p12`, `.cred`, any name
containing `secret`, and `.git`, `.venv`, `__pycache__`. They are listed as preserved or manual.

**Migration review** is required, and `apply-code` refused, when the target changes `02-mongodb.sh`, `03-opensearch.sh`,
`04-graylog.sh`, `docker-compose.yml`, `deploye/apt/oms-siem-series`, `versions.json`, `stack-versions.env`,
`lib-platform.sh`, `migrations/`, `docker/migrations/`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `requirements*.txt`,
`python-locks/` or a `Dockerfile`.

After reviewing such a file, name it with `--reviewed <path>` (repeatable) on `plan` and `apply-code`: the rest of
the code update proceeds, the plan lists it under `migration_reviewed`, and the reviewed file itself is still not copied.
Install it with the procedure of its layer.

> [!IMPORTANT]
> `apply-code` replaces files but never moves Git `HEAD`, never edits configuration and never touches databases,
> installed units or `/var/www`. Deploy the changed components afterwards with `omni-deploy`.

### omni-deploy: deployed files

`tools/omni-deploy.py` copies files from the checkout to the system according to the
[deployment manifest](glossary.md#deployment-manifest) `manifeste-deploye.txt`. Each line is
`<target><TAB><source>`; the 286 lines cover 191 systemd files, 58 robots, 21 console assets, 7 Logstash files,
3 nginx files, 2 APT files, 2 `/etc` files and 2 `/opt` files.

| Component | Targets | After apply |
|---|---|---|
| `venvs` | Python environments of `mobile`, `oms-xdr`, `oms-graph`, `oms-ml` | Built from `requirements.txt` with `pip check`; the old one is kept as `.venv.prev-<id>` |
| `robots` | `/usr/local/sbin`, `/usr/local/lib` | Restart of active units that use them |
| `etc` | `/etc/default/omni-v5-ti-fetch`, `/etc/oms-snap-siem.conf` | None |
| `apt` | `/etc/apt/preferences.d/oms-siem-series`, `/etc/apt/apt.conf.d/52omni-siem.conf` | Only when named explicitly, never in `all` |
| `opt` | Files under `/opt` | None |
| `logstash` | Logstash pipelines | No restart |
| `systemd` | `/etc/systemd/system` | `daemon-reload`; restart of active long-running units whose files changed |
| `nginx` | Snippets and vhost includes | `nginx -t`, then reload |
| `console` | `/var/www/siem-soc`, `/var/www/siem-mobile` | Every asset copied, `sw.js` last |

Blockers stop the plan (exit code 2): missing source, symlinked target, target inside the checkout, unresolved
placeholder `${MOT_DE_PASSE_LU_HORS_DEPOT}`, reference to a legacy checkout path outside systemd files, `ExecStart`
executable missing, non-canonical source. Files are written `0644` for systemd, nginx and console, unless a unit holds a
secret `Environment=` line.

Each apply is a transaction in `/var/lib/omni-siem-deploy/transactions/<32 hex>/` (`journal.json` and `backup/`),
under `deploy.lock`; the state directory must be `0700`. Restarted units must stay active for 5 seconds. Any failure
rolls back automatically (status `annulee_automatiquement`, or `annulation_incomplete` when something could not be
restored). The health check runs afterwards unless `--no-verify`. New units are installed but **not enabled**.

**Module-aware skipping.** Targets that belong only to disabled [modules](glossary.md#module) (per `site.modules`, or
the legacy rule when that key is absent) are skipped, with a warning. A target that already exists on the host is still
updated. See [Site configuration](site-configuration.md#integrationsjson).

### One-click update from the console

When installed, the SOC console page `Administration > Mises à jour` runs the same steps as a careful manual update:

| Element | Account | Role |
|---|---|---|
| `omni-console-update-check.timer` (daily 06:40, random delay 15 minutes, catch-up at boot) and `omni-console-update-check.path` (the "check now" button) | root, `ProtectSystem=full`, `ProtectHome=read-only` | `omni-console-update.py check --from-request`: fetch, plan, checks, tests; publishes `status.json` |
| `omni-mobile-api` | Console backend, confined | Reads the status, drops the check request, records a confirmed request; runs no command |
| `omni-soc-admin-exec` | root | Revalidates the request and puts it in the root queue `/var/lib/omni-console-update/queue` (`0700`) |
| `omni-console-update.path` and `.service` | root, not sandboxed | `run-queue`: revalidates, recomputes the plan, applies or cancels; publishes `run.json` |

The fetch uses `git fetch --no-tags` on the expected remote only, with no prompt. A locally changed `origin` URL is
refused, and so is an `insteadOf` rule carrying credentials.

**Blocking checks**, shown before any action and checked again just before applying: `main` checked out; expected
remote; no tracked file modified; no lock and no interrupted run; fast-forward possible; candidate present on the remote
`main`; no untracked file overwritten; valid manifest; no change requiring migration review; `omni-deploy` plan without
blockers (an APT preference change blocks); test suite green on the candidate, run in a temporary copy as
`UPDATE_TEST_USER` (result cached 24 hours per revision); no `omni-*`, `oms-*` or `siem-*` unit in `activating`;
OpenSearch green; Graylog `lbstatus` 200; a verified configuration backup less than 26 hours old; 2 GiB free on `/`
and 1 GiB on `/var`.

**Warnings** (not blocking): failed units, untracked files, changed numbered scripts (never run automatically),
changed `etc`, `opt`, `nginx` or `logstash` components (not deployed by the one-click update), a changed
`00-vars.env.example`, drift between the host and the repository, services to restart outside the allowlist.

**Apply.** The service saves the current revision as `refs/omni-console-update/avant-<id>`, runs
`git merge --ff-only <approved revision>`, deploys `robots`, `apt` and `systemd` (and `console` if it changed),
restarts allowlisted services whose code changed, and runs the health check. Any failed step, or a regression in the
final check, triggers a full automatic rollback: `omni-deploy` transactions reverted in reverse order,
`git reset --keep` to the saved revision, services restarted. Final statuses: `terminee`,
`terminee_avec_avertissements`, `refusee` (nothing changed), `annulee`, `annulation_incomplete`, `restauree`,
`restauration_incomplete`.

It never edits `00-vars.env`, `/etc/default/*` or a secret, never runs a numbered script, never pushes, and never
installs a module that was not ticked. Integration modules ticked in the console are installed after the code update
and are not transactional: a failure ends in `terminee_avec_avertissements`.

### Stack upgrades

`tools/omni-stack-upgrade.py` upgrades one component per run: `graylog` (`graylog-server`), `opensearch`, `mongodb`
(all installed `mongodb-org*` packages) or `logstash`. Plan and execution share the same code; the plan lists the exact
commands.

Compatibility rules (`omni_update/compat.json`): upgrades only (use `rollback` to go down); final releases only unless
`--allow-prerelease`; same series accepted; series change refused unless `--allow-series-change` (always refused for
MongoDB); major version change refused; the version must exist in APT and be allowed by the pins. The only validated
combination is Graylog `7.2.2-1`, OpenSearch `2.19.7`, MongoDB `8.0.38`, Logstash `1:8.19.25-1`; any other combination
gives a non-blocking warning to read the vendor release notes.

Blocking prerequisites: root; free space of 2 GiB on `/`, 3 GiB on `/var` and 5 GiB in the backup directory; OpenSearch
green; Graylog `lbstatus` 200; a verified configuration backup `/var/backups/siem/omni-siem-config_*.tar.gz.enc` less
than 26 hours old whose last run succeeded; empty `dpkg --audit`; `oms-maj-siem` not running; the currently installed
package available for rollback (or `--accept-no-package-rollback`). APT lists older than 2 days give a warning.

> [!NOTE]
> The configuration backup comes from the `30-backup-config.sh` extension (timer at 03:15). It is not part of the core
> profile; install it before your first stack upgrade or one-click update. See
> [Backup and restore](backup-and-restore.md).

Sequence: create `BACKUP_DIR/upgrade-<component>-<stamp>` (`0700`); compressed `mongodump` (the MongoDB URI goes
through a temporary `0600` file, never the command line) and `gzip -t`; archive of the component configuration and
`/etc/apt`; `dpkg -l`; copy of the installed `.deb`; count of running inputs and ingested volume over 5 minutes;
ordered stop; unhold; `apt-get install --force-confold` of the exact version; hold; ordered start; verification
(installed version, OpenSearch green within 30 minutes, API within 10 minutes, `lifecycle=running` and
`is_processing=true`, at least as many running inputs as before, documents ingested in the last 5 minutes, new
`.dpkg-dist` files, Logstash GELF plugin). The journal is `/var/lib/omni-siem-stack-upgrade/<id>.json` (`0600`) with
status `ready`, `blocked`, `success`, `verification_failed` or `failed`.

Service order: Graylog alone; OpenSearch stops Graylog then OpenSearch and starts them in reverse; MongoDB stops
Graylog then `mongod`; Logstash alone.

### OS packages

- `unattended-upgrades` applies Debian or Ubuntu security updates daily. `52omni-siem.conf` (installed by
  `62-auto-security-updates.sh`) forbids automatic reboots and excludes `graylog-server`, `opensearch`, `mongodb-org*`
  and `mongodb-mongosh`.
- `oms-maj-siem` (from the deployment manifest, timer Sunday 04:30 plus up to 10 minutes, `Persistent=false`) checks
  that `/data` is mounted, OpenSearch is green, the Graylog API answers and `/var` has 3 GiB free; backs up
  (`mongodump`, `/etc`, `dpkg -l` in `/data/backups/maj-*`, last 4 kept); runs `dist-upgrade` of everything pending
  inside the pinned series (held packages are unheld for the run and held again); and reboots 60 seconds later if
  `/var/run/reboot-required` exists. If a check or the backup fails, nothing is installed and there is no reboot.
  `--simuler` (or `--plan`) shows what would be installed and runs the resource checks (it runs `apt-get update`). After a reboot it triggered,
  `oms-maj-siem-postboot.service` runs the final check and mails the report. Log: `/var/log/oms-maj-siem.log`.
  If the run is cut short after it stopped Graylog and Logstash (signal, unit timeout, error), its exit trap holds the
  packages again, starts again, in order, the stack services that existed and were active before (`mongod`, `opensearch`,
  `graylog-server`, `logstash`), logs it and sends the usual "A VERIFIER" mail. Nothing is started when the run stopped
  nothing (`--simuler`, `--apres-boot`, refused argument, failed check or backup) or when it ends with its planned reboot.
- A missed Sunday run is not caught up. `omni-update-status.py --layer os` flags a last real run older than 8 days.

### Version and status reporting

`tools/omni-update-status.py` is the single read-only view of all layers. It runs only `dpkg-query`,
`apt-cache policy`, `apt list --upgradable`, `apt-mark showhold`, `apt-config dump`, `systemctl show`, read-only Git
commands, `pip list` without index, and HTTP GET requests to `127.0.0.1:9200` and `127.0.0.1:9000`. It never runs
`apt-get update` or `git fetch`, and reads only `BACKUP_DIR` and `DATA_MOUNT` from `00-vars.env`.

Its JSON output (`schema_version` 1) has `generated_at`, `host`, `source`, `repository`, `read_only`, `overall` and
`layers[]`. Layer IDs are `code`, `os`, `stack`, `python`, `content`, `health`, in that order. Each status is `ok`,
`info`, `inconnu`, `attention` or `action` (increasing severity); a layer and `overall` take the worst status of their
items. Each item has at least `name`, `status` and `detail`; consumers must ignore unknown fields.

`omni-version-watch.timer` (daily 07:15, random delay up to 30 minutes, `Persistent`) compares installed and available
stack versions and sends the result to Graylog as a [GELF](glossary.md#gelf) message.

## Configuration

### omni-update

| Option | Default | Description |
|---|---|---|
| command | `plan` | `plan`, `fetch`, `stage`, `apply-code`, `rollback`, `recover`, `status` |
| `--source` | Checkout containing the tool | Checkout to update |
| `--state-dir` | `/var/lib/omni-siem-updater` | Cache, releases, backups, lock; must be outside the checkout |
| `--target` | none | Commit, tag or ref for `plan`; full SHA for `stage` and `apply-code` |
| `--remote` | Public clone URL | HTTPS only, no credentials |
| `--ref` | `main` | Reference to fetch |
| `--transaction` | none | 32-hex ID for `rollback` and `recover` |

### omni-deploy

| Option | Default | Description |
|---|---|---|
| `--home` | `$OMNI_SIEM_HOME`, otherwise `/opt/omni-siem/repository` | Checkout used as source |
| `--root` | `/` | Target root; any other root is a dry run that runs no system command |
| `--state-dir` | `/var/lib/omni-siem-deploy` | Transaction journal |
| `--json` | off | JSON output |
| `deploy [COMPONENTS]` | `all` | Plan; add `--apply`, `--verbose`, `--filtre <pattern>`, `--no-verify` |
| `rollback <tx>` | plan | Add `--apply`; `--force` also overwrites files changed since the transaction |
| `history`, `verify`, `components` | | Journal, read-only health check, component list |

Makefile shortcuts: `make deploy-plan C=<component>`, `make deploy C=<component>`, `make health`,
`make console-deploy`.

### Console update (/etc/default/omni-console-update)

Created from `mobile/systemd/omni-console-update.default.example`. Parsed as `KEY=VALUE` without a shell; environment
variables `UPDATE_*` and `SOC_ADMIN_DIR` override it, and `OMNI_CONSOLE_UPDATE_CONFIG` or `--config` selects another
file.

| Key | Default | Description |
|---|---|---|
| `UPDATE_REPO` | `/opt/omni-siem/repository` | Checkout to update |
| `UPDATE_BRANCH` | `main` | Only branch accepted |
| `UPDATE_REMOTE_NAME` | `origin` | Remote name |
| `UPDATE_EXPECTED_REMOTE` | Public clone URL | Required URL of that remote |
| `UPDATE_STATE_DIR` | `/var/lib/omni-console-update` | Private state |
| `SOC_ADMIN_DIR` | `/var/lib/omni-mobile/admin` | Where the console reads the published status |
| `UPDATE_DEPLOY_ROOT` | `/` | Root given to `omni-deploy` |
| `UPDATE_DEPLOY_STATE` | `omni-deploy` default | Deployment journal |
| `UPDATE_SYSTEMCTL` | `systemctl` | systemd client |
| `UPDATE_TEST_PYTHON` | for example `/opt/omni-siem/test-venv/bin/python` | Interpreter of the test suite (needs `requirements-dev.txt`) |
| `UPDATE_TEST_USER` | `nobody` | Unprivileged account running the tests |
| `UPDATE_TEST_TIMEOUT` | `1800` | Test timeout, seconds |
| `UPDATE_GIT_TIMEOUT` | `300` | Git timeout, seconds |
| `UPDATE_RESTART_ALLOW` | empty | Services allowed to restart; empty means the versioned long-running `omni-*` and `oms-*` services |
| `UPDATE_OPENSEARCH`, `UPDATE_GRAYLOG_API` | local endpoints | Health probes |
| `UPDATE_BACKUP_GLOB` | configuration backup archives | Backups checked for age |
| `UPDATE_INTEGRATION_API`, `UPDATE_INTEGRATION_CA`, `UPDATE_INTEGRATION_BIND`, `UPDATE_GRAYLOG_TOKEN_FILE` | empty | Needed to offer module installs; empty hides them |
| `UPDATE_CONSOLE_CONFIG` | `/etc/default/omni-mobile` | Console backend settings inspected by the plan |
| `UPDATE_NGINX_SITE` | `/etc/nginx/sites-enabled/graylog` | vhost inspected by the plan |
| `UPDATE_SETTLE_SECONDS` | `5` | Time a restarted service must stay active |
| `UPDATE_DISK_PATHS` | `/` 2 GiB, `/var` 1 GiB | Minimum free space |

The plan also checks the console profile: backend run from the configured checkout on port 8090 and the standard web
roots `/var/www/siem-soc` and `/var/www/siem-mobile`. A custom profile blocks the automatic console publication. A
redirect from `/m/` to `/soc/` is accepted. Console pages and widgets configured on the site
(`SOC_MODULES_DIR/config.json`) are site data and are kept across updates and rollbacks.

### Stack upgrade options and pins

| Option | Default | Description |
|---|---|---|
| command | required | `plan`, `apply`, `rollback` |
| `--component` | none | `graylog`, `opensearch`, `mongodb`, `logstash` |
| `--to` | none | Exact package version (as shown by `apt-cache policy`) |
| `--execute` | off | Without it, `apply` and `rollback` are dry runs |
| `--confirm` | none | `<component>=<version>`, or `rollback-<component>` |
| `--journal` | none | Journal of a previous upgrade, for `rollback` |
| `--backup-dir` | `BACKUP_DIR` | Backup root |
| `--state-dir` | `/var/lib/omni-siem-stack-upgrade` | Journals |
| `--allow-series-change`, `--allow-prerelease`, `--accept-no-package-rollback`, `--json` | off | See [Stack upgrades](#stack-upgrades) |

APT pins in `/etc/apt/preferences.d/oms-siem-series` (mirror `deploye/apt/oms-siem-series`) allow only these series,
at priority 500; everything else from those packages is at -1:

| Package | Allowed |
|---|---|
| `graylog-server` | `7.2.*` |
| `opensearch` | `2.19.*` |
| `mongodb-org*` | `8.0.*` |
| `logstash` | `1:8.19.*` |

### Status and Python tools

| Command | Options |
|---|---|
| `omni-update-status.py` | `--json`, `--layer code|os|stack|python|content|health` (repeatable), `--source`, `--updater-state-dir`, `--graylog` (needs `GRAYLOG_API_TOKEN`), `--exit-code` (0 ok or info, 1 attention or unknown, 2 action) |
| `omni-pydeps.py audit|lock` | `--venv <id>`, `--json`, `--vuln` (runs `pip-audit` if installed; network), `--write` (writes `python-locks/<id>.txt`) |

`python-locks/venvs.json` lists the environments (`mobile`, `oms-xdr`, `oms-graph`, `oms-ml`, and optional ones), their
direct dependency files, lock files and candidate paths.

## Operating it

### 0. Plan the whole update (single entry point)
```bash
cd /opt/omni-siem/repository
./update.sh                            # profile + preflight per layer + ordered runbook (read-only)
./update.sh preflight --layer os       # one layer, checks only; exit code 0 ready, 1 attention, 2 blocked
./update.sh --json                     # stable JSON, schema_version 1
```
The tool never fetches, installs, restarts or writes. It reads the host and answers four questions:
- **What is this host?** Physical or virtual, CPU and memory, the volumes that hold `/`, `/var`, the data mount and the
  backups (and whether they are one filesystem), the site modules, the other applications that share the host, and
  which update method the checkout allows.
- **Which update method fits the checkout?** `fast-forward`: clean `main`, updated by Git (console updater or
  `git merge --ff-only`). `overlay`: `omni-update apply-code` replaced files without moving `HEAD`. `diverged`: local
  edits on tracked files and no updater state, so neither method is safe. See the one-path rule below.
- **Is each layer ready?** Per layer (`code`, `deploy`, `os`, `stack`), each check is `ok`, `attention` or `blocking`:
  available memory, root filesystem occupation, space for the backup `oms-maj-siem` is going to write (sized from the
  MongoDB data directory) and the occupation it would leave, locks of other runs, checkout state, other applications
  whose data the update backup does not cover, plus the prerequisites of `omni-update-status.py --layer health`.
- **What exactly do I run, in which order, and how do I go back?** The runbook lists one command per step, with the
  rollback of every step that changes something.
The same sequence applies to every site; only the margins and the method differ, and the tool shows them. On a small
virtual machine whose disk, data and backups share one filesystem, the preflight warns about it and refuses a
backup that would leave the volume above 97 % occupied, instead of failing in the middle of the update.
### 1. Check what is out of date

```bash
cd /opt/omni-siem/repository
python3 tools/omni-update-status.py
python3 tools/omni-update-status.py --exit-code --json > /tmp/omni-status.json; echo $?
```

Expected: one line per layer. Exit code 0 means nothing to do, 2 means an action is required.

### 2. Update the repository code

1. Fetch and plan:

   ```bash
   sudo python3 tools/omni-update.py fetch --ref main
   sudo python3 tools/omni-update.py plan --target <SHA>
   ```

   Expected: `"descends_from_installed": true`, then `"can_apply_code": true` and no `conflicts`. If
   `migration_review_required` lists files, stop and follow the procedure for that layer.
2. Stage and apply:

   ```bash
   sudo python3 tools/omni-update.py stage --target <SHA>
   sudo python3 tools/omni-update.py apply-code --target <SHA>
   sudo python3 tools/omni-update.py status
   ```

   Expected: `status` shows the new `code_revision` and `"lock_present": false`.
3. Deploy what changed (next step), then apply module updates if the plan listed `modules_changed`
   (`omni-integrations modules plan`; see [Integration modules](modules.md)).

The SSH manager offers the same cycle in its update menu, plus the status of all layers, a stack upgrade plan and the
Python audit; see [Installation](installation.md#10-use-the-ssh-admin-manager).

### 3. Deploy changed components

```bash
sudo python3 tools/omni-deploy.py deploy robots systemd console
sudo python3 tools/omni-deploy.py deploy robots systemd console --apply
sudo python3 tools/omni-deploy.py history
```

Expected: the plan lists new, changed and identical files and no blocker; the apply ends with a healthy check and a
transaction ID. Enable new units yourself (`systemctl enable --now <unit>`).

Prefer named components to `all`; see [Known pitfalls](#known-pitfalls) about `robots`, `systemd` and `etc`. Use
`--filtre` for one file:

```bash
sudo python3 tools/omni-deploy.py deploy systemd --filtre '*/omni-alert-digest.timer' --apply
```

### 4. Upgrade a stack component

1. **Prepare.** Read the vendor release notes. Run `omni-update-status.py`. Warn the analysts: a Graylog patch stops
   ingestion for a few minutes and UDP messages sent during the stop can be lost.
2. **Plan** (read-only):

   ```bash
   python3 tools/omni-stack-upgrade.py plan --component graylog --to <VERSION>
   ```

   Expected: status `ready`, the list of steps and the rollback commands.
3. **Execute** in `tmux` or `screen`, so that a lost SSH session cannot interrupt APT:

   ```bash
   tmux new -s stack-upgrade
   sudo python3 tools/omni-stack-upgrade.py apply --component graylog --to <VERSION> \
        --execute --confirm graylog=<VERSION>
   ```

   The Graylog admin password is read from `00-vars.env` for the checks; `GRAYLOG_API_TOKEN` in the environment can be
   used instead.
4. **Check.** Final status `success`. Then open Graylog, search recent messages per source, check alerts, and run
   `omni-update-status.py` again.

`oms-maj-siem` installs new package revisions within the pinned series on Sunday. To do an upgrade by hand in a
maintenance window, do it before Sunday or stop the timer for the week.

**Series change** (for example Graylog 7.2 to 7.3):

1. Read the vendor upgrade notes and compatibility matrix for the target series.
2. Test on a disposable VM.
3. Edit `/etc/apt/preferences.d/oms-siem-series` and its mirror `deploye/apt/oms-siem-series`, run `apt-get update`,
   then plan with `--allow-series-change`.
4. After success, add the combination to `validated_combinations` in `omni_update/compat.json` and update
   `stack-versions.env`.

Run one component per execution, in the order the release notes give. MongoDB series changes are always refused by
the tool: follow the MongoDB procedure (one series at a time, `featureCompatibilityVersion`) by hand.

### 5. Run OS updates outside the window

```bash
sudo /usr/local/sbin/oms-maj-siem --simuler
sudo systemctl start oms-maj-siem.service
tail -50 /var/log/oms-maj-siem.log; systemctl --failed
```

> [!WARNING]
> A manual start applies the same rules as the Sunday run and reboots the host if `/var/run/reboot-required` exists.
> Start it only when a reboot is acceptable.

### 6. Update a Python environment

1. On a test copy, install the new versions, run `bash run-tests.sh`, then
   `python3 tools/omni-pydeps.py lock --venv <id> --write` and commit.
2. On the host, after the code update:

   ```bash
   sudo cp -a <VENV> <VENV>.before-$(date +%Y%m%d)
   sudo <VENV>/bin/pip install --no-deps -r python-locks/<id>.txt
   sudo systemctl restart <SERVICE>
   python3 tools/omni-pydeps.py audit --venv <id>
   ```

   Expected: the audit reports no missing, extra or mismatched package. Alternatively, let `omni-deploy deploy venvs`
   rebuild the environment from `requirements.txt`.

### 7. Enable one-click updates in the console

Prerequisites: the canonical checkout, the console and its `omni-soc-admin-exec` executor installed, your Graylog
account in `SOC_ADMINS`, the configuration backup extension active, and outbound HTTPS to GitHub.

```bash
cd /opt/omni-siem/repository
git remote get-url origin
sudo python3 -m venv /opt/omni-siem/test-venv
sudo /opt/omni-siem/test-venv/bin/pip install -r requirements-dev.txt
sudo install -m 640 mobile/systemd/omni-console-update.default.example /etc/default/omni-console-update
grep -q '^SOC_UPDATE_QUEUE=' /etc/default/omni-soc-admin-exec || \
  echo 'SOC_UPDATE_QUEUE=/var/lib/omni-console-update/queue' | sudo tee -a /etc/default/omni-soc-admin-exec
sudo python3 tools/omni-deploy.py deploy systemd --filtre '*/omni-console-update*'
sudo python3 tools/omni-deploy.py deploy systemd --filtre '*/omni-console-update*' --apply
sudo systemctl enable --now omni-console-update-check.timer omni-console-update-check.path omni-console-update.path
sudo systemctl start omni-console-update-check.service
python3 tools/omni-console-update.py status
```

Expected: `git remote get-url origin` prints the public clone URL; `status` shows the installed and available
revisions and the check results.

In the console, an administrator reads the plan and checks, prepares the update (dry run), gives a reason, ticks the
acknowledgment box, types the first 12 characters of the target revision and starts it. Update and rollback are the
only high-impact actions that one administrator may run alone; every other high-impact action still needs a second
administrator. The console polls `GET /m/api/admin/update` every 4 seconds. Disable with
`systemctl disable --now` on the three units. See [SOC console](soc-console.md).

Command line equivalents: `omni-console-update.py status` (read-only), `plan [--tests]` (no fetch),
`sudo ... check [--no-fetch] [--no-tests] [--force-tests]`.

### 8. Roll back

| What | How |
|---|---|
| Code (`omni-update`) | `sudo python3 tools/omni-update.py rollback --transaction <tx>`; latest transaction only. Interrupted: `recover --transaction <tx>` |
| Deployed files | `sudo python3 tools/omni-deploy.py rollback <tx>` (plan), then `--apply`; restores files and venvs |
| One-click update | Console button on the last finished or interrupted update (confirm with the short revision). Refused if the tree changed or `HEAD` moved. Modules installed are not removed |
| Stack package | `sudo python3 tools/omni-stack-upgrade.py rollback --journal /var/lib/omni-siem-stack-upgrade/<id>.json`, then add `--execute --confirm rollback-<component>` |
| OS package | `sudo apt-get install --allow-downgrades <package>=<previous version>`, if still published; the list of previous versions is in `/data/backups/maj-*/dpkg-l.txt` |
| Python environment | Restore the copy of the venv, or the `.venv.prev-<id>` kept by `omni-deploy` |

A stack rollback reinstalls the saved packages, holds them and restarts the services. **MongoDB is never restored
automatically**, because a newer Graylog may have migrated collections. If the Graylog configuration is damaged, after
approval:

```bash
sudo systemctl stop graylog-server
sudo install -m 600 /dev/null /root/mongo-uri.yaml
sudoedit /root/mongo-uri.yaml   # one line: uri: "<mongodb_uri value from /etc/graylog/server/server.conf>"
sudo mongorestore --config=/root/mongo-uri.yaml --gzip --drop \
     --archive=<BACKUP_DIR>/upgrade-<id>/mongo.archive.gz
sudo shred -u /root/mongo-uri.yaml
sudo systemctl start graylog-server
```

As a last resort, follow the full restore in [Backup and restore](backup-and-restore.md).

## Troubleshooting

### Known pitfalls

> [!WARNING]
> **Use one update path per checkout.** `omni-update apply-code` changes tracked files without moving `HEAD`, so the
> tree looks modified and the console updater refuses (tracked files changed). Conversely, the console updater or a
> manual `git pull` moves `HEAD`, and `omni-update` then refuses with
> `Updater state belongs to a different checkout or Git HEAD`. Pick either `omni-update` or Git-based updates (console
> or manual) for a given checkout.

- **Backup script replaced.** `omni-deploy deploy all`, `robots` or `systemd --apply` installs the manifest copies of
  `/usr/local/sbin/siem-backup.sh` and `siem-backup.service`. They are older than the files generated by
  `08-backup.sh`: no snapshot wait, no lock, no `OMNI_CONFIG_FILE`. Exclude them with `--filtre`, or re-run
  `08-backup.sh` afterwards.
- **Tuned `/etc` files.** `/etc/oms-snap-siem.conf` and `/etc/nginx/conf.d/omni-ratelimit.conf` belong to the site:
  `omni-deploy` installs them when they are absent and never replaces them afterwards. The plan lists them as
  `conservé (site)` with a warning when they differ from the repository; compare them and carry a new default over by
  hand. When the kept rate-limit file does not declare an nginx zone that blocks of the repository use, the plan names
  the zone and prints the line to add; the file is still left alone. `omni-update.py status` and
  `omni-coherence-check.py` list these two files as site files, not as drift. The `etc` component still replaces
  `/etc/default/omni-v5-ti-fetch`: check the plan diff before applying it.
- **Site edits inside the checkout.** `oms-xdr/config.yaml` is read from the checkout; editing it makes the tree dirty
  and blocks updates.
- **New units stay disabled** after a deploy.
- **Orphan lock.** After a crash, `omni-deploy` and `omni-update` refuse to start and now say whether the process that
  holds the lock is still running. When it is gone, read `omni-deploy.py history` (a transaction left `en_cours`
  needs its rollback), then run `omni-deploy.py unlock` or `omni-update.py unlock`. Both refuse to remove the lock of a
  live process, and also a lock file that is empty or unreadable: the lock is created before its process id is written,
  so such a file may belong to a run that is just starting. Look again a few seconds later; remove it by hand only when
  no deploy or update is running.
- **Argument typos on the shell robots.** `oms-maj-siem` and `oms-snap-siem` refuse any argument they do not know (exit
  code 2, nothing executed) and print their usage with `--help`. `--plan` is an alias of `--simuler`.
- **Installers that embed a robot.** Some numbered installers carry their own copy of a robot that is also published
  in `deploye/sbin`. Re-running such an installer reinstalls its copy. `tests/robot-pairs-baseline.txt` lists the pairs
  that still differ (the list can only shrink); `tools/reconcile-installer-robot.py <robot>` shows the difference and,
  with `--apply`, rewrites the embedded copy from the published file.
- **Numbered scripts are never run by an update.** Run changed ones by hand after reading them; see
  [Provisioning scripts reference](installation.md#provisioning-scripts-reference).
- **Re-running `13-graylog-alerts.sh`** on a site without triage fails outside a fresh install.
- **Stale status after a manual publication.** Start a new check (`systemctl start --no-block
  omni-console-update-check.service`) and reload the page. Never edit `status.json` by hand.
- **Interrupted one-click run.** `run.json` stays "in progress" without a lock; the console shows it as interrupted,
  blocks new updates and offers a rollback. An `omni-deploy` transaction running at that moment is not in the run log:
  check it with `omni-deploy.py history`.

### Symptoms

| Symptom | Likely cause | Fix |
|---|---|---|
| `fetch` returns `network_unavailable` | No outbound HTTPS to GitHub | Open egress; retry |
| `fetch` returns `authentication_required` or `repository_not_found` | Wrong remote, or a credential rule in Git config | Use the public HTTPS URL; remove `insteadOf` rules |
| `plan` says the target does not descend from the installed revision | Downgrade, or a rewritten history | Choose a descendant revision |
| `can_apply_code` false with `migration_review_required` | Stack, Docker, lock or migration files changed | Follow the stack or Python procedure for that change |
| `conflicts` listed | Managed files edited on the host | Move the change upstream or revert it |
| `omni-deploy` exits 2 | Blocker in the plan | Read the blocker line; fix the source or target |
| `annulation_incomplete` | Rollback could not restore a file or unit | Read `journal.json`; restore by hand from `backup/` |
| Console update refused: tree modified | `apply-code` or a local edit | See the one-path rule above; `git status` |
| Console update refused: configuration backup too old | `30-backup-config.sh` not installed or failing | Install or fix it; see [Backup and restore](backup-and-restore.md) |
| Stack upgrade `blocked` on cluster health | OpenSearch yellow (single node with replicas) | Set replicas to 0 for the affected indices, or wait for green |
| `verification_failed` after a stack upgrade | Inputs or ingestion did not come back | Check `journalctl -u graylog-server`; decide on rollback |
| `unlock` refuses: lock belongs to a running process | A deploy or update is genuinely in progress | Wait for it; never delete the lock file by hand |
| `unlock` refuses: lock is empty or unreadable | A run is starting (the process id is written just after the file is created), or the file was damaged | Retry in a few seconds; if it stays empty and nothing runs, remove it by hand |
| `oms-maj-siem` ends `ANNULE (prealables)` with a `[KO]` line | Not enough memory, `/var` space, or backup space for the pre-update backup | Free the space or add memory; thresholds `OMS_MAJ_MEM_MIN_MO`, `OMS_MAJ_VAR_MIN_MO`, `OMS_MAJ_SAUV_MIN_MO`, `OMS_MAJ_DISQUE_MAX_PCT` in `00-vars.env`; the backup estimate is the MongoDB directory size times `OMS_MAJ_MONGODUMP_FACTOR` (default 2, because `mongodump` writes uncompressed documents) plus 1 GiB. `./update.sh` reads the same variables |
| `--layer os` reports the last real run older than 8 days | The host was off on Sunday morning | Start `oms-maj-siem.service` at a chosen time |

## Security notes

- Updates use anonymous HTTPS to the public repository; no token is needed or accepted. If the repository becomes
  private, use a read-only deploy key per server, never a token in a URL or file.
- The console backend cannot run commands. Every request is revalidated by the root executor and again by the update
  service, which only applies a revision on the expected remote `main`, descending from the installed one.
- Tests of a candidate run as an unprivileged account in a temporary copy, never in the active checkout.
- Stack upgrades never pass the MongoDB URI on the command line; backups and journals are `0600` or `0700`.
- See [Security model](security-model.md).

## Related

- [Installation](installation.md)
- [Site configuration](site-configuration.md)
- [Integration modules](modules.md)
- [Platform operations](platform-operations.md)
- [Backup and restore](backup-and-restore.md)
- [SOC console](soc-console.md)

---
<p align="center"><a href="agent-kit.md">← Previous: Endpoint agent kit</a> · <a href="README.md">Documentation hub</a> · <a href="platform-operations.md">Next: Platform operations →</a></p>
