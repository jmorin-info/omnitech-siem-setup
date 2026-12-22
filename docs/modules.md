# Integration modules

> How Omni SIEM adds a firewall, an [EDR](glossary.md#edr), an [RMM](glossary.md#rmm) or any other source as a
> self-describing module that a site switches on, plans, applies, verifies and rolls back without touching code.

| | |
|---|---|
| **Audience** | Integrator · Platform admin |
| **Components** | `tools/omni-integrations.py`, `omni_integrations/modules.py`, `lib-modules.sh`, `integrations/<id>/manifest.json`, module collectors under `deploye/` |
| **Configuration** | `/etc/omni-siem/integrations.json` (`site.modules`, `integrations.<id>`), `/etc/omni-siem/modules.d/<id>.enabled`, `/etc/omni-siem/secrets/<id>/<name>` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
  - [The module contract (manifest)](#the-module-contract-manifest)
  - [Activation and markers](#activation-and-markers)
  - [Statuses](#statuses)
  - [Profiles](#profiles)
- [Module catalog](#module-catalog)
- [Operating it](#operating-it)
  - [Lifecycle commands](#lifecycle-commands)
  - [Enable modules on a site](#enable-modules-on-a-site)
  - [Upgrade, roll back, uninstall](#upgrade-roll-back-uninstall)
  - [Adopt an existing input or create a new one](#adopt-an-existing-input-or-create-a-new-one)
  - [Write a new module](#write-a-new-module)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

Every site runs a different mix of security products. One site has a FortiGate estate and ESET, another a WatchGuard
Firebox and Bitdefender, a third only Windows endpoints and NinjaOne. Hard-coding each product into the provisioning
scripts made every site carry code, units and [dashboards](glossary.md#dashboard) for products it does not own, and
made a new integration a risky change to the core.

A [module](glossary.md#module) solves this. It is one directory, `integrations/<id>/`, whose `manifest.json` declares
everything the integration brings: [inputs](glossary.md#input), [streams](glossary.md#stream),
[index sets](glossary.md#index-set), [pipeline](glossary.md#pipeline) rules, collectors and their timers,
[lookup tables](glossary.md#lookup-table), fields, detections, dashboards, secrets, post-deployment checks and the way
to roll it back. The manifest is the contract; the engine (`omni_integrations/modules.py`) reads it and never needs
product-specific code.

Design rules that every module follows:

1. **Activation comes from the site, never from the code.** A module is active when the
   [site configuration](glossary.md#site-configuration) lists it in `site.modules`.
2. **An absent or unconfigured module breaks nothing.** Its units do not start, its files are not deployed, its
   dashboards and detections are not published, and its checks answer "not configured" instead of failing.
3. **No site value in the repository.** Manifests and examples carry only placeholders and documentation addresses.
4. **Read-only towards vendor [APIs](glossary.md#api).** Collectors request the smallest scopes and never call a
   write method on the vendor side.
5. **Secrets by path only.** A secret is a root-owned `0600` file; manifests, site configuration, arguments and
   environment variables never carry its value.

## How it works

```mermaid
flowchart LR
  man["integrations/id/manifest.json"]:::store --> val["modules validate"]:::proc
  site["/etc/omni-siem/integrations.json"]:::store --> plan["modules plan"]:::proc
  man --> plan
  sec["/etc/omni-siem/secrets/id/name"]:::store --> plan
  plan -->|no blocker| dep["omni-deploy deploy --apply"]:::proc
  dep --> apply["modules apply --apply"]:::proc
  apply --> mark["modules.d/id.enabled"]:::store
  apply --> tx["transactions/tx.json"]:::store
  mark --> units["systemd units and timers"]:::ingest
  units --> gl["Graylog inputs, streams, index sets"]:::ingest
  gl --> det["Site detections"]:::detect
  gl --> dash["Module dashboards"]:::ui
  apply --> ver["modules verify"]:::detect
  tx -->|modules rollback tx| rb["Previous markers and timers"]:::respond
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

1. **Validate** (offline, also in CI): `modules validate` checks every manifest against the contract.
2. **Plan** (read only): `modules plan` resolves the site configuration against the manifests and prints, per module,
   the action it would take, the effective parameters, the state of each secret, the files and timers concerned and
   any blocking defect.
3. **Deploy files**: `omni-deploy` copies collectors and unit files, and skips the files of inactive modules (see
   [Updating](updating.md)).
4. **Apply**: `modules apply --apply` writes one marker per active module, enables or disables the module timers and
   records a [transaction](glossary.md#transaction) so it can be undone.
5. **Verify**: `modules verify` runs the checks declared by each active module.

Module units carry a `ConditionPathExists=` on their marker, so systemd itself refuses to start the collector of a
module that is not active. Numbered provisioning scripts that belong to a module call `omni_module_enabled <id>` from
`lib-modules.sh` and skip their module-specific part when it returns false.

Graylog objects are created by the component that owns them, not by `modules apply`:

| Module kind | Graylog objects created by |
|---|---|
| Parser modules (`watchguard`, `unifi`, `paloalto`) | `omni-integrations.py install` or `adopt` (a native [content pack](glossary.md#content-pack)), then `dashboards` |
| Legacy modules (`fortigate`, `eset`, `fortimanager`) | Their numbered scripts (`07`, `10`, `12`, `52`, `56`, `63`) |
| Collector modules (`bitdefender`, `ninjaone`) | The collector's own subcommand (`omni-bitdefender install`, `omni-ninjaone-fetch provisionner`) |
| Core dashboards | `omni-integrations.py soc-dashboards` (see [Core platform](modules/core.md)) |
| Site detections | `tools/omni-site-detections.py` (see [Detections](detections.md)) |

## Configuration

### The module contract (manifest)

`integrations/<id>/manifest.json`, `schema_version` `2`. Version `1` manifests (`unifi`, `paloalto`) are still
accepted and read as a parser module that provides the source `<id>`.

| Key | Required | Content |
|---|---|---|
| `schema_version` | yes | `2` |
| `id` | yes | `[a-z][a-z0-9_]{1,31}`, equal to the directory name |
| `name`, `summary` | yes | Label and one sentence |
| `revision` | yes | Integer `>= 1`; increment it on every change of what the module installs |
| `status` | yes | `stable`, `preview` or `legacy` (see [Statuses](#statuses)) |
| `compat` | yes | `{"omni_siem_min": "YYYY-MM-DD", "graylog": ">=7.0,<8.0"}` |
| `depends`, `conflicts` | no | IDs of other modules; cycles are refused |
| `provides` | yes | `{"sources": [...], "features": [...]}`; every source must exist in `integrations/sources.json` |
| `site_config.schema` | no | `{<param>: {"type": "string|integer|boolean|list|object", "required": bool, "default": ..., "pattern": "regex", "description": "..."}}`; values go to `integrations.<id>.parameters` |
| `secrets` | no | `[{"name", "description", "required", "default_path", "format"}]`; `default_path` must be under `/etc/omni-siem/secrets/<id>/`; a `value` key is refused |
| `inputs` | no | `[{"key", "type", "default_port", "tls", "adopt", "legacy_title"}]`; type is one of `syslog_udp`, `syslog_tcp`, `gelf_http`, `gelf_udp`, `beats`, `raw_tcp`, `raw_udp`; port between 1024 and 65535 |
| `parser` | no | Declarative parser (`regex`, `cef` or `csv`) turned into a content pack and rules `omni-integration-<id>-r<rev>-*` |
| `graylog` | no | Objects adopted or created: `streams`, `index_sets`, `pipelines`, `rule_prefixes`, `lookups` |
| `collectors` | no | `[{"unit", "timer", "files", "secrets", "enabled_by", "output"}]`; every file must be listed in the [deployment manifest](glossary.md#deployment-manifest) `manifeste-deploye.txt`; `enabled_by` names a boolean parameter that switches an optional collector |
| `fields`, `field_prefixes` | yes without `parser` | Fields the source produces; prefixes of raw vendor fields (for example `eset_`) |
| `derived_fields` | no | Fields added by other layers (threat intelligence, detections), with their origin |
| `detections` | no | `{"sources": [...]}`: site detections for these sources are created only when the module is active |
| `dashboards` | no | Dashboard catalog: `key`, `title`, `pages[].widgets[]`, `may_be_empty`, site parameters in braces such as `{external_zones}` |
| `console_pages` | no | [SOC](glossary.md#soc) console pages tied to the module (must be declared in `sources.json`) |
| `checks` | yes | Post-deployment checks (see below) |
| `rollback`, `uninstall` | yes | `{"objects": "by_id|by_name", "keeps_data": true, "notes": "..."}` |
| `legacy` | with status `legacy` | `{"scripts": [...], "to_split": [...]}`: numbered scripts guarded by `omni_module_enabled <id>` |

**Field consistency is tested.** Every field read by a module widget, or expected by `sources.json` for one of its
sources, must be produced by the module (`fields`, parser output, `derived_fields`, prefixes or the common fields such
as `event_source`, `event_action`, `src_ip`, `dest_ip`, `user`, `host`). Normalized fields reuse the core names; raw
vendor fields are prefixed `<id>_`; `event_source` equals the source ID.

**Check types** (`checks[]`):

| Type | Keys | Passes when | Needs `--api` |
|---|---|---|---|
| `secret` | `secret` | The secret file exists, is a regular file, mode `0600`, owner root | no |
| `unit` | `unit` | The unit file is deployed and the unit is not in the failed state | no |
| `lookup` | `path` | The lookup CSV file exists | no |
| `input_running` | `input` | The input designated in `integrations.<id>.inputs`, `source_input`, or found by its `legacy_title`, is `RUNNING` | yes |
| `stream_recent` | `stream`, `minutes` | The stream received at least one message in the window | yes |
| `fields_present` | `stream`, `fields`, `days` | Messages carrying all listed fields exist in the window | yes |
| `dashboards` | none | Every deployed widget of the module returns data (same as `omni-integrations.py check`) | yes |

Each check carries `severity` (`critique` fails the command, `avertissement` only reports) and optionally `when`, the
name of a boolean parameter: the check is skipped when that parameter is false.

**Unit naming and conditions.** Units are named `omni-<id>-<role>.service|.timer`, the executable is
`/usr/local/sbin/omni-<id>-<role>`, and every `.service` of a module carries its activation condition, checked by the
tests:

```ini
# Pre-contract or legacy module: active when enabled, or when modules.d does not exist yet
ConditionPathExists=|/etc/omni-siem/modules.d/<id>.enabled
ConditionPathExists=|!/etc/omni-siem/modules.d
```

```ini
# New (opt-in) module: the marker alone, never a fallback
ConditionPathExists=/etc/omni-siem/modules.d/<id>.enabled
```

A unit that passes a secret through `Environment=` is refused; secrets reach services through
`LoadCredential=<name>:/etc/omni-siem/secrets/<id>/<name>` (read from `$CREDENTIALS_DIRECTORY/<name>`) or by path.

### Activation and markers

| Key or file | Default | Description |
|---|---|---|
| `site.modules` | absent | List of active module IDs. An unknown ID stops every command with an error |
| `integrations.<id>.parameters` | manifest defaults | Module parameters; unknown names are ignored with a warning, wrong types or values refused by the pattern block the module |
| `integrations.<id>.secrets.<name>` | `default_path` of the manifest | Override of a secret path |
| `integrations.<id>.inputs.<key>` | none | Graylog input ID that carries the module input `<key>` |
| `integrations.<id>.source_input` | none | Graylog input ID of an existing input adopted by a parser module |
| `integrations.<id>.dashboards.<key>` | none | Existing Graylog view to replace in place by the catalog dashboard `<key>` |
| `/etc/omni-siem/modules.d/<id>.enabled` | absent | Marker written by `modules apply --apply`: JSON with `id`, `revision`, a 16-character digest of the effective parameters, `date` and `transaction` |
| `/var/lib/omni-siem-modules/transactions/<tx>.json` | none | Journal of one apply or uninstall (`0600`): previous markers, timers changed, whether `modules.d` was created |

The full schema of `integrations.json` is in [Site configuration](site-configuration.md#integrationsjson).

**Legacy sites.** A site whose `integrations.json` has no `site.modules` key is a legacy site:

| Module | Active on a legacy site | Reason |
|---|---|---|
| `fortigate`, `eset`, `watchguard`, `unifi`, `paloalto` | yes | Delivered before the contract (`PRE_CONTRACT_MODULES`) |
| `fortimanager` | yes | Status `legacy` |
| `bitdefender`, `ninjaone` | no | Opt-in: active only when `site.modules` lists them |

On a legacy site `modules apply` writes nothing and reports `"legacy": true`. When `/etc/omni-siem/modules.d` does not
exist, `lib-modules.sh` treats every module as enabled. The first `modules apply --apply` on a site that declares
`site.modules` creates the directory: from then on, the units of every module without a marker stop starting.

> [!IMPORTANT]
> Declare `site.modules` explicitly on every new site. Leaving it out keeps the legacy behavior, in which every
> pre-contract module is considered present even if the site has none of those products.

**Effective sources.** The sources a site expects are `site.sources` plus the sources provided by every active
module. The SOC console, the core dashboards and the source watchdog use this list.

### Statuses

| Status | Meaning | Modules today |
|---|---|---|
| `stable` | Qualified on real data across sites; change only with a revision bump | none |
| `preview` | Contract complete, tested offline and on synthetic data; validate on your own devices before relying on it | `watchguard`, `unifi`, `paloalto`, `bitdefender`, `ninjaone` |
| `legacy` | Objects still created by numbered scripts, adopted by the module; the manifest lists those scripts in `legacy.scripts` and each one must contain `omni_module_enabled <id>` | `fortigate`, `eset`, `fortimanager` |

### Profiles

`integrations/profiles/` holds example site configurations with fictitious values. Copy one to
`/etc/omni-siem/integrations.json` and replace every placeholder (Graylog IDs `000000000000000000000000`, addresses,
paths).

| Profile | Modules | Typical site |
|---|---|---|
| `site-pme-watchguard.example.json` | `watchguard` | Small site, WatchGuard Firebox, Windows endpoints |
| `site-pme-bitdefender.example.json` | `watchguard`, `bitdefender` | Small site with GravityZone EDR and [MDR](glossary.md#mdr) |
| `site-multisite-fortigate-eset.example.json` | `fortigate`, `eset` | Multi-site FortiGate estate, ESET, Microsoft 365 |
| `site-ninjaone.example.json` | `ninjaone` | Windows endpoints managed by NinjaOne |

## Module catalog

| Module | Page | Schema | Status | Revision | Opt-in | What it brings |
|---|---|---|---|---|---|---|
| Core platform | [Core platform (socle)](modules/core.md) | n/a | built in | n/a | no | Windows, Sysmon, Linux, Microsoft 365, vSphere and other built-in sources, `OMNI - SOC` dashboard |
| `bitdefender` | [Bitdefender GravityZone](modules/bitdefender.md) | 2 | preview | 1 | yes | Event Push receiver, read-only API collector, correlations, 12 site detections, one dashboard |
| `eset` | [ESET PROTECT](modules/eset.md) | 2 | legacy | 1 | no | Syslog TCP input, stream and index set `omni-eset`, `omni-eset-*` rules |
| `fortigate` | [FortiGate](modules/fortigate.md) | 2 | legacy | 1 | no | FortiAnalyzer syslog inputs, `OMNI - FortiGate` pipeline, optional [DHCP](glossary.md#dhcp) attribution collector |
| `fortimanager` | [FortiManager](modules/fortimanager.md) | 2 | legacy | 1 | no | Raw TCP/UDP inputs with header repair, stream, pipeline and index set |
| `ninjaone` | [NinjaOne](modules/ninjaone.md) | 2 | preview | 1 | yes | Read-only API v2 collector, correlations with the [SIEM](glossary.md#siem), 3 site detections, one dashboard |
| `paloalto` | [Palo Alto PAN-OS](modules/paloalto.md) | 1 | preview | 2 | no | CSV parser content pack for TRAFFIC logs, one dashboard |
| `unifi` | [Ubiquiti UniFi Network](modules/unifi.md) | 1 | preview | 2 | no | [CEF](glossary.md#cef) parser content pack, one dashboard |
| `watchguard` | [WatchGuard Firebox](modules/watchguard.md) | 2 | preview | 4 | no | Fireware regex parser, three catalog dashboards, 11 site detections |

## Operating it

All commands run from the checkout (`/opt/omni-siem/repository`). Graylog API calls need a token in the environment,
never on the command line:

```bash
cd /opt/omni-siem/repository
read -rs -p 'Graylog API token: ' GRAYLOG_API_TOKEN; echo
export GRAYLOG_API_TOKEN
```

`--api` takes the Graylog API URL ending in `/api`. HTTP is accepted only on loopback; with HTTPS the certificate and
host name are always verified (add `--ca <file>` when the [CA](glossary.md#ca) is not in the system store). Unset the token when done.

### Lifecycle commands

`python3 tools/omni-integrations.py modules <action> [target] [options]`. Every action prints JSON.

| Action | Writes | Options | Exit code |
|---|---|---|---|
| `list` | never | `--site-config`, `--root` | 0 |
| `validate` | never | none | 1 when a manifest breaks the contract |
| `plan` | never | `--site-config`, `--root` | 1 when a module is blocked |
| `apply` | with `--apply` | `--site-config`, `--root`, `--state-dir` | 1 when refused or a timer did not reach the expected state |
| `verify` | never | `--site-config`, `--root`, `--api`, `--ca`, `--token-env`, `--username` | 1 when a `critique` check fails |
| `rollback <tx>` | with `--apply` | `--root`, `--state-dir` | 0 |
| `uninstall <id>` | with `--apply` | `--site-config`, `--root`, `--state-dir` | 0 |

`--apply` is refused on the read-only actions. Without `--apply`, `apply`, `rollback` and `uninstall` simulate. With
`--root <dir>`, paths are resolved under a scratch root and `systemctl` calls are only recorded: a dry run of a whole
deployment.

**`plan` output shape.** One object per module:

```json
{
  "mode": "plan",
  "legacy": false,
  "effective_sources": ["bitdefender", "sysmon", "watchguard", "windows", "windows_security"],
  "modules": [
    {
      "id": "bitdefender", "revision": 1, "status": "preview", "action": "activer",
      "parameters": {"api_enabled": true, "push_enabled": false, "correlate_enabled": true},
      "secrets": {"api": {"path": "/etc/omni-siem/secrets/bitdefender/api", "state": "ok"}},
      "files": ["/usr/local/sbin/omni-bitdefender", "/etc/systemd/system/omni-bitdefender-fetch.timer"],
      "timers_enable": ["omni-bitdefender-fetch.timer", "omni-bitdefender-correlate.timer"],
      "timers_disable": [],
      "warnings": [], "blockers": []
    }
  ],
  "enabled": ["bitdefender", "watchguard"],
  "blockers": [],
  "notes": []
}
```

The example is abridged: each module entry also lists `sources`, `files_skipped`, `graylog`, `dashboards`,
`console_pages`, `detections_sources` and `legacy_scripts`. The `action` value is one of:

| `action` | Meaning |
|---|---|
| `activer` | Active in `site.modules`, no marker yet: apply will write it |
| `mettre à niveau (rév. N -> M)` | Marker revision differs from the manifest revision |
| `reconfigurer` | Same revision, parameters changed (digest differs) |
| `à jour` | Marker matches revision and parameters |
| `désactiver` | Not in `site.modules` but a marker exists: apply will remove it and stop the timers |
| `inactif` | Not active, no marker |
| `bloqué` | Active but a blocker exists (missing required parameter or secret, wrong type, dependency, conflict) |
| `actif (site historique)` | Legacy site: active through the legacy rule, no marker written |

**`apply --apply` output** adds `changes` (`type`, `objet`, `action`), `timers` (real state read back from systemd for
each timer), `timer_failures`, `commands` and `transaction`, the 32-character ID to keep for a rollback.

**`verify` output** lists `results` (`module`, `check`, `type`, `severity`, `state`) and `failures`, the number of
failed `critique` checks. States start with `ok`, `ÉCHEC` (failed), `non vérifié` (needs `--api`),
`non applicable` (the `when` parameter is false) or `non configuré` (module inactive).

### Enable modules on a site

1. Copy the closest profile and edit it:

   ```bash
   sudo install -m 644 integrations/profiles/site-pme-watchguard.example.json /etc/omni-siem/integrations.json
   sudoedit /etc/omni-siem/integrations.json
   ```

2. Deposit each secret the module needs (names in its page), one file per secret:

   ```bash
   sudo install -d -m 700 /etc/omni-siem/secrets/bitdefender
   sudo install -m 600 -o root -g root /dev/null /etc/omni-siem/secrets/bitdefender/api
   sudoedit /etc/omni-siem/secrets/bitdefender/api
   ```

3. Plan and fix every blocker until the exit code is 0:

   ```bash
   sudo python3 tools/omni-integrations.py modules plan
   echo "exit=$?"
   ```

   Expected: `"blockers": []`, `enabled` lists exactly the modules you want, and every required secret shows
   `"state": "ok"`.

4. Deploy the files of the active modules (inactive ones are skipped):

   ```bash
   sudo python3 tools/omni-deploy.py deploy robots systemd
   sudo python3 tools/omni-deploy.py deploy robots systemd --apply
   ```

5. Write the markers and enable the timers. Keep the transaction ID:

   ```bash
   sudo python3 tools/omni-integrations.py modules apply
   sudo python3 tools/omni-integrations.py modules apply --apply
   ```

   Expected: `"timer_failures": []` and a `transaction` value.

6. Create the Graylog objects of each module as described in its page (content pack, numbered script or collector
   subcommand), then publish the core dashboards and the site detections:

   ```bash
   sudo -E python3 tools/omni-integrations.py soc-dashboards --api http://127.0.0.1:9000/api
   sudo -E python3 tools/omni-integrations.py soc-dashboards --api http://127.0.0.1:9000/api --apply --backup-dir /var/backups/omni-soc-$(date +%Y%m%d%H%M)
   ```

7. Verify:

   ```bash
   sudo -E python3 tools/omni-integrations.py modules verify --api http://127.0.0.1:9000/api
   ```

   Expected: `"failures": 0`. A `stream_recent` failure right after enabling a source only means no message has
   arrived yet.

### Upgrade, roll back, uninstall

**Upgrade.** After a code update (`omni-update plan` lists `modules_changed` with the revision before and after; see
[Updating](updating.md)), run `modules plan`: changed modules show `mettre à niveau`. Deploy the files, then
`modules apply --apply`.

**Roll back** the markers and timers of one transaction:

```bash
sudo python3 tools/omni-integrations.py modules rollback 0123456789abcdef0123456789abcdef
sudo python3 tools/omni-integrations.py modules rollback 0123456789abcdef0123456789abcdef --apply
```

The previous marker of each module is restored (or removed if there was none), each timer change is reversed, and
`modules.d` is removed if the transaction created it and it is empty. Deployed files are rolled back with
`omni-deploy.py rollback <tx> --apply`.

**Uninstall** a module:

1. Remove its ID from `site.modules` (the command refuses while it is listed).
2. Simulate, then apply:

   ```bash
   sudo python3 tools/omni-integrations.py modules uninstall bitdefender
   sudo python3 tools/omni-integrations.py modules uninstall bitdefender --apply
   ```

   The marker is removed and the module timers are disabled; a transaction is recorded.
3. Remove the Graylog objects as the module page explains (`uninstall.notes` in the manifest). Objects are removed by ID
   or by name, never as a whole collection, and indices are kept until their retention expires.
4. Delete `/etc/omni-siem/secrets/<id>/` and revoke the credential on the vendor side.

### Adopt an existing input or create a new one

Parser modules can reach Graylog in two ways:

| Path | Command | When to use it |
|---|---|---|
| New input | `install <id> --api URL --bind <collection address> --port <port> [--apply]` | The site does not receive this source yet. The content pack creates a dedicated input, stream, pipeline and dashboard |
| Adopt | `adopt <id> --api URL [--apply]` | The source already arrives on an existing input (`integrations.<id>.source_input`). The content pack has no input: its stream selects the existing input by `gl2_source_input`, rules and pipeline are added, existing fields and the default stream are left alone |

Never create a second input on a port that is already in use. Both commands only `GET` without `--apply`; the plan checks
the Graylog version, processor order, previous installations, the SHA-256 of the stored pack and port and title
conflicts. A second run with the same pack and parameters writes nothing and returns `already-installed`. A different
pack with the same revision is refused: publish a new revision instead.

Content packs installed this way create their stream in the default index set, so its retention applies. Create a
dedicated index set and move the stream before sending data if the source needs another retention.

Legacy and collector modules declare their inputs with `adopt: true` and a `legacy_title`: `verify` finds the input
by its historical title when `integrations.<id>.inputs` does not name it.

### Write a new module

1. Create `integrations/<id>/manifest.json` (`schema_version` 2, `status` `preview`, `revision` 1) and declare its
   source in `integrations/sources.json` with `"module": "<id>"`.
2. If it parses syslog, declare a `parser` (`regex`, `cef` or `csv`), keep vendor fields prefixed `<id>_`, map
   normalized fields to the core names, and add `fixtures.json` with valid, unknown-format and edge cases (synthetic
   data and documentation addresses only).
3. If it polls an API, write the collector `deploye/sbin/omni-<id>-<role>` (standard library only, read-only verbs,
   `--simuler`-style dry run against recorded responses), its units under `deploye/systemd/` with the opt-in condition,
   and add every target to `manifeste-deploye.txt`.
4. Declare `secrets` with paths under `/etc/omni-siem/secrets/<id>/`, `checks`, `rollback` and `uninstall`.
5. Add an example site configuration under `integrations/profiles/` (placeholders only).
6. Run the offline tests:

   ```bash
   python3 tools/omni-integrations.py modules validate
   python3 -m pytest tests/test_modules.py tests/test_integrations.py -q
   ```

   `tests/test_modules.py` applies the contract to every manifest automatically: required keys, field consistency,
   unit conditions, no literal secret, no `Environment=` secret, legacy script guards, dependency cycles, and plan,
   apply, upgrade and rollback on a scratch root with each profile. Add collector tests that use synthetic API
   responses and never write to the vendor API.
7. Write `docs/modules/<id>.md` and add it to the [Module catalog](#module-catalog).
8. Qualify on a test Graylog with real, anonymized logs before moving the module out of `preview`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `site.modules cite des modules inconnus` | Typo in `site.modules`, or a module not in this checkout | Use an ID listed by `modules list` |
| Plan shows `bloqué` with `paramètre obligatoire absent` | Required parameter missing in `integrations.<id>.parameters` | Add it, re-run `plan` |
| Plan shows a secret state `absent` or `droits trop ouverts (0600 attendu)` | Secret file missing, wrong mode or not owned by root | `sudo install -m 600 -o root -g root ...`, re-run `plan` |
| `apply` reports `"legacy": true` and no change | No `site.modules` in the site configuration | Declare `site.modules` |
| `timer_failures` lists a timer with `unité absente` | Unit file not deployed | `omni-deploy.py deploy systemd --apply`, then `modules apply --apply` again |
| A collector logs "module inactive" and exits 0 | Module not in `site.modules`, or no marker | Add it, then `modules apply --apply` |
| Every module runs on a new site | `modules.d` was never created | Declare `site.modules` and apply once |
| `verify` shows `non vérifié` | `--api` not given | Pass `--api` and export `GRAYLOG_API_TOKEN` |
| `verify` input check fails with `entrée non désignée` | No input ID in `integrations.<id>.inputs` and no input with the historical title | Set the input ID in the site configuration |
| `uninstall` refused | Module still listed in `site.modules` | Remove it first |
| `install` returns a conflict on the port | An input already listens on that port | Use `adopt` with `source_input` instead |

## Security notes

- Secrets live in `/etc/omni-siem/secrets/<module>/<name>`, `0600`, owner root. The plan and the collectors refuse a
  secret with a group or world bit. The site configuration only holds paths; `modules validate` rejects a manifest
  that contains a value that looks like a secret (PEM blocks, tokens, long hexadecimal or Base64 strings) or a
  sensitive key with a literal value.
- Collectors read secrets from `$CREDENTIALS_DIRECTORY` (`LoadCredential=`) or by path, never print or log them, and
  never pass them as arguments or `Environment=`.
- Vendor API clients refuse any method outside their read-only list before sending it.
- Opt-in modules cannot start on a site that did not ask for them: their units depend on the marker alone.
- Uninstall and rollback remove only objects the module created, by ID or by name, and keep indexed data.
- See [Security model](security-model.md).

## Related

- [Site configuration](site-configuration.md#integrationsjson)
- [Updating](updating.md)
- [Detections](detections.md)
- [Dashboards](dashboards.md)
- [SOC console](soc-console.md)
- [Testing](testing.md)

---
<p align="center"><a href="site-configuration.md">← Previous: Site configuration</a> · <a href="README.md">Documentation hub</a> · <a href="agent-kit.md">Next: Endpoint agent kit →</a></p>
