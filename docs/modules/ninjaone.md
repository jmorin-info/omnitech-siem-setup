# NinjaOne

> Reads the NinjaOne [RMM](../glossary.md#rmm) public [API](../glossary.md#api) v2 in read-only mode (fleet, alerts, scripts and installs,
> patches, antivirus, health) and cross-checks it with what the [SIEM](../glossary.md#siem) receives, so that managed but silent hosts,
> unmanaged hosts and admin activity are visible.

| | |
|---|---|
| **Audience** | Integrator · SOC analyst |
| **Components** | `/usr/local/sbin/omni-ninjaone-fetch`, `omni-ninjaone-fetch.timer`, `omni-ninjaone-correl.timer` |
| **Configuration** | `site.modules` contains `ninjaone`; `integrations.ninjaone.parameters`; `/etc/omni-siem/secrets/ninjaone/` |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [What it installs](#what-it-installs)
- [Vendor-side setup](#vendor-side-setup)
- [Operating it](#operating-it)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

| | |
|---|---|
| Module ID | `ninjaone` |
| Manifest | [`integrations/ninjaone/manifest.json`](../../integrations/ninjaone/manifest.json) |
| Schema, status, revision | 2, `preview`, 1 |
| Activation | Opt-in: active only when `site.modules` lists it, including on a legacy site |
| Source | `ninjaone` (`event_source:ninjaone`), expected every 60 min |

An RMM knows every machine it manages; the SIEM knows every machine that sends logs. The gap between the two is a
security finding: a managed server that went silent in the SIEM may have had its agent stopped, and a host that logs
to the SIEM without an RMM agent may be unmanaged. The module also explains admin activity: a script pushed from
NinjaOne followed by a process creation on the same host is labeled as known admin activity instead of looking like an
intrusion.

> [!NOTE]
> The NinjaOne agent channel used to deploy the endpoint kit is a different topic, covered in
> [Endpoint agent kit](../agent-kit.md#deployment-channels).

## How it works

```mermaid
flowchart LR
  n1["NinjaOne API v2"]:::src -->|"OAuth2 client credentials, GET only"| fetch["omni-ninjaone-fetch collecter, every 15 min"]:::ingest
  fetch -->|"GELF HTTP gelf_url"| gelf["Input GELF internal 12201"]:::ingest
  fetch --> lk["omni-ninjaone-appareils.csv, omni-ninjaone-activites.csv"]:::store
  gelf --> st["Stream OMNI integration - NinjaOne, index set omni-ninjaone"]:::store
  gl["Graylog API, read only"]:::store --> corr["omni-ninjaone-fetch correler, hourly"]:::proc
  lk --> corr
  corr --> gelf
  st --> det["Site detections ninja-*"]:::detect
  st --> dash["Dashboard Parc et correlations"]:::ui
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

**Collection** (`collecter`). The collector obtains an [OAuth](../glossary.md#oauth) 2 token with the client credentials
grant (scope `monitoring`), keeps it in memory, and sends only `POST /ws/oauth/token` and `GET /v2/...` requests; any
other verb is refused. It reads organizations, `devices-detailed`, `alerts`, `activities`, `queries/os-patches`,
`software-patches`, `os-patch-installs`, `software-patch-installs`, `antivirus-status`, `antivirus-threats` and
`device-health`. Alerts and activities are collected on every run; the full inventory every `inventaire_minutes`. It
pages with `pageSize` and cursors, keeps an incremental cursor on activities, and retries `429` and `5xx` answers
after `Retry-After`. Each record becomes a [GELF](../glossary.md#gelf) message with `ninja_record_type` (`device`, `alert`, `activity`,
`patch`, `patch_install`, `av_status`, `av_threat`, `health`, `correlation`, `collecte`).

**Correlation** (`correler`, when `correlation_enabled`). Using a read-only Graylog token, it compares the NinjaOne
inventory with the SIEM. A given (type, host, key) is reported at most once every 24 hours.

| `ninja_correl` | Meaning |
|---|---|
| `gere_sans_siem` | Managed by NinjaOne, no SIEM log for `silence_heures` |
| `siem_sans_ninja` | Sends logs to the SIEM, unknown to NinjaOne (`ninja_serveur` set when the name matches `motif_serveur`) |
| `activite_admin_connue` | A NinjaOne script or install followed by Sysmon 1, 4688 or 7045 on the same host within `fenetre_activite_minutes`; sets `ninja_admin_connu=true` and `ninja_explication` |
| `correctif_kev` | Host exposed to a [KEV](../glossary.md#kev) vulnerability with a matching patch pending in NinjaOne |
| `av_degrade` | Antivirus degraded according to NinjaOne |
| `sans_edr` | Active in NinjaOne without any event from the site [EDR](../glossary.md#edr) sources (`edr`) for `edr_jours` |

## Configuration

`integrations.ninjaone.parameters`:

| Key | Default | Description |
|---|---|---|
| `instance` | required | NinjaOne instance (region) from the console address, for example `app.ninjarmm.com`, `us2.ninjarmm.com`, `eu.ninjarmm.com`, `ca.ninjarmm.com`, `oc.ninjarmm.com` |
| `organisations` | `[]` | Organizations to keep (ID or name); empty means every organization the application sees |
| `inventaire_minutes` | `360` | Full inventory interval (devices, patches, antivirus, health) |
| `page_size` | `500` | `pageSize` requested from the API |
| `pause_ms` | `250` | Pause between two API calls |
| `retroactif_heures` | `24` | Depth of the first collection of activities and installs |
| `jours_hors_ligne` | `14` | Days without contact after which a device is flagged `ninja_hors_ligne_long` |
| `gelf_url` | `http://127.0.0.1:12201/gelf` | Local GELF HTTP input; must be a loopback URL ending in `/gelf` |
| `retention_indices` | `400` | Daily indices kept in `omni-ninjaone` (applied by `provisionner`) |
| `correlation_enabled` | `false` | Enables `omni-ninjaone-correl.timer`; needs the `graylog` secret |
| `graylog_api` | `https://127.0.0.1:9000/api` | Graylog API queried read-only by the correlations |
| `graylog_ca` | empty | [CA](../glossary.md#ca) of the Graylog API; empty means system trust, except on loopback |
| `silence_heures` | `48` | Silence after which a managed device is `gere_sans_siem` |
| `sources_hotes` | `["windows_security", "sysmon", "windows"]` | `event_source` values whose `source` field is the host name |
| `motif_serveur` | server name pattern | Regular expression that recognizes a server from its short name |
| `fenetre_activite_minutes` | `20` | Window after a NinjaOne activity in which process events are "known admin" |
| `activites_max` | `200` | Maximum activities correlated per run |
| `kev_requete` | `vuln_type:kev AND _exists_:vuln_host` | Query of KEV findings per host (from the core vulnerability scan); empty disables the KEV correlation |
| `kev_champ_machines` | `vuln_host` | Field listing the exposed hosts |
| `kev_champ_cve` | `vuln_kev` | [CVE](../glossary.md#cve) field |
| `kev_champ_produit` | `vuln_product` | Product field, compared with pending software patch titles |
| `edr` | `[]` | EDR sources, for example `[{"query": "event_source:eset", "field": "eset_hostname"}]`; empty checks only the NinjaOne antivirus state |
| `edr_jours` | `7` | Days without EDR event after which an active device is `sans_edr` |

**Secrets** (read by path, root `0600`):

| Name | Default path | Required | Content |
|---|---|---|---|
| `api` | `/etc/omni-siem/secrets/ninjaone/api` | yes | JSON `{"client_id": "...", "client_secret": "..."}` of the API application |
| `graylog` | `/etc/omni-siem/secrets/ninjaone/graylog` | with `correlation_enabled` | Graylog access token of a read-only account |

## What it installs

| Kind | Object |
|---|---|
| Executable | `/usr/local/sbin/omni-ninjaone-fetch` (Python standard library), subcommands `collecter`, `correler`, `provisionner`, `retirer`, `etat` |
| Timers | `omni-ninjaone-fetch.timer`: 6 min after boot, then every 15 min (random delay up to 60 s); `omni-ninjaone-correl.timer`: 25 min after boot, then hourly (random delay up to 120 s), enabled only with `correlation_enabled` |
| Unit condition | Marker `modules.d/ninjaone.enabled` only |
| Input | Shared internal GELF HTTP input `OMNI - GELF interne (127.0.0.1:12201)` (key `gelf`, adoptable) |
| Stream, index set | `OMNI integration - NinjaOne`, `omni-ninjaone` (created by `provisionner`) |
| Lookups | `/etc/graylog/lookup/omni-ninjaone-appareils.csv`, `/etc/graylog/lookup/omni-ninjaone-activites.csv` (`cle,valeur`) |
| State | `/var/lib/omni-ninjaone/` (`0700`), including `objets-graylog.json` with the IDs of created objects |
| Fields | `host_name` (short, lower case) and `ninja_*`: device, organization, node class, contact, OS, alert, activity, patch, antivirus, health and correlation fields |
| Detections | `ninja-serveur-sans-agent` (server without NinjaOne agent), `ninja-script-inconnu` (script not in `parametres.ninja_scripts_connus` of `/etc/omni-siem/detections.json`), `ninja-hors-ligne-long` (device offline for long) |
| Dashboard | `OMNI - NinjaOne - Parc et corrélations`, four pages: fleet, activities, patches and antivirus, SIEM correlations |

## Vendor-side setup

1. In the NinjaOne console, create a client application of type API Services (machine-to-machine).
2. Allow only the client credentials grant and only the Monitoring scope.
3. Store the client ID and secret as JSON in `/etc/omni-siem/secrets/ninjaone/api` (`0600`, root).
4. Note the instance host name from the console address; it becomes `instance`.
5. For correlations, create a Graylog account with read access to the relevant streams, generate a token and store it
   in `/etc/omni-siem/secrets/ninjaone/graylog`.

## Operating it

1. Start from `integrations/profiles/site-ninjaone.example.json`, add `ninjaone` to `site.modules`, deposit the
   secrets, then plan, deploy and apply as in [Integration modules](../modules.md#enable-modules-on-a-site).
2. Dry-run against the recorded sample responses (`integrations/ninjaone/exemples-api.json`); nothing is sent and
   nothing is written:

   ```bash
   sudo /usr/local/sbin/omni-ninjaone-fetch collecter --simuler
   sudo /usr/local/sbin/omni-ninjaone-fetch correler --simuler
   ```

3. Create the stream and index set. `provisionner` needs a Graylog administrator token in a `0600` file and only plans
   without `--appliquer`:

   ```bash
   sudo /usr/local/sbin/omni-ninjaone-fetch provisionner --jeton-fichier /root/graylog-admin.token
   sudo /usr/local/sbin/omni-ninjaone-fetch provisionner --jeton-fichier /root/graylog-admin.token --appliquer
   ```

4. Publish the dashboard:

   ```bash
   sudo -E python3 tools/omni-integrations.py dashboards ninjaone --api http://127.0.0.1:9000/api --apply --backup-dir /var/backups/omni-ninja-$(date +%Y%m%d%H%M)
   ```

5. Check the last run and the module checks:

   ```bash
   sudo /usr/local/sbin/omni-ninjaone-fetch etat
   sudo journalctl -u omni-ninjaone-fetch -n 20 --no-pager
   ```

   Expected: a recent state with no error; in Graylog, `ninja_record_type:collecte` messages carry the run status
   (`ninja_statut`), duration and error, if any.

**Rollback.** Files with `omni-deploy.py rollback`; marker and timers with `modules rollback`; stream and index set with
`omni-ninjaone-fetch retirer --appliquer` (by the IDs recorded in `objets-graylog.json`, indices kept).

**Uninstall.** Remove `ninjaone` from `site.modules`, run `modules uninstall ninjaone --apply`, then
`omni-ninjaone-fetch retirer --jeton-fichier <file> --appliquer`. Remove the dashboard (`restore-dashboards` with the
backup directory, or by ID), delete `/etc/omni-siem/secrets/ninjaone`, and revoke the application in NinjaOne.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `module inactif sur ce site` | `ninjaone` not in `site.modules` | Add it and apply |
| `paramètre instance non configuré` | `instance` missing | Set the instance host name |
| `secret api non configuré` | Secret file missing or not JSON | Write `{"client_id": "...", "client_secret": "..."}` at `0600` |
| `401` or `403` from NinjaOne | Wrong instance region, revoked application or scope other than Monitoring | Check the console address and the application settings |
| Many `429` retries | Too many calls for the instance | Increase `pause_ms` or `inventaire_minutes` |
| No correlation messages | `correlation_enabled` false, or `graylog` secret missing | Enable it, deposit the token, re-apply |
| `correctif_kev` never appears | No KEV findings index on the site | Expected; or set `kev_requete` to your KEV source |
| `provisionner` refuses the token | Token file group or world readable | `chmod 600` the file |

## Security notes

- Only `GET` requests reach the NinjaOne API, with the Monitoring scope; the module cannot run scripts or change
  devices.
- The API client secret and the Graylog token are read from root-owned `0600` files and never printed or logged.
- The administrator token used by `provisionner` is needed only during setup; delete it afterwards.

## Related

- [Integration modules](../modules.md)
- [Bitdefender GravityZone](bitdefender.md)
- [Endpoint agent kit](../agent-kit.md)
- [Detections](../detections.md)
- [Threat intelligence](../threat-intelligence.md)

---
<p align="center"><a href="../modules.md">← Integration modules</a> · <a href="../README.md">Documentation hub</a> · <a href="paloalto.md">Next: Palo Alto PAN-OS →</a></p>
