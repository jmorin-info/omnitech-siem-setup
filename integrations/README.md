# integrations/

Catalog of Omni SIEM integration modules and of the core source model. Each module is one directory with a versioned
`manifest.json` that declares everything it installs; a site switches modules on in
`/etc/omni-siem/integrations.json` (`site.modules`). The contract, the lifecycle commands and the way to write a new
module are documented in [Integration modules](../docs/modules.md).

## Layout

| Path | Content |
|---|---|
| `<id>/manifest.json` | Module contract: sources provided, site parameters, secrets (paths only), inputs, Graylog objects, collectors, fields, detections, dashboards, checks, rollback |
| `<id>/fixtures.json` | Synthetic log samples for parser modules (valid, unknown format, edge cases) |
| `ninjaone/exemples-api.json` | Recorded synthetic API responses for the NinjaOne dry run |
| `socle/dashboards.json` | `OMNI - SOC` dashboard, each page and widget declaring the sources it requires |
| `sources.json` | Source catalog (title, `event_source`, stream, expected silence, fields), SOC features and console pages |
| `catalog.json` | List of the content pack (parser) modules read by `list` and `validate` |
| `site-config.example.json` | Minimal example of `/etc/omni-siem/integrations.json` |
| `profiles/*.example.json` | Complete example site configurations (placeholders only) |

## Modules

| Module | Page | Status |
|---|---|---|
| Core platform | [Core platform (socle)](../docs/modules/core.md) | built in |
| `bitdefender` | [Bitdefender GravityZone](../docs/modules/bitdefender.md) | preview, opt-in |
| `eset` | [ESET PROTECT](../docs/modules/eset.md) | legacy |
| `fortigate` | [FortiGate](../docs/modules/fortigate.md) | legacy |
| `fortimanager` | [FortiManager](../docs/modules/fortimanager.md) | legacy |
| `ninjaone` | [NinjaOne](../docs/modules/ninjaone.md) | preview, opt-in |
| `paloalto` | [Palo Alto PAN-OS](../docs/modules/paloalto.md) | preview |
| `unifi` | [Ubiquiti UniFi Network](../docs/modules/unifi.md) | preview |
| `watchguard` | [WatchGuard Firebox](../docs/modules/watchguard.md) | preview |

## Quick commands

Offline, from the repository root (Python 3.10 or later, no third-party dependency):

```bash
python3 tools/omni-integrations.py modules validate
python3 tools/omni-integrations.py validate
python3 tools/omni-integrations.py soc-validate
python3 tools/omni-integrations.py export unifi --output /tmp/unifi-r2.json
```

On a SIEM host:

```bash
sudo python3 tools/omni-integrations.py modules plan
sudo python3 tools/omni-integrations.py modules apply --apply
```

## Rules for this directory

- Synthetic data only: documentation addresses, placeholder IDs (`000000000000000000000000`), no real log, host,
  account or secret. `modules validate` rejects values that look like secrets.
- Increment `revision` whenever what a module installs changes.
- Every module change passes `python3 -m pytest tests/test_modules.py tests/test_integrations.py -q`.
