# Changelog

All notable changes to Omni SIEM are recorded here. The format follows
[Keep a Changelog 1.1](https://keepachangelog.com/en/1.1.0/): newest first, grouped by delivery, with **Added**,
**Changed**, **Fixed** and **Removed** sections. Historical deliveries are identified by date; the signed distribution
started with the pre-release `0.1.0-rc.1`. Detailed history before December 2026 is in the Git log and in earlier
revisions of this file.

## [Unreleased]

### Added
- Graduated response and SOC interactions (`omni-v5-reponse` 2.0, simulation only): playbook levels with one-click approval, temporary actions with auto-undo or reminder, user confirmation "was this you?", user reporting, crisis drafts, IT feedback sheet, simulated outbox; console module `mobile/soc/app-interactions.js`; documentation `docs/response-and-soar.md` and `docs/soc-interactions.md` (replace the former SOAR playbook and automated response pages).
- English documentation set under `docs/`: a documentation hub, 21 guides in reading order, one page per integration
  module, a glossary, and a hero `README.md` with brand banners (`docs/assets/brand/`). `README.fr.md` is a short
  French overview.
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
- `generer-manifeste.sh` rewritten: strict mode, stable sorted output without a date, `--verifier` mode, console assets
  and nginx snippets mapped to their real targets. The manifest now lists 298 entries.
- Executable bit set on every script with a shebang; removed from modules without one.
- `CONTRIBUTING.md`, `SECURITY.md` and the issue and pull-request templates rewritten in English.

### Removed
- Superseded French and duplicated English documents (`docs/architecture/`, `docs/sources/`, `docs/reference/`,
  `docs/securite-conformite/`, `docs/archives/`, dated audit and status reports). Their content now lives in the
  English guides; Git history keeps the originals.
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
