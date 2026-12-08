# Backup and restore

> What is backed up, where, how often, how to restore it, and which recovery objectives the measurements support.

| | |
|---|---|
| **Audience** | Platform admin · Security officer (ISO/IEC 27001 A.8.13, A.5.30) |
| **Components** | `oms-snap-siem`, `oms-snap-siem-test`, `omni-mongo-backup`, `omni-backup-config` (`30-backup-config.sh`), `tools/omni-mongo-restore-test.sh`, `tools/omni-backup-inventory.py`, `tools/omni-restore-drill.py`, `tools/migrer-depot-snapshots.sh` |
| **Configuration** | `/etc/oms-snap-siem.conf`, `00-vars.env` (`BACKUP_DIR`, `BACKUP_PASSPHRASE`, `SMB_BACKUP_UNC`, `BACKUP_RETENTION_J`, `BACKUP_LOCAL_ONLY`, `MONGO_BACKUP_RETENTION_DAYS`) |

## Contents

- [Overview](#overview)
- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Operating it](#operating-it)
  - [Check the backups](#check-the-backups)
  - [Restore one index from a snapshot](#restore-one-index-from-a-snapshot)
  - [Restore the Graylog configuration only](#restore-the-graylog-configuration-only)
  - [Rebuild the server](#rebuild-the-server)
  - [Restore drill on an isolated VM](#restore-drill-on-an-isolated-vm)
  - [Move the snapshot repository](#move-the-snapshot-repository)
- [Recovery objectives](#recovery-objectives)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Related](#related)

## Overview

The SIEM keeps three kinds of state, each with its own backup:

| State | Size order | Backup | Leaves the host |
|---|---|---|---|
| Configuration (MongoDB: streams, pipelines, event definitions, dashboards, users) and files (`/etc`, robots, console, kit) | megabytes to hundreds of megabytes | `omni-mongo-backup` (native dump) and `omni-backup-config` (encrypted archive) | the encrypted archive does (SMB share) |
| Recent security logs (OpenSearch indices) | hundreds of gigabytes | `oms-snap-siem`, selective and incremental | no, unless a copy is configured |
| Full log history | terabytes | none: volume choice, documented below | — |

A full snapshot of every index does not fit on the backup volume, so snapshots are **selective**: rolling windows
for the large security indices, whole indices for the small ones. Sources outside the selection (for example Sysmon
and the "other Windows channels" set) and the history beyond the windows are not backed up.

## How it works

```mermaid
flowchart LR
  OS[(OpenSearch indices)]:::store -->|01:30 oms-snap-siem<br/>selective, incremental| REPO[(Snapshot repository<br/>keeps 3)]:::store
  REPO -->|Wednesday 11:00<br/>oms-snap-siem-test| TEST[Temporary index<br/>count compared, deleted]:::proc
  MG[(MongoDB graylog)]:::store -->|02:40 omni-mongo-backup| MD[(Local dumps<br/>14 days)]:::store
  CFG[/etc, robots, console,<br/>kit, repository, LUKS header/]:::src -->|03:15 omni-backup-config<br/>AES-256 archive| SMB[(Off-host SMB share<br/>14 days)]:::store
  MG --> CFG
  REPO -. optional copy .-> OFF[(Off-host repository)]:::store
  classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
  classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
  classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
  classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
  classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
  classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
  classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
```

- **`oms-snap-siem`** (timer 01:30) computes the list of indices from `SELECTION`, skips the run if another snapshot is
  running or if the repository volume is below `LIBRE_ARRET_PCT` free, starts the snapshot, waits for it, deletes the
  oldest `oms-sel-*` snapshots beyond `GARDER`, and emits `backup_daily_ok` or `backup_daily_echec` in GELF
  (`backup_outil=oms-snap-siem`). Two event definitions alert on a failure and on a missing snapshot (more than 26 h).
- **`oms-snap-siem-test`** (Wednesday 11:00) restores the smallest index of at least 1,000 documents from the last
  snapshot as `oms-restoretest-<index>` with `include_aliases=false`, compares the document count with the source,
  then deletes it.
- **`omni-mongo-backup`** (02:40) writes `omni-mongo-<date>-<id>.archive.gz` into `${BACKUP_DIR}/mongo`, checks it
  with `gzip -t` and `mongorestore --dryRun`, purges only its own archives older than `MONGO_BACKUP_RETENTION_DAYS`,
  and emits `backup_mongo_ok` / `backup_mongo_echec`.
- **`omni-backup-config`** (03:15, `30-backup-config.sh`) builds an archive with a MongoDB dump, `/etc/graylog`,
  the OpenSearch, MongoDB (including its `keyFile`), nginx and nftables configuration, the systemd units, the robots,
  the console, the service environment files, the kit, the repository and the LUKS header of `/data`. It encrypts it
  (AES-256-CBC, PBKDF2 200,000 iterations), decrypts it again to verify it, then copies it to `SMB_BACKUP_UNC`
  (retention `BACKUP_RETENTION_J` days, local copy 3 days). It does **not** contain log indices.

## Configuration

`/etc/oms-snap-siem.conf`:

| Key | Default | Description |
|---|---|---|
| `DEPOT` | `graylog_fs` | Registered snapshot repository used by every snapshot tool (`omni-drift-check` and the update status follow it). |
| `DEPOT_CHEMIN` | `/home/siem-backup/opensearch-snapshots` | Repository path, used for the free-space checks. Must be listed in `path.repo`. |
| `SELECTION` | site-specific | `prefix:days` pairs. `days=0` keeps every index of the prefix; `days>0` keeps the indices created in that window. |
| `GARDER` | `3` | Number of `oms-sel-*` snapshots kept. |
| `LIBRE_MIN_PCT` / `LIBRE_ARRET_PCT` | `15` / `5` (`25` / `15` when the repository shares the data volume) | Warning and abort thresholds of free space on the repository volume. Keep them above the disk guard purge threshold. |

`00-vars.env`:

| Key | Default | Description |
|---|---|---|
| `BACKUP_DIR` | `/home/siem-backup` | Local backup root (`mongo/`, `configs/`). |
| `BACKUP_PASSPHRASE` | none | Archive encryption passphrase. Store it in the password vault as well: without it the archives are unreadable. |
| `SMB_BACKUP_UNC` | none | Off-host share for the encrypted archives. |
| `BACKUP_RETENTION_J` | `14` | Days kept on the share. |
| `BACKUP_LOCAL_ONLY` | `0` | `1` writes the archive locally only (share outage). Not an off-host backup: set it back to `0`. |
| `MONGO_BACKUP_RETENTION_DAYS` | `14` | Days of MongoDB dumps kept locally. |

## Operating it

### Check the backups

```bash
sudo oms-snap-siem --etat                                    # snapshots of the configured repository
systemctl list-timers 'oms-snap-siem*' omni-mongo-backup.timer omni-backup-config.timer
journalctl -u oms-snap-siem-test --since -8days -o cat | grep -E 'OK|ECHEC'
ls -lt "${BACKUP_DIR:-/home/siem-backup}/mongo" | head -3
```

Measure the recovery inputs (read-only, any time):

```bash
sudo python3 /opt/omni-siem/repository/tools/omni-backup-inventory.py \
  --json /var/tmp/backup-inputs.json --markdown /var/tmp/backup-inputs.md
```

### Restore one index from a snapshot

Use this after an accidental deletion or to look at an index that retention already removed.

```bash
REPO=$(sed -n 's/^DEPOT=//p' /etc/oms-snap-siem.conf | tail -1)
curl -s "localhost:9200/_snapshot/$REPO/_all" | jq -r '.snapshots[] | [.snapshot, .state, (.indices|length)] | @tsv'
# restore under another name; never move Graylog's write alias
curl -s -X POST "localhost:9200/_snapshot/$REPO/<SNAPSHOT>/_restore?wait_for_completion=true" \
  -H 'Content-Type: application/json' -d '{
    "indices": "<INDEX>", "include_aliases": false, "include_global_state": false,
    "rename_pattern": "(.+)", "rename_replacement": "restored-$1",
    "index_settings": {"index.number_of_replicas": 0}}'
```

> [!WARNING]
> Always pass `include_aliases=false`. Restoring an alias can move the `<prefix>_deflector` write alias of Graylog to
> an old index, and new messages would then be written into it.

To make a restored index searchable in Graylog, restore it under its **original** name (only if that name no longer
exists), then run *System › Indices › Recalculate index ranges*. Delete temporary `restored-*` indices when done.

### Restore the Graylog configuration only

For a corrupted or mistakenly changed configuration while OpenSearch is intact:

```bash
# 1. dry run on an isolated mongod (private Unix socket, never touches the production instance)
sudo bash /opt/omni-siem/repository/tools/omni-mongo-restore-test.sh "${BACKUP_DIR:-/home/siem-backup}/mongo/<ARCHIVE>.archive.gz"
# 2. real restore, Graylog stopped
systemctl stop graylog-server
mongorestore --uri "<MONGODB_URI_ADMIN>" --gzip --archive=<ARCHIVE>.archive.gz --nsInclude='graylog.*' --drop
systemctl start graylog-server
```

The restore test compares collection counts. Equal counts do not prove equal contents: check a few objects (streams,
pipelines, event definitions) after a real restore.

### Rebuild the server

Use this when the host is lost. Order matters: **collection resumes as soon as Graylog starts**, before the history is
restored.

1. **Provision** a host with the same name and address as production (endpoints point at the FQDN), and a data
   volume mounted on `/data`.
2. **Install the stack** at the versions recorded in `stack-versions.env` inside the archive. Never restore a MongoDB
   dump into an older major version.
3. **Fetch and decrypt** the latest archive:
   ```bash
   openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \
     -in omni-siem-config_<DATE>.tar.gz.enc -out omni-siem-config.tar.gz -pass stdin < /root/passphrase.txt
   mkdir -p /restore && tar xzf omni-siem-config.tar.gz -C /restore
   ```
4. **Put the files back**: `/etc/graylog`, `/etc/default/graylog-server`, `/etc/opensearch`, `/etc/nginx`, `/etc/hosts`,
   `/etc/nftables.conf`, `/etc/systemd/system/omni-*`, `/usr/local/sbin`, `/var/www/siem-kit`, `/var/www/siem-soc`,
   `/etc/default/omni-*`, `/etc/omni-*`, `/etc/oms-*`, `/opt/oms-*`, the repository under `/opt/omni-siem/repository`.
   Recreate the Python virtual environments (`.venv`), which are not archived. Then `systemctl daemon-reload`.
5. **Restore MongoDB**: start `mongod` with the package's default configuration (no authentication),
   `mongorestore --drop --db graylog /restore/mongodump/graylog`, create the application user found in the **last**
   uncommented `mongodb_uri` line of the restored `server.conf`, then put back `/etc/mongod.keyfile` (mode 400, owner
   `mongodb`) and `mongod.conf`, and restart `mongod`.
6. **Start** `opensearch`, then `graylog-server` and `nginx`; enable the `omni-*` timers.
7. **Check**: console login (directory account and local fallback admin), inputs listening, endpoints reconnecting
   (`source:*` within 5 minutes), collectors' last run OK, counts of inputs, streams, event definitions, rules,
   pipelines and index sets equal to the restored database, one test notification received.
8. **Restore the history** covered by the snapshots (see above, original names), then recalculate the index ranges.

> [!IMPORTANT]
> `password_secret` in the restored `server.conf` decrypts the secrets stored in MongoDB (SMTP, integrations). Restore
> `server.conf` and the database from the **same** archive.

**LUKS header.** Each archive contains `luks/data-header.img` and `luks/data-header.txt` (device, UUID, SHA-256).
It is only useful for the **original** data volume when its header is damaged:

```bash
sha256sum /restore/luks/data-header.img      # must match the .txt
cryptsetup open --readonly --header /restore/luks/data-header.img <DATA_DEVICE> data-test   # read-only trial first
```

Restore the header (`cryptsetup luksHeaderRestore`) only after a successful read-only trial and matching UUIDs. On
new hardware the TPM2 token no longer unlocks the volume: open it with the recovery passphrase and re-enroll the TPM
(`systemd-cryptenroll --wipe-slot=tpm2 --tpm2-device=auto <DATA_DEVICE>`).

### Restore drill on an isolated VM

`tools/omni-restore-drill.py` replays a full restore on a lab VM and measures the RTO and RPO. It refuses to run
unless `OMNI_RESTORE_DRILL_ISOLATED=1` is set, the host is not the production host, and the local OpenSearch is
empty enough.

```bash
export OMNI_RESTORE_DRILL_ISOLATED=1
python3 tools/omni-restore-drill.py plan --archive-config /srv/drill/omni-siem-config_<DATE>.tar.gz.enc \
  --depot-snapshots /srv/drill/repository
python3 tools/omni-restore-drill.py executer --archive-config /srv/drill/omni-siem-config_<DATE>.tar.gz.enc \
  --cle-stdin --depot-snapshots /srv/drill/repository --inventaire-source /srv/drill/index-inventory.json \
  --identifiants-api /root/drill-api.cred --sonde-sortie <SMTP_RELAY>:25 --rapport /root/drill-report
python3 tools/omni-restore-drill.py analyser /root/drill-report/*.json --exiger-reussite
```

The drill disables Graylog mail, never applies nginx, nftables, systemd units or robots, and refuses to restore when a
`--sonde-sortie` destination is reachable. Its report holds the duration of each step, the measured RTO, the RPO
deduced from each backup's age and the restore throughput; it contains no secret.

| Exercise | Frequency |
|---|---|
| Automatic archive verification (decrypt + integrity) | every backup |
| Snapshot restore test (one index) | weekly |
| Partial restore drill (one prefix) | quarterly |
| Full restore drill on an isolated VM | at least yearly |
| Secrets present in the vault (backup passphrase, LUKS recovery passphrase, integrity key, local admin) | quarterly |

### Move the snapshot repository

`tools/migrer-depot-snapshots.sh` moves snapshots to another path in four modes: plan (default, read-only),
`--apply` (adds the path to `path.repo` keeping the old one, controlled OpenSearch restart if needed, registers the new
repository, switches `/etc/oms-snap-siem.conf`, runs the first full snapshot), `--rollback`, and `--retirer-ancien`
(only after three successful snapshots in the new repository; it only unregisters the old one).

> [!WARNING]
> A repository on the data volume protects against logical loss (deleted or corrupted index) but not against the loss
> of that disk, and it consumes the capacity of the indices. Prefer a separate disk, and copy the repository off-host
> after each snapshot (read-only registration on the restore side).

## Recovery objectives

Values proposed from measurements on a reference deployment; replace the estimates with the durations of the first
drill.

| Objective | Target | Basis |
|---|---|---|
| RPO, configuration | 24 h | Daily off-host archive, median interval 24 h 01 min. |
| RPO, logs covered by snapshots, host partly lost | 24 h | Daily snapshot; 48 h if one night is missed (`Persistent=true` on the timer catches up after downtime). |
| RPO, logs covered by snapshots, host lost | not guaranteed | Only with an off-host copy of the repository. |
| RPO, logs outside the selection | none | Not backed up (volume choice). |
| RTO, collection running again | 4 h after a compliant host is available | Estimate 1 h 30: stack 60 min, archive transfer under 1 min, files 15 min, MongoDB 5 min, Graylog 10 min. |
| RTO, with covered history | 8 h | Adds the snapshot restore: about 445 GiB at 38.4 MB/s measured, 3 h 27 min. |

Measured restore speed on production hardware: 6.4 million documents in 74 seconds for one index; MongoDB archive
restore in 3 to 7 seconds.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `snapshot annule : depot … absent` | Repository registration lost (cluster state recreated, `path.data` moved) | Register it again (`PUT _snapshot/<DEPOT>` with the same `location`), then run `oms-snap-siem`. |
| Snapshot skipped, "free space" message | Repository volume below `LIBRE_ARRET_PCT` | Free space or move the repository; never lower the thresholds below the disk guard purge level. |
| Restore fails with "index already exists" | Same name present | Use `rename_pattern` / `rename_replacement`, or restrict `indices`. |
| Restored index not visible in Graylog searches | Index ranges not recalculated | *System › Indices › Recalculate index ranges*. |
| `mongod` does not start after a restore | `keyFile` missing or wrong mode | Restore `/etc/mongod.keyfile` (400, `mongodb`); for a one-member replica set a new key also works. |
| All console logins refused after a rebuild | Directory backend cannot verify the domain controllers' certificate | Import the internal root CA into the Graylog trust store, restart Graylog. |

## Security notes

- The configuration archive contains every secret of the platform; it is encrypted before it leaves the host and the
  share is restricted to the backup account and administrators.
- Snapshots and MongoDB dumps are not encrypted by the tools themselves: they inherit the encryption of the volume they
  live on. An off-host copy must be encrypted at rest.
- The backup passphrase, the LUKS recovery passphrase, the log-integrity key and the local fallback admin password are
  single points of failure for recovery: check their presence in the vault every quarter.

## Related

- [Platform operations](platform-operations.md) — daily checks, capacity, services and timers.
- [Installation](installation.md) — stack installation used by a rebuild.
- [Security model](security-model.md) — secrets handling and encryption at rest.

---
<p align="center"><a href="platform-operations.md">← Previous: Platform operations</a> · <a href="README.md">Documentation hub</a> · <a href="detections.md">Next: Detections →</a></p>
