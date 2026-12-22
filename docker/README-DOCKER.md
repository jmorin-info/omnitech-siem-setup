# Docker: core stack, console and isolated recovery

> A Compose bundle for staging and for recovery in an isolated environment. It does not replace every service of a
> native installation.

The bundle pins Graylog 7.2.2, OpenSearch 2.19.7 and MongoDB 8.0.38, and adds the SOC console and nginx with TLS.
nginx serves HTTPS, `/soc/`, `/m/` and the console API. A fresh stack has no Graylog configuration: import content
packs or restore a compatible backup, then configure the real sources. Read the
[installation guide](../docs/installation.md) before using existing data.

## Fresh start

Docker Engine with Compose v2, enough memory and `vm.max_map_count=262144` are required. Size the heaps in `.env`;
the example values are not a production sizing.

```bash
cd docker
cp .env.example .env
chmod 600 .env
# Fill in the secrets, the memory sizing and SERVER_NAME.
docker compose config --quiet
bash deploy.sh up
bash deploy.sh status
```

Open `https://<SERVER_NAME>/soc/` and `https://<SERVER_NAME>/` through nginx on port 443, and replace the temporary
self-signed certificate with a trusted one. `/soc/` does not exist on port 9000: that Graylog port is published on
loopback only, for diagnosis. The published input ports are listed in `docker-compose.yml`; restrict them to the
expected sources at host level. MongoDB and OpenSearch are not published outside the container network.

The console writes its private configuration to `/app/data`. It calls the Graylog API over HTTP inside the internal
Docker network, through an explicit option limited to the `graylog` service name; browsers always use HTTPS. Never
expose the internal network, and never commit `.env` or its file-backed variants.

## Scope

| Item | How it is provided |
|---|---|
| Graylog, OpenSearch, MongoDB, nginx, console and PWA | Base Compose services |
| Streams, pipelines, dashboards and detections | Content-pack import or restore of a compatible configuration |
| Input TLS | Certificates and keys in `certs/`, at the paths their configuration expects |
| GeoIP | MMDB databases in `geoip/`, when the enabled processing uses them |
| XDR correlation | Explicit `analytics` profile with a site configuration |
| ML, attack graph, triage, robots, Microsoft 365, SEAL and other collectors | Separate extensions, not started by `up` |
| OpenSearch log history | Snapshot restore, separate from the MongoDB dump |

The XDR profile needs a site YAML file with the correct stream identifiers:

```bash
# After preparing the site YAML file:
OMS_CONFIG_HOST=/path/to/site-xdr.yaml OMS_CONFIG_FILE=/app/site-config.yaml \
  docker compose --profile analytics up -d
```

The WatchGuard, UniFi and Palo Alto modules are described in [Integration modules](../docs/modules.md). Their UDP
ports must be published in Compose and allowed by the firewall; importing the pack does not open them. The input bind
address must match the container (`0.0.0.0` to receive published traffic).

## Existing versions and restore

`deploy.sh up` refuses MongoDB containers outside series 8.0, Graylog outside series 7.2 and unidentified orphan
MongoDB volumes. Do not bypass these guards with `docker compose up` on old data: prepare a migration. Code
[updates](../docs/updating.md) never migrate databases.

A restore replaces the Graylog configuration. Use an isolated environment and review the backup versions,
certificates, paths, notifications and connectors before connecting it to real sources. Keep the original Graylog
`password_secret`: it decrypts the credentials stored in the database, and a new value cannot replace it.

```bash
CONFIRM_RESTORE=YES SOURCE_MONGODB_SERIES=8.0 SOURCE_GRAYLOG_SERIES=7.2 \
  bash deploy.sh restore /path/to/omni-siem-config_DATE.tar.gz.enc
```

Restored lookups are kept in `runtime-lookups/` (ignored by Git) and mounted read-only. A MongoDB dump restores
neither the OpenSearch logs nor the local state of every robot, so a successful import does not prove an operational
recovery: test a complete restore. See [Backup and restore](../docs/backup-and-restore.md).

## Diagnosis and file-backed secrets

```bash
bash deploy.sh logs console
bash deploy.sh logs nginx
bash deploy.sh logs graylog
bash deploy.sh down  # stops the containers and keeps the volumes
```

With file-backed secrets:

```bash
bash gen-secrets.sh
# Put the non-empty values Compose still requires in .env, then:
docker compose -f docker-compose.yml -f docker-compose.secrets.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.secrets.yml up -d
```

Check `/soc/`, its scripts and `/m/api/` as described in [SOC console troubleshooting](../docs/soc-console.md#troubleshooting).
The native scripts that change nginx or systemd do not apply to this bundle. The Compose syntax and the console
entrypoint are tested; a full Docker start and an acceptance test with real devices remain to be done on the target.
