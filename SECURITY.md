# Security policy

Omni SIEM provisions and operates a security monitoring platform. A vulnerability in its code, or information leaked
through its content, can directly weaken the monitoring of the estates that run it. Reports are welcome and handled
privately.

## Reporting a vulnerability

> [!CAUTION]
> Do not open a public issue, discussion or pull request that describes a vulnerability.

1. Use GitHub private vulnerability reporting: **Security** tab of the repository, then **Report a vulnerability**.
2. Describe the affected component (path in the repository), the version (commit or release), the exploitation
   scenario, the estimated impact and, when possible, a reproduction on a test environment.
3. Never test a vulnerability against a production deployment, and never attach real logs. Use synthetic or
   pseudonymized data only.

The maintainers acknowledge the report, qualify its severity and decide on the treatment: a fix, a compensating measure
or a documented risk acceptance. Fixes are released through the signed distribution channel and listed in the
[changelog](CHANGELOG.md).

## Supported versions

| Version | Supported |
|---|---|
| `main` and the latest `0.1.0-rc.*` pre-release | Yes |
| Older pre-releases | No: update first, see [Updating](docs/updating.md) |

## Scope

In scope:

- provisioning scripts and shared libraries (`NN-*.sh`, `lib-*.sh`, `tools/`);
- Omni services: triage (`triage/`), SOAR (`soar-v2/`), `oms-xdr`, `oms-ml`, `oms-graph`, deployed robots (`deploye/`);
- the SOC console and its backend (`mobile/`);
- integration modules, the endpoint agent kit and versioned configurations (`integrations/`, `kit/`, `windows/`,
  `fortigate/`, `docker/`);
- the release tooling and signed repositories (`distribution/`, `tools/build-release.py`).

Out of scope: third-party products themselves (Graylog, OpenSearch, MongoDB, nginx, vendor appliances), which should be
reported to their vendors, and infrastructure not described by this repository.

## Secrets handling

**No secret is committed.** Real values live only on the server:

- `00-vars.env` (mode `0600`, ignored by Git) for the site configuration;
- per-service environment files under `/etc/` with restricted permissions;
- TLS keys, the MongoDB key file, the Graylog secret and the integrity HMAC key under `/etc/` and `/root/`.

Safeguards in the repository:

- `.gitignore` excludes `00-vars.env`, its backups, keys, certificates and credential files;
- only templates with placeholder values are versioned (`00-vars.env.example`, `*.example.json`);
- the Git hooks installed by `./scan-depot.sh --installer` block any commit that contains a secret pattern;
- `synchro-manifeste.sh` runs the same scan before copying server files into `deploye/` and aborts on a finding;
- the documentation gate (`tools/check-docs.py`) rejects internal addresses, mailboxes and site identifiers in Markdown.

If a secret leaks (committed secret, exposed log):

1. revoke or rotate the secret immediately, before anything else;
2. if the repository was pushed, remove the secret from the history and notify the holders of clones;
3. search the SIEM for any use of the secret since the leak;
4. record the incident in your incident management process.

## Data processed

- A SIEM processes personal data (accounts, IP addresses, physical access events). Screenshots and examples in this
  repository are synthetic.
- The triage service can send the context of ambiguous alerts to an external language-model API when the site enables
  it. That flow, its purpose and its provider must appear in the site's record of processing, and triage keeps working
  on rules alone when the API is unavailable or disabled.

## Platform safeguards

The [Security model](docs/security-model.md) documents the threat model and the controls: loopback-only internal
services, HTTPS through nginx, nftables filtering with a default `drop` policy, optional encryption at rest of the data
volume, systemd sandboxing of Omni services, security headers and a strict content security policy for the console,
and an HMAC integrity chain for exported logs.
