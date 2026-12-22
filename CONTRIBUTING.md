# Contributing to Omni SIEM

Omni SIEM provisions and maintains SIEM platforms **in production**. Every change must be reviewable, testable offline,
safe to replay and reversible. This guide sets the shared conventions.

## Before you start

- Read the [documentation hub](docs/README.md) and the [architecture](docs/architecture.md). For a provisioning script,
  read the [provisioning scripts reference](docs/installation.md#provisioning-scripts-reference).
- Work on a dedicated branch, never directly on `main`.
- Install the repository's Git hooks once per clone: `./scan-depot.sh --installer`. They block secrets in commits.
- Never test a change on a production deployment. Use the offline suites, the virtual-machine bench
  (`tools/test-ubuntu-vm.sh`) or the Docker pre-production stack under `docker/`.

## Workflow

```mermaid
flowchart LR
    BR["Branch from main"] --> CH["Change + tests + docs"]
    CH --> RT["bash run-tests.sh"]
    RT --> HK["Commit<br/>pre-commit scan"]
    HK --> PR["Pull request<br/>template filled"]
    PR --> RV["Review"]
    RV --> MG["Merge"]
    MG --> DP["Deployment by the site admin<br/>omni-update / omni-deploy"]

    classDef src     fill:#0A0F1C,stroke:#22D3EE,color:#E5E7EB,stroke-width:1.5px
    classDef ingest  fill:#0A0F1C,stroke:#3B82F6,color:#E5E7EB,stroke-width:1.5px
    classDef proc    fill:#0A0F1C,stroke:#A78BFA,color:#E5E7EB,stroke-width:1.5px
    classDef store   fill:#0A0F1C,stroke:#94A3B8,color:#E5E7EB,stroke-width:1.5px
    classDef detect  fill:#0A0F1C,stroke:#F59E0B,color:#E5E7EB,stroke-width:1.5px
    classDef respond fill:#0A0F1C,stroke:#EF4444,color:#E5E7EB,stroke-width:1.5px
    classDef ui      fill:#0A0F1C,stroke:#00E5A0,color:#E5E7EB,stroke-width:1.5px
    class BR,CH src
    class RT,HK detect
    class PR,RV proc
    class MG ui
    class DP respond
```

A merge never deploys anything. Sites pull reviewed revisions through [Updating](docs/updating.md).

## Shell scripts

**Header.** Every script starts with its name, purpose, context (why it exists), prerequisites (scripts or services it
expects), effect on a running platform, usage and rollback.

**Idempotence.** A script can be replayed without side effects. Create Graylog entities through the `ensure_*` and
`wrap_entity` helpers of `lib-graylog.sh`, and check for existence before creating (`event_def_exists` and `event_def_id` paginate event
definitions and stop the script when the list cannot be read; never pipe `all_event_defs` into a test, its return code
would be lost). Entities are matched **by title**: changing a title creates a new entity; to rename, update the existing
entity by its identifier.

**Dry run by default.** A script that changes a running platform prints what it would do and writes only with an
explicit option (`APPLY=1` or `--apply`). A destructive script (purge, index deletion) says so in its name or header,
asks for confirmation and is never called from a loop.

**Skeleton:**

```bash
#!/usr/bin/env bash
# NN-topic.sh - One-line purpose.
#   Context, effect, prerequisites, rollback.
#   Idempotent. Dry run by default; apply with: APPLY=1 ./NN-topic.sh
set -uo pipefail          # lib-graylog.sh handles API errors itself
cd "$(dirname "$0")"
source ./00-vars.env      # always first
source ./lib-graylog.sh   # then the library (builds the API URL from 00-vars.env)
require_api
```

**Numbering.** Do not reuse a number. A new provisioning script takes the next free number and is added to the
[provisioning scripts reference](docs/installation.md#provisioning-scripts-reference). A one-off script (dated fix,
migration, rollback) is not numbered: it goes to [`tools/ponctuel/`](tools/ponctuel/README.md) with its date.

**Comments in `00-vars.env`** go on their own line: the Python collectors do not strip trailing comments.

**Site values.** Never hard-code an address, host name, domain, mailbox or account. Read it from the
[site configuration](docs/site-configuration.md); `tests/test_site_mail.py` and the documentation gate enforce part of
this rule.

## Python code

- `oms-xdr`, `oms-ml` and `oms-graph` have their own tests under `<project>/tests`; every change comes with a test.
- Collectors deployed under `/usr/local/sbin` prefer the standard library, so nothing has to be installed on the server.
- A response action that is not implemented must say so explicitly and never return a simulated success.
- The language-model layer never triggers a blocking or destructive action on its own.

## Deployed files

- Anything installed on a server lives under `deploye/` and is listed in `manifeste-deploye.txt`.
  Regenerate the manifest with `bash generer-manifeste.sh`; check it with `bash generer-manifeste.sh --verifier`.
- systemd units, nginx snippets and console files are installed with mode `0644`; executables keep their executable bit
  in Git.

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
bash run-tests.sh
```

The suite must pass before a pull request is reviewed; add tests for what you add. See [Testing](docs/testing.md).

## Documentation

- English only, following the page template and design rules of the existing guides. `README.fr.md` is the only French
  document.
- Facts only: every service, path, key, port, schedule and count must be verifiable in the code. A feature that is not
  implemented is presented as such.
- Use documentation-safe examples (`example.com`, `corp.example`, `dc01`, `alice`, RFC 5737 addresses). Never include
  real names, internal addresses or alert samples.
- Add a new guide to the [documentation hub](docs/README.md) and keep the navigation footers in reading order.
- After moving a file, fix links and references, scripts included; `run-tests.sh` reports broken links.
- Record notable changes in the **Unreleased** section of [CHANGELOG.md](CHANGELOG.md).

## Secrets

- No secret in the repository: passwords, tokens, keys, webhook URLs, private certificates. Real values live in
  `00-vars.env` (mode `0600`, ignored by Git) and in `/etc/*.env` files on the server.
- Versioned templates contain placeholders only (`CHANGEME`).
- The `pre-commit` hook (`scan-depot.sh --index`) blocks a suspicious commit; never bypass it. If a secret leaks, follow
  [SECURITY.md](SECURITY.md).

## Commit messages

- A title of 72 characters or fewer in the imperative mood, then a body that explains why and the effect.
- One topic per commit: do not mix a file move with a change of content.
- No emoji and no automatic trailer lines; the `commit-msg` hook rejects them.

## Pull requests

Use the template (`.github/pull_request_template.md`): purpose, effect on running platforms, deployment and rollback
procedure, tests run. A change that affects running platforms lists the exact commands the site administrator runs.
