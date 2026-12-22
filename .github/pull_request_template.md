## Purpose

<!-- What this pull request changes and why. -->

## Effect on running platforms

- [ ] None (documentation, tests, offline tooling)
- [ ] Yes: list the services, Graylog entities or files involved

## Deployment and rollback

<!-- Exact commands the site administrator runs, in order, and the rollback commands.
     Nothing is deployed by the merge. -->

## Checks

- [ ] `bash run-tests.sh` passes (offline suites and documentation gate)
- [ ] Tests added or updated for what changes
- [ ] Modified scripts are idempotent and dry-run by default when they write to a running platform
- [ ] No secret, no real name, address or alert sample, no emoji
- [ ] Documentation and hub (`docs/README.md`) updated; entry added under **Unreleased** in `CHANGELOG.md`
- [ ] New numbered script: added to the provisioning scripts reference in `docs/installation.md`
- [ ] New deployed file: `bash generer-manifeste.sh` run and manifest committed
