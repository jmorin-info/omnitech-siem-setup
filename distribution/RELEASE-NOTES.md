Complete distribution of the repository: a source archive carrying the real Git revision, a Debian/Ubuntu package,
an RPM package, a catalogue of every file, and the `omni-siem` command. The packages contain no site secret and no
pre-filled database.

The `adopt` path moves an existing installation to the canonical checkout: bounded discovery, revision and secrets
kept, recognized references updated, and rollback available. Database data is not moved.

The server core (MongoDB, OpenSearch, Graylog, base collection, detections, dashboards, SOC console and backup) is
installed explicitly, after configuration. Extensions are listed in the catalogue; their dependencies, credentials and
actions remain specific to each site. No purge script and no active response is run globally.

See `docs/installation.md` for the commands, platforms, package channel, adoption and limits, and `docs/updating.md`
for updates. Ubuntu 26.04 remains experimental. The RPM distributes the project and its tools; it does not qualify the
SIEM server on RHEL, Rocky Linux or Fedora.

This release is a pre-release. Publishing the draft waits for the checks of the selected commit and for the VM
acceptance run with the `package_install` option. The signed APT/DNF pre-release channel is prepared by a separate
workflow, which requires the evidence for the exact commit and verifies the hosted files before publishing. Earlier
public releases are unchanged. This signature does not qualify a stable 1.0 release.
