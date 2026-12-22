# ISO 27001 evidence output directory

> Runtime output directory of the `omni-iso-evidence` service: monthly evidence packs are written here on the SIEM server and are never committed.

`68-iso-evidence.sh`, run monthly by `omni-iso-evidence.timer`, queries the live platform and writes
`EVIDENCE-AUDIT-<date>.md` into this directory of the canonical checkout (`/opt/omni-siem/repository`).
The systemd sandbox of the service only allows writes to `/var/lib` and to this directory
(`ReadWritePaths`), so the directory must exist in every checkout: this file keeps it in Git.

Evidence packs describe a real deployment. They are ignored by Git (`.gitignore`) and must be archived
in the organization's ISMS document store, not in this repository. See
[Security model](../../security-model.md) for the compliance features of the platform.
