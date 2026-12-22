#!/usr/bin/env bash
# One entry point to prepare an update of an existing host. Default is a read-only plan:
# host profile, preflight per layer and the ordered commands (with their rollback). It never changes anything.
# A fresh host uses ./install.sh instead.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 ./tools/omni-platform-update.py "$@"