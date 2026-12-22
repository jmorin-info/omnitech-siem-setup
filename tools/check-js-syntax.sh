#!/usr/bin/env bash
# =============================================================================
# check-js-syntax.sh : syntax check of the SOC console scripts (node --check).
#   Files: mobile/soc/app*.js and mobile/soc/sw.js (the bundled libraries are skipped).
#   Usable on a workstation or in CI: no dependency besides a Node binary.
#   Usage : bash tools/check-js-syntax.sh [file.js ...]   (default: every console script)
#   Variable : NODE (path of the node binary; default: node found in PATH).
# Exit code: 0 all files parse, 1 syntax error, 2 Node unavailable.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")/.."
NODE="${NODE:-node}"
command -v "$NODE" >/dev/null 2>&1 || {
  echo "Node is not available: install it or set NODE to its path." >&2
  exit 2
}
if [[ $# -gt 0 ]]; then
  files=("$@")
else
  files=(mobile/soc/app*.js mobile/soc/sw.js)
fi
rc=0
for f in "${files[@]}"; do
  if ! "$NODE" --check "$f"; then
    echo "SYNTAX ERROR: $f" >&2
    rc=1
  fi
done
if [[ $rc -eq 0 ]]; then echo "JavaScript syntax: ${#files[@]} file(s) OK."; fi
exit "$rc"
