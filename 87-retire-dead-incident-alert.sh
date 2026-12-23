#!/usr/bin/env bash
# =============================================================================
# 87-retire-dead-incident-alert.sh - switch off the event definition that can no longer fire
#
#   The definition "OMNI - Incident critique (kill-chain corrélée)" searches
#   event_source:incident, written by an engine that was stopped on 2026-06-28
#   (its last document is dated 2026-07-02). The correlation engine in use, oms-xdr,
#   writes event_source:xdr_incident. The definition therefore stayed ENABLED with two
#   notifications while unable to match anything: a silent channel reads as "all clear".
#
#   WHY IT WAS STILL ENABLED: 13-graylog-alerts.sh creates definitions only when they are
#   missing (ensure_event never updates or removes one). Commenting the call out on
#   2026-07-17 (audit F.3) removed it from the source, not from Graylog; tools/omni-drift-events
#   lists it as an orphan and only warns.
#
#   WHAT THIS SCRIPT DOES: keeps the definition (it stays visible, DISABLED, as a copy),
#   saves its JSON, then unschedules it. It refuses to act unless the replacement
#   "OMNI - Incident critique XDR (kill-chain corrélée)" exists and is ENABLED
#   (created by 26-graylog-objets-manuels.sh --apply), so the channel is never left without a watcher.
#
#   PLAN BY DEFAULT: GET requests only. --apply saves and unschedules. Idempotent: a
#   definition that is already DISABLED, or absent, is left alone.
#
#   ROLLBACK (printed by --apply with the real id):
#     cd <repository>; source ./00-vars.env; source ./lib-graylog.sh; api_put "/events/definitions/<id>/schedule" </dev/null
#
#   Usage: ./87-retire-dead-incident-alert.sh [--apply] [--vars FILE]
#   Exit code: 0 done or nothing to do; 1 replacement missing / API refusal; 2 usage error.
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")" || exit 2
APPLY=0
VARS_FILE="./00-vars.env"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --vars) VARS_FILE="${2:-}"; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done
[[ -r "${VARS_FILE}" ]] || { echo "variables file not readable: ${VARS_FILE}" >&2; exit 2; }
# shellcheck disable=SC1090
source "${VARS_FILE}"
source ./lib-graylog.sh || exit 2
command -v jq >/dev/null || die "jq required"
require_api
OLD_TITLE="OMNI - Incident critique (kill-chain corrélée)"
NEW_TITLE="OMNI - Incident critique XDR (kill-chain corrélée)"
DEFS="$(all_event_defs)" || die_defs
field_of() {  # <title> <jq field> : first match, empty when absent
  jq -r --arg t "$1" "first(.event_definitions[] | select(.title==\$t) | $2) // empty" <<<"${DEFS}"
}
OLD_ID="$(field_of "${OLD_TITLE}" .id)"
OLD_STATE="$(field_of "${OLD_TITLE}" .state)"
NEW_ID="$(field_of "${NEW_TITLE}" .id)"
NEW_STATE="$(field_of "${NEW_TITLE}" .state)"
if [[ ${APPLY} -eq 1 ]]; then echo "==> APPLY mode"; else echo "==> PLAN mode (GET only). Add --apply to write."; fi
if [[ -z "${OLD_ID}" ]]; then
  skip "'${OLD_TITLE}' is absent: nothing to do"
  exit 0
fi
if [[ "${OLD_STATE}" == "DISABLED" ]]; then
  skip "'${OLD_TITLE}' (${OLD_ID}) is already DISABLED: nothing to do"
  exit 0
fi
if [[ -z "${NEW_ID}" || "${NEW_STATE}" != "ENABLED" ]]; then
  warn "replacement '${NEW_TITLE}' is missing or not ENABLED (state: ${NEW_STATE:-absent}): the old definition is kept"
  echo "    create it first: ./26-graylog-objets-manuels.sh --apply"
  exit 1
fi
echo "    old: ${OLD_ID} (${OLD_STATE}); replacement: ${NEW_ID} (${NEW_STATE})"
if [[ ${APPLY} -eq 0 ]]; then
  echo "    [+] would save the old definition, then PUT /events/definitions/${OLD_ID}/unschedule"
  echo "Run again with --apply to switch it off."
  exit 0
fi
BK="${OMNI_BACKUP_DIR:-/var/backups/siem}/incident-critique-retired-$(date +%Y%m%d-%H%M%S)"
mkdir -p "${BK}" && chmod 700 "${BK}" || die "cannot create ${BK}"
api_get "/events/definitions/${OLD_ID}" > "${BK}/${OLD_ID}.json" || die "cannot read the old definition"
jq -e '.id' "${BK}/${OLD_ID}.json" >/dev/null || die "the saved copy is not a definition: ${BK}/${OLD_ID}.json"
if ! api_put "/events/definitions/${OLD_ID}/unschedule" </dev/null >/dev/null; then
  warn "unschedule REFUSED for ${OLD_ID}"
  exit 1
fi
STATE="$(api_get "/events/definitions/${OLD_ID}" | jq -r '.state // empty')"
if [[ "${STATE}" != "DISABLED" ]]; then
  warn "state after unschedule: ${STATE:-unknown} (expected DISABLED)"
  exit 1
fi
ok "'${OLD_TITLE}' is DISABLED; copy saved in ${BK}/${OLD_ID}.json"
echo "    Rollback: cd $(pwd); source ./00-vars.env; source ./lib-graylog.sh; api_put \"/events/definitions/${OLD_ID}/schedule\" </dev/null"
exit 0

