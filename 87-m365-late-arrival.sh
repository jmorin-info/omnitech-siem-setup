#!/usr/bin/env bash
# ==============================================================================
# 87-m365-late-arrival.sh - Microsoft 365 detections and late audit records
# ------------------------------------------------------------------------------
# Microsoft 365 audit records reach Graylog 30 to 100 minutes after the event
# (measured p50 33 min, p99 106 min). A detection that searches the last 15 or
# 30 minutes of EVENT time runs before the records arrive and never matches.
# Widening the window alone would count every record again at each run.
# For every event definition that searches the M365 stream only, with a window
# shorter than M365_LATE_WINDOW_MIN and a run interval of one hour or less:
#   - the event-time window becomes M365_LATE_WINDOW_MIN minutes (default 180);
#   - the query keeps only records RECEIVED since the previous run
#     (gl2_receive_timestamp >= now - interval - 2 min), so each record is
#     evaluated once, whatever its delay.
# Thresholds then apply to the records of one collection pass, which is how
# Microsoft delivers them. Run after the scripts that create the definitions
# (13, 16, 18, 85, 86); idempotent. --dry-run shows the plan only.
# Every definition is saved as JSON before it is changed. Rollback:
#   for f in <backup>/*.json; do api_put "/events/definitions/$(basename "$f" .json)?schedule=true" < "$f"; done
# ==============================================================================
set -uo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
require_api
DRY=0; [[ "${1:-}" == "--dry-run" ]] && DRY=1
WIN_MIN="${M365_LATE_WINDOW_MIN:-180}"
[[ "${WIN_MIN}" =~ ^[0-9]+$ ]] && (( WIN_MIN >= 60 && WIN_MIN <= 1440 )) || die "M365_LATE_WINDOW_MIN must be 60..1440"
SID="$(get_stream_id "OMNI - M365")"; [[ -n "${SID}" ]] || die "stream 'OMNI - M365' not found"
BK="${OMNI_BACKUP_DIR:-/var/backups/siem}/m365-late-arrival-$(date +%Y%m%d-%H%M%S)"
N=0
DEFS_ALL="$(all_event_defs)" || die_defs
while IFS= read -r ID; do
  CUR="$(api_get "/events/definitions/${ID}")"
  TITLE="$(jq -r .title <<<"${CUR}")"
  EX="$(jq -r '.config.execute_every_ms' <<<"${CUR}")"
  RECV=$(( EX / 60000 + 2 ))
  Q="$(jq -r '.config.query // ""' <<<"${CUR}")"
  if [[ -z "${Q}" || "${Q}" == "*" ]]; then NQ="gl2_receive_timestamp:>=now-${RECV}m"; else NQ="(${Q}) AND gl2_receive_timestamp:>=now-${RECV}m"; fi
  echo "    ${TITLE}: window $(( $(jq -r .config.search_within_ms <<<"${CUR}") / 60000 )) -> ${WIN_MIN} min, received in the last ${RECV} min"
  N=$((N + 1))
  (( DRY )) && continue
  mkdir -p "${BK}" && chmod 700 "${BK}"; printf '%s\n' "${CUR}" > "${BK}/${ID}.json"
  jq --arg q "${NQ}" --argjson w "$(( WIN_MIN * 60000 ))" \
     '.config.query=$q | .config.search_within_ms=$w | del(.updated_at,.matched_at,._scope)' <<<"${CUR}" \
    | api_put "/events/definitions/${ID}?schedule=true" >/dev/null && ok "updated" || warn "update failed: ${TITLE}"
done < <(jq -r --arg s "${SID}" --argjson w "$(( WIN_MIN * 60000 ))" '
  .event_definitions[]
  | select(.config.type == "aggregation-v1")
  | select((.config.streams // []) == [$s])
  | select(.config.search_within_ms < $w and .config.execute_every_ms <= 3600000)
  | select(((.config.query // "") | contains("gl2_receive_timestamp")) | not)
  | .id' <<<"${DEFS_ALL}")
if (( DRY )); then echo "    dry run: ${N} definition(s) would change"; else
  (( N )) && ok "${N} definition(s) adjusted (backup ${BK})" || skip "no M365 definition to adjust"; fi
