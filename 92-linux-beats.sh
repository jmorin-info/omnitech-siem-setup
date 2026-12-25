#!/usr/bin/env bash
# ==============================================================================
# 92-linux-beats.sh - Linux hosts shipping journald through Filebeat (Beats 5044)
# ------------------------------------------------------------------------------
# The Beats input is routed to 'OMNI - Windows autres' unless the event is
# Security, Sysmon or a known web application. Linux hosts that ship journald
# with Filebeat (filebeat_event_source "<name>-host") therefore landed in the
# Windows stream, without event_source, invisible to the Linux dashboards.
# This pipeline (stage -5, before the Windows rules) marks them event_source=linux,
# drops the binary journald field that conflicts with the Windows index mapping,
# and moves them to 'OMNI - Linux'. Hosts are listed in LINUX_BEATS_HOSTS
# (00-vars.env, space separated, values of filebeat_event_source).
# Idempotent. Rollback: disconnect and delete the pipeline.
# ==============================================================================
set -uo pipefail
# --plan: show what a run would create or replace, write nothing (lib-plan.sh). No argument: unchanged behaviour.
PLAN=0
case "$#:${1:-}" in
  0:) ;;
  1:--plan) PLAN=1 ;;
  *) echo "usage: $(basename "$0") [--plan]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
if (( PLAN )); then source ./lib-plan.sh; fi
require_api
HOSTS="${LINUX_BEATS_HOSTS:-}"
[[ -n "${HOSTS}" ]] || { skip "LINUX_BEATS_HOSTS is empty: nothing to route"; exit 0; }
COND=""
for h in ${HOSTS}; do
  [[ "${h}" =~ ^[A-Za-z0-9._-]+$ ]] || die "invalid host name in LINUX_BEATS_HOSTS: ${h}"
  COND="${COND:+${COND} OR }to_string(\$message.filebeat_event_source) == \"${h}\""
done
ensure_rule "omni-linux-beats-00-route" <<EOF
rule "omni-linux-beats-00-route"
when
  has_field("filebeat_event_source") AND (${COND})
then
  remove_field("filebeat_journald_custom_syslog_raw");
  set_field("event_source", "linux");
  route_to_stream(name: "OMNI - Linux", remove_from_default: true);
  remove_from_stream(name: "OMNI - Windows autres");
end
EOF
PL="$(ensure_pipeline "OMNI - Routage hotes Linux (beats)" <<'EOF'
pipeline "OMNI - Routage hotes Linux (beats)"
stage -5 match either
rule "omni-linux-beats-00-route"
end
EOF
)"
SID="$(get_stream_id "OMNI - Windows autres")"
[[ -n "${PL}" && -n "${SID}" ]] || die "pipeline or Windows autres stream not found"
[[ -n "$(get_stream_id "OMNI - Linux")" ]] || die "stream 'OMNI - Linux' not found (run 92-linux.sh first)"
connect_pipeline "${SID}" "${PL}"
ok "Linux beats hosts routed: ${HOSTS}"
