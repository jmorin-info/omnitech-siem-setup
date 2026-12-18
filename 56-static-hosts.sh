#!/usr/bin/env bash
# ==============================================================================
# 56-static-hosts.sh - host names for fixed (non-DHCP) IP addresses
# ------------------------------------------------------------------------------
# The FortiGate pipeline names hosts from the DHCP lease table only
# (omni-dhcp-attribution, rules omni-forti-06-dhcp-*). Servers and other hosts
# with a fixed address therefore never get src_hostname / dest_hostname.
# This script adds, without replacing anything:
#   1. the lookup table 'omni-static-hosts' (CSV ip,hostname kept by the site in
#      /etc/graylog/lookup/static-hosts.csv, e.g. exported from the directory DNS);
#   2. a pipeline 'OMNI - Noms IP fixes' (stage 7, after the DHCP rules of stage 6)
#      connected to the FortiGate stream, which names an address only when the
#      DHCP table did not.
# Idempotent. Rollback: disconnect and delete the pipeline; the table may stay.
# ==============================================================================
set -uo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
require_api
LOOKUP_DIR="/etc/graylog/lookup"
CSV="${LOOKUP_DIR}/static-hosts.csv"
echo "==> [1/3] CSV ${CSV}"
mkdir -p "${LOOKUP_DIR}"
[[ -f "${CSV}" ]] || printf 'ip,hostname\n' > "${CSV}"
chown root:graylog "${CSV}" 2>/dev/null || true
chmod 644 "${CSV}" 2>/dev/null || true
echo "==> [2/3] Lookup 'omni-static-hosts' (ip -> hostname)"
ensure_lookup "static-hosts" "OMNI - Static hosts (ip -> hostname)" "static-hosts.csv" "ip" "hostname" \
  "Fixed IP addresses (servers, appliances) and their host name, kept by the site"
echo "==> [3/3] Rules and pipeline"
ensure_rule "omni-forti-07-static-src" <<'EOF'
rule "omni-forti-07-static-src"
when
  to_string($message.event_source) == "fortigate"
  AND has_field("src_ip")
  AND NOT has_field("src_hostname")
  AND cidr_match("10.0.0.0/8", to_ip(to_string($message.src_ip), "0.0.0.0"))
  AND to_string(lookup_value("omni-static-hosts", to_string($message.src_ip), "")) != ""
then
  set_field("src_hostname", to_string(lookup_value("omni-static-hosts", to_string($message.src_ip), "")));
end
EOF
ensure_rule "omni-forti-07-static-dest" <<'EOF'
rule "omni-forti-07-static-dest"
when
  to_string($message.event_source) == "fortigate"
  AND has_field("dest_ip")
  AND NOT has_field("dest_hostname")
  AND cidr_match("10.0.0.0/8", to_ip(to_string($message.dest_ip), "0.0.0.0"))
  AND to_string(lookup_value("omni-static-hosts", to_string($message.dest_ip), "")) != ""
then
  set_field("dest_hostname", to_string(lookup_value("omni-static-hosts", to_string($message.dest_ip), "")));
end
EOF
PL="$(ensure_pipeline "OMNI - Noms IP fixes" <<'EOF'
pipeline "OMNI - Noms IP fixes"
stage 7 match either
rule "omni-forti-07-static-src"
rule "omni-forti-07-static-dest"
end
EOF
)"
SID="$(get_stream_id "OMNI - FortiGate")"
[[ -n "${PL}" && -n "${SID}" ]] || die "pipeline or FortiGate stream not found"
connect_pipeline "${SID}" "${PL}"
ok "static host names ready ($(($(wc -l < "${CSV}") - 1)) address(es) in ${CSV})"
