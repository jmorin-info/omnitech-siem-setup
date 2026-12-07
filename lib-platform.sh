#!/usr/bin/env bash
# Shared platform selection. Sourcing this file has no side effects.
omni_platform() {
  local file="${1:-/etc/os-release}"
  local ID VERSION_ID VERSION_CODENAME
  . "$file"
  case "${ID}:${VERSION_ID}" in
    ubuntu:22.04) OMNI_MONGO_OS=ubuntu; OMNI_MONGO_SUITE=jammy; OMNI_MONGO_COMPONENT=multiverse ;;
    ubuntu:24.04) OMNI_MONGO_OS=ubuntu; OMNI_MONGO_SUITE=noble; OMNI_MONGO_COMPONENT=multiverse ;;
    ubuntu:26.04)
      [[ "${OMNI_EXPERIMENTAL_UBUNTU_2604:-0}" == 1 ]] || {
        echo "Ubuntu 26.04 requires explicit experimental opt-in; prefer Ubuntu 24.04 for this stack." >&2; return 1;
      }
      OMNI_MONGO_OS=ubuntu; OMNI_MONGO_SUITE=noble; OMNI_MONGO_COMPONENT=multiverse
      echo "EXPERIMENTAL: Ubuntu 26.04 with MongoDB 8.0 packages for Ubuntu 24.04 (noble); no vendor support guarantee." >&2 ;;
    debian:12|debian:13) OMNI_MONGO_OS=debian; OMNI_MONGO_SUITE=bookworm; OMNI_MONGO_COMPONENT=main ;;
    *) echo "Unsupported platform: ${ID:-unknown} ${VERSION_ID:-unknown}." >&2; return 1 ;;
  esac
  OMNI_OS="$ID"; OMNI_OS_VERSION="$VERSION_ID"
}

omni_mongodb_kernel_check() {
  local release="${1:-$(uname -r)}" kernel_version="${2-$(uname -v)}"
  local signature="${3-}" effective major minor patch signature_build
  effective="$release"
  # MongoDB 8.0.37+ reads Ubuntu's upstream patch level (SERVER-131779).
  if [[ "$release" == 7.0.* && "$kernel_version" == *Ubuntu* ]]; then
    if (( $# < 3 )) && [[ -r /proc/version_signature ]]; then
      IFS= read -r signature < /proc/version_signature || true
    fi
    if [[ "$signature" =~ ^Ubuntu[[:space:]]+(7\.0\.[0-9]+[^[:space:]]*)[[:space:]]+(7\.0\.[0-9]+[^[:space:]]*)[[:space:]]*$ ]]; then
      signature_build="${BASH_REMATCH[1]}"
      effective="${BASH_REMATCH[2]}"
      if [[ "$signature_build" =~ ^([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)\.[^-]+(.*)$ ]]; then
        signature_build="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
      fi
      [[ "$signature_build" == "$release" ]] || effective="$release"
    fi
  fi
  if [[ "$effective" =~ ^([0-9]+)\.([0-9]+)(\.([0-9]+))? ]]; then
    major="${BASH_REMATCH[1]}"; minor="${BASH_REMATCH[2]}"; patch="${BASH_REMATCH[4]:-0}"
    if (( major == 6 && minor >= 19 || major == 7 && minor == 0 && patch < 14 )) \
       || { (( major == 7 && minor == 0 && patch == 14 )) && [[ "$effective" == *rc* ]]; }; then
      echo "MongoDB 8.0 is incompatible with kernel ${release} (checked upstream ${effective}): use a compatible kernel (7.0.14+ fixes the affected range 6.19 through 7.0.13). Do not bypass this check." >&2
      return 1
    fi
  fi
}

omni_api_setup() {
  API="${GRAYLOG_API_URL:-}"
  if [[ -z "$API" ]]; then
    # Listener local de server.conf (OMNI_GRAYLOG_SERVER_CONF : autre fichier, tests) :
    # même résolution que omni_site.graylog_api (deploye/lib/omni-siem/omni_site.py).
    local conf="${OMNI_GRAYLOG_SERVER_CONF:-/etc/graylog/server/server.conf}" bind host port
    bind="$(sed -n -E 's/^[[:space:]]*http_bind_address[[:space:]]*=[[:space:]]*//p' "$conf" 2>/dev/null | tail -1 | tr -d '[:space:]')"
    port="${bind##*:}"; [[ "$port" =~ ^[0-9]+$ ]] || port=9000
    host="${bind%:*}"; case "$host" in ''|0.0.0.0|'[::]'|::|*'*'*|"$bind") host=127.0.0.1 ;; esac
    if grep -Eq '^[[:space:]]*http_enable_tls[[:space:]]*=[[:space:]]*true' "$conf" 2>/dev/null; then
      API="https://${SIEM_FQDN}:${port}/api"
    else
      API="http://${host}:${port}/api"
    fi
  fi
  API="${API%/}"
  # L'API REST de Graylog est servie sous /api : une URL de site sans ce suffixe
  # (cas du 00-vars.env de production) renverrait la page HTML de l'interface.
  [[ "$API" == */api ]] || API="$API/api"
  API_CA="${GRAYLOG_API_CA:-/etc/graylog/certs/omnitech-rootca.crt}"
  CURL=(curl --silent --show-error --fail --connect-timeout 10 --max-time 90
        -u "admin:${GRAYLOG_ADMIN_PASS}" -H "Accept: application/json" -H "Content-Type: application/json" -H "X-Requested-By: omni-provision")
  case "$API" in
    https://*) CURL+=(--cacert "$API_CA") ;;
    http://127.0.0.1:[0-9]*/api|http://localhost:[0-9]*/api|http://\[::1\]:[0-9]*/api) ;;
    *) echo "Use HTTPS for remote API access; plain HTTP is allowed only on the loopback interface." >&2; return 1 ;;
  esac
  export GRAYLOG_API_URL="$API" GRAYLOG_API_CA="$API_CA"
}
