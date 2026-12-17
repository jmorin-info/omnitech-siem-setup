#!/bin/bash
# =============================================================================
# OMNI-DLP - deploy the prepared auditd rules (91-omni-dlp.rules.example). Run as root, one host at a time.
#   --simuler   (default): show which rules would be dropped; write nothing
#   --appliquer          : install /etc/audit/rules.d/91-omni-dlp.rules (backup first), reload, verify
#   --retour             : remove that file and reload; the previous rules are back
# Prerequisites: auditd running and 90-omni-v5.rules deployed (Deployer-auditd-omni-v5.sh).
# The script drops "exe=" rules whose binary is not installed (the kernel would refuse the whole load)
# and never touches the forwarding configuration.
# =============================================================================
MODE="${1:---simuler}"
SRC="$(cd "$(dirname "$0")" && pwd)/91-omni-dlp.rules.example"
DST=/etc/audit/rules.d/91-omni-dlp.rules
BACKUP=/root/omni-dlp-auditd-before-$(date +%Y%m%d-%H%M)

# Print the file, dropping every rule whose exe= binary is not installed.
filter_rules() {
  local line
  while IFS= read -r line; do
    if [[ "$line" =~ ^-a.*-F\ exe=([^[:space:]]+) ]] && [ ! -x "${BASH_REMATCH[1]}" ]; then
      echo "## dropped (not installed): ${BASH_REMATCH[1]}"
      continue
    fi
    echo "$line"
  done < "$SRC"
}

command -v auditctl >/dev/null || { echo "auditd is not installed"; exit 2; }
[ -f "$SRC" ] || { echo "missing $SRC"; exit 2; }
echo "Host $(hostname) - mode $MODE"
case "$MODE" in
--simuler)
  echo "active rules in the file : $(grep -c '^-' "$SRC")"
  filter_rules | grep -E '^## dropped' || echo "no rule dropped"
  echo "loaded now               : $(auditctl -l | grep -c omni_dlp_) omni_dlp_ rules"
  if [ -f /etc/audit/rules.d/90-omni-v5.rules ]; then echo "90-omni-v5.rules present"; else echo "WARNING: 90-omni-v5.rules absent (no forward to the SIEM)"; fi ;;
--appliquer)
  set -u; mkdir -p "$BACKUP"; cp -a /etc/audit "$BACKUP/"; echo "backup $BACKUP"
  TMP="$(mktemp)"; filter_rules > "$TMP"
  install -m 0640 "$TMP" "$DST"; rm -f "$TMP"
  augenrules --load || { echo "rules refused -> rollback"; rm -f "$DST"; augenrules --load; exit 4; }
  echo "omni_dlp_ rules loaded: $(auditctl -l | grep -c omni_dlp_)"
  echo "APPLIED. Rollback: $0 --retour" ;;
--retour)
  rm -f "$DST"; augenrules --load; echo "ROLLED BACK (the backup directory under /root is untouched)" ;;
*) echo "usage: $0 [--simuler|--appliquer|--retour]"; exit 1 ;;
esac