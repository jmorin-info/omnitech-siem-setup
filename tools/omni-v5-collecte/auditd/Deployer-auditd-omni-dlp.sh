#!/bin/bash
# =============================================================================
# OMNI-DLP - deploy the prepared auditd rules (91-omni-dlp.rules.example). Run as root, one host at a time.
#   --simuler   (default): show which rules would be dropped; write nothing
#   --appliquer          : install /etc/audit/rules.d/91-omni-dlp.rules (backup first), reload, verify
#   --retour             : remove that file and reload; the previous rules are back
# Prerequisites: auditd running and 90-omni-v5.rules deployed (Deployer-auditd-omni-v5.sh).
# The script drops rules the kernel would refuse and that would make the whole load fail:
#   - "exe=" rules whose binary is not installed, or whose binary is already covered by an earlier line
#     (a /bin path that is a link to /usr/bin: a second identical rule is refused as a duplicate);
#   - "-w" rules whose path does not exist.
# It never touches the forwarding configuration. Test hooks (environment): OMNI_DLP_RULES_DST,
# OMNI_DLP_AUDIT_DIR, OMNI_DLP_BACKUP_ROOT.
# =============================================================================
MODE="${1:---simuler}"
SRC="$(cd "$(dirname "$0")" && pwd)/91-omni-dlp.rules.example"
DST="${OMNI_DLP_RULES_DST:-/etc/audit/rules.d/91-omni-dlp.rules}"
AUDIT_DIR="${OMNI_DLP_AUDIT_DIR:-/etc/audit}"
BACKUP="${OMNI_DLP_BACKUP_ROOT:-/root}/omni-dlp-auditd-before-$(date +%Y%m%d-%H%M)"
# Print the file, dropping every rule that cannot load on this host (see the header).
filter_rules() {
  local line path real key
  local -A kept=()
  while IFS= read -r line; do
    if [[ "$line" =~ ^-a.*-F\ exe=([^[:space:]]+) ]]; then
      path="${BASH_REMATCH[1]}"
      if [ ! -x "$path" ]; then
        echo "## dropped (not installed): $path"; continue
      fi
      real="$(readlink -f "$path")"
      key="$real|${line#*exe=$path}"
      if [ -n "${kept[$key]:-}" ]; then
        echo "## dropped (same binary as an earlier rule): $path"; continue
      fi
      kept[$key]=1
    elif [[ "$line" =~ ^-w\ ([^[:space:]]+) ]] && [ ! -e "${BASH_REMATCH[1]}" ]; then
      echo "## dropped (path absent): ${BASH_REMATCH[1]}"; continue
    fi
    echo "$line"
  done < "$SRC"
}
# Archive tools that end up with no rule at all (none of their paths exists on this host).
missing_archive_tools() {
  local kept tool
  kept="$(filter_rules)"
  for tool in $(grep -E '^-a .*omni_dlp_archive' "$SRC" | sed -E 's/.*exe=[^ ]*\/([^ \/]+) .*/\1/' | sort -u); do
    grep -Eq "^-a .*exe=[^ ]*/$tool .*omni_dlp_archive" <<<"$kept" || echo "no archive rule for $tool"
  done
}
loaded_count() { auditctl -l 2>/dev/null | grep -c omni_dlp_; }
command -v auditctl >/dev/null || { echo "auditd is not installed"; exit 2; }
[ -f "$SRC" ] || { echo "missing $SRC"; exit 2; }
echo "Host $(hostname) - mode $MODE"
case "$MODE" in
--simuler)
  echo "active rules in the file : $(grep -c '^-' "$SRC")"
  filter_rules | grep -E '^## dropped' || echo "no rule dropped"
  missing_archive_tools
  echo "loaded now               : $(loaded_count) omni_dlp_ rules"
  if [ -f "$AUDIT_DIR/rules.d/90-omni-v5.rules" ]; then echo "90-omni-v5.rules present"; else echo "WARNING: 90-omni-v5.rules absent (no forward to the SIEM)"; fi ;;
--appliquer)
  set -u
  mkdir -p "$BACKUP" && cp -a "$AUDIT_DIR" "$BACKUP/" || { echo "backup failed ($BACKUP): nothing changed"; exit 3; }
  echo "backup $BACKUP"
  TMP="$(mktemp)" || exit 3
  filter_rules > "$TMP"
  install -m 0640 "$TMP" "$DST" || { rm -f "$TMP"; echo "install of $DST failed: nothing applied"; exit 3; }
  rm -f "$TMP"
  if ! augenrules --load; then
    echo "rules refused -> rollback"
    rm -f "$DST"
    augenrules --load; RB=$?
    echo "rollback reload exit code: $RB"
    [ "$RB" -eq 0 ] && echo "previous rules are loaded again" || echo "WARNING: the rollback reload failed too (is the rule set locked with -e 2? a reboot may be needed)"
    exit 4
  fi
  N="$(loaded_count)"
  echo "omni_dlp_ rules loaded: $N"
  if [ "$N" -le 0 ]; then echo "NOT APPLIED: no omni_dlp_ rule is loaded. Rollback: $0 --retour"; exit 5; fi
  echo "APPLIED. Rollback: $0 --retour" ;;
--retour)
  rm -f "$DST"; augenrules --load; RB=$?
  if [ "$RB" -eq 0 ]; then echo "ROLLED BACK (the backup directory under /root is untouched)"
  else echo "WARNING: reload failed (exit code $RB); the file is removed but the kernel may still hold the DLP rules"; exit 4; fi ;;
*) echo "usage: $0 [--simuler|--appliquer|--retour]"; exit 1 ;;
esac

