#!/usr/bin/env bash
# =============================================================================
# omni-index-codec.sh - Compression des index a fort volume (codec Lucene).
#
# Pourquoi : les index Graylog sont crees avec le codec par defaut (LZ4). Sur les
# journaux FortiGate et Windows Security, le codec DEFLATE (best_compression) reduit
# la taille sur disque d'environ 43 a 44 % (mesure 07/12/2026 : 200 000 documents
# reindexes puis fusionnes en un segment, 315 -> 176 Mo et 300 -> 171 Mo), pour un
# surcout CPU faible a l'indexation et a la lecture des messages.
#
# Comment : un gabarit legacy d'ordre 50 (`zz-omni-codec-<suffixe>`) ne porte QUE le
# reglage `index.codec`. OpenSearch le fusionne avec le gabarit Graylog (ordre 0) :
# mappings et analyseurs restent ceux de Graylog. Effet a la prochaine rotation de
# chaque jeu d'index ; les index existants ne sont pas reecrits.
#
# Usage :
#   omni-index-codec.sh            plan (lecture seule, par defaut)
#   omni-index-codec.sh --apply    pose ou met a jour les gabarits
#   omni-index-codec.sh --rollback supprime les gabarits (les index suivants reviennent au codec par defaut)
#   omni-index-codec.sh --body <prefixe>   affiche le corps JSON du gabarit (tests)
#
# Configuration (00-vars.env ou environnement) :
#   INDEX_CODEC           best_compression (defaut) | default | zstd | zstd_no_dict
#                         (zstd* exigent le plugin opensearch-custom-codecs, aussi sur
#                         toute cible de restauration de snapshot)
#   INDEX_CODEC_PREFIXES  prefixes vises, separes par des espaces
#                         (defaut : omni-fortigate omni-winsec omni-sysmon omni-winother)
#   OPENSEARCH            URL d'OpenSearch (defaut http://127.0.0.1:9200)
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")/.." 2>/dev/null || true
[ -f ./00-vars.env ] && source ./00-vars.env 2>/dev/null
OS="${OPENSEARCH:-http://127.0.0.1:9200}"
CODEC="${INDEX_CODEC:-best_compression}"
PREFIXES="${INDEX_CODEC_PREFIXES:-omni-fortigate omni-winsec omni-sysmon omni-winother}"
MODE="${1:-plan}"

case "$CODEC" in
  default|best_compression|zstd|zstd_no_dict) ;;
  *) echo "codec inconnu : $CODEC" >&2; exit 2 ;;
esac

nom()  { echo "zz-omni-codec-${1#omni-}"; }
body() { printf '{"order":50,"index_patterns":["%s_*"],"settings":{"index":{"codec":"%s"}}}\n' "$1" "$CODEC"; }

if [ "$MODE" = "--body" ]; then
  [ -n "${2:-}" ] || { echo "usage : $0 --body <prefixe>" >&2; exit 2; }
  body "$2"; exit 0
fi

http() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
rc=0
for P in $PREFIXES; do
  T="$(nom "$P")"
  actuel="$(curl -s "$OS/_template/$T" | jq -r --arg t "$T" '.[$t].settings.index.codec // "absent"' 2>/dev/null)"
  ecriture="$(curl -s "$OS/_cat/aliases/${P}_deflector?h=index" | head -1)"
  courant="-"
  [ -n "$ecriture" ] && courant="$(curl -s "$OS/$ecriture/_settings/index.codec?include_defaults=true&flat_settings=true" \
      | jq -r '.[] | (.settings["index.codec"] // .defaults["index.codec"] // "default")' 2>/dev/null)"
  case "$MODE" in
    plan)
      echo "  $P : gabarit $T = $actuel ; index d'ecriture ${ecriture:-?} = $courant ; cible = $CODEC" ;;
    --apply)
      c="$(http -X PUT "$OS/_template/$T" -H 'Content-Type: application/json' -d "$(body "$P")")"
      if [ "$c" = 200 ]; then echo "  [+] $T : codec $CODEC (prochaine rotation de $P)"; else echo "  [!] $T : HTTP $c"; rc=1; fi ;;
    --rollback)
      if [ "$actuel" = absent ]; then echo "  [=] $T absent"; continue; fi
      c="$(http -X DELETE "$OS/_template/$T")"
      if [ "$c" = 200 ]; then echo "  [-] $T supprime"; else echo "  [!] $T : HTTP $c"; rc=1; fi ;;
    *) echo "usage : $0 [plan|--apply|--rollback|--body <prefixe>]" >&2; exit 2 ;;
  esac
done
exit $rc
