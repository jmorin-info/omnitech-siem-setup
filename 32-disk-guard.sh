#!/usr/bin/env bash
# =============================================================================
# 32-disk-guard.sh - Garde-fou disque /data (toutes les 6 h via timer systemd)
# -----------------------------------------------------------------------------
# Reponse au "et si le disque se remplit ?" :
#   < 80 %  : rien (la retention normale supprime les index a J+retention).
#   >= 80 % : alerte mail "Disque SIEM >80%" (revoir le plan 83-retention-consolidee.sh).
#   >= 88 % : PURGE D'URGENCE -> suppression des index omni-* les plus ANCIENS
#             (jamais l'index actif d'un flux) jusqu'a repasser sous 82 %,
#             + alerte mail. Derniere ligne de defense AVANT les watermarks
#             OpenSearch (95 % = indices en lecture seule = collecte stoppee).
# Statuts envoyes en GELF -> alertes provisionnees par 21 (section [5/5]).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
. ./00-vars.env
. ./lib-graylog.sh

GELF_URL="http://127.0.0.1:12201/gelf"
# Seuils et volume surchargeables dans 00-vars.env ; nom d'hôte GELF = SIEM_HOSTNAME du site.
SEUIL_WARN="${DISK_GUARD_WARN_PCT:-80}"
SEUIL_PRUNE="${DISK_GUARD_PRUNE_PCT:-88}"
CIBLE="${DISK_GUARD_TARGET_PCT:-82}"
MAX_SUPPR="${DISK_GUARD_MAX_DELETE:-20}"    # garde-fou du garde-fou
DATA="${DATA_MOUNT:-/data}"
HOTE="${SIEM_HOSTNAME:-$(hostname -s)}"

usage_pct() { df --output=pcent "${DATA}" | tail -1 | tr -dc '0-9'; }
gelf() {  # gelf <action> <message>
  curl -s -m 10 -X POST "${GELF_URL}" -H 'Content-Type: application/json' -d "{
    \"version\":\"1.1\",\"host\":\"${HOTE}\",
    \"short_message\":\"disk guard: ${2}\",
    \"_event_source\":\"siem_disk_guard\",\"_event_action\":\"${1}\",
    \"_disk_pct\":$(usage_pct)}" >/dev/null 2>&1 || true
}

U="$(usage_pct)"
if (( U < SEUIL_WARN )); then
  echo "${DATA} a ${U}% : OK"
  exit 0
fi
if (( U < SEUIL_PRUNE )); then
  gelf disk_warn "${DATA} a ${U}% (seuil ${SEUIL_WARN}%) - revoir 83-retention-consolidee.sh"
  echo "WARN : ${DATA} a ${U}%"
  exit 0
fi

# --- Purge d'urgence : index omni-* les plus anciens d'abord ------------------
gelf disk_guard_prune "demarrage purge d'urgence a ${U}%"
SUPPR=0
SEULS=" "   # prefixes qui n'ont plus qu'un index : on ne les touche pas (seulement si DISK_GUARD_SKIP_SINGLE=1)
# 24/12/2026 : delais sur chaque appel OpenSearch (avant : "curl -s" sans delai, l'unite pouvait rester
# "activating" sans fin).
# Relecture 24/12/2026 : le passage au flux suivant quand l'index le plus ancien est le seul de son flux SUPPRIMAIT
# des index que la purge ne touchait pas avant : ce n'est plus le comportement par defaut. Par defaut la purge
# s'arrete comme avant ; DISK_GUARD_SKIP_SINGLE=1 (00-vars.env) l'active apres decision de jmorin, et
# DISK_GUARD_PROTECT="prefixe1 prefixe2" (ex. omni-dlp) exclut des flux de toute suppression (dans les deux modes).
SKIP_SINGLE="${DISK_GUARD_SKIP_SINGLE:-0}"
PROTEGES=" ${DISK_GUARD_PROTECT:-} "
while (( $(usage_pct) > CIBLE && SUPPR < MAX_SUPPR )); do
  IDX=""
  # 24/12/2026 (relecture) : liste lue avant la boucle, pour qu'une erreur ou un delai depasse arrete le script (set -e) comme avant
  LISTE="$(curl -s -m 20 '127.0.0.1:9200/_cat/indices/omni-*?h=index,creation.date&s=creation.date')"
  while read -r CAND _; do
    [[ -z "${CAND}" ]] && continue
    PFX="${CAND%_*}"
    [[ "${PROTEGES}" == *" ${PFX} "* ]] && continue
    [[ "${SEULS}" == *" ${PFX} "* ]] && continue
    NB="$(curl -s -m 20 "127.0.0.1:9200/_cat/indices/${PFX}_*?h=index" | wc -l)"
    if (( NB <= 1 )); then   # jamais le seul/actif index d'un flux
      if [[ "${SKIP_SINGLE}" == "1" ]]; then SEULS+="${PFX} "; continue; fi
      break                  # comportement d'origine : la purge s'arrete la
    fi
    IDX="${CAND}"; break
  done <<< "${LISTE}"
  [[ -z "${IDX}" ]] && break
  api_del "/system/indexer/indices/${IDX}" >/dev/null || break
  echo "supprime : ${IDX}"
  SUPPR=$((SUPPR+1))
  sleep 3
done
gelf disk_guard_prune "purge terminee : ${SUPPR} index supprimes, ${DATA} a $(usage_pct)%"
echo "PURGE : ${SUPPR} index supprimes, ${DATA} a $(usage_pct)%"
