#!/usr/bin/env bash
# =============================================================================
# 40-purge-logs.sh - PURGE des LOGS (repart d'une base saine) - MANUEL UNIQUEMENT
# -----------------------------------------------------------------------------
# Efface le CONTENU des index de logs (omni-*, gl-events, gl-system-events,
# graylog default) pour repartir propre apres la phase de build/tests.
# NE TOUCHE PAS a la configuration (MongoDB : streams, pipelines, alertes,
# dashboards, users, backends) ni aux docs.
#
# ATTENTION : IRREVERSIBLE (les logs ne sont pas sauvegardes). Action de
# maintenance ponctuelle, JAMAIS planifiee. Garde-fou : exige CONFIRM=OUI.
#
# Methode (propre, supportee) : stop graylog -> delete index OpenSearch ->
# start graylog (recree des index vides _0) -> purge indexer failures ->
# recalcul des ranges. Interruption de collecte ~1-2 min (agents/FAZ
# bufferisent et retransmettent).
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
. ./00-vars.env
. ./lib-graylog.sh

[[ "${CONFIRM:-}" == "OUI" ]] || { echo "Refus : relancer avec CONFIRM=OUI (action destructive irreversible)"; exit 1; }

PATTERNS="omni-fortigate_* omni-winsec_* omni-winother_* omni-sysmon_* omni-vsphere_* omni-m365_* gl-events_* gl-system-events_*"
OS_URL="127.0.0.1:9200"

# 25/12/2026 (demande jmorin) : chaque reponse HTTP est controlee et Graylog n'est jamais laisse arrete.
#   - OpenSearch doit repondre AVANT l'arret de Graylog, sinon rien n'est arrete ni supprime ;
#   - une suppression refusee est annoncee ([!]) et comptee : le script finit alors en code 1 ;
#   - toute sortie apres l'arret (erreur, Ctrl-C, session coupee) relance Graylog.
os_code() {  # methode chemin [corps] -> code HTTP ("000" si OpenSearch ne repond pas)
  local METHOD="$1" WHERE="$2" BODY="${3:-}" CODE
  if [[ -n "${BODY}" ]]; then
    CODE="$(curl -s -m 600 -X "${METHOD}" "${OS_URL}/${WHERE}" -H 'Content-Type: application/json' -d "${BODY}" -o /dev/null -w '%{http_code}')" || true
  else
    CODE="$(curl -s -m 120 -X "${METHOD}" "${OS_URL}/${WHERE}" -o /dev/null -w '%{http_code}')" || true
  fi
  echo "${CODE:-000}"
}
FAILED=0
GRAYLOG_STOPPED=0
restart_graylog_on_exit() {
  local RC=$?
  trap - EXIT
  if (( GRAYLOG_STOPPED )); then
    echo "  [!] sortie avant la fin (code ${RC}) : Graylog est relance"
    systemctl start graylog-server || echo "  [!] Graylog n'a PAS redemarre : lancer 'systemctl start graylog-server'"
  fi
  exit "${RC}"
}
trap restart_graylog_on_exit EXIT
trap 'exit 130' INT TERM HUP

echo "==> [0/6] OpenSearch repond-il ?"
CODE="$(os_code GET "")"
[[ "${CODE}" == 200 ]] || { echo "Refus : OpenSearch ne repond pas sur ${OS_URL} (HTTP ${CODE}) : rien n'est arrete ni supprime"; exit 1; }

echo "==> [1/6] Sauvegarde config de securite"
bash ./30-backup-config.sh 2>&1 | tail -1 || echo "  (sauvegarde non bloquante)"

echo "==> [2/6] Arret de Graylog (l'ingestion s'arrete, les agents bufferisent)"
GRAYLOG_STOPPED=1
systemctl stop graylog-server

echo "==> [3/6] Suppression des index de logs (OpenSearch)"
set -f   # les motifs gardent leur etoile, meme si un fichier du dossier courant leur ressemble
for P in ${PATTERNS}; do
  CODE="$(os_code DELETE "${P}")"
  case "${CODE}" in
    200) echo "  ${P} -> ${CODE}" ;;
    404) echo "  ${P} -> ${CODE} (aucun index de ce nom)" ;;
    *)   echo "  [!] ${P} -> ${CODE} : NON supprime"; FAILED=$((FAILED + 1)) ;;
  esac
done
set +f
# index "default" graylog : on vide le contenu (garde l'index systeme)
CODE="$(os_code POST "graylog_*/_delete_by_query?conflicts=proceed&refresh=true" '{"query":{"match_all":{}}}')"
if [[ "${CODE}" == 200 ]]; then echo "  graylog_* (vide) -> ${CODE}"
else echo "  [!] graylog_* (vide) -> ${CODE} : NON vide"; FAILED=$((FAILED + 1)); fi

echo "==> [4/6] Purge de l'historique des echecs d'indexation (MongoDB)"
# server.conf peut contenir plusieurs lignes mongodb_uri : comme Graylog, on retient la derniere.
SERVER_CONF="${OMNI_GRAYLOG_SERVER_CONF:-/etc/graylog/server/server.conf}"
MONGO_URI="$(grep -E '^[[:space:]]*mongodb_uri[[:space:]]*=' "${SERVER_CONF}" | tail -n 1 | sed 's/^[^=]*=[[:space:]]*//')" || MONGO_URI=""
if [[ -n "${MONGO_URI}" ]]; then
  mongosh "${MONGO_URI}" --quiet --eval 'db.index_failures.deleteMany({}); print("index_failures purgee")' || echo "  (purge failures non bloquante)"
else
  echo "  (mongodb_uri introuvable dans ${SERVER_CONF} : historique non purge, non bloquant)"
fi

echo "==> [5/6] Redemarrage de Graylog (recreation des index vides)"
systemctl start graylog-server
GRAYLOG_STOPPED=0
printf "  attente du demarrage"
UP=0
for _ in $(seq 1 60); do
  if curl -s -o /dev/null -w '%{http_code}' --cacert /etc/graylog/certs/omnitech-rootca.crt \
       -u "admin:${GRAYLOG_ADMIN_PASS}" "https://${SIEM_FQDN}:9000/api/system/lbstatus" | grep -q 200; then
    echo " OK"; UP=1; break
  fi
  printf "."; sleep 5
done
if (( ! UP )); then
  echo
  echo "  [!] Graylog ne repond pas apres 5 minutes : voir 'journalctl -u graylog-server'"
  FAILED=$((FAILED + 1))
fi

echo "==> [6/6] Recalcul des index ranges"
if (( UP )); then
  CODE="$("${CURL[@]}" -X POST -H "X-Requested-By: cli" "${API}/system/indices/ranges/rebuild" -o /dev/null -w '%{http_code}')" || true
  if [[ "${CODE}" == 2?? ]]; then echo "  rebuild ranges -> ${CODE}"
  else echo "  [!] rebuild ranges -> ${CODE:-000} : a relancer (System / Indices / Maintenance)"; FAILED=$((FAILED + 1)); fi
else
  echo "  [!] non lance : Graylog ne repond pas"
fi

echo
echo "Etat des index apres purge :"
curl -s -m 60 "${OS_URL}/_cat/indices/omni-*,gl-events*,gl-system*?h=index,docs.count,store.size&s=index" || true
if (( FAILED )); then
  echo "=== 40-purge-logs.sh termine AVEC ${FAILED} ECHEC(S) : voir les lignes [!] ci-dessus. ==="
  exit 1
fi
echo "=== 40-purge-logs.sh termine : base de logs saine. La collecte temps reel reprend. ==="
