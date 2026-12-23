#!/usr/bin/env bash
# =============================================================================
# 41-retention-iso.sh - Reduction de bruit + preuve de retention (ISO 27001
#   A.8.15). 3 volets :
#     1. TRIM (pipeline stage 30, APRES toute detection) : jette le bruit a fort
#        volume / faible valeur (Sysmon EID12 registre add/del, winsec 4673/4627).
#        -> ne casse AUCUNE detection (DCSync=4662, persistance=Sysmon13 conserves).
#     2. RETENTION : laissee au reglage du site. Les valeurs historiques de ce
#        script (365 index pour les sources securite, 90 pour FortiGate) ne sont
#        appliquees qu'avec RETENTION_ISO_FORCE=1 ; un nombre d'index n'est une
#        duree en jours que pour un index set en rotation quotidienne. Le plan
#        des retentions se lit avec ./83-retention-consolidee.sh (lecture seule
#        par defaut), dont les valeurs cibles sont differentes de celles-ci.
#     3. POLITIQUE (preuve d'audit) : generee a chaque passage a partir des
#        valeurs LUES dans Graylog, hors du depot : RETENTION_POLICY_OUT, par
#        defaut /var/lib/omni-siem/retention-policy.md.
#   Idempotent. Reversible (retirer les regles/pipeline restaure la collecte).
#   Prerequis : 12 (normalisation event_id). Le disk-guard (80%) reste le backstop.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
source ./00-vars.env
source ./lib-graylog.sh
[[ $EUID -eq 0 ]] || die "a lancer en root."
require_api

# --- 1. Regles de reduction de bruit (drop_message au stage 30) ---------------
echo "==> [1/3] Regles de reduction de volume (stage 30, apres detection)"
ensure_rule "omni-iso-drop-sysmon-registre" <<'EOF'
rule "omni-iso-drop-sysmon-registre"
when
  to_string($message.event_source) == "sysmon" AND to_long($message.event_id, 0) == 12
then
  drop_message();
end
EOF
ensure_rule "omni-iso-drop-winsec-bruit" <<'EOF'
rule "omni-iso-drop-winsec-bruit"
when
  to_string($message.event_source) == "windows_security"
  AND (to_long($message.event_id, 0) == 4673 OR to_long($message.event_id, 0) == 4627)
then
  drop_message();
end
EOF

PL_RED="$(ensure_pipeline "OMNI - Reduction volume (ISO)" <<'EOF'
pipeline "OMNI - Reduction volume (ISO)"
stage 30 match either
rule "omni-iso-drop-sysmon-registre"
rule "omni-iso-drop-winsec-bruit"
end
EOF
)"
for ST in "OMNI - Windows Security" "OMNI - Sysmon"; do
  SID="$(get_stream_id "${ST}")"
  [[ -n "${SID}" ]] && connect_pipeline "${SID}" "${PL_RED}" || warn "stream absent: ${ST}"
done
ok "reduction de volume active (Sysmon EID12, winsec 4673/4627)"

# --- 2. Retention differenciee (tiered) --------------------------------------
echo "==> [2/3] Retention : reglage du site conserve (valeurs de ce script seulement avec RETENTION_ISO_FORCE=1)"
# set_retention <prefix> <nombre d'index>  (= jours seulement en rotation journaliere P1D)
set_retention() {
  local PREFIX="$1" DAYS="$2" ID CUR
  ID="$(api_get "/system/indices/index_sets?limit=50" | jq -r --arg p "$PREFIX" '.index_sets[] | select(.index_prefix==$p) | .id')"
  [[ -n "${ID}" ]] || { warn "index set ${PREFIX} introuvable"; return 0; }
  CUR="$(api_get "/system/indices/index_sets/${ID}")"
  local NOW; NOW="$(echo "${CUR}" | jq -r '.retention_strategy.max_number_of_indices')"
  if [[ "${NOW}" == "${DAYS}" ]]; then skip "${PREFIX} deja a ${DAYS} index"; return 0; fi
  # La retention en place appartient au site (disque, rotation mensuelle de certains index sets...). La baisser
  # supprime des index au prochain passage de la retention, sans retour possible ; la monter peut remplir le
  # disque. Ce script ne la change donc plus que sur demande explicite ; le plan se lit avec
  # ./83-retention-consolidee.sh (lecture seule par defaut).
  if [[ "${RETENTION_ISO_FORCE:-0}" != "1" ]]; then
    warn "${PREFIX} : retention en place ${NOW} index, valeur de ce script ${DAYS} -> NON modifiee (reglage du site ; plan : ./83-retention-consolidee.sh ; forcer : RETENTION_ISO_FORCE=1)"
    return 0
  fi
  echo "${CUR}" | jq --argjson d "${DAYS}" '.retention_strategy.max_number_of_indices = $d' \
    | api_put "/system/indices/index_sets/${ID}" >/dev/null \
    && ok "${PREFIX} -> retention ${DAYS} index (etait ${NOW})" || warn "${PREFIX} : maj retention KO"
}
set_retention "omni-winsec"    365
set_retention "omni-sysmon"    365
set_retention "omni-winother"  365
set_retention "omni-m365"      365
set_retention "omni-vsphere"   365
set_retention "omni-fortigate"  90

# --- 3. Politique de retention (preuve ISO 27001 A.8.15) ---------------------
echo "==> [3/3] Politique de retention (preuve d'audit) : valeurs lues dans Graylog"
# Jamais dans le depot (un fichier suivi modifie bloque les mises a jour). Le document decrit ce qui est en
# place, pas les valeurs de ce script : il est donc ecrit que le forcage soit actif ou non.
POLITIQUE="${RETENTION_POLICY_OUT:-/var/lib/omni-siem/retention-policy.md}"
# ecrire_politique <fichier> : code 1, fichier precedent intact, si les index sets ne peuvent pas etre lus.
ecrire_politique() {
  local OUT="$1" SETS LIGNES TMP JUSTIF
  JUSTIF='{"omni-winsec":"Dossier sécurité : authentification, comptes, privilèges, PKI",
    "omni-sysmon":"Détections, chasse, processus et réseau (hors bruit registre)",
    "omni-winother":"Sauvegardes, PKI, services",
    "omni-m365":"Connexions cloud, partages, rôles",
    "omni-vsphere":"Accès hyperviseur, suppressions de VM",
    "omni-fortigate":"Trafic volumineux ; événements de sécurité (refus, UTM, VPN)"}'
  if ! SETS="$(api_get "/system/indices/index_sets?skip=0&limit=200")" \
     || ! jq -e '.index_sets | type == "array" and length > 0' <<<"${SETS}" >/dev/null 2>&1; then
    warn "index sets illisibles : politique NON generee (${OUT} laisse tel quel)"; return 1
  fi
  if ! LIGNES="$(jq -r --argjson why "${JUSTIF}" '
      def jours($p): if $p == null then null else {"P1D":1,"P1W":7,"P1M":30,"P1Y":365}[$p] end;
      def fin: (. // "") | split(".") | last
        | if test("^Deletion") then "suppression" elif test("^Closing") then "fermeture"
          elif test("^Noop") then "aucune (conservation sans limite)" elif . == "" then "à relever" else . end;
      .index_sets | sort_by(.index_prefix)[]
      | (.rotation_strategy.rotation_period // null) as $p
      | (.retention_strategy.max_number_of_indices // null) as $k
      | jours($p) as $d
      | "| \(.title // "-") | `\(.index_prefix)` | \($p // "non temporelle") | \($k // "?") | \(if $d != null and $k != null then "\($d * $k) j" else "à relever" end) | \(.retention_strategy_class | fin) | \($why[.index_prefix] // "") |"
      ' <<<"${SETS}")"; then
    warn "index sets non interpretables : politique NON generee (${OUT} laisse tel quel)"; return 1
  fi
  mkdir -p "$(dirname "${OUT}")"
  TMP="$(mktemp "${OUT}.XXXXXX")"
  if ! {
    echo "# Politique de rétention des journaux (SIEM Graylog)"
    echo
    echo "_Relevé du $(date '+%d/%m/%Y %H:%M') sur $(hostname -s 2>/dev/null || echo '?') : valeurs lues dans Graylog (index sets), pas des valeurs cibles._"
    cat <<'EOF'

Référence ISO/IEC 27001:2022 — A.8.15 (Journalisation), A.8.16 (Surveillance),
A.8.17 (Synchronisation des horloges). Approche fondée sur le risque : durée adaptée
à la valeur sécurité et forensique de chaque source, dans la limite du stockage.

## Durées de conservation en place (en ligne, consultable)

| Source (index set) | Préfixe | Rotation | Index conservés | Durée estimée | Fin de rétention | Justification |
|---|---|---|---|---|---|---|
EOF
    printf '%s\n' "${LIGNES}"
    cat <<'EOF'

Durée estimée = index conservés × période de rotation (P1D 1 j, P1W 7 j, P1M 30 j, P1Y 365 j) ; c'est une
estimation, pas un âge minimal garanti. « à relever » : rotation non temporelle, la durée dépend du volume.
Les durées cibles et leurs écarts avec ce relevé se lisent avec `./83-retention-consolidee.sh` (plan, lecture seule).

## Événements explicitement EXCLUS (risque accepté, faible valeur / fort volume)

| Source | Event | Motif |
|--------|-------|-------|
| Sysmon | EID 12 (RegistryEvent add/delete) | ~62% du volume Sysmon, bruit ; la persistance registre est couverte par l'EID 13 (Value Set), conservé |
| Windows Security | 4673 (Sensitive Privilege Use) | Très volumineux, quasi-100% bénin (services système) |
| Windows Security | 4627 (Group Membership) | Redondant avec 4624 (déjà conservé) |

Conservés volontairement malgré leur volume : **4662** (requis pour la détection
DCSync) et **4688** (traçabilité de création de processus).

## Intégrité & protection (A.8.15)
- Index OpenSearch en écriture seule (pas de modification a posteriori).
- Détection d'effacement de journaux (1102/4719/1100/104) -> alerte P3.
- Sauvegarde quotidienne de la configuration ; horloges synchronisées (NTP).
- Accès SIEM restreint (LDAPS, groupe AD dédié).

## Garde-fou de capacité
- Disque /data dédié, garde-fou automatique : purge des plus anciens index si
  occupation > 80% (omni-disk-guard) -> empêche toute saturation, en dernier
  recours. Revue mensuelle du Go/jour (cf. supervision collecte).

_Document généré par 41-retention-iso.sh à partir des valeurs en place — à valider et dater par le RSSI._
EOF
  } > "${TMP}" || ! chmod 0644 "${TMP}" || ! mv -f "${TMP}" "${OUT}"; then
    rm -f "${TMP}"; warn "ecriture de ${OUT} impossible : politique NON generee"; return 1
  fi
  ok "politique ecrite -> ${OUT} ($(wc -l <<<"${LIGNES}") index sets, valeurs en place)"
}
POL_RC=0
ecrire_politique "${POLITIQUE}" || POL_RC=1

echo
if (( POL_RC )); then
  echo "=== 41-retention-iso.sh termine AVEC RESERVE : preuve de retention non generee, relancer ce script. ==="
  exit 1
fi
echo "=== 41-retention-iso.sh termine (reduction de volume ; retention laissee au reglage du site sauf forcage). ==="
echo "    La reduction s'applique au flux POSTERIEUR : surveiller le Go/jour reel."
