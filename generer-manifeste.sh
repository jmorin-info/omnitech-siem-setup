#!/bin/bash
# =============================================================================
# generer-manifeste.sh : génère manifeste-deploye.txt, la liste <chemin en service><TAB><chemin dans le dépôt>
# lue par omni-deploy (tools/omni-deploy.py) et contrôlée par tools/check-manifest.py.
#   ./generer-manifeste.sh             -> réécrit manifeste-deploye.txt
#   ./generer-manifeste.sh --verifier  -> compare sans rien écrire (code 1 si le manifeste suivi diffère)
# À lancer sur le serveur après l'ajout d'un fichier déployé, puis relire le diff avant de commiter.
# Sortie triée par cible (LC_ALL=C) et sans date : deux générations sans changement sont identiques.
# Robots (deploye/sbin) et unités (deploye/systemd) sont toujours listés, car omni-deploy les pose
# depuis le dépôt ; les autres entrées ne le sont que si le fichier existe en service (composant
# installé sur ce site : Logstash, APT, /opt, /etc, bibliothèques, nginx, console).
# =============================================================================
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$(readlink -f "$0")")"
OUT=manifeste-deploye.txt
MODE="${1:-}"
case "$MODE" in ''|--verifier) ;; *) echo "usage : $0 [--verifier]" >&2; exit 2;; esac

emit() { if [ -f "$1" ]; then printf '%s\t%s\n' "$1" "$2"; fi; }

entrees() {
  local f b
  while read -r f; do printf '%s\t%s\n' "/usr/local/sbin/${f#deploye/sbin/}" "$f"; done < <(git ls-files deploye/sbin)
  while read -r f; do printf '%s\t%s\n' "/etc/systemd/system/${f#deploye/systemd/}" "$f"; done < <(git ls-files deploye/systemd)
  emit /etc/apt/preferences.d/oms-siem-series deploye/apt/oms-siem-series
  emit /etc/apt/apt.conf.d/52omni-siem.conf deploye/apt/52omni-siem.conf
  while read -r f; do b=${f#deploye/logstash/}
    case "$b" in
      sql/*|log4j2.properties|jvm.options) emit "/etc/logstash/$b" "$f" ;;
      *) emit "/etc/logstash/conf.d/$b" "$f" ;;
    esac
  done < <(git ls-files deploye/logstash)
  while read -r f; do emit "/opt/${f#deploye/opt/}" "$f"; done < <(git ls-files deploye/opt)
  while read -r f; do emit "/etc/${f#deploye/etc/}" "$f"; done < <(git ls-files deploye/etc)
  while read -r f; do b=${f#deploye/lib/}
    if [ -f "/usr/local/lib/$b" ]; then emit "/usr/local/lib/$b" "$f"; else emit "/usr/lib/$b" "$f"; fi
  done < <(git ls-files deploye/lib)
  # nginx : les en-têtes de sécurité sont des snippets inclus par le vhost, le reste vit au niveau http.
  while read -r f; do b=${f#deploye/nginx/}
    case "$b" in
      omni-sec-headers*.conf) emit "/etc/nginx/snippets/$b" "$f" ;;
      *.conf) emit "/etc/nginx/conf.d/$b" "$f" ;;
    esac
  done < <(git ls-files deploye/nginx)
  emit /usr/local/sbin/omni-alert-triage triage/omni-alert-triage
  emit /usr/local/sbin/omni-alert-digest triage/omni-alert-digest
  emit /usr/local/sbin/omni-fp tools/omni-fp
  emit /usr/local/sbin/omni-version-watch tools/omni-version-watch
  # /opt/oms-seal-sla/seal_sla_poller.py est déjà suivi via deploye/opt (une cible = une seule source).
  # Le backend de la console (mobile/omni-mobile-api.py) s'exécute en place depuis le dépôt canonique :
  # pas de copie en service à suivre. Console SOC : coquille, scripts et icônes du dépôt ; omni-deploy
  # ajoute de toute façon toutes les ressources publiées par tools/deploy-console.py.
  while read -r f; do emit "/var/www/siem-soc/${f#mobile/soc/}" "$f"; done < <(
    git ls-files mobile/soc/index.html mobile/soc/sw.js mobile/soc/manifest.webmanifest 'mobile/soc/app*.js' mobile/soc/icons)
}

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
{
  echo "# Manifeste : <chemin en service><TAB><chemin dans le dépôt> (généré par generer-manifeste.sh, trié par cible ; ne pas éditer à la main)"
  entrees | sort -u
} > "$TMP"

if [ "$MODE" = --verifier ]; then
  if diff -u "$OUT" "$TMP"; then
    echo "manifeste à jour : $(grep -vc '^#' "$OUT") entrées"
    exit 0
  fi
  echo "manifeste suivi différent de la génération : relancer ./generer-manifeste.sh puis relire le diff" >&2
  exit 1
fi
cp "$TMP" "$OUT"
echo "$(grep -vc '^#' "$OUT") entrées dans $OUT"
