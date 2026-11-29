# Modules d'intégration : contrat v2

Ce document est la référence de tout module (pare-feu, EDR, RMM, annuaire, cloud…). Il généralise ce qui existait déjà :
le module `watchguard` (manifeste, `derived_fields`, catalogue de dashboards), `omni-integrations`,
`integrations/sources.json`, les détections par site, `omni-deploy` et `omni-update`. Rien n'est réécrit : les modules
historiques sont adoptés.

- Outil : `tools/omni-integrations.py modules list|validate|plan|apply|verify|rollback|uninstall`
- Code : `omni_integrations/modules.py`, garde shell `lib-modules.sh`
- Tests hors ligne : `tests/test_modules.py` (s'applique automatiquement à tout nouveau manifeste)
- Profils de site d'exemple : `integrations/profiles/`

## 1. Principes

1. **Un module = un dossier** `integrations/<id>/` avec `manifest.json` (+ `fixtures.json` si le module a un analyseur).
   Tout ce que le module installe est déclaré dans le manifeste.
2. **Activation par la configuration de site**, jamais par le code : clé `site.modules` de
   `/etc/omni-siem/integrations.json`. Sans cette clé (site historique), seuls les **modules antérieurs au contrat**
   (`fortigate`, `eset`, `watchguard`, `unifi`, `paloalto`, liste `PRE_CONTRACT_MODULES`) et ceux au statut `legacy`
   restent actifs, comme avant. **Tout nouveau module est opt-in** (`bitdefender`, `ninjaone`, futurs) : inactif tant que
   `site.modules` ne le cite pas, fichiers non posés par `omni-deploy`, unités qui ne démarrent pas.
3. **Module absent ou non configuré = rien ne casse** : unités systemd conditionnées, streams, dashboards, détections et
   pages de console non publiés, contrôles qui répondent « non configuré » au lieu d'échouer.
4. **Aucune valeur de client dans le dépôt** (nom, IP, ID Graylog, URL de tenant, secret). Exemples fictifs seulement.
5. **Lecture seule vers les API tierces** (scopes minimaux, aucune action côté éditeur).
6. **Secrets** : fichiers `root:root 0600` hors dépôt, référencés par la configuration de site ; jamais affichés,
   journalisés, passés en argument ni en `Environment=`. Lecture par `LoadCredential=` (recommandé) ou par chemin.

## 2. Manifeste (`schema_version: 2`)

Les manifestes `schema_version: 1` (unifi, paloalto) restent acceptés : ils sont lus comme un module `parser` qui fournit
la source `<id>`.

| Clé | Obligatoire | Contenu |
|---|---|---|
| `schema_version` | oui | `2` |
| `id` | oui | `[a-z][a-z0-9_]{1,31}`, égal au nom du dossier |
| `name`, `summary` | oui | libellé et une phrase |
| `revision` | oui | entier ≥ 1, **+1 à chaque changement** de ce que le module installe |
| `status` | oui | `stable`, `preview` ou `legacy` (objets encore créés par un script numéroté, adoptés par le module) |
| `compat` | oui | `{"omni_siem_min": "AAAA-MM-JJ", "graylog": ">=7.0,<8.0"}` |
| `depends`, `conflicts` | non | identifiants d'autres modules |
| `provides` | oui | `{"sources": […], "features": […]}` ; chaque source existe dans `integrations/sources.json` (clé `module` ou `integration` = id du module) |
| `site_config.schema` | non | `{<param>: {"type": "string|integer|boolean|list|object", "required": bool, "default": …, "pattern": "regex", "description": "…"}}` ; valeurs dans `integrations.<id>.parameters` |
| `secrets` | non | `[{"name", "description", "required", "default_path": "/etc/omni-siem/secrets/<id>/<nom>", "format"}]` ; chemin surchargeable par `integrations.<id>.secrets.<nom>` ; **jamais de valeur** |
| `inputs` | non | `[{"key", "type": "syslog_udp|syslog_tcp|gelf_http|gelf_udp|beats|raw_tcp|raw_udp", "default_port", "tls", "adopt", "legacy_title"}]` ; entrée du site désignée par `integrations.<id>.inputs.<key>` |
| `parser` | non | analyseur générique (regex, cef, csv) : Content Pack et règles `omni-integration-<id>-r<rév>-*` |
| `graylog` | non | objets adoptés ou créés : `streams`, `index_sets`, `pipelines`, `rule_prefixes`, `lookups` |
| `collectors` | non | `[{"unit", "timer", "files", "secrets", "enabled_by", "output"}]` ; chaque fichier figure aussi dans `manifeste-deploye.txt` ; `enabled_by` = paramètre booléen qui active un collecteur facultatif |
| `fields`, `field_prefixes` | oui sans `parser` | champs produits par la source ; préfixes des champs bruts (`eset_`) |
| `derived_fields` | non | champs ajoutés par d'autres couches (TI, détections), avec leur origine |
| `detections` | non | `{"sources": […]}` : `omni-site-detections` ne crée les détections que si la source est active |
| `dashboards` | non | catalogue de vues (format watchguard : `key`, `title`, `pages[].widgets[]`, `may_be_empty`, paramètres `{nom}`) |
| `console_pages` | non | pages de `/soc/` liées au module (déclarées dans `sources.json`) |
| `checks` | oui | contrôles post-déploiement (§4) |
| `rollback`, `uninstall` | oui | `{"objects": "by_id|by_name", "keeps_data": true, "notes": "…"}` |
| `legacy` | si `legacy` | `{"scripts": […], "to_split": […]}` : scripts numérotés protégés par `omni_module_enabled <id>` |

**Cohérence des champs (testée)** : tout champ lu par un widget du module, ou attendu par `sources.json` pour ses sources,
appartient aux champs produits (`fields`, analyseur, `derived_fields`, préfixes, champs communs). Les champs normalisés
reprennent les noms du socle (`event_source`, `event_action`, `src_ip`, `dest_ip`, `user`, `host`, `threat_name`…) ; les
champs bruts sont préfixés `<id>_` ; `event_source` vaut l'identifiant de la source.

## 3. Configuration de site (`/etc/omni-siem/integrations.json`, hors Git)

```json
{
  "schema_version": 1,
  "site": {"name": "Site exemple", "modules": ["watchguard", "bitdefender"],
           "sources": ["windows_security", "sysmon"], "features": ["deploy_kit"]},
  "integrations": {
    "bitdefender": {"parameters": {"api_url": "https://cloud.example.invalid/api"},
                    "secrets": {"api": "/etc/omni-siem/secrets/bitdefender/api"},
                    "inputs": {"gelf": "000000000000000000000000"}}
  }
}
```

- Sources effectives = `site.sources` ∪ sources fournies par les modules actifs (le socle SOC et la console les utilisent).
- `site.features` reste réservé aux **fonctions SOC** (detections, soar, xdr…) ; un module peut en fournir par `provides.features`.
  L'activation d'un module passe par `site.modules` : un même nom ne désigne pas à la fois une fonction et un module.
- Paramètre absent : valeur `default` ; paramètre `required` absent, valeur refusée par le motif, secret absent ou trop
  ouvert : module **bloqué** au plan, rien n'est appliqué.

## 4. Contrôles (`checks`)

Types : `secret`, `unit`, `stream_recent` (`stream`, `minutes`), `input_running` (`input`), `fields_present`
(`stream`, `fields`, `days`), `dashboards` (= `omni-integrations check`), `lookup` (`path`). Chaque contrôle porte
`severity` (`critique` ou `avertissement`) et éventuellement `when` (paramètre booléen). Module inactif : « non
configuré ». Sans `--api` : les contrôles Graylog répondent « non vérifié ». Code retour 1 si un contrôle critique échoue.

## 5. Unités systemd et fichiers déployés

- Nommage : `omni-<id>-<rôle>.service|.timer`, exécutable `/usr/local/sbin/omni-<id>-<rôle>`, défauts sans secret dans
  `/etc/default/omni-<id>-<rôle>`.
- Condition obligatoire dans chaque `.service` d'un module (vérifiée par les tests, selon le module) :
  - module antérieur au contrat ou `legacy` (repli « site historique ») :
    ```ini
    ConditionPathExists=|/etc/omni-siem/modules.d/<id>.enabled
    ConditionPathExists=|!/etc/omni-siem/modules.d
    ```
  - **nouveau module (opt-in)** : le seul marqueur, aucune condition `|` :
    ```ini
    ConditionPathExists=/etc/omni-siem/modules.d/<id>.enabled
    ```
    L'unité ne démarre que si `modules apply` a écrit le marqueur, donc seulement si `site.modules` cite le module.
- Secrets : `LoadCredential=api:/etc/omni-siem/secrets/<id>/api`, lu dans `$CREDENTIALS_DIRECTORY/api`.
- `omni-deploy` ne pose pas les fichiers d'un module inactif (avertissement dans le plan, clé `module_skipped`) ; un
  fichier déjà présent reste mis à jour et n'est jamais supprimé par `deploy`.

## 6. Cycle de vie

| Étape | Commande | Effet |
|---|---|---|
| liste | `modules list` | modules, révision, statut, actif ou non, révision du marqueur |
| validation | `modules validate` | schéma, champs, secrets, unités conditionnées, dépendances (CI) |
| plan | `modules plan [--site-config F] [--root R]` | **lecture seule** : activer / mettre à niveau / reconfigurer / désactiver / inactif / bloqué ; fichiers, timers, objets Graylog, dashboards, pages, sources des détections |
| apply | `modules apply --apply` | marqueurs `/etc/omni-siem/modules.d/<id>.enabled` (révision + empreinte des paramètres), timers activés ou arrêtés, transaction dans `/var/lib/omni-siem-modules/` |
| verify | `modules verify [--api URL]` | contrôles des modules actifs |
| rollback | `modules rollback <transaction> --apply` | marqueurs et timers d'avant |
| upgrade | `omni-update plan` puis `apply-code`, puis `modules plan` et `modules apply --apply` | `omni-update plan` liste `modules_changed` (révision avant et après) |
| uninstall | `modules uninstall <id> --apply` | après retrait de `site.modules` : marqueur retiré, timers arrêtés ; objets Graylog retirés par ID (`uninstall` existant) ; index et messages conservés |

Sans `--apply`, tout est simulé. Avec `--root`, les commandes systemd sont seulement enregistrées (déploiement à blanc).
Les objets Graylog des modules à analyseur restent gérés par les commandes existantes (`adopt`, `dashboards`, `check`,
`restore-dashboards`, `uninstall`), le socle SOC par `soc-dashboards`, les détections par `tools/omni-site-detections.py`.

## 7. Nommage Graylog

Stream `OMNI integration - <Nom>` (nouveau module) ou titre historique conservé (`legacy`) ; index set `omni-<id>` ;
règles `omni-integration-<id>-r<rév>-*` (analyseur) ou `omni-<id>-*` ; définitions et vues `OMNI - <Nom> - …` ;
tables `omni-<id>-*`. Un retour arrière retire ses propres objets par ID ou par nom, jamais une collection entière.

## 8. Modules disponibles

| Module | Schéma | Statut | Ce qu'il porte |
|---|---|---|---|
| `watchguard` | 2 | preview | analyseur Fireware, Content Pack, 3 vues, pages, `derived_fields` TI |
| `fortigate` | 2 | legacy | entrées FortiAnalyzer (07), index set et stream (10), règles et pipeline (12), collecteur DHCP facultatif (56, `omni-fortidhcp-fetch`) |
| `eset` | 2 | legacy | entrée syslog, stream et index set ESET (52) ; règles `omni-eset-*` dans le pipeline partagé « OMNI - Sources externes » |
| `fortimanager` | 2 | legacy | entrées brutes TCP/UDP, en-tête RFC 5424 et date FortiManager (`HH:MM:SS:mmmZ`) corrigés par `omni-fmg-00-raw-header`, stream, index set et pipeline « OMNI - FortiManager » (63) |
| `bitdefender` | 2 | preview | EDR GravityZone : récepteur Event Push (HTTPS + jeton) et/ou relevé API en lecture (`omni-bitdefender`), corrélations (kill-chain, pare-feu, TI, couverture EDR, incidents MDR), 12 détections, 1 vue |
| `unifi`, `paloalto` | 1 | preview | analyseurs génériques |

**FortiManager, migration d'une entrée Syslog historique.** FortiManager 7.x envoie un en-tête RFC 5424 dont la date
est invalide (`2026-01-15T09:30:12:045Z`) : une entrée Syslog Graylog rejette chaque message (« Could not deserialize
Syslog message ») et il est perdu. `63-fortimanager.sh` crée des entrées brutes, mais ne remplace jamais une entrée
« FortiManager (Syslog <port>) » existante, qui occupe le même port. Migration : exporter l'entrée
(`GET /system/inputs/<id>`), relancer `63-fortimanager.sh` pour poser les règles, arrêter l'entrée Syslog
(`DELETE /system/inputstates/<id>`) puis créer aussitôt l'entrée brute sur le même port, vérifier l'horodatage des
messages indexés, puis supprimer l'entrée Syslog. Retour : supprimer l'entrée brute et recréer l'entrée depuis l'export.
Le stream est routé par `gl2_remote_ip` : il ne dépend pas de l'ID de l'entrée.

### Module `bitdefender` (EDR Bitdefender GravityZone, MDR)
Deux canaux au choix du site, cumulables ; tout passe par `/usr/local/sbin/omni-bitdefender` (Python, bibliothèque standard).

| Canal | Paramètre | Unité | Secrets | Ce qui arrive |
|---|---|---|---|---|
| Event Push Service | `push_enabled` | `omni-bitdefender-push.service` (permanent, `DynamicUser`, à activer à la main) | `push_entete`, `tls_cert`, `tls_key` | détections (`av`, `avc`, `antiexploit`, `ransomware-mitigation`, `network-monitor`…), incidents EDR/XDR (`new-incident`, `new-extended-incident`), suivi des incidents et actions du MDR (`incident-*`), état des modules, agents |
| API JSON-RPC (lecture) | `api_enabled` | `omni-bitdefender-fetch.timer` (15 min) | `api` | inventaire, version d'agent, signatures, politique appliquée, modules actifs, quarantaine, incidents (cloud, `getIncidentsList`) |
| Corrélations | `correlate_enabled` | `omni-bitdefender-correlate.timer` (15 min) | aucun | kill-chain 1 h (détection + 4672 / 7045-4697 / Sysmon 10 LSASS), adresses externes vues par le pare-feu, lien alertes du tri ↔ incidents ouverts (table `omni-bitdefender-incidents`), couverture EDR quotidienne (NinjaOne, journaux Windows) |

- Le récepteur vérifie l'adresse source (liste publiée par Bitdefender, surchargeable par `push_allowed_sources`), l'en-tête
  `Authorization` (comparaison à temps constant), la taille du lot ; il répond `503` si l'entrée GELF locale est indisponible
  (toute réponse hors 2XX est une erreur pour GravityZone ; aucun renvoi n'est documenté). Il exige un certificat valide (abonnement avec `requireValidSslCertificate`).
- Le client API refuse toute méthode hors de sa liste de lecture **avant** l'envoi (`setPushEventSettings`, blocage, tâches,
  quarantaine : jamais) ; il respecte l'intervalle `api_min_interval_ms` et les réponses 429.
- Champs : `host_name` (nom court en minuscules), `user`, `src_ip`/`dest_ip`, `threat_name`, `severity`, `mitre_technique`,
  `file_hash_*`, `process_*`, `url_domain`, champs bruts `bd_*` (`bd_event_type`, `bd_non_remediee`, `bd_protection_off`,
  `bd_incident_*`, `bd_mdr`, `bd_correlation`…).
- Objets Graylog : `omni-bitdefender install` (simulation) puis `--appliquer` crée l'index set `omni-bitdefender`, l'entrée
  GELF HTTP `127.0.0.1:12215`, le stream « OMNI integration - Bitdefender GravityZone » et la table ; `--retour --appliquer`
  les supprime par ID (index conservés). Détections : catalogue `objets-graylog/detections-site/` (`bd-*`, `ti-bd-*`), créées
  par `omni-site-detections` si le site déclare la source `bitdefender` dans `/etc/omni-siem/detections.json`.
- Coexistence ESET / Bitdefender : chaque site n'active que son EDR dans `site.modules` ; les deux modules n'ont aucun objet commun.
- Profil d'exemple : `integrations/profiles/site-pme-bitdefender.example.json`. Tests : `tests/test_bitdefender.py`.

## 9. Déployer sur un nouvel environnement

1. Installer le socle (voir `docs/INSTALLATION.md`) sans activer de module.
2. Choisir un profil dans `integrations/profiles/` (multisite FortiGate et ESET, ou PME WatchGuard), le copier dans
   `/etc/omni-siem/integrations.json` et remplacer les valeurs fictives (ID d'entrées, adresses, chemins de secrets).
3. Déposer les secrets demandés (`install -m 600 -o root -g root … /etc/omni-siem/secrets/<id>/<nom>`).
4. `omni-integrations modules plan` : corriger chaque défaut bloquant ; vérifier que seuls les modules voulus sont actifs.
5. `omni-integrations modules apply --apply` (note la transaction), puis lancer les scripts numérotés : les parties des
   modules inactifs sont sautées. Pour un module à analyseur : `adopt --apply` puis `dashboards --apply`.
6. `omni-deploy deploy --apply` : les fichiers des modules inactifs ne sont pas posés.
7. `omni-integrations soc-dashboards --apply` et `tools/omni-site-detections.py` : seules les sources actives sont publiées.
8. `omni-integrations modules verify --api https://127.0.0.1:9000/api`.

## 10. Écrire un nouveau module (NinjaOne, Bitdefender…)

1. `integrations/<id>/manifest.json` v2 ; la source dans `integrations/sources.json` avec `"module": "<id>"`.
2. Collecteur `deploye/sbin/omni-<id>-<rôle>`, unités conditionnées (§5), entrées dans `manifeste-deploye.txt`.
3. Exemple de configuration (valeurs fictives) dans `integrations/profiles/`.
4. Tests : `tests/test_modules.py` valide le manifeste sans rien ajouter ; ajouter les tests du collecteur (réponses
   d'API synthétiques, aucune écriture vers l'API).
5. Une section dans ce document (§8).

## Module ninjaone (RMM NinjaOne, API v2 en lecture seule)

Statut `preview`, révision 1. Source `ninjaone`, stream `OMNI integration - NinjaOne`, index set `omni-ninjaone`.

- **Collecteur** `omni-ninjaone-fetch` (stdlib Python) : jeton OAuth2 *client credentials* (scope `monitoring`) gardé en
  mémoire ; seules requêtes vers NinjaOne : `POST /ws/oauth/token` puis `GET /v2/...` (organisations, `devices-detailed`,
  `alerts`, `activities`, `queries/os-patches`, `software-patches`, `os-patch-installs`, `software-patch-installs`,
  `antivirus-status`, `antivirus-threats`, `device-health`). Pagination `after` / curseur, curseur incrémental des
  activités (identifiant), 429/5xx : nouvel essai avec `Retry-After`. Sortie GELF HTTP locale (`gelf_url`),
  `event_source=ninjaone`, `host_name` = nom court en minuscules, champs `ninja_*` (`ninja_record_type` : device, alert,
  activity, patch, patch_install, av_status, av_threat, health, correlation, collecte). Tables
  `/etc/graylog/lookup/omni-ninjaone-appareils.csv` et `omni-ninjaone-activites.csv` (`cle,valeur`), état dans
  `/var/lib/omni-ninjaone` (0600).
- **Unités** : `omni-ninjaone-fetch.timer` (15 min ; inventaire complet toutes les `inventaire_minutes`) et
  `omni-ninjaone-correl.timer` (1 h, si `correlation_enabled`), conditionnées au seul marqueur `modules.d/ninjaone.enabled` : module **opt-in**, inactif tant que
  `site.modules` ne le cite pas, y compris sur un site historique (rien n'est posé ni démarré).
- **Corrélations** (API Graylog en lecture, secret `graylog`) : `gere_sans_siem` (géré par NinjaOne, muet dans le SIEM),
  `siem_sans_ninja` (+ `ninja_serveur`), `activite_admin_connue` (script/installation NinjaOne suivi de Sysmon 1 / 4688 /
  7045 sur le même hôte : `ninja_admin_connu=true`, `ninja_explication`), `correctif_kev` (machines KEV de l'index de
  veille × correctifs en attente), `av_degrade`, `sans_edr` (paramètre `edr`). Une corrélation (type, hôte, clé) au plus
  une fois par 24 h.
- **Détections** (catalogue de site, rodage) : `ninja-serveur-sans-agent`, `ninja-script-inconnu` (paramètre
  `ninja_scripts_connus` de `/etc/omni-siem/detections.json`), `ninja-hors-ligne-long`.
- **Dashboard** `OMNI - NinjaOne - Parc et corrélations` (4 pages) : `omni-integrations dashboards --module ninjaone`.
- **Objets Graylog** : `omni-ninjaone-fetch provisionner [--appliquer] --jeton-fichier <jeton admin 0600>` crée l'index
  set et le stream (par nom, IDs enregistrés) ; `omni-ninjaone-fetch retirer --appliquer` les supprime par ID (index
  conservés).
- **Simulation** : `omni-ninjaone-fetch collecter --simuler` / `correler --simuler` (réponses
  `integrations/ninjaone/exemples-api.json`, aucun appel réseau, aucune écriture).
- Exemple de site : `integrations/profiles/site-ninjaone.example.json` ; tests : `tests/test_ninjaone.py`.
