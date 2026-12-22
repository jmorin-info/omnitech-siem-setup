<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/banner-light.svg">
    <img alt="Omni SIEM" src="docs/assets/brand/banner-dark.svg" width="100%">
  </picture>
</p>

# Omni SIEM : présentation en français

> La documentation de référence est en anglais : [README](README.md) et [centre de documentation](docs/README.md).
> Cette page en donne un aperçu.

**Omni SIEM** transforme un serveur Linux unique en plateforme d'opérations de sécurité. Il installe la pile libre
Graylog (OpenSearch pour les messages, MongoDB pour la configuration), normalise les journaux des postes, pare-feu,
annuaires et services cloud dans un schéma commun, applique des détections en couches rattachées à MITRE ATT&CK, trie
chaque alerte avant qu'elle n'atteigne un analyste et fournit une console SOC dédiée.

## Ce que fournit le dépôt

- **Collecte et normalisation** : entrées Graylog, pipelines, tables de correspondance, collecteurs d'API.
- **Détection** : définitions d'événements et robots d'analyse comportementale (UEBA, NDR, renseignement sur les menaces).
- **Tri et réponse** : un service de tri unique (score, dédoublonnage, regroupement, récapitulatif) et une liste de
  blocage SOAR encadrée (exclusions, plafonds, expiration, mode simulation).
- **Console SOC** : application web installable servie sous `/soc/`.
- **Modules d'intégration** : chaque intégration déclare ce qu'elle installe ; `plan` montre l'effet, `apply` l'installe
  dans une transaction réversible.
- **Exploitation** : déploiement transactionnel avec retour arrière automatique, versions signées, snapshots nocturnes
  testés, contrôles de dérive et d'intégrité.

## Démarrage rapide

```bash
git clone https://github.com/jmorin-info/omnitech-siem-setup.git omni-siem
cd omni-siem
cp 00-vars.env.example 00-vars.env && chmod 600 00-vars.env
${EDITOR:-nano} 00-vars.env              # nom du site, réseaux, relais de messagerie, dimensionnement
sudo bash install.sh --generate-secrets
sudo bash install.sh --plan              # plan en lecture seule
sudo bash install.sh --apply
```

Systèmes pris en charge : Ubuntu Server 24.04 ou 22.04, Debian 12 ou 13 (amd64, AVX, 16 Gio de mémoire au minimum) ;
Ubuntu 26.04 est expérimental.

## Pour aller plus loin

| Besoin | Guide (en anglais) |
|---|---|
| Comprendre l'ensemble | [Architecture](docs/architecture.md), [Compatibilité](docs/compatibility.md) |
| Installer un site | [Installation](docs/installation.md), [Configuration du site](docs/site-configuration.md), [Kit d'agents](docs/agent-kit.md) |
| Ajouter une intégration | [Modules d'intégration](docs/modules.md) |
| Exploiter la plateforme | [Exploitation](docs/platform-operations.md), [Sauvegarde et restauration](docs/backup-and-restore.md), [Mises à jour](docs/updating.md) |
| Détecter | [Détections](docs/detections.md), [Renseignement sur les menaces](docs/threat-intelligence.md), [Tri et alertes](docs/triage-and-alerting.md) |
| Traiter les alertes | [Console SOC](docs/soc-console.md), [Tableaux de bord](docs/dashboards.md), [Chemins d'attaque](docs/attack-paths.md) |
| Répondre | [Réponse et SOAR](docs/response-and-soar.md), [Interactions SOC](docs/soc-interactions.md) |
| Sécurité | [Modèle de sécurité](docs/security-model.md), [Signaler une vulnérabilité](SECURITY.md) |
| Tout le reste | [Centre de documentation](docs/README.md) : dépannage, tests, glossaire |

Licence : [GNU GPL v3](LICENSE).
