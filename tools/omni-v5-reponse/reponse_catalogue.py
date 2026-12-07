# -*- coding: utf-8 -*-
"""Catalogue de omni-v5-reponse : actions, playbooks gradués, types de confirmation utilisateur,
types de signalement et scénarios de communication de crise.

Données pures, sans effet de bord à l'import : aucune valeur propre à un site (noms d'hôtes,
comptes, adresses) ne figure ici. Les textes destinés aux utilisateurs restent en français,
langue des collaborateurs ; les marqueurs {…} sont remplacés au rendu (reponse_interactions).
"""
import re

# --------------------------------------------------------------------------- actions
# niveau : 1 = information / vérification, 2 = confinement réversible, 3 = confinement fort.
# echeances : modes autorisés à l'échéance d'une action temporaire :
#   « annuler »  = retour arrière automatique (blocage temporaire) ;
#   « rappeler » = l'action reste en place, le SOC est relancé pour décider (fail-safe).
ACTIONS = {
    "confirmer_utilisateur": {
        "libelle": "Demander à l'utilisateur « Est-ce bien vous ? »",
        "type_cible": "compte", "niveau": 1, "reversible": "sans objet", "echeances": [],
        "aurait_fait": ("Envoi à {cible} du message « Est-ce bien vous ? » avec un lien de réponse à usage unique "
                        "(aucun identifiant demandé) ; la réponse qualifie l'incident."),
        "annulation": "",
    },
    "surveiller_entite": {
        "libelle": "Placer l'entité sous surveillance renforcée",
        "type_cible": "entite", "niveau": 1, "reversible": "oui (retrait de la liste)", "echeances": [],
        "aurait_fait": "Ajout de {cible} à la liste de surveillance de la console pendant 30 jours.",
        "annulation": "",
    },
    "revoquer_sessions_entra": {
        "libelle": "Révoquer les sessions Entra ID",
        "type_cible": "upn", "niveau": 2, "reversible": "sans objet (l'utilisateur se reconnecte)", "echeances": [],
        "aurait_fait": ("Microsoft Graph : POST /v1.0/users/{cible}/revokeSignInSessions par une application dédiée "
                        "(permission User.RevokeSessions.All, authentification par certificat) ; jetons d'actualisation "
                        "et cookies de session invalidés, reconnexion avec MFA exigée."),
        "annulation": "",
    },
    "forcer_changement_mdp": {
        "libelle": "Imposer le changement du mot de passe",
        "type_cible": "compte", "niveau": 2, "reversible": "non (le mot de passe change)", "echeances": [],
        "aurait_fait": ("Active Directory : pwdLastSet=0 sur {cible} (changement obligatoire à la prochaine ouverture "
                        "de session) par un compte délégué limité à cet attribut ; propagation vers Entra au cycle suivant."),
        "annulation": "",
    },
    "bloquer_ip_fortigate": {
        "libelle": "Bloquer l'IP publique au pare-feu (liste SOAR)",
        "type_cible": "ip", "niveau": 2, "reversible": "oui (expiration automatique)",
        "echeances": ["annuler"], "duree_h": 24, "duree_max_h": 168,
        "aurait_fait": ("omni-soar : POST /block manuel pour {cible} ; l'IP rejoint la liste lue toutes les 2 minutes "
                        "par les pare-feu (refus en entrée WAN) ; garde-fous du SOAR (exclusions, plafond) appliqués."),
        "annulation": "omni-soar-debloquer {cible} : retrait de la liste, effet sur les pare-feu sous 2 minutes.",
    },
    "isoler_poste_eset": {
        "libelle": "Isoler le poste du réseau (ESET PROTECT)",
        "type_cible": "hote", "niveau": 2, "reversible": "oui (fin d'isolement)",
        "echeances": ["rappeler", "annuler"], "duree_h": 4, "duree_max_h": 72,
        "aurait_fait": ("ESET PROTECT : tâche client « Isoler l'ordinateur du réseau » sur la fiche {cible} ; seules les "
                        "communications avec la console ESET restent ouvertes. Compte prévu : compte natif ESET limité "
                        "aux tâches d'isolement sur le groupe des postes de travail."),
        "annulation": "ESET PROTECT : tâche client « Mettre fin à l'isolement du réseau » sur {cible}.",
    },
    "desactiver_compte_ad": {
        "libelle": "Désactiver le compte Active Directory",
        "type_cible": "compte", "niveau": 3, "reversible": "oui (réactivation)",
        "echeances": ["rappeler", "annuler"], "duree_h": 8, "duree_max_h": 72,
        "aurait_fait": ("Active Directory : Disable-ADAccount -Identity {cible} par un compte délégué limité à "
                        "userAccountControl sur les OU d'utilisateurs ; propagation Entra au cycle suivant. Les sessions "
                        "ouvertes ne sont PAS coupées : combiner avec la révocation Entra."),
        "annulation": "Active Directory : Enable-ADAccount -Identity {cible}.",
    },
}

# Ordre d'affichage et de prudence : une action de niveau supérieur n'est jamais proposée seule
# sans que le niveau précédent ait été envisagé (la console affiche les niveaux dans l'ordre).
NIVEAUX = {1: "Vérifier", 2: "Contenir (réversible)", 3: "Contenir fortement"}

# --------------------------------------------------------------------------- playbooks
# Chaque niveau : étapes automatisables (action, champ de cible) + étapes manuelles (liste de contrôle).
# « regles » : identifiants des règles de corrélation oms-xdr qui suggèrent ce playbook.
# « titres »  : expression régulière sur le titre d'une définition d'alerte Graylog.
PLAYBOOKS = {
    "PB-ID-CONNEXION": {
        "libelle": "Connexion inhabituelle à un compte",
        "description": "Connexion depuis un pays inhabituel, voyage impossible, mot de passe validé depuis l'étranger.",
        "regles": ["CR_IMPOSSIBLE_TRAVEL_PIVOT", "CR_ANOMALY_CONFIRMED_USER"],
        "titres": r"connexion r[ée]ussie hors|g[ée]ographique anormale|mot de passe valid[ée] depuis l.[ée]tranger|connexion m365 [ée]trang",
        "confirmation": "connexion_inhabituelle",
        "niveaux": {
            1: {"etapes": [("confirmer_utilisateur", "compte"), ("surveiller_entite", "compte")],
                "manuelles": ["Vérifier l'historique de connexion du compte (pays, appareil, application) sur 7 jours."]},
            2: {"etapes": [("revoquer_sessions_entra", "upn"), ("forcer_changement_mdp", "compte"), ("bloquer_ip_fortigate", "ip")],
                "manuelles": ["Vérifier les méthodes MFA enregistrées et retirer celles que l'utilisateur ne reconnaît pas.",
                              "Rechercher les règles de boîte et transferts créés depuis la connexion."]},
            3: {"etapes": [("desactiver_compte_ad", "compte")],
                "manuelles": ["Prévenir le responsable de l'utilisateur ; ouvrir un incident majeur si des données ont été consultées."]},
        },
    },
    "PB-ID-MFA": {
        "libelle": "Nouvelle méthode MFA ou nouvel appareil enregistré",
        "description": "Enregistrement d'une méthode de vérification ou d'un appareil non attendu (persistance après vol de session).",
        "regles": [],
        "titres": r"m[ée]thode mfa|enregistrement appareil|security info|fatigue mfa|push bombing|d[ée]fis mfa",
        "confirmation": "methode_mfa",
        "niveaux": {
            1: {"etapes": [("confirmer_utilisateur", "compte")],
                "manuelles": ["Identifier l'appareil ou la méthode ajoutée et l'adresse IP d'origine."]},
            2: {"etapes": [("revoquer_sessions_entra", "upn"), ("forcer_changement_mdp", "compte")],
                "manuelles": ["Supprimer la méthode MFA ou l'appareil non reconnu (centre d'administration Entra)."]},
            3: {"etapes": [("desactiver_compte_ad", "compte")], "manuelles": []},
        },
    },
    "PB-MAIL-REGLE": {
        "libelle": "Transfert, règle ou délégation de boîte aux lettres",
        "description": "Transfert vers l'extérieur, règle de boîte masquante ou délégation inattendue (fraude au virement).",
        "regles": [],
        "titres": r"transfert|r[èe]gle de bo[îi]te|d[ée]l[ée]gation de bo[îi]te|inbox",
        "confirmation": "transfert_boite",
        "niveaux": {
            1: {"etapes": [("confirmer_utilisateur", "compte"), ("surveiller_entite", "compte")],
                "manuelles": ["Appeler l'utilisateur (la boîte peut être compromise : ne pas se fier à un mail)."]},
            2: {"etapes": [("revoquer_sessions_entra", "upn"), ("forcer_changement_mdp", "compte")],
                "manuelles": ["Supprimer la règle, le transfert ou la délégation (Exchange Online).",
                              "Rechercher les mails envoyés depuis la boîte vers des destinataires externes inhabituels."]},
            3: {"etapes": [("desactiver_compte_ad", "compte")],
                "manuelles": ["Prévenir la comptabilité si des demandes de virement ont pu être interceptées."]},
        },
    },
    "PB-OAUTH": {
        "libelle": "Consentement à une application OAuth",
        "description": "Un utilisateur a autorisé une application tierce à accéder à ses données.",
        "regles": [],
        "titres": r"consentement oauth|consent to application",
        "confirmation": "consentement_oauth",
        "niveaux": {
            1: {"etapes": [("confirmer_utilisateur", "compte")],
                "manuelles": ["Identifier l'application, l'éditeur et les permissions accordées."]},
            2: {"etapes": [("revoquer_sessions_entra", "upn")],
                "manuelles": ["Retirer le consentement et désactiver l'application d'entreprise si elle est inconnue."]},
        },
    },
    "PB-PRIV": {
        "libelle": "Élévation de droits",
        "description": "Ajout à un groupe privilégié, administrateur local, compte privilégié réactivé, rôle M365 modifié.",
        "regles": ["CR_PRIV_ESCALATION", "CR_RISKY_USER_PRIV_ACTION", "CR_SEAL_ACCOUNT_CHANGE", "CR_AD_CERT_PERSIST"],
        "titres": r"groupe privil[ée]gi[ée]|administrateurs local|compte privil[ée]gi[ée] r[ée]activ[ée]|r[ôo]le privil[ée]gi[ée]|cr[ée]ation de compte",
        "confirmation": "elevation_droits",
        "niveaux": {
            1: {"etapes": [("confirmer_utilisateur", "compte")],
                "manuelles": ["Rapprocher le changement du registre des changements."]},
            2: {"etapes": [],
                "manuelles": ["Retirer l'appartenance ou le rôle ajouté sans changement validé (action manuelle : comptes à privilèges hors automate)."]},
            3: {"etapes": [("desactiver_compte_ad", "compte")],
                "manuelles": ["Si l'auteur est un compte d'administration : réinitialisation et enquête manuelles (jamais automatisées)."]},
        },
    },
    "PB-CRED": {
        "libelle": "Abus d'identifiants (force brute réussie, pulvérisation)",
        "description": "Échecs répétés suivis d'un succès, pulvérisation de mots de passe, compte M365 ciblé.",
        "regles": ["CR_CRED_ABUSE", "CR_SPRAY_THEN_SUCCESS", "CR_M365_ACCOUNT_TARGETED", "CR_RECON_TO_ACCESS"],
        "titres": r"force brute|pulv[ée]risation|spray|compte verrouill[ée]",
        "confirmation": "connexion_inhabituelle",
        "niveaux": {
            1: {"etapes": [("confirmer_utilisateur", "compte"), ("surveiller_entite", "compte")],
                "manuelles": ["Vérifier si une connexion a réussi après les échecs, et depuis quelle source."]},
            2: {"etapes": [("bloquer_ip_fortigate", "ip"), ("forcer_changement_mdp", "compte"), ("revoquer_sessions_entra", "upn")],
                "manuelles": []},
            3: {"etapes": [("desactiver_compte_ad", "compte")], "manuelles": []},
        },
    },
    "PB-POSTE": {
        "libelle": "Menace sur un poste de travail",
        "description": "Accès à LSASS, rançongiciel, C2, maliciel ESET, mouvement latéral, défense neutralisée.",
        "regles": ["CR_RISKY_USER_ENDPOINT_THREAT", "CR_LSASS_THEFT", "CR_RANSOMWARE", "CR_EXECUTION_C2", "CR_ENDPOINT_MALWARE",
                   "CR_CREDDUMP_PERSIST", "CR_CREDDUMP_LATERAL", "CR_CREDUSE_ADMINSHARE", "CR_DEFENSE_NEUTRALIZED",
                   "CR_LATERAL_MOVEMENT", "CR_LATERAL_FROM_SCAN", "CR_OFFENSIVE_PS_PERSIST", "CR_PASSWORD_SPRAY_INTERNAL",
                   "CR_ZEROLOGON", "CR_AD_CREDENTIAL_THEFT", "CR_DECEPTION_TRIGGERED"],
        "titres": r"lsass|ran[çc]ongiciel|ransomware|c2|maliciel|eset|mouvement lat[ée]ral|mimikatz|dump",
        "confirmation": "",
        "niveaux": {
            1: {"etapes": [("surveiller_entite", "hote")],
                "manuelles": ["Lancer une analyse ESET complète et relever les détections non remédiées."]},
            2: {"etapes": [("isoler_poste_eset", "hote")],
                "manuelles": ["Ne pas éteindre le poste (préserver la mémoire) ; prévenir l'utilisateur par téléphone."]},
            3: {"etapes": [("isoler_poste_eset", "hote"), ("desactiver_compte_ad", "compte"), ("revoquer_sessions_entra", "upn")],
                "manuelles": ["Réinitialiser les comptes ayant ouvert une session sur le poste ; réinstaller le poste après analyse."]},
        },
    },
    "PB-IP-EXT": {
        "libelle": "IP externe hostile",
        "description": "Balayage, attaque applicative ou exposition d'un service depuis Internet.",
        "regles": ["CR_EXPOSED_SERVICE"],
        "titres": r"ip attaquante|scanner|balayage|waf",
        "confirmation": "",
        "niveaux": {
            2: {"etapes": [("bloquer_ip_fortigate", "ip")],
                "manuelles": ["Si un service interne est exposé : restreindre l'exposition (retour d'information à l'équipe infra)."]},
        },
    },
}

# --------------------------------------------------------------------------- confirmations utilisateur
# canal « mail »  : message au collaborateur avec un lien de réponse (usage unique) ;
# canal « appel » : la boîte peut être compromise -> fiche d'appel pour le support, réponse saisie par le SOC.
# oui_fiable : False = un « oui » ne clôt jamais l'incident (un attaquant qui lit la boîte peut répondre).
CONFIRMATIONS = {
    "connexion_inhabituelle": {
        "libelle": "Connexion inhabituelle", "canal": "mail", "ttl_h": 8, "playbook": "PB-ID-CONNEXION", "oui_fiable": True,
        "titres": r"connexion r[ée]ussie hors|g[ée]ographique anormale|mot de passe valid[ée] depuis l.[ée]tranger|connexion m365 [ée]trang",
        "sujet": "Vérification de sécurité : une connexion à votre compte",
        "question": "Une connexion à votre compte a été observée le {date} à {heure}{lieu}{appareil}. Était-ce vous ?",
    },
    "methode_mfa": {
        "libelle": "Nouvelle méthode MFA ou nouvel appareil", "canal": "mail", "ttl_h": 24, "playbook": "PB-ID-MFA", "oui_fiable": True,
        "titres": r"m[ée]thode mfa|enregistrement appareil|security info",
        "sujet": "Vérification de sécurité : nouvelle méthode de connexion",
        "question": ("Une nouvelle méthode de vérification ou un nouvel appareil a été ajouté à votre compte le {date} à "
                     "{heure}{appareil}. Est-ce vous qui l'avez ajouté ?"),
    },
    "transfert_boite": {
        "libelle": "Transfert ou règle de boîte", "canal": "appel", "ttl_h": 8, "playbook": "PB-MAIL-REGLE", "oui_fiable": False,
        "titres": r"transfert|r[èe]gle de bo[îi]te|inbox",
        "sujet": "Vérification de sécurité : règle de transfert sur votre boîte aux lettres",
        "question": ("Une règle de transfert ou de classement a été créée sur votre boîte aux lettres le {date} à {heure}"
                     "{detail}. Est-ce vous qui l'avez créée ?"),
    },
    "delegation_boite": {
        "libelle": "Délégation de boîte", "canal": "appel", "ttl_h": 24, "playbook": "PB-MAIL-REGLE", "oui_fiable": False,
        "titres": r"d[ée]l[ée]gation de bo[îi]te",
        "sujet": "Vérification de sécurité : accès délégué à votre boîte aux lettres",
        "question": "Un accès à votre boîte aux lettres a été accordé le {date} à {heure}{detail}. Était-ce prévu ?",
    },
    "consentement_oauth": {
        "libelle": "Consentement OAuth", "canal": "mail", "ttl_h": 24, "playbook": "PB-OAUTH", "oui_fiable": True,
        "titres": r"consentement oauth",
        "sujet": "Vérification de sécurité : application autorisée sur votre compte",
        "question": "Vous avez autorisé une application à accéder à votre compte le {date} à {heure}{detail}. Est-ce bien vous ?",
    },
    "elevation_droits": {
        "libelle": "Modification de droits", "canal": "mail", "ttl_h": 8, "playbook": "PB-PRIV", "oui_fiable": False,
        "titres": r"groupe privil[ée]gi[ée]|administrateurs local|compte privil[ée]gi[ée] r[ée]activ[ée]|r[ôo]le privil[ée]gi[ée]",
        "sujet": "Vérification de sécurité : modification de droits d'administration",
        "question": ("Une modification de droits d'administration a été faite avec votre compte le {date} à {heure}{detail}. "
                     "Est-ce vous, dans le cadre d'un changement prévu ?"),
    },
}

# --------------------------------------------------------------------------- signalements utilisateur
SIGNALEMENTS = {
    "mail_suspect": "J'ai reçu un mail suspect",
    "lien_clique": "J'ai cliqué sur un lien ou ouvert une pièce jointe douteuse",
    "mot_de_passe_saisi": "J'ai saisi mon mot de passe sur une page douteuse",
    "poste_lent": "Mon poste est anormalement lent",
    "poste_etrange": "Mon poste se comporte bizarrement (fenêtres, fichiers renommés, programmes inconnus)",
    "perte_vol": "J'ai perdu (ou on m'a volé) un ordinateur, un téléphone ou un badge",
    "autre": "Autre chose qui m'inquiète",
}
# Indicateurs cochés par l'utilisateur : ils relèvent la priorité.
SIGNAUX = {
    "mdp": "J'ai saisi un mot de passe",
    "clic": "J'ai cliqué sur un lien ou ouvert une pièce jointe",
    "fichiers": "Des fichiers sont renommés ou ne s'ouvrent plus",
    "rancon": "Un message demande une rançon",
}
CONSEILS = {
    "mail_suspect": "Ne répondez pas, n'ouvrez pas les pièces jointes et ne supprimez pas le mail : le SOC peut en avoir besoin.",
    "lien_clique": "Ne saisissez rien de plus. Si un fichier a été téléchargé, ne l'ouvrez pas.",
    "mot_de_passe_saisi": ("Changez votre mot de passe depuis un poste de l'entreprise dès que possible. "
                           "Le service informatique va vous contacter."),
    "poste_lent": "Enregistrez vos documents ouverts. N'éteignez pas le poste avant le passage du service informatique.",
    "poste_etrange": ("Si des fichiers sont renommés ou si une rançon est demandée : débranchez le câble réseau et coupez le "
                      "Wi-Fi, mais n'éteignez pas le poste. Appelez le service informatique."),
    "perte_vol": "Indiquez le matériel et l'heure approximative ; le service informatique bloquera les accès.",
    "autre": "Décrivez ce que vous avez vu ; le service informatique vous recontactera.",
}

# --------------------------------------------------------------------------- communication de crise
# Brouillons seulement : aucun envoi. Marqueurs : {organisation} {date} {heure} {contact} {consignes} {services}.
CRISE = {
    "rancongiciel": {
        "libelle": "Rançongiciel (chiffrement de postes ou de serveurs)",
        "messages": {
            "collaborateurs": ("Objet : [URGENT] Incident informatique en cours - consignes\n\n"
                               "Un incident de sécurité informatique est en cours chez {organisation} depuis le {date} {heure}.\n"
                               "Consignes immédiates :\n- n'allumez pas les ordinateurs éteints ;\n- débranchez du réseau tout "
                               "poste qui affiche un message inhabituel, sans l'éteindre ;\n- n'utilisez pas de clé USB ;\n"
                               "{consignes}\nInformations : {contact}. Merci de ne pas communiquer à l'extérieur."),
            "direction": ("Point de situation ({date} {heure}) : incident de type rançongiciel. Périmètre connu : {services}. "
                          "Mesures prises : isolement des systèmes touchés, sauvegardes hors ligne vérifiées. Décisions attendues : "
                          "déclaration à l'assureur, plainte, notification CNIL si des données personnelles sont touchées (72 h)."),
            "partenaires": ("{organisation} traite un incident informatique depuis le {date}. Par précaution, merci de vérifier par "
                            "téléphone toute demande inhabituelle reçue de notre part (changement de coordonnées bancaires, "
                            "pièce jointe). Contact : {contact}."),
        },
        "liste": ["Isoler sans éteindre ; préserver les journaux et la mémoire.", "Vérifier l'état des sauvegardes hors ligne.",
                  "Prévenir l'assureur cyber et, si besoin, un prestataire de réponse à incident.",
                  "Évaluer la violation de données personnelles : notification CNIL sous 72 h.",
                  "Déposer plainte ; signaler sur cybermalveillance.gouv.fr ou au CERT-FR selon le cas.",
                  "Prévoir un canal hors bande (téléphone, SMS) : la messagerie peut être indisponible."],
    },
    "compromission_messagerie": {
        "libelle": "Compromission de messagerie (fraude au virement, envoi de hameçonnage)",
        "messages": {
            "collaborateurs": ("Objet : Vigilance - messages frauduleux\n\nDes messages frauduleux ont pu être envoyés depuis une "
                               "adresse de {organisation} le {date}. Ne cliquez sur aucun lien reçu de cette adresse et "
                               "signalez tout message suspect. {consignes}\nContact : {contact}."),
            "partenaires": ("Des messages frauduleux ont pu vous parvenir depuis une adresse de {organisation} le {date}. "
                            "N'ouvrez pas les liens ou pièces jointes et ne donnez suite à aucune demande de paiement. "
                            "Contact : {contact}."),
            "direction": ("Point de situation ({date} {heure}) : compte de messagerie compromis. Mesures : sessions révoquées, "
                          "mot de passe changé, règles de transfert supprimées. À décider : information des partenaires, "
                          "notification CNIL si des données personnelles ont fuité."),
        },
        "liste": ["Révoquer les sessions et changer le mot de passe du compte.", "Supprimer règles, transferts et délégations.",
                  "Lister les destinataires externes des messages envoyés pendant la compromission.",
                  "Prévenir la comptabilité (fraude au virement)."],
    },
    "fuite_donnees": {
        "libelle": "Fuite ou exfiltration de données",
        "messages": {
            "direction": ("Point de situation ({date} {heure}) : fuite de données suspectée. Données concernées : {services}. "
                          "Décisions attendues : notification CNIL (72 h), information des personnes, plainte."),
            "collaborateurs": ("Objet : Information sécurité\n\nUn incident touchant des données de {organisation} est en cours "
                               "d'analyse. Ne communiquez pas à l'extérieur. {consignes}\nContact : {contact}."),
        },
        "liste": ["Qualifier les données et les personnes concernées.", "Notification CNIL sous 72 h si données personnelles.",
                  "Conserver les preuves (journaux scellés)."],
    },
    "indisponibilite_si": {
        "libelle": "Indisponibilité majeure du système d'information",
        "messages": {
            "collaborateurs": ("Objet : Indisponibilité des services informatiques\n\nLes services suivants sont indisponibles "
                               "depuis le {date} {heure} : {services}. {consignes}\nProchain point : {contact}."),
            "direction": "Point de situation ({date} {heure}) : services indisponibles : {services}. Délai de reprise estimé : à compléter.",
        },
        "liste": ["Activer le plan de continuité.", "Informer les clients si un engagement de service est touché."],
    },
    "hameconnage_massif": {
        "libelle": "Campagne d'hameçonnage visant les collaborateurs",
        "messages": {
            "collaborateurs": ("Objet : Attention - campagne de messages frauduleux\n\nDes messages frauduleux imitant {services} "
                               "circulent depuis le {date}. Ne cliquez pas, ne saisissez aucun mot de passe et signalez-les. "
                               "Si vous avez saisi votre mot de passe, prévenez immédiatement : {contact}."),
        },
        "liste": ["Purger les messages reçus (recherche de contenu).", "Bloquer l'expéditeur et les URL.",
                  "Identifier les utilisateurs ayant cliqué (proxy, FortiGate) et leur proposer une confirmation."],
    },
}

# --------------------------------------------------------------------------- retour d'information infra
# Règle de corrélation fréquente -> action structurelle suggérée à l'équipe infrastructure.
SUGGESTIONS_REGLES = {
    "CR_CRED_ABUSE": "Renforcer le verrouillage de compte et la MFA sur les accès exposés ; revoir les comptes ciblés.",
    "CR_SPRAY_THEN_SUCCESS": "Imposer la MFA aux comptes ciblés ; vérifier la politique de mots de passe interdits.",
    "CR_M365_ACCOUNT_TARGETED": "Vérifier l'accès conditionnel (pays, authentification héritée) sur les comptes ciblés.",
    "CR_RISKY_USER_ENDPOINT_THREAT": "Traiter les détections ESET non remédiées ; vérifier la conformité des postes concernés.",
    "CR_EXPOSED_SERVICE": "Réduire l'exposition des services publiés (filtrage par pays, VPN, WAF).",
    "CR_PRIV_ESCALATION": "Rapprocher les ajouts aux groupes privilégiés du registre des changements.",
    "CR_LSASS_THEFT": "Activer la protection LSA (RunAsPPL) et Credential Guard sur les postes concernés.",
    "CR_PASSWORD_SPRAY_INTERNAL": "Identifier le poste source ; vérifier les comptes de service à mots de passe faibles.",
    "CR_ZEROLOGON": "Vérifier l'application du durcissement Netlogon (mode d'application) sur les contrôleurs de domaine.",
    "CR_RANSOMWARE": "Vérifier les sauvegardes hors ligne et la segmentation des postes touchés.",
    "CR_CREDUSE_ADMINSHARE": "Restreindre l'usage des partages administratifs (LAPS, pare-feu Windows).",
    "CR_DEFENSE_NEUTRALIZED": "Verrouiller la protection contre les modifications de l'antivirus.",
}


def regle_vers_playbook(regle):
    """Identifiant de règle oms-xdr -> identifiant de playbook (ou chaîne vide)."""
    r = (regle or "").strip().upper()
    for pid, pb in PLAYBOOKS.items():
        if r and r in pb["regles"]:
            return pid
    return ""


def titre_vers_playbook(titre):
    """Titre d'une définition d'alerte -> identifiant de playbook (ou chaîne vide)."""
    t = titre or ""
    for pid, pb in PLAYBOOKS.items():
        if pb.get("titres") and re.search(pb["titres"], t, re.I):
            return pid
    return ""


def titre_vers_confirmation(titre):
    """Titre d'une définition d'alerte -> type de confirmation utilisateur (ou chaîne vide)."""
    t = titre or ""
    for tid, c in CONFIRMATIONS.items():
        if re.search(c["titres"], t, re.I):
            return tid
    return ""


def verifier_catalogue():
    """Cohérence interne (utilisée par les tests et au démarrage) : liste des erreurs."""
    err = []
    for pid, pb in PLAYBOOKS.items():
        if pb.get("confirmation") and pb["confirmation"] not in CONFIRMATIONS:
            err.append(f"{pid} : type de confirmation inconnu {pb['confirmation']}")
        for n, niv in pb["niveaux"].items():
            if n not in NIVEAUX:
                err.append(f"{pid} : niveau {n} inconnu")
            for action, champ in niv["etapes"]:
                if action not in ACTIONS:
                    err.append(f"{pid}/{n} : action inconnue {action}")
                elif champ not in ("compte", "upn", "hote", "ip", "entite"):
                    err.append(f"{pid}/{n} : champ de cible inconnu {champ}")
        try:
            re.compile(pb.get("titres") or "x")
        except re.error as ex:
            err.append(f"{pid} : expression invalide ({ex})")
    for tid, c in CONFIRMATIONS.items():
        if c["playbook"] not in PLAYBOOKS:
            err.append(f"{tid} : playbook inconnu {c['playbook']}")
        if c["canal"] not in ("mail", "appel"):
            err.append(f"{tid} : canal inconnu {c['canal']}")
    for a, spec in ACTIONS.items():
        for e in spec.get("echeances", []):
            if e not in ("annuler", "rappeler"):
                err.append(f"{a} : mode d'échéance inconnu {e}")
        if spec.get("echeances") and not (0 < spec.get("duree_h", 0) <= spec.get("duree_max_h", 0)):
            err.append(f"{a} : durée par défaut ou maximale invalide")
    return err
