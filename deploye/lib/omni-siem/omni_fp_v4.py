# -*- coding: utf-8 -*-
# =============================================================================
# omni_fp_v4 : signatures EXACTES de faux positifs appliquées au niveau du tri (omni-alert-triage),
# même esprit que les règles Graylog omni-fp-* (compte + machine + processus).
#
# Les signatures sont propres au site : elles sont déclarées dans la configuration du site,
# /etc/omni-siem/fp-signatures.json (variable OMNI_FP_V4_FICHIER), relue à chaud quand le fichier
# change. Sans fichier, ou si le fichier est invalide : aucune signature, toutes les alertes suivent
# le tri habituel (comportement sûr). Modèle : triage/fp-signatures.example.json.
#
# Garde-fous (appliqués par omni-alert-triage, pas seulement ici) :
#   - jamais sur une alerte CRITIQUE ni sur une kill-chain (le tri teste ces cas AVANT) ;
#   - l'alerte n'est écartée que si TOUS les événements déclencheurs joints (backlog) correspondent à
#     la MÊME signature ET que le nombre réel d'occurrences (count()) est entièrement couvert par ce backlog :
#     un seul événement non reconnu ou non vu -> l'alerte part comme avant ;
#   - la décision est tracée dans le SIEM (triage_decision=drop, triage_reason=fp_v4:<id>) et comptée dans
#     le récapitulatif quotidien (« Activité légitime connue écartée »). L'événement Graylog reste en console.
# Retour : OMNI_FP_V4=0 dans /etc/omni-alert-triage.env (relu à chaque alerte), ou retrait du fichier.
#
# Types de signature (champ « type » de chaque entrée) :
#   dns_requete_hotes : requête DNS vers un domaine RÉSERVÉ (RFC 2606 / RFC 6761 : example.com,
#                       example.net, example.org, *.example, *.test, *.invalid, *.localhost) émise par
#                       une des adresses sources listées (tests de connectivité de scripts internes).
#                       Paramètres : domaines, ip_sources.
#   attache_jvm       : Sysmon 8 (CreateRemoteThread) java -> java, même binaire, compte attendu, jamais
#                       vers LSASS (API d'attache HotSpot : jcmd, jstack, agents d'IDE ou de build).
#                       Paramètres : hotes = {nom court: {comptes: [...], binaire: chemin}}.
#   tache_pdf24_menu  : tâche planifiée « \PDF24 Explorer menu <pid>-<n> » créée par le compte machine,
#                       commande et arguments exacts de PDF24 Creator installé dans Program Files.
#                       Aucun paramètre.
# =============================================================================
import ipaddress
import json
import os
import re
import sys

FICHIER = os.environ.get("OMNI_FP_V4_FICHIER", "/etc/omni-siem/fp-signatures.json")
W = "winlogbeat_winlog_event_data_"
SIGNATURES = []   # signatures actives (mises à jour en place au rechargement)
LIBELLES = {}     # id -> libellé (récapitulatif quotidien)
_ETAT = {"cle": "non chargé"}
_ID = re.compile(r"^[a-z0-9_]{3,64}$")
_RESERVES = ("example.com", "example.net", "example.org")
_SUFFIXES_RESERVES = (".example", ".test", ".invalid", ".localhost")


def _g(m, *keys):
    for k in keys:
        v = m.get(k)
        if v not in (None, "", "-"):
            return str(v)
    return ""


def _low(s):
    return str(s or "").strip().lower()


def _host_court(m):
    return _low(_g(m, "host", "winlogbeat_host_name", "source")).split(".")[0]


def _event_id(m):
    return _g(m, "winlogbeat_winlog_event_id", "winlogbeat_event_code", "event_id", "EventID")


def _domaine_reserve(d):
    return d in _RESERVES or d.endswith(_SUFFIXES_RESERVES) or any(d.endswith("." + r) for r in _RESERVES)


# --- dns_requete_hotes ------------------------------------------------------------------------------------
def _dns_requete_hotes(spec):
    domaines = {_low(d).rstrip(".") for d in spec.get("domaines", [])}
    if not domaines or not all(_domaine_reserve(d) for d in domaines):
        raise ValueError("domaines : liste non vide de domaines réservés (RFC 2606 / RFC 6761) attendue")
    sources = {str(ipaddress.ip_address(str(ip).strip())) for ip in spec.get("ip_sources", [])}
    if not sources:
        raise ValueError("ip_sources : au moins une adresse attendue")

    def f(m):
        return (_low(_g(m, "qname", "dns_query", "dns_domain")).rstrip(".") in domaines
                and _g(m, "src_ip", "srcip") in sources)
    return f


# --- attache_jvm ----------------------------------------------------------------------------------------
def _attache_jvm(spec):
    hotes = {}
    for hote, regle in (spec.get("hotes") or {}).items():
        comptes = {_low(c) for c in regle.get("comptes", []) if str(c).strip()}
        binaire = _low(regle.get("binaire"))
        if not comptes or not binaire.endswith("\\java.exe"):
            raise ValueError(f"hotes.{hote} : comptes non vides et binaire « ...\\java.exe » attendus")
        hotes[_low(hote).split(".")[0]] = (comptes, binaire)
    if not hotes:
        raise ValueError("hotes : au moins un hôte attendu")

    def f(m):
        if _event_id(m) != "8":
            return False
        regle = hotes.get(_host_court(m))
        if not regle:
            return False
        comptes, binaire = regle
        src, tgt = _low(m.get(W + "SourceImage")), _low(m.get(W + "TargetImage"))
        return (src == binaire and tgt == binaire and _low(m.get(W + "SourceUser")) in comptes
                and "lsass" not in tgt)
    return f


# --- tache_pdf24_menu -----------------------------------------------------------------------------------
_RX_PDF24 = re.compile(r"^\\PDF24 Explorer menu (\d+-\d+)$")
_RX_OFFENSIF = re.compile(r"http|powershell|cmd\.exe|mshta|rundll32|regsvr32|certutil|bitsadmin|-enc|frombase64|\\temp\\", re.I)
_PDF24_EXE = "C:\\Program Files\\PDF24\\pdf24-ExplorerMenu.exe"


def _tache_pdf24_menu(spec):
    def f(m):
        mn = _RX_PDF24.match(_g(m, W + "TaskName"))
        if not mn:
            return False
        sujet = _low(m.get(W + "SubjectUserName"))
        if not sujet.endswith("$") or sujet[:-1] != _host_court(m):
            return False
        tc = str(m.get(W + "TaskContent") or "")
        i = tc.find("<Actions")
        actions = tc[i:] if i >= 0 else ""
        execs = re.findall(r"<Exec>(.*?)</Exec>", actions, re.S)
        if len(execs) != 1 or "<ComHandler" in actions:
            return False
        cmd = re.findall(r"<Command>(.*?)</Command>", execs[0], re.S)
        arg = re.findall(r"<Arguments>(.*?)</Arguments>", execs[0], re.S)
        if cmd != [_PDF24_EXE]:
            return False
        attendu = 'registerUser -log "C:\\Users\\Public\\pdf24-explorermenu-' + mn.group(1) + '.log"'
        if arg != [attendu] and arg != [attendu.replace('"', "&quot;")]:
            return False
        return not _RX_OFFENSIF.search(actions.replace(cmd[0], "").replace(arg[0], ""))
    return f


TYPES = {"dns_requete_hotes": _dns_requete_hotes, "attache_jvm": _attache_jvm, "tache_pdf24_menu": _tache_pdf24_menu}


def _construire(spec):
    sid, typ = str(spec.get("id", "")), str(spec.get("type", ""))
    if not _ID.match(sid):
        raise ValueError(f"identifiant invalide : {sid!r}")
    if typ not in TYPES:
        raise ValueError(f"{sid} : type inconnu {typ!r} (types : {', '.join(sorted(TYPES))})")
    tag = str(spec.get("tag", "")).strip().lower()
    if not tag:
        raise ValueError(f"{sid} : tag (alert_tag de la détection) obligatoire")
    return {"id": sid, "type": typ, "tag": tag, "libelle": str(spec.get("libelle") or sid), "f": TYPES[typ](spec)}


def charger(force=False):
    """(Re)charge les signatures du site si le fichier a changé. Toute erreur -> aucune signature."""
    try:
        st = os.stat(FICHIER)
        cle = (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        cle = None
    if not force and cle == _ETAT["cle"]:
        return
    _ETAT["cle"] = cle
    nouvelles = []
    if cle is not None:
        try:
            with open(FICHIER, encoding="utf-8") as fh:
                data = json.load(fh)
            ids = set()
            for spec in data.get("signatures", []):
                sig = _construire(spec)
                if sig["id"] in ids:
                    raise ValueError(f"identifiant en double : {sig['id']}")
                ids.add(sig["id"])
                nouvelles.append(sig)
        except Exception as ex:  # fichier invalide : aucune signature (les alertes partent comme avant)
            print(f"[fp_v4] {FICHIER} invalide ({ex}) : aucune signature active", file=sys.stderr, flush=True)
            nouvelles = []
    SIGNATURES[:] = nouvelles
    LIBELLES.clear()
    LIBELLES.update({s["id"]: s["libelle"] for s in nouvelles})


def signature_message(m):
    """Signature reconnue pour UN message (dict de champs) ou None."""
    tag = _low(m.get("alert_tag"))
    for s in SIGNATURES:
        if tag and tag != s["tag"]:
            continue
        try:
            if s["f"](m):
                return s
        except Exception:
            continue
    return None


def signature_alerte(backlog_msgs, count_reel, count_ok):
    """Signature commune à TOUS les messages du backlog, si le backlog couvre tout le volume réel."""
    charger()
    msgs = [m for m in (backlog_msgs or []) if isinstance(m, dict)]
    if not msgs or not count_ok or not SIGNATURES:
        return None
    try:
        if int(count_reel) > len(msgs) or int(count_reel) < 1:
            return None
    except Exception:
        return None
    ids = set()
    for m in msgs:
        s = signature_message(m)
        if not s:
            return None
        ids.add(s["id"])
    if len(ids) != 1:
        return None
    return next(s for s in SIGNATURES if s["id"] in ids)


charger()
