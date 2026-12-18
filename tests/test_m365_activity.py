"""Collecteur d'activite M365 : champs SharePoint / OneDrive et contexte de l'assistant, hors ligne.

Enregistrements 100 % synthetiques (example.com, RFC 5737). Aucun reseau, aucun secret."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
import os
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploye" / "sbin" / "omni-m365-activity"
HEREDOC = ROOT / "18-m365-activity.sh"
SECRET_TEXT = "texte-de-requete-fictif-a-ne-jamais-transmettre"
SECRET_ANSWER = "reponse-fictive-a-ne-jamais-transmettre"


@pytest.fixture()
def act(tmp_path, monkeypatch):
    env = tmp_path / "omni-m365"
    env.write_text("M365_TENANT_ID=tenant-fictif\nM365_CLIENT_ID=client-fictif\nM365_INTERNAL_DOMAINS=example.com\n")
    monkeypatch.setenv("OMNI_M365_ENV", str(env))
    monkeypatch.setenv("OMNI_M365_STATE", str(tmp_path / "state"))
    loader = importlib.machinery.SourceFileLoader("omni_m365_activity", str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _file_event(operation="FileDownloaded", workload="SharePoint", **extra):
    ev = {
        "Id": "00000000-0000-0000-0000-000000000001", "CreationTime": "2026-12-01T10:00:00",
        "Workload": workload, "Operation": operation, "UserId": "alice@example.com", "ClientIP": "203.0.113.7",
        "ResultStatus": "Succeeded", "ObjectId": "https://example.com/sites/finance/Shared Documents/plan.xlsx",
        "SiteUrl": "https://example.com/sites/finance/", "SourceFileName": "plan.xlsx",
        "SourceFileExtension": "XLSX", "SourceRelativeUrl": "sites/finance/Shared Documents",
        "UserAgent": "Mozilla/5.0 (synthetic)", "ApplicationDisplayName": "Microsoft Office", "ApplicationId": "app-0001",
        "EventSource": "SharePoint", "ListItemUniqueId": "item-0001", "ItemType": "File",
        "IsManagedDevice": True, "DeviceDisplayName": "ws-fin-042",
    }
    ev.update(extra)
    return ev


def _ai_event(act, **data):
    payload = {
        "AppHost": "Word", "ThreadId": "thread-0001",
        "Contexts": [{"Id": "https://example.com/sites/finance/plan.docx", "Type": "docx"}, {"Id": "ctx-2", "Type": "xlsx"}],
        "AccessedResources": [{"Name": "plan.docx", "SiteUrl": "https://example.com/sites/finance/", "Type": "File",
                               "Action": "Read", "Text": SECRET_TEXT}],
        "Messages": [{"Id": "m1", "isPrompt": True, "Text": SECRET_TEXT, "Content": SECRET_TEXT, "JailbreakDetected": False},
                     {"Id": "m2", "isPrompt": False, "Text": SECRET_ANSWER, "Body": SECRET_ANSWER}],
        "Prompt": SECRET_TEXT, "Response": SECRET_ANSWER,
    }
    payload.update(data)
    return {"Id": "00000000-0000-0000-0000-000000000009", "CreationTime": "2026-12-01T10:05:00Z",
            "Workload": "Assistant", "Operation": act.AI_OPERATION, "UserId": "bob@example.com",
            "ClientIP": "198.51.100.9", "ResultStatus": "Succeeded", act.AI_DATA_KEY: payload,
            "Prompt": SECRET_TEXT, "Text": SECRET_TEXT}


def test_les_champs_sharepoint_sont_projetes(act):
    msg = act.build_message(_file_event())
    assert msg["_event_action"] == "FileDownloaded" and msg["_m365_activity_class"] == "download"
    assert msg["_m365_site_url"] == "https://example.com/sites/finance/"
    assert msg["_m365_file_name"] == "plan.xlsx" and msg["_m365_file_ext"] == "xlsx"
    assert msg["_m365_user_agent"].startswith("Mozilla")
    assert msg["_m365_app_name"] == "Microsoft Office" and msg["_m365_app_id"] == "app-0001"
    assert msg["_m365_event_source"] == "SharePoint" and msg["_m365_client_kind"] == "browser"
    assert msg["_m365_managed_device"] == 1 and msg["_m365_device_name"] == "ws-fin-042"
    assert msg["_src_ip"] == "203.0.113.7"
    for retire in ("_m365_client_ip", "_m365_relative_url", "_m365_list_item_id", "_m365_item_type"):
        assert retire not in msg  # liste minimale : volume (plusieurs centaines de milliers de messages par semaine)
    assert msg["_user"] == "alice" and msg["timestamp"] > 0
    assert "_external_share" not in msg


def test_onedrive_et_extension_deduite_du_nom(act):
    ev = _file_event("FileSyncDownloadedFull", workload="OneDrive", SourceFileExtension=None, SourceFileName="Rapport.PDF")
    msg = act.build_message(ev)
    assert msg["_m365_activity_class"] == "sync" and msg["_m365_file_ext"] == "pdf"
    assert msg["_m365_workload"] == "OneDrive"


def test_champs_absents_ne_creent_pas_de_cles_vides(act):
    ev = {"Id": "x", "CreationTime": "2026-12-01T10:00:00", "Workload": "SharePoint", "Operation": "FileAccessed",
          "UserId": "alice@example.com"}
    msg = act.build_message(ev)
    assert msg["_m365_activity_class"] == "file_access"
    assert msg["_m365_site_url"] is None and msg["_m365_managed_device"] is None


def test_partage_nominatif_conserve_la_cible(act):
    ev = _file_event("SharingInvitationCreated", TargetUserOrGroupName="carol@partner.example.net", TargetUserOrGroupType="Guest")
    msg = act.build_message(ev)
    assert msg["_m365_activity_class"] == "share" and msg["_m365_target_type"] == "Guest"
    assert msg["_m365_target_name"] == "carol@partner.example.net"
    assert msg["_external_share"] == 1 and msg["_share_target"] == "carol@partner.example.net"  # comportement historique


def test_company_link_conserve_sans_partage_externe(act):
    for operation in ("CompanyLinkCreated", "CompanyLinkUsed"):
        msg = act.build_message(_file_event(operation))
        assert msg["_m365_link_scope"] == "organization" and msg["_m365_activity_class"] == "share"
        for interdit in ("_external_share", "_share_target", "_share_file", "alert_tag", "_alert_tag"):
            assert interdit not in msg, interdit
    assert "_external_share" not in act.enrich(_file_event("CompanyLinkCreated"))


def test_liens_anonymes_et_nominatifs_gardent_leur_detection(act):
    anonyme = act.build_message(_file_event("AnonymousLinkCreated", UserId="alice@example.com"))
    assert anonyme["_external_share"] == 1 and anonyme["_m365_link_scope"] == "anonymous"
    nominatif = act.build_message(_file_event("SecureLinkCreated", TargetUserOrGroupName="bob@example.com"))
    assert "_external_share" not in nominatif and nominatif["_m365_link_scope"] == "specific_people"
    systeme = act.build_message(_file_event("AnonymousLinkUsed", UserId="app@sharepoint"))
    assert "_external_share" not in systeme


def test_enrichissements_exchange_inchanges(act):
    ev = {"Id": "e1", "CreationTime": "2026-12-01T10:00:00", "Workload": "Exchange", "Operation": "New-InboxRule",
          "UserId": "alice@example.com", "Parameters": [{"Name": "ForwardTo", "Value": "eve@evil.example.net"}]}
    msg = act.build_message(ev)
    assert msg["_forward_external"] == 1 and msg["_fwd_target"] == "eve@evil.example.net"
    assert "_m365_activity_class" not in msg and "_m365_site_url" not in msg
    deleg = act.build_message({**ev, "Operation": "Add-MailboxPermission", "Parameters": [{"Name": "User", "Value": "bob"}]})
    assert deleg["_mailbox_deleg"] == 1


def test_assistant_contexte_seulement(act):
    msg = act.build_message(_ai_event(act))
    assert msg["_m365_activity_class"] == "ai_interaction"
    assert msg["_m365_ai_app_host"] == "Word"
    assert msg["_m365_ai_context_types"] == "docx, xlsx"
    assert "https://example.com/sites/finance/plan.docx" in msg["_m365_ai_context_ids"]
    assert msg["_m365_ai_resource_urls"] == "https://example.com/sites/finance/"
    assert msg["_m365_ai_resource_types"] == "File" and msg["_m365_ai_resource_count"] == 1
    assert msg["_m365_ai_message_count"] == 2 and msg["_m365_ai_flagged_count"] == 0
    assert msg["_m365_ai_thread_id"] == "thread-0001"


def test_assistant_jamais_le_texte_des_echanges(act):
    msg = act.build_message(_ai_event(act))
    brut = json.dumps(msg, ensure_ascii=False)
    assert SECRET_TEXT not in brut and SECRET_ANSWER not in brut
    # variantes : texte dans un contexte, une ressource, un message avec cles inattendues, valeur imbriquee
    piege = _ai_event(act, Contexts=[{"Id": "c1", "Type": "docx", "Content": SECRET_TEXT}],
                      AccessedResources=[{"SiteUrl": "https://example.com/s/", "Type": "File", "Body": SECRET_ANSWER}],
                      Messages=[{"Id": "m", "Prompt": SECRET_TEXT, "Message": {"Text": SECRET_ANSWER}}])
    brut = json.dumps(act.build_message(piege))
    assert SECRET_TEXT not in brut and SECRET_ANSWER not in brut


def test_garde_finale_retire_toute_cle_evoquant_un_contenu(act):
    ev = _file_event(Prompt=SECRET_TEXT)
    msg = act.build_message(ev)
    assert not any(act.FORBIDDEN_KEY.search(k) for k in msg)
    # les cles legitimes (contexte, message_count) ne sont pas confondues avec un contenu
    assert not act.FORBIDDEN_KEY.search("_m365_ai_context_types")
    assert not act.FORBIDDEN_KEY.search("_m365_ai_message_count")
    assert act.FORBIDDEN_KEY.search("_m365_prompt_text") and act.FORBIDDEN_KEY.search("response")


def test_assistant_donnees_malformees(act):
    ev = _ai_event(act)
    ev[act.AI_DATA_KEY] = "n'importe quoi"
    msg = act.build_message(ev)
    assert msg["_m365_ai_message_count"] == 0 and msg["_m365_ai_app_host"] is None
    ev[act.AI_DATA_KEY] = {"Contexts": "x", "Messages": [None, 3, {"JailbreakDetected": "True"}], "AccessedResources": [[]]}
    msg = act.build_message(ev)
    assert msg["_m365_ai_message_count"] == 1 and msg["_m365_ai_flagged_count"] == 1


def test_listes_et_valeurs_bornees(act):
    ev = _ai_event(act, Contexts=[{"Id": f"id-{i}", "Type": f"t{i}"} for i in range(50)])
    msg = act.build_message(ev)
    assert len(msg["_m365_ai_context_ids"].split(", ")) == act.MAX_LIST
    long = act.build_message(_file_event(UserAgent="x" * 5000, SourceFileName="n" * 900))
    assert len(long["_m365_user_agent"]) == 160 and len(long["_m365_file_name"]) == 255


def test_famille_du_client_distingue_synchro_navigateur_automate(act):
    cas = {
        "Mozilla/5.0 (Windows NT 10.0) Edg/120": "browser",
        "Microsoft SkyDriveSync 24.1 ship; Windows NT 10.0": "sync_client",
        "Microsoft Office/16.0 (Windows NT 10.0)": "office_client",
        "python-requests/2.31": "api_client",
        "NONISV|Vendor|App/1.0": "api_client",
        "quelque-chose-d-autre": "other",
    }
    for agent, attendu in cas.items():
        assert act.build_message(_file_event(UserAgent=agent))["_m365_client_kind"] == attendu, agent
    assert act.build_message(_file_event(UserId="app@sharepoint"))["_m365_client_kind"] == "service"
    assert act.build_message(_file_event(UserAgent=None))["_m365_client_kind"] is None


def test_partages_tous_types_conservent_le_destinataire_sans_drapeau_externe(act):
    ops = ["SharingSet", "SharingInheritanceBroken", "SharingRevoked", "AddedToGroup", "RemovedFromSecureLink",
           "AccessRequestCreated", "SecureLinkUsed", "CompanyLinkUsed"]
    for operation in ops:
        ev = _file_event(operation, TargetUserOrGroupName="bob@example.com", TargetUserOrGroupType="Member",
                         UniqueSharingId="share-0001", SharingType="Edit", SourceRelativeUrl="sites/finance/Docs")
        msg = act.build_message(ev)
        assert msg["_m365_activity_class"] == "share", operation
        assert msg["_m365_target_name"] == "bob@example.com" and msg["_m365_target_type"] == "Member"
        assert msg["_m365_target_external"] == 0
        assert msg["_m365_sharing_id"] == "share-0001" and msg["_m365_permission"] == "Edit"
        assert msg["_m365_relative_url"] == "sites/finance/Docs" and msg["_m365_file_name"] == "plan.xlsx"
        assert "_external_share" not in msg and "_share_target" not in msg


def test_destinataire_externe_decrit_sans_creer_d_alerte(act):
    msg = act.build_message(_file_event("SharingSet", TargetUserOrGroupName="carol@partner.example.net", TargetUserOrGroupType="Guest"))
    assert msg["_m365_target_external"] == 1
    assert "_external_share" not in msg  # SharingSet n'etait pas dans la liste de detection historique
    groupe = act.build_message(_file_event("AddedToGroup", TargetUserOrGroupName="Finance Members", TargetUserOrGroupType="SharePointGroup"))
    assert groupe["_m365_target_external"] is None and groupe["_m365_target_type"] == "SharePointGroup"


def test_utilisation_de_lien_porte_l_utilisateur_qui_l_utilise(act):
    msg = act.build_message(_file_event("SecureLinkUsed", UserId="dave@example.com"))
    assert msg["_user"] == "dave" and msg["_upn"] == "dave@example.com"


def test_suppressions_fichiers_et_dossiers(act):
    for operation in ("FileRecycled", "FileDeletedFirstStageRecycleBin", "FileVersionsAllDeleted", "FolderRecycled", "FolderDeleted"):
        for workload in ("OneDrive", "SharePoint"):
            ev = _file_event(operation, workload=workload, SourceRelativeUrl="sites/finance/Docs")
            msg = act.build_message(ev)
            assert msg["_m365_activity_class"] == "delete", operation
            assert msg["_m365_file_name"] == "plan.xlsx" and msg["_m365_site_url"].startswith("https://example.com/")
            assert msg["_m365_relative_url"] == "sites/finance/Docs"
            assert msg["_user"] == "alice" and msg["_object"].endswith("plan.xlsx")


def test_chemin_relatif_reserve_aux_partages_et_suppressions(act):
    for operation in ("FileDownloaded", "FileAccessed", "FileSyncUploadedFull"):
        msg = act.build_message(_file_event(operation, SourceRelativeUrl="sites/finance/Docs", UniqueSharingId="x", SharingType="Edit"))
        assert "_m365_relative_url" not in msg and "_m365_sharing_id" not in msg and "_m365_permission" not in msg


def test_elements_de_messagerie_minimises(act):
    ev = {"Id": "x", "CreationTime": "2026-12-01T10:00:00", "Workload": "Exchange", "Operation": "HardDelete",
          "UserId": "alice@example.com", "ClientIP": "203.0.113.7", "ObjectId": "\\Inbox\\Projet confidentiel",
          "Folder": {"Path": "\\Inbox\\Secret"},
          "AffectedItems": [{"Subject": "sujet-fictif-confidentiel", "ParentFolder": {"Path": "\\Inbox"}, "InternetMessageId": "<id1@example.com>"},
                            {"Subject": "autre-sujet-fictif"}]}
    for operation in ("HardDelete", "SoftDelete", "MoveToDeletedItems"):
        msg = act.build_message({**ev, "Operation": operation})
        assert msg["_m365_activity_class"] == "mail_delete" and msg["_m365_item_count"] == 2
        assert msg["_user"] == "alice" and msg["_event_action"] == operation
        assert msg.get("_object") is None
        brut = json.dumps(msg)
        for secret in ("sujet-fictif", "autre-sujet", "Secret", "Projet confidentiel", "id1@example.com"):
            assert secret not in brut
    assert act.build_message({**ev, "Operation": "New-InboxRule"}).get("_object") == ev["ObjectId"]  # autres operations inchangees


def test_appareil_et_plateforme_pour_la_liaison_d_identite(act):
    msg = act.build_message(_file_event(Platform="WinDesktop"))
    assert msg["_m365_platform"] == "WinDesktop" and msg["_m365_device_name"] == "ws-fin-042"
    assert msg["_m365_managed_device"] == 1 and msg["_upn"] == "alice@example.com"

def test_message_serialisable_gelf(act):
    for ev in (_file_event(), _ai_event(act)):
        msg = {k: v for k, v in act.build_message(ev).items() if v is not None}
        assert json.loads(json.dumps(msg))["version"] == "1.1"
        assert all(k.startswith("_") or k in ("version", "host", "short_message", "timestamp") for k in msg)


def test_collecteur_sans_client_d_ecriture_hors_abonnement(act):
    source = SCRIPT.read_text(encoding="utf-8")
    # POST autorise : signature de req(), demarrage d'abonnement (existant) et envoi GELF ; rien d'autre.
    for line in (l for l in source.splitlines() if '"POST"' in l):
        assert any(k in line for k in ('method == "POST"', "subscriptions/start", "conn.request(")), line
    for interdit in ("PUT", "DELETE", "PATCH"):
        assert f'"{interdit}"' not in source
def test_copie_embarquee_dans_l_installeur_identique(act):
    """18-m365-activity.sh installe le meme code que deploye/sbin (deux copies, une seule verite)."""
    texte = HEREDOC.read_text(encoding="utf-8")
    debut = texte.index("<<'PYEOF'\n") + len("<<'PYEOF'\n")
    fin = texte.index("\nPYEOF\n", debut) + 1
    assert texte[debut:fin] == SCRIPT.read_text(encoding="utf-8")
def test_epoch_date_naive_est_utc_sous_fuseau_local(act):
    old = os.environ.get("TZ")
    os.environ["TZ"] = "Europe/Paris"; time.tzset()
    try:
        assert act.epoch("2026-12-01T10:00:00") == 1796119200.0
        assert act.epoch("2026-12-01T10:00:00Z") == 1796119200.0
        assert act.epoch("2026-12-01T10:00:00.123456") == 1796119200.0
        assert act.epoch("2026-12-01T11:00:00.5+01:00") == 1796119200.0
        assert act.epoch("2026-07-01T10:00:00") == 1782900000.0  # ete : meme valeur UTC, sans decalage de 2 h
    finally:
        if old is None: os.environ.pop("TZ", None)
        else: os.environ["TZ"] = old
        time.tzset()
def test_invite_externe_reconnu_meme_avec_le_domaine_du_tenant(act, monkeypatch):
    monkeypatch.setattr(act, "INTERNAL", ["example.com", "contoso.onmicrosoft.com"])
    guest = "bob_gmail.com#ext#@contoso.onmicrosoft.com"
    assert act.is_external(guest) and act.is_external("i:0#.f|membership|" + guest)
    assert not act.is_external("i:0#.f|membership|alice@example.com")
    assert not act.is_external("carol@contoso.onmicrosoft.com")
    ev = _file_event("SharingInvitationCreated", TargetUserOrGroupName=guest)
    msg = act.build_message(ev)
    assert msg["_m365_target_external"] == 1 and msg["_external_share"] == 1
def test_enregistrements_mal_formes_ignores_sans_bloquer_le_lot(act, monkeypatch):
    sent = []
    monkeypatch.setattr(act, "gelf", lambda m: sent.append(m))
    bad = [_file_event(Operation=["x"]), _file_event(UserId=123), _file_event(UserAgent=5),
           _file_event(CreationTime="hier"), _file_event(CreationTime=12), "texte", {"Id": "sans-date"}]
    assert act.send_events(bad + [_file_event()]) == 1 and len(sent) == 1
def test_trois_echecs_gelf_consecutifs_interrompent(act, monkeypatch):
    def down(m): raise OSError("refus")
    monkeypatch.setattr(act, "gelf", down)
    with pytest.raises(act.GelfDown):
        act.send_events([_file_event() for _ in range(5)])
class _Resp(io.BytesIO):
    headers = {}
def _run_main(act, monkeypatch, blob, gelf):
    def fake_req(tok, url, method="GET"):
        if "subscriptions/content" in url: return _Resp(json.dumps([{"contentId": "c1", "contentUri": "blob://1"}]).encode())
        if blob is None: raise OSError("blob illisible")
        return _Resp(json.dumps(blob).encode())
    monkeypatch.setattr(act, "token", lambda: "t")
    monkeypatch.setattr(act, "ensure_subscriptions", lambda tok: None)
    monkeypatch.setattr(act, "req", fake_req)
    monkeypatch.setattr(act, "gelf", gelf)
    try: act.main()
    except act.GelfDown: pass
    return json.load(open(act.STATE_FILE))["seen"]
def test_blob_marque_vu_seulement_apres_lecture_et_envoi(act, monkeypatch):
    assert _run_main(act, monkeypatch, [_file_event()], lambda m: None) == ["c1"]
def test_blob_illisible_ou_graylog_arrete_n_est_pas_marque_vu(act, monkeypatch):
    assert _run_main(act, monkeypatch, None, lambda m: None) == []
    def down(m): raise OSError("refus")
    assert _run_main(act, monkeypatch, [_file_event() for _ in range(4)], down) == []
def test_etat_tronque_les_plus_anciens_identifiants(act):
    st = {"seen": [f"id{i}" for i in range(5100)]}
    act.save_state(st)
    assert st["seen"][0] == "id100" and st["seen"][-1] == "id5099" and len(st["seen"]) == 5000


def test_gelf_une_connexion_par_message_fermee(act, monkeypatch):
    """Regression du 17/12/2026 : avec une connexion reutilisee, l'input GELF HTTP en reception par lots
    concatene les corps jusqu'a 64 Ko puis jette tout. Chaque message doit avoir sa connexion, fermee."""
    import http.server
    import threading
    vus = []
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # le serveur accepterait le keep-alive : c'est au client de fermer
        def do_POST(self):
            corps = self.rfile.read(int(self.headers["Content-Length"]))
            vus.append((self.client_address[1], self.headers.get("Connection"), json.loads(corps)["short_message"]))
            self.send_response(202); self.send_header("Content-Length", "0"); self.end_headers()
        def log_message(self, *a): pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(act, "GELF", f"http://127.0.0.1:{srv.server_address[1]}/gelf")
        assert act.send_events([_file_event() for _ in range(3)]) == 3
    finally:
        srv.shutdown(); srv.server_close()
    assert len(vus) == 3
    assert len({port for port, _, _ in vus}) == 3, "connexion reutilisee"
    assert all((c or "").lower() == "close" for _, c, _ in vus)

def test_gelf_statut_http_en_erreur_leve(act, monkeypatch):
    import http.server
    import threading
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(400); self.send_header("Content-Length", "0"); self.end_headers()
        def log_message(self, *a): pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setattr(act, "GELF", f"http://127.0.0.1:{srv.server_address[1]}/gelf")
        with pytest.raises(RuntimeError):
            act.gelf(act.build_message(_file_event()))
    finally:
        srv.shutdown(); srv.server_close()


def test_un_enregistrement_deja_envoye_est_ignore(act, monkeypatch):
    envoyes, records = [], {}
    monkeypatch.setattr(act, "gelf", envoyes.append)  # jamais de vrai envoi GELF dans un test
    ev = _file_event()
    assert act.send_events([ev, dict(ev)], records) == 1
    assert act.send_events([dict(ev)], records) == 0
    assert len(envoyes) == 1 and list(records) == [ev["Id"]] and act.STATS["doublons"] == 2


def test_le_meme_enregistrement_dans_deux_blocs_n_est_envoye_qu_une_fois(act, monkeypatch):
    envoyes = []
    blocs = iter(["c1", "c2"])
    def fake_req(tok, url, method="GET"):
        if "subscriptions/content" in url:
            return _Resp(json.dumps([{"contentId": next(blocs), "contentUri": "blob://x"}]).encode())
        return _Resp(json.dumps([_file_event()]).encode())
    monkeypatch.setattr(act, "token", lambda: "t")
    monkeypatch.setattr(act, "ensure_subscriptions", lambda tok: None)
    monkeypatch.setattr(act, "req", fake_req)
    monkeypatch.setattr(act, "CONTENT_TYPES", ["Audit.SharePoint"])
    monkeypatch.setattr(act, "gelf", envoyes.append)
    act.main()
    act.main()
    etat = json.load(open(act.STATE_FILE))
    assert len(envoyes) == 1 and etat["seen"] == ["c1", "c2"] and list(etat["records"]) == [_file_event()["Id"]]


def test_un_enregistrement_non_envoye_n_est_pas_memorise(act, monkeypatch):
    records = {}
    def down(m): raise OSError("refus")
    monkeypatch.setattr(act, "gelf", down)
    with pytest.raises(act.GelfDown):
        act.send_events([_file_event(Id=f"id-{i}") for i in range(4)], records)
    assert records == {}


def test_les_identifiants_expirent_apres_48_heures(act):
    now = 1_000_000.0
    recs = {"recent": now - 3600, "vieux": now - 49 * 3600, "invalide": "x"}
    assert act.prune_records(recs, now) == {"recent": now - 3600}
    assert act.prune_records(None, now) == {}
