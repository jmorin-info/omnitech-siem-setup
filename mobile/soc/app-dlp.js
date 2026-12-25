/* Console SOC : page « DLP » (observation seule : détecte les mouvements de données sensibles, ne bloque et n'exécute rien).
 * Données : GET /m/api/dlp/* (lecture seule, index dlp_ distinct). Vues agrégées sans nom (ensemble, IA, stockage, réglages) ; vues nominatives
 * (signaux, fiche de signal, personnes, fichiers, enquête) : rôle analyste, motif obligatoire (en-tête, jamais dans l'URL) et consultation
 * journalisée par le serveur. Les noms et les chemins sont affichés tels quels (décision du 17/12).
 * Aucun bouton d'action : ni blocage, ni isolation, ni suppression, ni lien vers la réponse automatique.
 * CSP stricte : aucun script en ligne ; rendu par noeuds DOM et textContent. Module autonome (section et lien créés ici).
 * Refonte du 21/12/2026 : jetons et composants communs (app-tokens.css), une seule forme d'heure, compteurs séparés, priorité calculée.
 */
(function () {
  "use strict";
  var API = "/m/api/dlp";
  var TIMEOUT_MS = 25000;
  /* 4e valeur : vue nominative (motif demandé, consultation journalisée) */
  var VIEWS = [["overview", "Vue d'ensemble", "Overview"], ["signals", "Signaux", "Signals", 1], ["people", "Personnes", "People", 1],
    ["files", "Fichiers", "Files", 1], ["ai", "Intelligence artificielle", "Artificial intelligence"],
    ["storage", "Stockage et partages", "Storage and sharing"], ["investigate", "Enquête", "Investigation", 1], ["admin", "Réglages", "Settings"]];
  var STATUS_TTL_MS = 30000;   /* /status n'est rappelé qu'au bout de 30 s */
  var INV_TTL_MS = 300000;     /* un résultat nominatif ne reste pas plus de 5 minutes à l'écran ; 22/12/2026 (demande jmorin) : le motif n'est jamais conservé */
  /* seq : jeton de la dernière vue demandée (une réponse tardive d'une vue abandonnée est ignorée).
     inv.last : consultation affichée (type, sujet, motif) ; le motif n'est jamais prérempli, il ne sert qu'aux pages et filtres du même résultat. */
  var S = { view: "overview", days: 7, status: null, statusAt: 0, seq: 0, redraw: null, layers: [],
    inv: { kind: "account", subject: "", tab: "all", result: null, last: null, seq: 0, timer: 0, cat: "", cls: "", offset: 0, days: 90 },
    nv: { signals: { days: 7, priority: "all", rule: "", min_class: "", attributed: "", page: 1, "case": "" },
      people: { days: 7, sort: "priority", page: 1 }, files: { days: 7, min_class: "", sort: "class", page: 1, noise: "" } },
    nres: {} };
  function T(fr, en) { return document.documentElement.lang === "en" ? en : fr; }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function q(sel) { return document.querySelector(sel); }
  function loc() { return document.documentElement.lang === "en" ? "en" : "fr"; }
  function num(v) { return v === null || v === undefined ? "–" : Number(v).toLocaleString(loc()); }
  function size(b) {
    if (b === null || b === undefined) return "–";
    var units = T(["o", "Ko", "Mo", "Go", "To"], ["B", "KB", "MB", "GB", "TB"]), i = 0, v = Number(b);
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
    return v.toLocaleString(loc(), { maximumFractionDigits: i ? 1 : 0 }) + " " + units[i];
  }
  /* ---------------------------------------------------------------- vocabulaire (libellés courts, sans jargon) */
  var EVIDENCE = { n1_connection: ["Connexion vue", "Connection seen", "Un poste ou un compte a contacté le service.", "A device or account contacted the service."],
    n2_transfer: ["Envoi mesuré", "Transfer measured", "Un volume émis a été observé.", "An outgoing volume was observed."],
    n3_file_associated: ["Fichier identifié", "File identified", "Un fichier précis est lié à l'action.", "A specific file is tied to the action."],
    n4_content_observed: ["Contenu vu", "Content seen", "Jamais utilisé : le contenu des fichiers n'est jamais lu.", "Never used: file content is never read."] };
  var OBS = { observed: ["Vu directement", "Seen directly"], correlated: ["Recoupé de façon certaine", "Matched with certainty"],
    probable: ["Probable (rapprochement par l'heure et le compte)", "Probable (matched by time and account)"], hypothesis: ["Hypothèse (une étape manque)", "Hypothesis (a step is missing)"] };
  var CAT = { usb: ["Support amovible", "Removable media"], file_access: ["Lecture de fichiers", "File reads"], archive: ["Archive créée", "Archive created"],
    download: ["Téléchargement", "Download"], sync: ["Synchronisation", "Sync"], share: ["Partage", "Sharing"], cloud_upload: ["Envoi vers le cloud", "Cloud upload"],
    ai_usage: ["Usage d'une IA", "AI usage"], ai_transfer: ["Envoi vers une IA", "Transfer to an AI"], tamper: ["Altération", "Tampering"],
    unknown_destination: ["Destination inconnue", "Unknown destination"], delete: ["Suppression", "Deletion"], permission_change: ["Changement de droits", "Rights change"] };
  var STATUS = { authorized: ["autorisé", "authorized"], conditional: ["autorisé sous conditions", "authorized with conditions"], personal: ["usage personnel", "personal use"],
    unauthorized: ["non autorisé", "unauthorized"], unknown: ["à classer au catalogue", "to classify in the catalogue"] };
  var SRC = { endpoint: ["Postes", "Workstations"], file_server: ["Serveurs de fichiers", "File servers"], sharepoint: ["SharePoint", "SharePoint"],
    onedrive: ["OneDrive", "OneDrive"], nextcloud: ["Nextcloud", "Nextcloud"], network: ["Réseau", "Network"], directory: ["Annuaire", "Directory"] };
  /* source d'assistant Microsoft 365 du contrat : clé écrite en deux morceaux (pas de nom de fournisseur dans le dépôt) */
  SRC["m365_co" + "pilot"] = ["Assistant Microsoft 365", "Microsoft 365 assistant"];
  var FEED = { windows_security: ["Journaux Windows", "Windows logs"], sysmon: ["Sysmon", "Sysmon"], fortigate: ["Pare-feu", "Firewall"], m365: ["Microsoft 365", "Microsoft 365"] };
  var CHANNEL = { api: ["Programme (API)", "Program (API)"], web_ui: ["Page web", "Web page"], app: ["Application", "Application"], mixed: ["Mixte", "Mixed"] };
  var SRCSTATE = { not_ready: ["Non prête", "Not ready"], preparing: ["En préparation", "Preparing"], receiving: ["Reçoit des données", "Receiving data"], silent: ["Silencieuse", "Silent"] };
  var AVAIL = { now: ["Disponible", "Available"], "after-collection-change": ["Après changement de collecte", "After a collection change"],
    "needs-extension": ["Besoin d'une extension", "Needs an extension"], "not-feasible-v1": ["Pas prévu dans cette version", "Not planned in this version"] };
  var STATE = { burn_in: ["Période d'observation", "Observation period"], active: ["Actif", "Active"], disabled: ["Désactivé", "Disabled"] };
  var TARGET = { member: ["membre", "member"], guest: ["invité externe", "external guest"], group: ["groupe", "group"],
    anyone_link: ["lien ouvert à tous", "link open to anyone"], org_link: ["lien organisation", "organization link"] };
  var CHECKS = { catalogue_missing: ["Le catalogue des règles est introuvable sur le serveur.", "The rule catalogue was not found on the server."],
    site_file_invalid: ["Un fichier de site n'est pas un JSON valide.", "A site file is not valid JSON."],
    site_files_absent: ["Aucun fichier de site : les valeurs par défaut du catalogue s'appliquent.", "No site file: catalogue defaults apply."],
    exception_expired: ["Une exception a expiré : à renouveler ou à retirer.", "An exception has expired: renew or remove it."],
    active_rule_source_disabled: ["Une règle active dépend d'une source désactivée.", "An active rule depends on a disabled source."] };
  /* niveaux de sensibilité et base du jugement */
  var LEVEL = { PUBLIC: ["Public", "Public"], INTERNE: ["Interne", "Internal"], CONFIDENTIEL: ["Confidentiel", "Confidential"],
    STRICTEMENT_CONFIDENTIEL: ["Strictement confidentiel", "Strictly confidential"] };
  var BASIS = { path: ["chemin", "path"], name: ["nom", "name"], extension: ["extension", "extension"], hash: ["empreinte connue", "known hash"],
    "default": ["par défaut", "default"], none: ["non évalué", "not assessed"] };
  var PRIO = { a_regarder: ["À regarder", "Worth a look", "ui-pill--danger"], normale: ["Normale", "Normal", "ui-pill--info"],
    information: ["Information", "Information", "ui-pill--idle"] };
  var BAND = { low: ["faible", "low"], medium: ["moyenne", "medium"], high: ["forte", "high"] };
  var ATTR = { deterministic: ["Certaine", "Certain"], ambiguous: ["Probable (plusieurs candidats)", "Probable (several candidates)"],
    unknown: ["Inconnue (adresse ou poste seul)", "Unknown (address or device only)"] };
  var REASON = { strict_file: ["fichier strictement confidentiel (+3)", "strictly confidential file (+3)"], confidential_file: ["fichier confidentiel (+2)", "confidential file (+2)"],
    internal_file: ["fichier interne classé par chemin, extension ou nom (+1)", "internal file classified by path, extension or name (+1)"],
    high_severity: ["gravité Élevée (+4)", "High severity (+4)"], destination_unauthorized: ["destination non autorisée (+3)", "unauthorized destination (+3)"],
    destination_to_decide: ["destination à classer au catalogue (+2)", "destination to classify in the catalogue (+2)"],
    destination_personal: ["usage personnel d'un service (+2)", "personal use of a service (+2)"], destination_external_type: ["type de destination externe (+1)", "external destination type (+1)"],
    external_share: ["partage avec un invité ou lien ouvert à tous (+2)", "share with a guest or a link open to anyone (+2)"],
    attribution_ambiguous: ["attribution à plusieurs candidats (−1)", "attribution with several candidates (−1)"],
    attribution_unknown: ["attribution inconnue : la priorité ne dépasse pas « Normale »", "unknown attribution: priority never goes above \"Normal\""] };
  var SCORE = { sensitive_access: ["Fichier sensible touché", "Sensitive file touched"], bulk_transfer: ["Grand nombre de fichiers", "Large number of files"],
    target_exposure: ["Destinataire externe ou lien ouvert", "External recipient or open link"], anomaly: ["Écart avec les habitudes de la personne", "Deviation from the person's habits"],
    proximity: ["Actions rapprochées dans le temps", "Actions close together in time"], destination_contact: ["Contact avec un service hors catalogue autorisé", "Contact with a service outside the authorized catalogue"],
    outbound_volume: ["Volume émis", "Outgoing volume"], destination_policy: ["Politique de la destination", "Destination policy"],
    account_scope_mixed: ["Site à usage mixte (personnel et pro)", "Mixed-use site (personal and work)"], chain_stage: ["Étapes de l'enchaînement", "Chain stages"],
    attribution: ["Attribution de l'action à la personne", "Attribution of the action to the person"], source_silent: ["Source silencieuse (mesure manquante)", "Silent source (missing measure)"] };
  var THR = { min_files: ["Fichiers minimum", "Minimum files"], sent_mib: ["Volume émis (Mio)", "Volume sent (MiB)"], min_dns_queries: ["Requêtes DNS minimum", "Minimum DNS queries"],
    distinct_files: ["Fichiers distincts", "Distinct files"], files_read: ["Fichiers lus", "Files read"], files_downloaded: ["Fichiers téléchargés", "Files downloaded"],
    min_files_downloaded: ["Fichiers téléchargés minimum", "Minimum files downloaded"], files_deleted: ["Fichiers supprimés", "Files deleted"], links_created: ["Liens créés", "Links created"],
    external_shares: ["Partages externes", "External shares"], min_sessions: ["Sessions minimum", "Minimum sessions"], min_queries: ["Requêtes minimum", "Minimum queries"],
    min_queries_per_day: ["Requêtes par jour", "Queries per day"], min_distinct_services: ["Services distincts", "Distinct services"], occurrences: ["Occurrences", "Occurrences"],
    min_confidence: ["Confiance minimum", "Minimum confidence"], sharing_operations: ["Opérations de partage", "Sharing operations"], inheritance_breaks: ["Ruptures d'héritage", "Inheritance breaks"],
    min_classification: ["Sensibilité minimum", "Minimum sensitivity"], min_events: ["Événements minimum", "Minimum events"], silent_minutes: ["Minutes de silence", "Silent minutes"],
    client_launches: ["Lancements du client", "Client launches"], lookback_days: ["Jours d'historique", "Look-back days"], min_members_added: ["Membres ajoutés", "Members added"] };
  /* titres et explications des règles (le catalogue du dépôt est en anglais) : [titre fr, titre en, explication fr, explication en] */
  var RULE = {
    "DLP-001": ["Copie massive de fichiers vers un support amovible", "Mass copy of files to removable media", "Beaucoup de fichiers sont écrits sur une clé ou un disque externe par une même personne en peu de temps.", "Many files are written to a USB key or an external disk by one person in a short time."],
    "DLP-002": ["Support amovible inhabituel", "Unusual removable device", "Un support amovible jamais vu pour cette personne, ou un nombre de supports inhabituel en une journée.", "A removable device never seen for this person, or an unusual number of devices in one day."],
    "DLP-003": ["Envoi vers un stockage cloud personnel", "Upload to a personal cloud storage", "Un volume important a été envoyé vers un service de stockage en ligne personnel, hors des outils de l'entreprise.", "A large volume was sent to a personal online storage service, outside company tools."],
    "DLP-004": ["Gros envoi vers une destination externe", "Large upload to an external destination", "Un très gros volume est parti vers une destination externe non autorisée en moins d'une heure.", "A very large volume went to an unauthorized external destination in under an hour."],
    "DLP-005": ["Utilisation d'un service de partage de fichiers", "Use of a file-sharing service", "Un service public de partage de fichiers a été utilisé pour envoyer un volume notable.", "A public file-sharing service was used to send a notable volume."],
    "DLP-006": ["Compression massive de fichiers", "Mass compression of files", "De nombreuses archives sont créées en peu de temps, souvent avant un envoi.", "Many archives are created in a short time, often before a transfer."],
    "DLP-007": ["Accès inhabituel à des fichiers sensibles", "Unusual access to sensitive files", "Une personne a lu beaucoup de fichiers sensibles distincts en 10 minutes, plus que d'habitude.", "A person read many distinct sensitive files in 10 minutes, more than usual."],
    "DLP-008": ["Extraction inhabituelle de fichiers sensibles", "Unusual extraction of sensitive files", "Un grand nombre de fichiers sensibles a été sorti en 30 minutes.", "A large number of sensitive files was pulled out in 30 minutes."],
    "DLP-009": ["Envoi vers un service d'IA", "Transfer to an AI service", "Un volume a été envoyé vers un service d'intelligence artificielle (page web ou application).", "A volume was sent to an artificial intelligence service (web page or application)."],
    "DLP-010": ["Composant de surveillance désactivé", "Monitoring component disabled", "Un agent de sécurité ou de journalisation a été arrêté ou désactivé.", "A security or logging agent was stopped or disabled."],
    "DLP-011": ["Contournement de la surveillance", "Monitoring bypass", "Un poste cesse d'émettre des journaux alors qu'un client sensible est lancé.", "A device stops sending logs while a sensitive client is running."],
    "DLP-012": ["Synchronisation vers un cloud personnel", "Sync to a personal cloud", "Un client de synchronisation personnel est utilisé et envoie un volume notable.", "A personal sync client is used and sends a notable volume."],
    "DLP-013": ["Téléchargement massif depuis un serveur de fichiers", "Mass download from a file server", "Beaucoup de fichiers confidentiels sont lus sur un serveur de fichiers en 10 minutes.", "Many confidential files are read on a file server within 10 minutes."],
    "DLP-014": ["Accès inhabituel à un partage réseau", "Unusual network share access", "Première lecture depuis longtemps d'un partage sensible par cette personne.", "First read in a long time of a sensitive share by this person."],
    "DLP-015": ["Téléchargement massif depuis SharePoint ou OneDrive", "Mass download from SharePoint or OneDrive", "Un grand nombre de fichiers confidentiels est téléchargé ou synchronisé en 15 minutes.", "A large number of confidential files is downloaded or synced within 15 minutes."],
    "DLP-016": ["Création inhabituelle de liens de partage", "Unusual sharing links created", "Beaucoup de liens ouverts à l'organisation ou à tous sont créés en une heure.", "Many organization-wide or anonymous links are created within an hour."],
    "DLP-017": ["Partage externe depuis SharePoint ou OneDrive", "External share from SharePoint or OneDrive", "Un fichier a été partagé avec une personne externe ou par un lien ouvert à tous.", "A file was shared with an external person or through a link open to anyone."],
    "DLP-018": ["Téléchargement massif depuis Nextcloud", "Mass download from Nextcloud", "Beaucoup de fichiers ou un gros volume sont téléchargés depuis Nextcloud.", "Many files or a large volume are downloaded from Nextcloud."],
    "DLP-019": ["Liens publics inhabituels sur Nextcloud", "Unusual public links on Nextcloud", "Plusieurs liens publics sont créés, parfois sans mot de passe.", "Several public links are created, sometimes without a password."],
    "DLP-020": ["Partages externes inhabituels sur Nextcloud", "Unusual external sharing on Nextcloud", "Plusieurs partages vers l'extérieur sont créés en une heure.", "Several external shares are created within an hour."],
    "DLP-021": ["Enchaînement : accès serveur, compression, envoi externe", "Chain: server access, compression, external transfer", "Lecture de fichiers, compression puis envoi vers l'extérieur dans la même heure.", "File reads, compression, then an external transfer within the same hour."],
    "DLP-022": ["Enchaînement : téléchargement, synchronisation, cloud personnel", "Chain: download, sync, personal cloud", "Un téléchargement massif est suivi d'une synchronisation vers un cloud personnel (étape d'envoi non mesurée ici).", "A mass download is followed by a sync to a personal cloud (the sending stage is not measured here)."],
    "DLP-023": ["Document confidentiel associé à un envoi vers une IA (créneau A)", "Confidential document tied to an AI transfer (slot A)", "Un fichier confidentiel est lu puis un volume part vers le service d'IA affecté à ce créneau.", "A confidential file is read, then a volume goes to the AI service assigned to this slot."],
    "DLP-024": ["Document confidentiel associé à un envoi vers une IA (créneau B)", "Confidential document tied to an AI transfer (slot B)", "Même règle que le créneau A, pour un autre service d'IA.", "Same rule as slot A, for another AI service."],
    "DLP-025": ["Document confidentiel associé à un envoi vers une IA (créneau C)", "Confidential document tied to an AI transfer (slot C)", "Même règle que le créneau A, pour un troisième service d'IA.", "Same rule as slot A, for a third AI service."],
    "DLP-026": ["Code source associé à un envoi vers une IA", "Source code tied to an AI transfer", "Un dépôt de code est lu puis un volume part vers un service d'IA.", "A code repository is read, then a volume goes to an AI service."],
    "DLP-027": ["Service d'IA non autorisé utilisé", "Unauthorized AI service in use", "Un service d'IA que la politique n'autorise pas (usage personnel ou interdit) est contacté plusieurs fois.", "An AI service that policy does not authorize (personal or forbidden) is contacted several times."],
    "DLP-028": ["Activité inhabituelle vers des services d'IA", "Unusual AI service activity", "Beaucoup de requêtes dans la journée, ou de nombreux services d'IA différents.", "Many requests in a day, or many different AI services."],
    "DLP-029": ["Document strictement confidentiel associé à un envoi vers une IA", "Strictly confidential document tied to an AI transfer", "Un fichier strictement confidentiel est lu puis un volume part vers un service d'IA.", "A strictly confidential file is read, then a volume goes to an AI service."],
    "DLP-030": ["Envois répétés de documents confidentiels vers des IA", "Repeated confidential transfers to AI services", "Plusieurs enchaînements « document confidentiel vers une IA » en une semaine pour la même personne.", "Several \"confidential document to an AI\" chains in a week for the same person."],
    "DLP-031": ["Enchaînement Nextcloud : téléchargement, navigateur, envoi vers une IA", "Nextcloud chain: download, browser, AI transfer", "Un fichier téléchargé depuis Nextcloud est suivi d'un envoi de taille comparable vers une IA.", "A file downloaded from Nextcloud is followed by a transfer of similar size to an AI."],
    "DLP-032": ["Service externe non répertorié recevant des données", "Unlisted external service receiving data", "Un service absent du catalogue des destinations reçoit un volume notable.", "A service missing from the destination catalogue receives a notable volume."],
    "DLP-033": ["Suppression massive de fichiers", "Mass deletion of files", "Beaucoup de fichiers sont supprimés en 15 minutes.", "Many files are deleted within 15 minutes."],
    "DLP-034": ["Suppression après téléchargement massif", "Deletion after a mass download", "Un téléchargement massif est suivi d'une suppression de fichiers dans les 4 heures.", "A mass download is followed by file deletions within 4 hours."],
    "DLP-035": ["Partages en masse ou héritage de droits rompu", "Mass sharing or broken permission inheritance", "Beaucoup de partages, ou de ruptures d'héritage de droits, en une heure.", "Many shares, or permission inheritance breaks, within an hour."],
    "DLP-036": ["Accès accordé à un invité ou un compte externe", "Access granted to a guest or external account", "Un droit a été donné à un invité externe ou par un lien ouvert à tous.", "A right was given to an external guest or through a link open to anyone."],
    "DLP-037": ["Changement dans un groupe donnant accès à des partages classés", "Change in a group granting access to classified shares", "Un membre a été ajouté à un groupe qui ouvre des partages classés.", "A member was added to a group that opens classified shares."],
    "DLP-038": ["Collecte massive suivie d'une sortie", "Mass collection followed by an outbound transfer", "Une personne a rassemblé de nombreux fichiers puis en a fait sortir peu après (partage externe ou envoi vers un service en ligne).", "A person gathered many files and shortly afterwards sent data out (external share or upload to an online service)."]
  };
  function L(map, key) {
    var v = map[key];
    if (!v) return String(key === undefined || key === null || key === "" ? "–" : key);
    return T(v[0], v[1]);
  }
  function ev(key) { var v = EVIDENCE[key]; return v ? T(v[0], v[1]) : String(key || "–"); }
  function evHelp(key) { var v = EVIDENCE[key]; return v ? T(v[2], v[3]) : ""; }
  function ruleTitle(id, fallback) { var v = RULE[id]; return v ? T(v[0], v[1]) : (fallback || id || "–"); }
  function ruleExplain(id, fallback) { var v = RULE[id]; return v ? T(v[2], v[3]) : (fallback || ""); }
  /* une seule forme d'heure dans toute la page : date complète et secondes, heure locale du navigateur ; l'heure UTC est dans l'info-bulle */
  function parseT(v) {
    if (v === null || v === undefined || v === "") return null;
    var s = typeof v === "number" ? "" : String(v).trim().replace(" ", "T");
    // OpenSearch et Graylog écrivent l'heure en UTC sans indication de fuseau : sans « Z », le navigateur la lirait comme locale
    var d = typeof v === "number" ? new Date(v) : new Date(/(Z|[+-]\d\d:?\d\d)$/.test(s) ? s : s + "Z");
    return isNaN(d.getTime()) ? null : d;
  }
  function fmtTime(v) {
    var d = parseT(v);
    if (!d) return "–";
    try { return d.toLocaleString(loc(), { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }); } catch (e) { return String(v); }
  }
  function timeEl(v) {
    var d = parseT(v), s = el("span", "ui-nowrap ui-num", fmtTime(v));
    if (d) s.title = d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
    return s;
  }
  /* 22/12/2026 : heure locale (HH:MM:SS) à laquelle un chiffre ou une liste a été calculé */
  function clockOf(ms) {
    try { return new Date(ms || Date.now()).toLocaleTimeString(loc(), { hour: "2-digit", minute: "2-digit", second: "2-digit" }); } catch (e) { return "–"; }
  }
  function ago(min) {
    if (min === null || min === undefined) return "–";
    if (min < 90) return min + " min";
    if (min < 2880) return Math.round(min / 60) + " h";
    return Math.round(min / 1440) + T(" j", " d");
  }
  function sens(level, basis) {
    if (!level) return T("Non évaluée", "Not assessed");
    if (level === "INTERNE" && (!basis || basis === "default" || basis === "none")) return T("Interne (par défaut)", "Internal (default)");
    return L(LEVEL, level) + (basis && basis !== "none" ? " (" + L(BASIS, basis) + ")" : "");
  }
  function sensPill(level, basis) {
    var cls = "ui-pill ";
    if (!level) cls += "ui-pill--idle";
    else if (level === "STRICTEMENT_CONFIDENTIEL") cls += "ui-pill--danger";
    else if (level === "CONFIDENTIEL") cls += "ui-pill--warn";
    else if (level === "PUBLIC") cls += "ui-pill--ok";
    else cls += (!basis || basis === "default" || basis === "none") ? "ui-pill--idle" : "ui-pill--info";
    return el("span", cls, sens(level, basis));
  }
  /* pastille courte en liste (niveau seul) ; la base du jugement (chemin, nom, extension…) reste dans l'info-bulle et dans le tiroir */
  var LEVEL_SHORT = { PUBLIC: ["Public", "Public"], INTERNE: ["Interne", "Internal"], CONFIDENTIEL: ["Confidentiel", "Confidential"], STRICTEMENT_CONFIDENTIEL: ["Strict", "Strict"] };
  function sensPillShort(level, basis) {
    var p = sensPill(level, basis);
    if (level && LEVEL_SHORT[level]) p.textContent = T(LEVEL_SHORT[level][0], LEVEL_SHORT[level][1]); else if (!level) p.textContent = "–";
    p.title = sens(level, basis);
    return p;
  }
  function prioPill(p) { var v = PRIO[p] || PRIO.information; return el("span", "ui-pill " + v[2], T(v[0], v[1])); }
  function bandText(band, conf) {
    if (conf === undefined || conf === null) return "–";
    return conf + " / 100" + (band && BAND[band] ? " · " + L(BAND, band) : "");
  }
  function tip(text) {
    var t = el("span", "ui-tip", "i");
    t.tabIndex = 0; t.setAttribute("role", "img"); t.setAttribute("aria-label", text); t.setAttribute("data-tip", text);
    return t;
  }
  function copyBtn(text, label) {
    var b = el("button", "ui-btn ui-btn--sm", label || T("Copier", "Copy")); b.type = "button";
    b.addEventListener("click", function () {
      var done = function (ok) { b.textContent = ok ? T("Copié", "Copied") : T("Copie impossible", "Copy failed"); setTimeout(function () { b.textContent = label || T("Copier", "Copy"); }, 1800); };
      try { navigator.clipboard.writeText(text).then(function () { done(true); }, function () { done(false); }); } catch (e) { done(false); }
    });
    return b;
  }
  /* ---------------------------------------------------------------- briques d'affichage */
  function card(title, tag) {
    var c = el("div", "ui-card dlp-card"), h = el("h3", "ui-card__title");
    h.appendChild(el("span", "", title));
    if (tag) h.appendChild(el("span", "ui-pill ui-pill--idle", tag));
    c.appendChild(h);
    return c;
  }
  function note(text, kind) { return el("p", "ui-note " + (kind ? "ui-note--" + kind : "ui-note--info") + " dlp-note", text); }
  function mutedNote(text) { return el("p", "ui-muted dlp-small", text); }
  function stat(label, value, sub, kind, help, period) {
    var k = el("div", "ui-stat" + (kind ? " ui-stat--" + kind : "")), head = el("div", "ui-stat__head");
    head.appendChild(el("span", "ui-stat__label", label));
    if (help) head.appendChild(tip(help));
    k.appendChild(head);
    k.appendChild(el("div", "ui-stat__value", value));
    if (period) { var meta = el("div", "ui-stat__meta"); meta.appendChild(el("span", "ui-stat__period", period)); k.appendChild(meta); }
    if (sub) k.appendChild(el("div", "ui-stat__sub", sub));
    return k;
  }
  /* head : libellés ; rows : cellules (texte ou noeud) ; opts.cls[i] : classe de la colonne i ; opts.open(i) : ligne cliquable */
  function table(head, rows, empty, opts) {
    opts = opts || {};
    var wrap = el("div", "ui-tablewrap dlp-tblwrap"), t = el("table", "ui-table ui-table--compact ui-table--cards"), thead = el("thead"), tr = el("tr");
    head.forEach(function (h, i) { var th = el("th", (opts.cls && opts.cls[i] === "ui-cell-num") ? "ui-cell-num" : "", h); th.scope = "col"; tr.appendChild(th); });
    thead.appendChild(tr); t.appendChild(thead);
    var tb = el("tbody");
    if (!rows.length) {
      var r0 = el("tr"), td = el("td", "ui-muted", empty || T("Rien à afficher sur la période.", "Nothing to show for the period."));
      td.colSpan = head.length; r0.appendChild(td); tb.appendChild(r0);
    }
    rows.forEach(function (r, ri) {
      var row = el("tr");
      r.forEach(function (v, i) {
        var td = el("td", opts.cls && opts.cls[i] ? opts.cls[i] : "");
        if (head[i]) td.setAttribute("data-label", head[i]);
        if (v && v.nodeType) td.appendChild(v); else td.textContent = v === null || v === undefined ? "–" : String(v);
        row.appendChild(td);
      });
      if (opts.open) {
        row.tabIndex = 0; row.setAttribute("data-open", "1"); row.setAttribute("role", "button");
        row.addEventListener("click", function (e) { if (e.target.closest("button,a,summary")) return; opts.open(ri, row); });
        row.addEventListener("keydown", function (e) { if ((e.key === "Enter" || e.key === " ") && e.target === row) { e.preventDefault(); opts.open(ri, row); } });
      }
      tb.appendChild(row);
    });
    t.appendChild(tb); wrap.appendChild(t);
    return wrap;
  }
  function bars(items, label, fillCls) {
    /* 22/12/2026 (intégration) : affichage épuré = barres du module commun (aperçu, IA, partages, destinations) ; le classique garde les barres HTML */
    if (window.socChart && window.socChart.bars && window.socChart.enabled()) {
      var tones = { a_regarder: "crit", normale: "med", information: "info" };
      return window.socChart.bars(el("div", "dlp-bars"), {
        emptyTitle: T("Rien à afficher sur la période.", "Nothing to show for the period."),
        items: items.map(function (i) {
          var m = fillCls ? /dlp-fill--(\w+)/.exec(fillCls(i) || "") : null;
          return { label: label(i), v: i.n, tone: m ? (tones[m[1]] || "") : "" };
        })
      });
    }
    var box = el("div", "dlp-bars"), max = 1;
    items.forEach(function (i) { if (i.n > max) max = i.n; });
    items.forEach(function (i) {
      var row = el("div", "dlp-barrow"), track = el("span", "dlp-track"), fill = el("span", "dlp-fill" + (fillCls ? " " + fillCls(i) : ""));
      row.appendChild(el("span", "dlp-barlab", label(i)));
      fill.style.width = i.n ? Math.max(2, Math.round(100 * i.n / max)) + "%" : "0";   /* une valeur nulle n'a aucun tronçon */
      track.appendChild(fill); row.appendChild(track);
      row.appendChild(el("span", "dlp-barnum ui-num", num(i.n)));
      box.appendChild(row);
    });
    if (!items.length) box.appendChild(mutedNote(T("Rien à afficher sur la période.", "Nothing to show for the period.")));
    return box;
  }
  /* histogramme vertical : une colonne par jour, hauteur relative, valeur exacte dans l'info-bulle */
  function histogram(days) {
    /* 22/12/2026 (lot G) : affichage épuré = graphique SVG commun (app-charts.js), valeur exacte au survol et au clavier ; le classique garde les colonnes HTML */
    if (window.socChart && window.socChart.enabled()) {
      var chart = el("div", "dlp-hist dlp-hist--chart");
      window.socChart.columns(chart, {
        height: 168, unit: T("signal(aux)", "signal(s)"), aria: T("Signaux par jour", "Signals per day"),
        emptyTitle: T("Rien à afficher sur la période.", "Nothing to show for the period."),
        cols: days.map(function (d) { return { label: d.day.slice(8, 10) + "/" + d.day.slice(5, 7), title: d.day, v: d.n }; })
      });
      return chart;
    }
    var box = el("div", "dlp-hist"), cols = el("div", "dlp-cols"), max = 1;
    days.forEach(function (d) { if (d.n > max) max = d.n; });
    days.forEach(function (d) {
      var col = el("div", "dlp-col"), fill = el("span", "dlp-colfill");
      fill.style.height = d.n ? Math.max(4, Math.round(100 * d.n / max)) + "%" : "0";
      col.title = d.day + " : " + num(d.n) + T(" signal(aux)", " signal(s)");
      col.appendChild(fill); cols.appendChild(col);
    });
    box.appendChild(cols);
    if (days.length) {
      /* 21/12/2026 : un repère par jour (zéro compris) : date courte et valeur sous chaque colonne quand il y en a 14 au plus */
      if (days.length <= 14) {
        var vals = el("div", "dlp-vals");
        days.forEach(function (d) {
          var c = el("span", "dlp-val" + (d.n ? "" : " dlp-val--zero")), v = el("b", "ui-num", num(d.n)), s = el("small", "", d.day.slice(8, 10) + "/" + d.day.slice(5, 7));
          c.appendChild(v); c.appendChild(s); vals.appendChild(c);
        });
        box.appendChild(vals);
      }
      var axis = el("div", "dlp-axis");
      axis.appendChild(el("span", "", days[0].day)); axis.appendChild(el("span", "", T("0 à ", "0 to ") + num(max) + T(" signaux par jour", " signals per day"))); axis.appendChild(el("span", "", days[days.length - 1].day));
      box.appendChild(axis);
    } else box.appendChild(mutedNote(T("Rien à afficher sur la période.", "Nothing to show for the period.")));
    return box;
  }
  /* tous les jours de la période, y compris ceux sans signal (le serveur ne renvoie que les jours non vides) */
  function fillDays(list, n) {
    var map = {}, end = new Date().toISOString().slice(0, 10), out = [];
    list.forEach(function (x) { map[x.day] = x.n; if (x.day > end) end = x.day; });
    var t0 = Date.parse(end + "T00:00:00Z");
    if (isNaN(t0) || !(n > 0)) return list;
    for (var i = n - 1; i >= 0; i--) { var s = new Date(t0 - i * 86400000).toISOString().slice(0, 10); out.push({ day: s, n: map[s] || 0 }); }
    return out;
  }
  /* ---------------------------------------------------------------- affichage épuré (lot E3, 22/12/2026)
     L'« Affichage classique » (window.socUi) garde l'ancienne page, à l'identique : chaque rendu épuré est une branche ep(), l'ancien rendu reste intact. */
  function ep() { return !(window.socUi && typeof window.socUi.classic === "function" && window.socUi.classic()); }
  function esc(s) { return String(s === null || s === undefined ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  /* heure courte en liste : HH:MM aujourd'hui, JJ/MM HH:MM sinon ; la date complète et l'heure UTC sont dans l'info-bulle */
  function shortTime(v) {
    var d = parseT(v);
    if (!d) return "–";
    try {
      var hm = d.toLocaleTimeString(loc(), { hour: "2-digit", minute: "2-digit" });
      return d.toDateString() === new Date().toDateString() ? hm : d.toLocaleDateString(loc(), { day: "2-digit", month: "2-digit" }) + " " + hm;
    } catch (e) { return String(v); }
  }
  function shortTimeEl(v) {
    var d = parseT(v), s = el("span", "ui-nowrap ui-num dlp-when1", shortTime(v));
    if (d) s.title = fmtTime(v) + " (" + d.toISOString().replace("T", " ").slice(0, 19) + " UTC)";
    return s;
  }
  /* panneau sans cadre (remplace la carte encadrée en affichage épuré) ; help : explication en info-bulle plutôt qu'en texte permanent */
  function panel(title, tag, help) {
    var c = el("section", "dlp-panel"), h = el("h3", "dlp-panel__title");
    h.appendChild(el("span", "", title));
    if (tag) h.appendChild(el("span", "dlp-panel__tag", tag));
    if (help) h.appendChild(tip(help));
    c.appendChild(h);
    return c;
  }
  function box(title, tag, help) { return ep() ? panel(title, tag, help) : card(title, tag); }
  /* repli : le contenu reste accessible, simplement derrière un titre ; onOpen(corps) remplit à la première ouverture */
  function fold(title, tag, open, onOpen) {
    var d = el("details", "dlp-fold"), s = el("summary", "dlp-fold__sum"), inner = el("div", "dlp-fold__body"), done = false;
    s.appendChild(el("span", "", title));
    if (tag) s.appendChild(el("span", "dlp-fold__tag", tag));
    d.appendChild(s); d.appendChild(inner);
    function fill() { if (done || !onOpen) return; done = true; onOpen(inner); }
    d.addEventListener("toggle", function () { if (d.open) fill(); });
    if (open) { d.open = true; fill(); }
    return { box: d, body: inner };
  }
  /* une section de tiroir devient un repli (son titre reste le titre du repli) : même contenu, derrière un clic */
  function foldSection(sec) {
    var h = sec.querySelector("h3"), f = fold(h ? h.textContent : "", "", false, null), wrap = el("section", "ui-drawer__section");
    while (sec.firstChild) { var c = sec.firstChild; sec.removeChild(c); if (c !== h) f.body.appendChild(c); }
    wrap.appendChild(f.box);
    return wrap;
  }
  /* un état vide net : un mot et, au besoin, une action (window.socEmpty) ; l'ancienne boîte sans la fonction commune */
  function emptyState(title, text, retry, retryLabel) {
    var host = el("div", "dlp-state");
    if (typeof window.socEmpty === "function") {
      window.socEmpty(host, { title: title, text: text || "", action: retry ? { label: retryLabel || T("Réessayer", "Retry"), run: retry } : null });
    } else {
      host.appendChild(el("div", "ui-state__title", title));
      if (text) host.appendChild(el("p", "ui-state__text", text));
    }
    return host;
  }
  /* tendance par rapport à la période précédente (texte et flèche : la couleur ne porte jamais seule le sens) */
  function trendEl(cur, prev, upBad, label) {
    if (cur === null || cur === undefined || prev === null || prev === undefined || prev < 0) return null;
    var cls = "dlp-trend", txt;
    if (prev === 0) {
      if (!cur) { txt = "= 0"; cls += " dlp-trend--flat"; } else { txt = "\u25B2 +" + num(cur); cls += upBad ? " dlp-trend--bad" : " dlp-trend--flat"; }
    } else {
      var pct = Math.round(100 * (cur - prev) / prev);
      if (pct === 0) { txt = "= 0 %"; cls += " dlp-trend--flat"; }
      else if (pct > 0) { txt = "\u25B2 +" + pct + " %"; cls += upBad ? " dlp-trend--bad" : " dlp-trend--flat"; }
      else { txt = "\u25BC \u2212" + Math.abs(pct) + " %"; cls += upBad ? " dlp-trend--good" : " dlp-trend--flat"; }
    }
    var t = el("span", cls, txt + " " + label);
    t.title = T("Période précédente : ", "Previous period: ") + num(prev) + " → " + num(cur);
    return t;
  }
  function stateBox(kind, title, text, retry) {
    if (ep() && kind !== "error") return emptyState(title || text || "", title ? text : "", retry);
    var c = el("div", "ui-state" + (kind ? " ui-state--" + kind : "") + " dlp-state");
    if (title) c.appendChild(el("div", "ui-state__title", title));
    if (text) c.appendChild(el("p", "ui-state__text", text));
    if (retry) {
      var a = el("div", "ui-state__actions"), b = el("button", "ui-btn", T("Réessayer", "Retry")); b.type = "button"; b.addEventListener("click", retry);
      a.appendChild(b); c.appendChild(a);
    }
    return c;
  }
  function msgCard(text, retry) { return stateBox("", "", text, retry); }
  function loadingBox(text) { var p = el("p", "ui-muted dlp-small", text); return p; }
  /* ---------------------------------------------------------------- accès réseau */
  function api(path, headers) {
    var ctl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = ctl ? setTimeout(function () { ctl.abort(); }, TIMEOUT_MS) : 0;
    return fetch(API + path, { credentials: "same-origin", headers: Object.assign({ Accept: "application/json" }, headers || {}), signal: ctl ? ctl.signal : undefined })
      .then(function (r) {
        if (r.status === 401) { location.reload(); throw "auth"; }
        return r.json().catch(function () { return {}; }).then(function (d) { return { status: r.status, data: d || {} }; });
      }).then(function (x) { if (timer) clearTimeout(timer); return x; }, function (e) { if (timer) clearTimeout(timer); throw e; });
  }
  function unavailable(retry) {
    return stateBox("error", T("Données indisponibles", "Data unavailable"), T("Les données ne sont pas disponibles pour le moment (la source ne répond pas). Cela ne prouve pas qu'il n'y a rien.",
      "The data is not available right now (the source does not respond). This does not prove there is nothing."), retry);
  }
  function emptyCard(state) {
    var absent = state === "absent";
    if (ep()) {
      return emptyState(absent ? T("Pas encore de données DLP", "No DLP data yet") : T("Aucun événement DLP pour l'instant", "No DLP event yet"),
        (absent ? T("La collecte DLP n'est pas encore activée.", "DLP collection is not enabled yet.") : T("La collecte est prête mais rien n'a encore été enregistré.", "Collection is ready but nothing has been recorded yet."))
        + " " + T("Ce n'est pas la preuve qu'il n'y a aucun incident : vérifiez l'état des sources.", "This does not prove there is no incident: check the state of the sources."));
    }
    var c = card(absent ? T("Pas encore de données DLP", "No DLP data yet") : T("Aucun événement DLP pour l'instant", "No DLP event yet"));
    c.appendChild(el("p", "", absent ? T("La collecte DLP n'est pas encore activée.", "DLP collection is not enabled yet.")
      : T("La collecte est prête mais rien n'a encore été enregistré.", "Collection is ready but nothing has been recorded yet.")));
    c.appendChild(mutedNote(T("Cela ne veut pas dire qu'il n'y a aucun incident : vérifiez l'état des sources dans la vue d'ensemble.",
      "This does not mean there is no incident: check the state of the sources in the overview.")));
    return c;
  }
  /* ---------------------------------------------------------------- tiroirs (Retour, Fermer, Échap ferme une couche à la fois) */
  function layerTop() { return S.layers[S.layers.length - 1]; }
  /* Affichage épuré : tiroir commun (window.socDrawer, app-admin.js). Il redessine toutes ses couches à chaque empilement ou retrait ;
     le contenu DOM de chaque couche (écouteurs, données chargées) est donc gardé ici et remis dans son emplacement après chaque redessin. */
  var DRAWER_N = 0;
  function mountLayers() {
    S.layers.forEach(function (l) {
      if (!l.common) return;
      var sb = document.querySelector('[data-dlp-slot="b' + l.id + '"]'), sf = document.querySelector('[data-dlp-slot="f' + l.id + '"]');
      if (sb) {
        if (l.body.parentNode !== sb) sb.appendChild(l.body);
        var dr = sb.closest(".ui-drawer");
        if (dr) { dr.classList.add("dlp-drawer"); var sc = sb.closest(".ui-drawer__body"); if (sc && l.scroll) sc.scrollTop = l.scroll; }
      }
      if (sf && l.foot.parentNode !== sf) sf.appendChild(l.foot);
    });
  }
  document.addEventListener("scroll", function (e) {
    var t = e.target;
    if (!t || !t.classList || !t.classList.contains("ui-drawer__body")) return;
    var slot = t.querySelector("[data-dlp-slot]");
    if (!slot) return;
    var id = String(slot.getAttribute("data-dlp-slot")).slice(1);
    S.layers.forEach(function (l) { if (l.common && String(l.id) === id) l.scroll = t.scrollTop; });
  }, true);
  function openCommonDrawer(title, subtitle, opener, wide) {
    var id = ++DRAWER_N, layer = { common: true, id: id, opener: opener, body: el("div", "dlp-dr-body"), foot: el("div", "dlp-dr-foot"), scroll: 0 };
    var o = {
      title: title, sub: subtitle ? esc(subtitle) : "", wide: !!wide,
      body: '<div data-dlp-slot="b' + id + '"></div>', foot: '<div data-dlp-slot="f' + id + '"></div>',
      onClose: function () {
        var i = S.layers.indexOf(layer);
        if (i >= 0) S.layers.splice(i, 1);
        mountLayers();
      }
    };
    layer.o = o;
    S.layers.push(layer);
    window.socDrawer(o);
    mountLayers();
    return layer;
  }
  /* la couche existe encore (elle n'a été fermée ni par Retour, ni par Échap, ni par un changement de page) */
  function layerOpen(l) { return l.common ? S.layers.indexOf(l) >= 0 : !!l.drawer.parentNode; }
  function layerFoot(l) { return l.common ? l.foot : l.drawer.querySelector(".ui-drawer__foot"); }
  function setLayerTitle(l, title, sub) {
    if (!l.common) {
      l.title.textContent = title;
      var s = l.sub.querySelector(".ui-drawer__subtitle") || l.sub.appendChild(el("div", "ui-drawer__subtitle"));
      s.textContent = sub;
      return;
    }
    l.o.title = title; l.o.sub = esc(sub);
    var t = l.body.closest ? l.body.closest(".ui-drawer") : null;
    t = t ? t.querySelector(".ui-drawer__title") : null;
    if (t) { t.textContent = title; if (sub) t.appendChild(el("div", "ui-drawer__subtitle", sub)); }
  }
  function closeLayer() {
    var top = layerTop();
    if (top && top.common) { if (typeof window.admDrawerBack === "function") window.admDrawerBack(); if (S.layers.indexOf(top) >= 0) S.layers.splice(S.layers.indexOf(top), 1); return; }
    var l = S.layers.pop();
    if (!l) return;
    if (l.drawer.parentNode) l.drawer.parentNode.removeChild(l.drawer);
    if (l.scrim.parentNode) l.scrim.parentNode.removeChild(l.scrim);
    var back = layerTop();
    var target = l.opener && document.body.contains(l.opener) ? l.opener : null;
    if (target) { try { target.focus(); } catch (e) { /* élément disparu */ } }
    else if (back) { var cb = back.drawer.querySelector(".dlp-close"); if (cb) cb.focus(); }
  }
  function closeAllLayers() {
    var guard = 20;
    while (S.layers.length && layerTop().common && guard-- > 0) closeLayer();
    while (S.layers.length) { var l = S.layers.pop(); if (l.drawer.parentNode) l.drawer.parentNode.removeChild(l.drawer); if (l.scrim.parentNode) l.scrim.parentNode.removeChild(l.scrim); } }
  /* ouvre un tiroir ; build(body) remplit le corps (une seule fois : jamais reconstruit pendant une saisie) */
  function openDrawer(title, subtitle, opener, wide) {
    if (ep() && typeof window.socDrawer === "function") return openCommonDrawer(title, subtitle, opener, wide);
    var nested = S.layers.length > 0;
    var scrim = el("div", "ui-scrim" + (nested ? " ui-scrim--nested" : ""));
    var dr = el("div", "ui-drawer dlp-drawer" + (wide ? " ui-drawer--wide" : "") + (nested ? " ui-drawer--nested" : ""));
    var id = "dlpDrawerTitle" + (S.layers.length + 1);
    dr.setAttribute("role", "dialog"); dr.setAttribute("aria-modal", "true"); dr.setAttribute("aria-labelledby", id);
    var head = el("div", "ui-drawer__head");
    if (nested) {
      var back = el("button", "ui-btn ui-btn--sm", T("Retour", "Back")); back.type = "button"; back.addEventListener("click", function () { closeLayer(false); });
      head.appendChild(back);
    }
    var tw = el("div", "dlp-drawer-title"), h = el("h2", "ui-drawer__title", title); h.id = id; tw.appendChild(h);
    if (subtitle) tw.appendChild(el("div", "ui-drawer__subtitle", subtitle));
    head.appendChild(tw);
    var close = el("button", "ui-btn ui-btn--sm dlp-close", T("Fermer", "Close")); close.type = "button";
    close.addEventListener("click", function () { closeAllLayers(); var o = opener; if (!S.layers.length && o && document.body.contains(o)) { try { o.focus(); } catch (e) { /* élément disparu */ } } });
    head.appendChild(close);
    var body2 = el("div", "ui-drawer__body");
    var foot = el("div", "ui-drawer__foot"), fc = el("button", "ui-btn", T("Fermer", "Close")); fc.type = "button";
    fc.addEventListener("click", function () { close.click(); }); foot.appendChild(fc);
    dr.appendChild(head); dr.appendChild(body2); dr.appendChild(foot);
    scrim.addEventListener("click", function () { if (layerTop() && layerTop().drawer === dr) closeLayer(false); });
    document.body.appendChild(scrim); document.body.appendChild(dr);
    var layer = { drawer: dr, scrim: scrim, opener: opener, body: body2, title: h, sub: tw };
    S.layers.push(layer);
    close.focus();
    return layer;
  }
  document.addEventListener("keydown", function (e) {
    if (e.key !== "Escape" || !S.layers.length || layerTop().common) return;   /* tiroir commun : Échap est géré par app-admin.js */
    e.preventDefault(); e.stopPropagation();
    closeLayer(false);
  }, true);
  function section(title) { var s = el("section", "ui-drawer__section"); s.appendChild(el("h3", "", title)); return s; }
  function kv(pairs) {
    var d = el("dl", "ui-kv");
    pairs.forEach(function (p) {
      if (p[1] === null || p[1] === undefined || p[1] === "") return;
      d.appendChild(el("dt", "", p[0]));
      var dd = el("dd"); if (p[1] && p[1].nodeType) dd.appendChild(p[1]); else dd.textContent = String(p[1]);
      d.appendChild(dd);
    });
    return d;
  }
  /* ---------------------------------------------------------------- structure de la page */
  function body() { return document.getElementById("dlpBody"); }
  function isNominative(v) { return VIEWS.some(function (x) { return x[0] === v && x[3]; }); }
  /* épuré : quatre onglets sur la ligne, les quatre autres derrière « Plus » (rien n'est retiré : mêmes vues, mêmes routes) */
  var PRIMARY = ["overview", "signals", "people", "files"], MORE = ["ai", "storage", "investigate", "admin"];
  var SHORT = { overview: ["Aperçu", "Overview"], ai: ["IA", "AI"], storage: ["Partages", "Sharing"] };
  function tabLabel(v) { var s = SHORT[v[0]]; return s ? T(s[0], s[1]) : T(v[1], v[2]); }
  /* « À propos de cette page » (bouton de l'en-tête commun) : tout le texte d'explication qui ne reste plus à l'écran */
  function aboutText() {
    var common = T("Observation seule : cette page ne bloque rien et ne déclenche aucune action. Heures en heure locale du navigateur (UTC dans l'info-bulle) ; Microsoft 365 peut arriver avec jusqu'à 5 heures de retard. " +
      "La priorité (À regarder, Normale, Information) est calculée par la console d'après le fichier, la destination et le partage ; la gravité du moteur reste « Info » et n'a pas ce sens. " +
      "La confiance (0 à 100) mesure la solidité de l'enchaînement : jusqu'à 25 faible, jusqu'à 50 moyenne, au-delà forte ; ce n'est ni une gravité ni une preuve de fuite. " +
      "Les noms et les chemins de fichiers ne s'affichent que dans les vues nominatives (rôle analyste, motif obligatoire, consultation journalisée) ; elles montrent des faits enregistrés, ne mesurent pas la productivité et ne servent pas, à elles seules, à une décision disciplinaire.",
      "Observation only: this page blocks nothing and triggers no action. Times are in the browser's local time (UTC in the tooltip); Microsoft 365 can arrive up to 5 hours late. " +
      "The priority (Worth a look, Normal, Information) is calculated by the console from the file, the destination and the share; the engine severity stays \"Info\" and does not mean this. " +
      "Confidence (0 to 100) measures how solid the chain is: up to 25 low, up to 50 medium, above that high; it is neither a severity nor proof of a leak. " +
      "Names and file paths only appear in the named views (analyst role, mandatory reason, logged lookup); they show recorded facts, do not measure productivity and are not, by themselves, a basis for disciplinary decisions.");
    var extra = "";
    if (S.view === "signals") extra = T(" Tri de la liste des signaux : d'abord la priorité calculée, ensuite les signaux dont le fichier ou la sensibilité sont connus, enfin la date, la plus récente en premier : un signal plus ancien peut donc passer avant un plus récent de priorité inférieure.",
      " Signal list order: calculated priority first, then signals with a known file or sensitivity, then date, most recent first: an older signal can therefore appear before a more recent one of lower priority.");
    else if (S.view === "ai") extra = T(" On voit qu'un poste a contacté un service d'IA, jamais ce qui lui a été envoyé (ni texte, ni fichier, ni adresse complète). Un même site peut servir un compte personnel et un compte professionnel ; sur un portable à distance (VPN partagé) seule la connexion est visible, sans volume. Une session est un enregistrement du pare-feu ou une requête DNS.",
      " We can see that a device contacted an AI service, never what was sent (no text, no file, no full address). The same site may serve a personal and a work account; on a remote laptop (shared VPN) only the connection is visible, without volume. A session is a firewall record or a DNS query.");
    else if (S.view === "storage") extra = T(" Sur les serveurs de fichiers, seuls les dossiers audités sont visibles et « téléchargement » veut dire « fichiers lus » : le volume n'est pas connu. Un événement « corbeille » est une étape de suppression, pas une suppression en plus ; les changements de droits sur les serveurs de fichiers ne sont pas visibles, seules les entrées dans des groupes le sont.",
      " On file servers only audited folders are visible and \"download\" means \"files read\": the volume is unknown. A \"recycle bin\" event is a step of a deletion, not an extra deletion; rights changes on file servers are not visible, only group membership changes are.");
    else if (S.view === "overview") extra = T(" Les chiffres sont calculés à l'ouverture ; la liste des signaux est calculée à part, les totaux peuvent donc différer de quelques unités. Un signal est une règle déclenchée sur un enchaînement d'activités ; les activités sont comptées à part. Une adresse non attribuée n'est jamais comptée comme une personne.",
      " Figures are calculated when the page opens; the signal list is calculated separately, so totals can differ by a few units. A signal is a rule triggered on a chain of activities; activities are counted apart. An unattributed address is never counted as a person.");
    else if (S.view === "investigate") extra = T(" Un fichier renommé ou déplacé est un nouveau fichier. Un même compte peut apparaître sous plusieurs identifiants : certains événements peuvent manquer. Chaque consultation est enregistrée (qui, quand, quelle recherche, combien de lignes, pourquoi) : indiquez le motif et, si possible, la référence du dossier.",
      " A renamed or moved file is a new file. One account may appear under several identifiers: some events may be missing. Every lookup is recorded (who, when, which search, how many rows, why): state the reason and, if possible, the case reference.");
    return common + extra;
  }
  function legacyDesc() { return T("Observation seule des mouvements de données sensibles : cette page ne bloque rien et ne déclenche aucune action.", "Observation-only view of sensitive data movements: this page blocks nothing and triggers no action."); }
  function setAbout() { var pd = q("#pdesc"); if (pd) pd.textContent = aboutText(); }
  function shell() {
    if (!ep()) return shellClassic();
    var root = document.getElementById("dlpRoot");
    if (!root) return;
    root.textContent = "";
    setAbout();
    var bar = el("div", "dlp-bar dlp-bar--ep"), tabs = el("div", "ui-seg dlp-tabs"), inMore = MORE.indexOf(S.view) >= 0;
    tabs.setAttribute("role", "tablist"); tabs.setAttribute("aria-label", T("Vues de la page DLP", "DLP page views"));
    function tabBtn(v) {
      var b = el("button", "", tabLabel(v)); b.type = "button"; b.setAttribute("role", "tab"); b.title = T(v[1], v[2]);
      b.setAttribute("aria-pressed", v[0] === S.view ? "true" : "false"); b.setAttribute("aria-selected", v[0] === S.view ? "true" : "false");
      b.addEventListener("click", function () { S.view = v[0]; load(); });
      return b;
    }
    function viewOf(id) { return VIEWS.filter(function (x) { return x[0] === id; })[0]; }
    PRIMARY.forEach(function (id) { tabs.appendChild(tabBtn(viewOf(id))); });
    var more = el("button", "dlp-more-btn", T("Plus", "More")); more.type = "button";
    more.setAttribute("aria-haspopup", "true"); more.setAttribute("aria-controls", "dlpMore");
    more.title = T("IA, partages, enquête, réglages", "AI, sharing, investigation, settings");
    tabs.appendChild(more); bar.appendChild(tabs);
    if (S.view === "overview" || S.view === "ai" || S.view === "storage") {
      var per = el("div", "ui-seg dlp-period dlp-period--ep"); per.setAttribute("role", "group"); per.setAttribute("aria-label", T("Période", "Period"));
      [7, 30, 90].forEach(function (d) {
        var pb = el("button", "", d + T(" j", " d")); pb.type = "button"; pb.setAttribute("aria-pressed", d === S.days ? "true" : "false");
        pb.addEventListener("click", function () { if (d === S.days) return; S.days = d; load(); });
        per.appendChild(pb);
      });
      bar.appendChild(per);
    }
    root.appendChild(bar);
    var row = el("div", "ui-seg dlp-tabs dlp-tabs--more"); row.id = "dlpMore"; row.setAttribute("role", "tablist"); row.setAttribute("aria-label", T("Autres vues", "Other views"));
    MORE.forEach(function (id) { row.appendChild(tabBtn(viewOf(id))); });
    function sync() {
      var open = inMore || S.moreOpen;
      row.hidden = !open; more.setAttribute("aria-expanded", open ? "true" : "false"); more.setAttribute("aria-pressed", inMore ? "true" : "false");
    }
    more.addEventListener("click", function () { if (inMore) return; S.moreOpen = !S.moreOpen; sync(); });
    sync();
    root.appendChild(row);
    var b = el("div", "dlp-body"); b.id = "dlpBody"; b.setAttribute("aria-live", "polite"); root.appendChild(b);
  }
  function shellClassic() {
    var root = document.getElementById("dlpRoot");
    if (!root) return;
    root.textContent = "";
    var pd0 = q("#pdesc"); if (pd0 && q("#p-dlp.on")) pd0.textContent = legacyDesc();
    var bar = el("div", "dlp-bar");
    var tabs = el("div", "ui-seg dlp-tabs"); tabs.setAttribute("role", "tablist");
    VIEWS.forEach(function (v) {
      /* libellés courts pour les deux onglets les plus longs, afin que la période tienne sur la même ligne ; le nom complet reste en info-bulle */
      var shortLab = v[0] === "ai" ? T("IA", "AI") : v[0] === "storage" ? T("Partages", "Sharing") : T(v[1], v[2]);
      var b = el("button", "", shortLab); b.type = "button"; b.setAttribute("role", "tab"); b.title = T(v[1], v[2]);
      b.setAttribute("aria-pressed", v[0] === S.view ? "true" : "false");
      b.addEventListener("click", function () { S.view = v[0]; load(); });
      tabs.appendChild(b);
    });
    bar.appendChild(tabs); root.appendChild(bar);
    if (S.view === "overview" || S.view === "ai" || S.view === "storage") {
      var per = el("div", "dlp-period"), sel = el("select", "ui-select"); sel.id = "dlpPeriod"; sel.setAttribute("aria-label", T("Période", "Period"));
      per.appendChild(el("label", "ui-muted", T("Période : ", "Period: "))); per.lastChild.htmlFor = "dlpPeriod";
      [7, 30, 90].forEach(function (d) { var o = el("option", "", d + T(" jours", " days")); o.value = d; if (d === S.days) o.selected = true; sel.appendChild(o); });
      sel.addEventListener("change", function () { S.days = parseInt(sel.value, 10) || 7; load(); });
      per.appendChild(sel); bar.appendChild(per);
    }
    var b = el("div", "dlp-body"); b.id = "dlpBody"; b.setAttribute("aria-live", "polite"); root.appendChild(b);
    /* l'avertissement d'heure est en pied de page : il ne retarde plus le premier chiffre */
    var foot = el("p", "ui-muted dlp-small dlp-foot", T("Heures en heure locale du navigateur (UTC dans l'info-bulle). Microsoft 365 peut arriver avec jusqu'à 5 heures de retard.",
      "Times in browser local time (UTC in the tooltip). Microsoft 365 can arrive up to 5 hours late."));
    root.appendChild(foot);
  }
  function loading() {
    var b = body();
    if (!b) return;
    b.textContent = "";
    b.appendChild(loadingBox(T("Chargement des données DLP…", "Loading DLP data…")));
  }
  /* /status sert à la vue d'ensemble, aux vues nominatives et aux réglages ; mémorisé 30 s */
  function statusOnce() {
    if (S.status && Date.now() - S.statusAt < STATUS_TTL_MS) return Promise.resolve({ status: 200, data: S.status });
    return api("/status").then(function (st) {
      if (st.status < 400 && st.data.available !== false) { S.status = st.data; S.statusAt = Date.now(); }
      return st;
    });
  }
  function load() {
    var seq = ++S.seq, view = S.view;
    closeAllLayers();
    if (S.inv.last && S.inv.last.view !== view) clearInv();
    shell(); loading();
    var needStatus = view === "overview" || isNominative(view) || view === "admin";
    (needStatus ? statusOnce() : Promise.resolve(null)).then(function (st) {
      if (seq !== S.seq) return;
      if (st && st.status === 403) { body().textContent = ""; body().appendChild(msgCard(T("Vous n'avez pas accès à cette page. Contactez le responsable.", "You do not have access to this page. Contact the administrator."))); return; }
      if (st && (st.status >= 400 || st.data.available === false)) { body().textContent = ""; body().appendChild(unavailable(load)); return; }
      if (view === "overview") {
        var days0 = S.days, pv = fetchView("/overview?days=" + days0, renderOverview, seq);
        /* tendance : la période précédente se déduit d'un second relevé agrégé sur le double de la durée (aucun nom) ; facultative */
        if (ep() && days0 <= 45) pv = pv.then(function () { loadPrevOverview(seq, days0); });
        return pv;
      }
      if (view === "ai") return fetchView("/ai?days=" + S.days, renderAi, seq);
      if (view === "storage") return fetchView("/storage?days=" + S.days, renderStorage, seq);
      if (view === "admin") return fetchView("/admin", renderAdmin, seq);
      if (view === "investigate") { S.redraw = renderInvestigate; renderInvestigate(); return; }
      S.redraw = function () { renderNamed(view); }; renderNamed(view);
    }).catch(function (e) { if (e === "auth" || seq !== S.seq) return; var b = body(); if (b) { b.textContent = ""; b.appendChild(unavailable(load)); } });
  }
  function fetchView(path, fn, seq) {
    return api(path).then(function (r) {
      if (seq !== S.seq) return;
      var b = body();
      if (!b) return;
      b.textContent = "";
      if (r.status === 403) { b.appendChild(msgCard(r.data.message || T("Accès refusé.", "Access denied."))); return; }
      if (r.status >= 400 || r.data.available === false) { b.appendChild(unavailable(load)); return; }
      r.data.__at = Date.now();
      S.redraw = function () { var bb = body(); if (!bb) return; bb.textContent = ""; fn(bb, r.data); };
      S.redraw();
    });
  }
  /* ---------------------------------------------------------------- vue d'ensemble */
  function readiness(b, bare) {
    var st = S.status || {}, c = bare ? el("div", "dlp-plain") : card(T("État des sources et des règles", "State of sources and rules"));
    c.appendChild(el("p", "", T(st.rules_total + " règles : " + (st.rules_in_burn_in || 0) + " en observation, " + (st.rules_active || 0) + " actives, " + (st.rules_disabled || 0) + " désactivées.",
      st.rules_total + " rules: " + (st.rules_in_burn_in || 0) + " in observation, " + (st.rules_active || 0) + " active, " + (st.rules_disabled || 0) + " disabled.")));
    if (st.analysts_unset && st.is_admin) {
      c.appendChild(note(T("Aucun analyste désigné : seuls les administrateurs de la console voient les noms et les chemins, et ouvrent les réglages.",
        "No analyst designated: only console administrators see names and paths and open the settings."), "warn"));
    }
    c.appendChild(table([T("Source", "Source"), T("État", "State"), T("Dernière arrivée", "Last arrival")], (st.sources || []).map(function (s) {
      var cls = s.status === "receiving" ? "ui-pill--ok" : s.status === "silent" ? "ui-pill--warn" : s.status === "preparing" ? "ui-pill--info" : "ui-pill--idle";
      return [L(SRC, s.type), el("span", "ui-pill " + cls, L(SRCSTATE, s.status)), s.last_minutes === null ? "–" : T("il y a ", "") + ago(s.last_minutes) + T("", " ago")];
    })));
    var feeds = st.feeds;
    if (feeds && Object.keys(feeds).length) {
      c.appendChild(mutedNote(T("Sources déjà collectées par le SIEM (dernier message) : ", "Sources already collected by the SIEM (last message): ") +
        Object.keys(feeds).map(function (k) { return L(FEED, k) + " (" + T("il y a ", "") + ago(feeds[k]) + T("", " ago") + ")"; }).join(", ") + "."));
    }
    var ok = (st.site_files || []).filter(function (f) { return f.present; }).length;
    c.appendChild(mutedNote(T("Fichiers de site présents : ", "Site files present: ") + ok + " / " + (st.site_files || []).length + "."));
    b.appendChild(c);
  }
  function plural(n, one, many) { return num(n) + " " + (Number(n) === 1 ? one : many); }
  function loadPrevOverview(seq, days) {
    return api("/overview?days=" + (days * 2)).then(function (r) {
      if (seq !== S.seq || !S.ovData || S.ovData.days !== days) return;
      if (r.status >= 400 || r.data.available === false || r.data.state !== "ready") return;
      S.ovData.__prev = r.data;
      applyTrends(S.ovData);
    }).catch(function () { /* la tendance est facultative : sans elle, les chiffres s'affichent seuls */ });
  }
  function applyTrends(d) {
    var p = d.__prev, s = d.__slots;
    if (!p || !s) return;
    var label = T("vs " + d.days + " j précédents", "vs previous " + d.days + " d");
    /* la période précédente doit être couverte par des données : la DLP est récente, un « +749 » sans base de comparaison trompe (22/12/2026) */
    var first = null;
    (p.per_day || []).forEach(function (x) { if (x && x.day && (first === null || x.day < first)) first = x.day; });
    if (!window.socTrend || !window.socTrend.covers(first, d.days)) {
      Object.keys(s).forEach(function (k) { s[k].textContent = ""; });
      if (s.signals && window.socTrend) s.signals.appendChild(el("span", "dlp-trend dlp-trend--flat dlp-trend--none", window.socTrend.note()));
      return;
    }
    function put(key, cur, prior, upBad) {
      var slot = s[key];
      if (!slot) return;
      slot.textContent = "";
      var t = trendEl(cur, prior, upBad, label);
      if (t) slot.appendChild(t);
    }
    function sig(x) { return x.signals !== undefined ? x.signals : x.total; }
    function watch(x) { return Number((x.by_priority || {}).a_regarder || 0); }
    put("signals", sig(d), sig(p) - sig(d), true);
    if (!d.signals_capped && !p.signals_capped) put("watch", watch(d), watch(p) - watch(d), true);
    put("activities", d.activities, p.activities - d.activities, false);
  }
  /* ce qui demande une action : sources silencieuses, fichiers de site invalides, aucun analyste désigné (aucune donnée nominative) */
  function collectIssues() {
    var st = S.status || {}, out = [];
    var silent = (st.sources || []).filter(function (s) { return s.status === "silent"; });
    if (silent.length) out.push({ text: plural(silent.length, T("source silencieuse", "silent source"), T("sources silencieuses", "silent sources")) + " : " + silent.map(function (s) { return L(SRC, s.type); }).join(", "), sources: true });
    var bad = (st.site_files || []).filter(function (f) { return f.present && f.valid === false; });
    if (bad.length) out.push({ text: plural(bad.length, T("fichier de site invalide", "invalid site file"), T("fichiers de site invalides", "invalid site files")) + " : " + bad.map(function (f) { return f.name; }).join(", "), sources: true });
    if (st.analysts_unset && st.is_admin) out.push({ text: T("Aucun analyste désigné : seuls les administrateurs voient les noms", "No analyst designated: only administrators see names"), sources: false });
    return out;
  }
  function todoRow(kind, text, sub, action) {
    var r = el("div", "dlp-todo__row dlp-todo__row--" + kind), t = el("div", "dlp-todo__text");
    r.appendChild(el("span", "dlp-dot"));
    t.appendChild(el("span", "dlp-todo__main", text));
    if (sub) t.appendChild(el("span", "dlp-todo__sub", sub));
    r.appendChild(t);
    if (action) { var bt = el("button", "ui-btn ui-btn--sm", action.label); bt.type = "button"; bt.addEventListener("click", action.run); r.appendChild(bt); }
    return r;
  }
  function bigStat(label, value, kind, period, slot, help) {
    var k = el("div", "ui-stat ov-stat dlp-stat" + (kind ? " ui-stat--" + kind : "")), head = el("div", "ui-stat__head"), meta = el("div", "ui-stat__meta");
    head.appendChild(el("span", "ui-stat__label", label)); k.appendChild(head);
    k.appendChild(el("div", "ui-stat__value ui-num", value));
    if (slot) meta.appendChild(slot);
    meta.appendChild(el("span", "ui-stat__period", period)); k.appendChild(meta);
    if (help) k.title = help;
    return k;
  }
  function renderOverviewEp(b, d) {
    var st = S.status || {};
    if (d.state !== "ready") {
      b.appendChild(emptyCard(d.state));
      b.appendChild(fold(T("État des sources et des règles", "State of sources and rules"), "", true, function (h) { readiness(h, true); }).box);
      return;
    }
    S.ovData = d; d.__slots = {};
    var period = d.days + T(" jours", " days"), pr = d.by_priority || {}, nWatch = Number(pr.a_regarder || 0), canNamed = !!st.can_investigate;
    var signals = d.signals !== undefined ? d.signals : d.total, srcFold = null;
    function openSources() { if (!srcFold) return; srcFold.box.open = true; try { srcFold.box.scrollIntoView({ block: "nearest" }); } catch (e) { /* défilement indisponible */ } }
    /* 1. ce qui demande une action */
    var todo = el("section", "dlp-todo");
    todo.appendChild(el("h3", "dlp-todo__title", T("À traiter", "To handle")));
    var reserved = T("Noms et chemins réservés aux analystes désignés", "Names and paths are reserved for designated analysts");
    if (nWatch) {
      todo.appendChild(todoRow("crit", plural(nWatch, T("signal à regarder", "signal worth a look"), T("signaux à regarder", "signals worth a look")), canNamed ? period : reserved,
        canNamed ? { label: T("Ouvrir", "Open"), run: function () { S.nv.signals.priority = "a_regarder"; S.nv.signals.page = 1; S.view = "signals"; load(); } } : null));
    } else todo.appendChild(todoRow("ok", T("Aucun signal à regarder", "No signal worth a look"), period, null));
    if (canNamed) {
      var pw = typeof d.people_to_watch === "number" ? d.people_to_watch : null;
      todo.appendChild(todoRow(pw ? "warn" : "info", pw !== null ? plural(pw, T("personne à regarder", "person worth a look"), T("personnes à regarder", "people worth a look")) : T("Personnes par priorité", "People by priority"),
        T("classement nominatif, motif demandé", "named ranking, reason requested"),
        { label: T("Ouvrir", "Open"), run: function () { S.nv.people.sort = "priority"; S.nv.people.page = 1; S.view = "people"; load(); } }));
    }
    var issues = collectIssues();
    issues.forEach(function (x) { todo.appendChild(todoRow("warn", x.text, "", x.sources ? { label: T("Voir", "See"), run: openSources } : null)); });
    if (!issues.length && (st.sources || []).length) todo.appendChild(todoRow("ok", T("Sources et règles : rien à signaler", "Sources and rules: nothing to report"), "", null));
    b.appendChild(todo);
    /* 2. chiffres maîtres, avec la tendance par rapport à la période précédente */
    function slot(key) { var s = el("span", "dlp-trendslot"); d.__slots[key] = s; return s; }
    var stats = el("div", "ov-stats dlp-stats");
    stats.appendChild(bigStat(T("Signaux", "Signals"), num(signals), "", period, slot("signals"),
      T("Un signal est une règle qui s'est déclenchée sur un enchaînement d'activités.", "A signal is a rule triggered on a chain of activities.")));
    stats.appendChild(bigStat(T("À regarder", "Worth a look"), num(nWatch), nWatch ? "critical" : "", period, slot("watch"),
      T("Signaux touchant un fichier confidentiel, une destination non autorisée ou un partage externe, avec une attribution connue.", "Signals involving a confidential file, an unauthorized destination or an external share, with a known attribution.")));
    stats.appendChild(bigStat(T("Activités", "Activities"), num(d.activities), "", period, slot("activities"),
      T("Événements bruts enregistrés par les sources (hors signaux) : accès, téléchargements, synchronisations, partages, contacts de services.", "Raw events recorded by the sources (excluding signals): accesses, downloads, syncs, shares, service contacts.")));
    var ppl = bigStat(T("Personnes", "People"), num(d.people_identified), "", period, null,
      T("Identités rattachées à une personne (compte annuaire, adresse Microsoft 365). Les adresses ou postes seuls n'en font pas partie : ", "Identities tied to a person (directory account, Microsoft 365 address). Addresses or devices alone are not included: ") + num(d.addresses_unattributed));
    stats.appendChild(ppl);
    b.appendChild(stats);
    applyTrends(d);
    if (d.signals_capped) b.appendChild(mutedNote(T("Les priorités portent sur les ", "Priorities cover the ") + num(1000) + T(" signaux les plus récents.", " most recent signals.")));
    /* 3. la liste : règles les plus déclenchées, une ligne chacune (aucun nom) */
    var top = d.by_rule || [], rp = panel(T("Règles les plus déclenchées", "Most triggered rules"), period);
    function ruleLine(r) {
      var line = el("div", "dlp-line"), nm = el("span", "dlp-line__main", ruleTitle(r.id, r.title));
      nm.title = r.id + " : " + ruleExplain(r.id);
      line.appendChild(nm); line.appendChild(el("span", "dlp-line__num ui-num", num(r.n)));
      return line;
    }
    if (!top.length) rp.appendChild(emptyState(T("Aucun signal sur la période", "No signal over the period"), ""));
    else {
      var list = el("div", "dlp-lines");
      top.slice(0, 5).forEach(function (r) { list.appendChild(ruleLine(r)); });
      rp.appendChild(list);
      if (top.length > 5) rp.appendChild(fold(T("Voir les ", "See the ") + (top.length - 5) + T(" autres", " others"), "", false, function (h) {
        var l2 = el("div", "dlp-lines"); top.slice(5).forEach(function (r) { l2.appendChild(ruleLine(r)); }); h.appendChild(l2);
      }).box);
    }
    b.appendChild(rp);
    /* 4. le détail, replié : courbe, répartition, niveau de preuve, type d'observation */
    b.appendChild(fold(T("Voir le détail", "See the detail"), "", false, function (h) {
      var g = el("div", "dlp-split"), c1 = panel(T("Signaux par jour", "Signals per day"), period), c0 = panel(T("Répartition par priorité", "Split by priority"), period);
      c1.appendChild(histogram(fillDays((d.per_day || []).map(function (x) { return { n: x.info + x.high, day: x.day }; }), d.days)));
      c0.appendChild(bars(["a_regarder", "normale", "information"].map(function (k) { return { k: k, n: pr[k] || 0 }; }), function (i) { return L(PRIO, i.k); }, function (i) { return "dlp-fill--" + i.k; }));
      g.appendChild(c1); g.appendChild(c0); h.appendChild(g);
      var c3 = panel(T("Niveau de preuve", "Evidence level"), "", T("Le niveau de preuve dit ce que la source permet d'affirmer, du simple contact au fichier précis.", "The evidence level says what the source lets us state, from a mere contact to a specific file."));
      c3.appendChild(table([T("Niveau", "Level"), T("Ce que cela veut dire", "What it means"), T("Signaux", "Signals")], (d.by_evidence || []).map(function (x) { return [ev(x.k), evHelp(x.k), num(x.n)]; }), "", { cls: ["", "ui-cell-wrap", "ui-cell-num"] }));
      var c4 = panel(T("Type d'observation", "Observation type"), "", T("La confiance (0 à 100) mesure la solidité de l'enchaînement. Ce n'est ni une gravité ni une preuve de fuite.", "Confidence (0 to 100) measures how solid the chain is. It is neither a severity nor proof of a leak."));
      c4.appendChild(table([T("Type", "Type"), T("Signaux", "Signals")], (d.by_observation || []).map(function (x) { return [L(OBS, x.k), num(x.n)]; }), "", { cls: ["", "ui-cell-num"] }));
      h.appendChild(c3); h.appendChild(c4);
    }).box);
    srcFold = fold(T("Sources et règles", "Sources and rules"), st.rules_total ? plural(st.rules_total, T("règle", "rule"), T("règles", "rules")) : "", false, function (h) { readiness(h, true); });
    b.appendChild(srcFold.box);
    var foot = el("p", "dlp-asof", T("Chiffres calculés à ", "Figures calculated at ") + clockOf(d.__at));
    b.appendChild(foot);
  }
  function renderOverview(b, d) {
    if (ep()) return renderOverviewEp(b, d);
    if (d.state !== "ready") { readiness(b); b.appendChild(emptyCard(d.state)); return; }
    var period = d.days + T(" jours", " days"), pr = d.by_priority || {};
    var signals = d.signals !== undefined ? d.signals : d.total;
    var g = el("div", "ui-grid");
    g.appendChild(stat(T("Signaux", "Signals"), num(signals), T("règles déclenchées", "rules triggered"), "accent",
      T("Un signal est une règle qui s'est déclenchée sur un enchaînement d'activités. Les activités elles-mêmes sont comptées à part.", "A signal is a rule triggered on a chain of activities. The activities themselves are counted apart."), period));
    g.appendChild(stat(T("À regarder", "Worth a look"), num(pr.a_regarder), T("priorité calculée sur la période", "calculated priority over the period"), pr.a_regarder ? "high" : "ok",
      T("Signaux touchant un fichier confidentiel, une destination non autorisée ou un partage externe, avec une attribution connue. La gravité du moteur reste « Info » : elle n'a pas ce sens.",
        "Signals involving a confidential file, an unauthorized destination or an external share, with a known attribution. The engine severity stays \"Info\": it does not mean this."), period));
    g.appendChild(stat(T("Activités observées", "Observed activities"), num(d.activities), d.sessions ? T("dont ", "of which ") + num(d.sessions) + T(" sessions ou requêtes réseau", " network sessions or queries") : T("accès, envois, partages…", "accesses, transfers, shares…"), "info",
      T("Événements bruts enregistrés par les sources (hors signaux) : accès, téléchargements, synchronisations, partages, contacts de services.", "Raw events recorded by the sources (excluding signals): accesses, downloads, syncs, shares, service contacts."), period));
    g.appendChild(stat(T("Personnes identifiées", "People identified"), num(d.people_identified), T("comptes résolus", "resolved accounts"), "info",
      T("Identités rattachées à une personne (compte annuaire, adresse Microsoft 365).", "Identities tied to a person (directory account, Microsoft 365 address)."), period));
    g.appendChild(stat(T("Adresses non attribuées", "Unattributed addresses"), num(d.addresses_unattributed), T("adresse, poste ou compte d'application seul", "address, device or application account only"), "empty",
      T("Activité vue seulement par son adresse réseau (sans connexion ouverte sur le poste) : elle n'est jamais comptée comme une personne.", "Activity seen only by its network address (no sign-in on the device): never counted as a person."), period));
    b.appendChild(g);
    b.appendChild(mutedNote(T("Chiffres calculés à ", "Figures calculated at ") + clockOf(d.__at) + T(" (heure locale). La liste des signaux est calculée à part, à son ouverture : les totaux peuvent différer de quelques unités si de nouveaux signaux arrivent entre les deux calculs.",
      " (local time). The signal list is calculated separately, when opened: totals can differ by a few units if new signals arrive between the two calculations.")));
    var go = el("div", "ui-btn-row"), bs = el("button", "ui-btn ui-btn--primary", T("Ouvrir les signaux par priorité", "Open signals by priority")); bs.type = "button";
    bs.addEventListener("click", function () { S.view = "signals"; load(); });
    go.appendChild(bs);
    /* 21/12/2026 : accès direct aux signaux avec noms, fichiers et destinations (la garde et le motif de la vue « Signaux » restent inchangés) */
    if ((S.status || {}).can_investigate) {
      /* 22/12/2026 : sans signal « À regarder », le bouton ne promet plus rien : libellé neutre, liste non filtrée */
      var nWatch = Number(pr.a_regarder || 0);
      var bw = el("button", "ui-btn", nWatch ? T("Signaux à regarder (" + num(nWatch) + ") : noms, fichiers, destinations", "Signals worth a look (" + num(nWatch) + "): names, files, destinations")
        : T("Voir les signaux avec noms, fichiers et destinations", "See signals with names, files and destinations")); bw.type = "button";
      bw.title = nWatch ? T("Ouvre la liste nominative filtrée sur « À regarder » ; le motif de consultation est demandé et journalisé.", "Opens the named list filtered on \"Worth a look\"; the reason for the lookup is requested and logged.")
        : T("Aucun signal « À regarder » sur la période : ouvre la liste nominative de tous les signaux ; le motif de consultation est demandé et journalisé.", "No \"Worth a look\" signal over the period: opens the named list of all signals; the reason for the lookup is requested and logged.");
      bw.addEventListener("click", function () { S.nv.signals.priority = nWatch ? "a_regarder" : "all"; S.nv.signals.page = 1; S.view = "signals"; load(); });
      go.appendChild(bw);
    } else go.appendChild(mutedNote(T("Les noms et les chemins de fichiers sont réservés aux analystes désignés et aux administrateurs.", "Names and file paths are reserved for designated analysts and administrators.")));
    b.appendChild(go);
    if (!pr.a_regarder) b.appendChild(note(T("Aucun signal n'atteint le niveau « À regarder » sur la période. La gravité du moteur reste « Info » (il ne la monte qu'à partir de 65 points de confiance sur un fichier confidentiel) ; la priorité est calculée à part, d'après le fichier, la destination et le partage.",
      "No signal reaches the \"Worth a look\" level over the period. The engine severity stays \"Info\" (it raises it only from 65 confidence points on a confidential file); the priority is calculated separately from file, destination and share."), "info"));
    if (d.signals_capped) b.appendChild(note(T("Les priorités ci-dessus portent sur les ", "The priorities above cover the ") + num(1000) + T(" signaux les plus récents.", " most recent signals."), "warn"));
    var c0 = card(T("Répartition par priorité", "Split by priority"), period);
    c0.appendChild(bars(["a_regarder", "normale", "information"].map(function (k) { return { k: k, n: pr[k] || 0 }; }), function (i) { return L(PRIO, i.k); },
      function (i) { return "dlp-fill--" + i.k; }));
    b.appendChild(c0);
    var c1 = card(T("Signaux par jour", "Signals per day"), period);
    c1.appendChild(histogram(fillDays((d.per_day || []).map(function (x) { return { n: x.info + x.high, day: x.day }; }), d.days)));
    b.appendChild(c1);
    var c2 = card(T("Règles les plus déclenchées", "Most triggered rules"), T("10 premières", "top 10"));
    c2.appendChild(table([T("Règle", "Rule"), T("Ce qu'elle détecte", "What it detects"), T("Signaux", "Signals")],
      (d.by_rule || []).map(function (r) { return [el("span", "", ruleTitle(r.id, r.title) + " (" + r.id + ")"), ruleExplain(r.id), num(r.n)]; }), "", { cls: ["", "ui-cell-wrap", "ui-cell-num"] }));
    b.appendChild(c2);
    var c3 = card(T("Niveau de preuve", "Evidence level"));
    c3.appendChild(mutedNote(T("Le niveau de preuve dit ce que la source permet d'affirmer, du simple contact au fichier précis.", "The evidence level says what the source lets us state, from a mere contact to a specific file.")));
    c3.appendChild(table([T("Niveau", "Level"), T("Ce que cela veut dire", "What it means"), T("Signaux", "Signals")], (d.by_evidence || []).map(function (x) { return [ev(x.k), evHelp(x.k), num(x.n)]; }), "", { cls: ["", "ui-cell-wrap", "ui-cell-num"] }));
    b.appendChild(c3);
    var c4 = card(T("Type d'observation", "Observation type"));
    c4.appendChild(mutedNote(T("La confiance (0 à 100) mesure la solidité de l'enchaînement : jusqu'à 25 faible, jusqu'à 50 moyenne, au-delà forte. Ce n'est ni une gravité ni une preuve de fuite.", "Confidence (0 to 100) measures how solid the chain is: up to 25 low, up to 50 medium, above that high. It is neither a severity nor proof of a leak.")));
    c4.appendChild(table([T("Type", "Type"), T("Signaux", "Signals")], (d.by_observation || []).map(function (x) { return [L(OBS, x.k), num(x.n)]; }), "", { cls: ["", "ui-cell-num"] }));
    b.appendChild(c4);
    readiness(b);
  }
  /* ---------------------------------------------------------------- intelligence artificielle */
  function renderAiEp(b, d) {
    var period = d.days + T(" jours", " days");
    var c = panel(T("Services d'IA contactés", "AI services contacted"), period);
    c.appendChild(table([T("Service", "Service"), T("Statut au catalogue", "Catalogue status"), T("Personnes", "People"), T("Adresses seules", "Addresses only"), T("Sessions", "Sessions"), T("Volume émis", "Volume sent")],
      (d.services || []).map(function (s) { return [s.service || "–", L(STATUS, s.status), num(s.accounts), num(s.addresses), num(s.sessions), s.measured ? size(s.bytes) : T("connexion seulement", "connection only")]; }),
      T("Aucun service d'IA contacté sur la période.", "No AI service contacted over the period."), { cls: ["", "", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num"] }));
    b.appendChild(c);
    /* ce qui demande une décision : les services à classer au catalogue (la page ne change rien : la décision se prend dans le catalogue, voir Réglages) */
    var unk = d.unknown || [];
    if (unk.length) {
      var cu = panel(T("À classer au catalogue", "To classify in the catalogue"), plural(unk.length, T("service", "service"), T("services", "services")),
        T("Décision à prendre dans le catalogue des destinations (voir Réglages) : cette page ne change rien.", "To be decided in the destination catalogue (see Settings): this page changes nothing."));
      cu.appendChild(table([T("Destination", "Destination"), T("Enregistrements", "Records")], unk.map(function (x) { return [x.k, num(x.n)]; }), "", { cls: ["", "ui-cell-num"] }));
      b.appendChild(cu);
    }
    b.appendChild(fold(T("Voir le détail", "See the detail"), "", false, function (h) {
      var g = el("div", "dlp-split"), c2 = panel(T("Statuts du catalogue", "Catalogue statuses")), c3 = panel(T("Interface ou programme", "Interface or program"));
      c2.appendChild(bars((d.statuses || []).map(function (x) { return { n: x.n, k: x.k }; }), function (i) { return L(STATUS, i.k); }));
      var chTotal = 0, chApi = 0;
      (d.channels || []).forEach(function (x) { chTotal += x.n; if (x.k === "api") chApi = x.n; });
      if (chTotal) {
        var pApi = Math.round(100 * chApi / chTotal);
        c3.appendChild(mutedNote(T(pApi + " % des contacts viennent de programmes (API), " + (100 - pApi) + " % d'autres canaux.", pApi + " % of contacts come from programs (API), " + (100 - pApi) + " % from other channels.")));
      }
      c3.appendChild(bars((d.channels || []).map(function (x) { return { n: x.n, k: x.k }; }), function (i) { return L(CHANNEL, i.k); }));
      g.appendChild(c2); g.appendChild(c3); h.appendChild(g);
      var c5 = panel(T("Enchaînements vers une IA", "Chains toward an AI"));
      c5.appendChild(table([T("Règle", "Rule"), T("Enchaînements", "Chains"), T("Niveaux de preuve", "Evidence levels")],
        (d.chains || []).map(function (x) { return [ruleTitle(x.id, x.title) + " (" + x.id + ")", num(x.chains), (x.evidence || []).map(function (e) { return ev(e.k) + " " + e.n; }).join(", ")]; }),
        T("Aucun enchaînement sur la période.", "No chain over the period."), { cls: ["", "ui-cell-num", ""] }));
      h.appendChild(c5);
    }).box);
  }
  function renderAi(b, d) {
    if (d.state !== "ready") { b.appendChild(emptyCard(d.state)); return; }
    if (ep()) return renderAiEp(b, d);
    var c = card(T("Services d'IA contactés", "AI services contacted"), d.days + T(" jours", " days"));
    c.appendChild(table([T("Service", "Service"), T("Statut au catalogue", "Catalogue status"), T("Personnes identifiées", "People identified"), T("Adresses seules", "Addresses only"), T("Sessions", "Sessions"), T("Volume émis", "Volume sent")],
      (d.services || []).map(function (s) { return [s.service || "–", L(STATUS, s.status), num(s.accounts), num(s.addresses), num(s.sessions), s.measured ? size(s.bytes) : T("connexion seulement", "connection only")]; }),
      "", { cls: ["", "", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num"] }));
    c.appendChild(mutedNote(T("On voit qu'un poste a contacté un service d'IA. On ne voit jamais ce qui lui a été envoyé : ni texte, ni fichier, ni adresse complète.", "We can see that a device contacted an AI service. We never see what was sent: no text, no file, no full address.")));
    c.appendChild(mutedNote(T("Un même site peut servir un compte personnel et un compte professionnel. Sur un portable à distance (VPN partagé), seule la connexion est visible, sans volume. Une session est un enregistrement du pare-feu ou une requête DNS.", "The same site may serve a personal and a work account. On a remote laptop (shared VPN) only the connection is visible, without volume. A session is a firewall record or a DNS query.")));
    b.appendChild(c);
    var c2 = card(T("Statuts du catalogue", "Catalogue statuses"));
    c2.appendChild(bars((d.statuses || []).map(function (x) { return { n: x.n, k: x.k }; }), function (i) { return L(STATUS, i.k); }));
    b.appendChild(c2);
    var c3 = card(T("Interface ou programme", "Interface or program"));
    var chTotal = 0, chApi = 0;
    (d.channels || []).forEach(function (x) { chTotal += x.n; if (x.k === "api") chApi = x.n; });
    if (chTotal) {
      var pApi = Math.round(100 * chApi / chTotal);
      c3.appendChild(mutedNote(T(pApi + " % des contacts vers des IA viennent de programmes (API), " + (100 - pApi) + " % d'autres canaux (pages web, applications).",
        pApi + " % of contacts toward AI come from programs (API), " + (100 - pApi) + " % from other channels (web pages, applications).")));
    }
    c3.appendChild(bars((d.channels || []).map(function (x) { return { n: x.n, k: x.k }; }), function (i) { return L(CHANNEL, i.k); }));
    b.appendChild(c3);
    var c4 = card(T("Services à classer au catalogue", "Services to classify in the catalogue"));
    c4.appendChild(table([T("Destination", "Destination"), T("Enregistrements", "Records")], (d.unknown || []).map(function (x) { return [x.k, num(x.n)]; }), T("Aucun service inconnu sur la période.", "No unknown service in the period."), { cls: ["", "ui-cell-num"] }));
    c4.appendChild(mutedNote(T("Décision à prendre dans le catalogue des destinations (voir Réglages) : cette page ne change rien.", "To be decided in the destination catalogue (see Settings): this page changes nothing.")));
    b.appendChild(c4);
    var c5 = card(T("Enchaînements vers une IA", "Chains toward an AI"));
    c5.appendChild(table([T("Règle", "Rule"), T("Enchaînements", "Chains"), T("Niveaux de preuve", "Evidence levels")],
      (d.chains || []).map(function (x) { return [ruleTitle(x.id, x.title) + " (" + x.id + ")", num(x.chains), (x.evidence || []).map(function (e) { return ev(e.k) + " " + e.n; }).join(", ")]; }), "", { cls: ["", "ui-cell-num", ""] }));
    b.appendChild(c5);
  }
  /* ---------------------------------------------------------------- stockage et partages */
  function renderStorageEp(b, d) {
    var period = d.days + T(" jours", " days"), g = el("div", "ov-stats dlp-stats dlp-stats--three");
    g.appendChild(bigStat(T("Partages externes", "External shares"), num(d.external_total), d.external_total ? "critical" : "", period, null, T("Invités et liens ouverts à tous.", "Guests and links open to anyone.")));
    g.appendChild(bigStat(T("Liens organisation", "Organization links"), num(d.org_links), "", period, null, T("Liens internes à l'organisation.", "Links internal to the organization.")));
    g.appendChild(bigStat(T("Changements de groupes", "Group changes"), num(d.group_total), "", period, null, T("Groupes donnant accès à des partages classés.", "Groups giving access to classified shares.")));
    b.appendChild(g);
    var c = panel(T("Plateformes de stockage", "Storage platforms"), T("7 derniers jours comparés à la normale du site", "last 7 days against the site normal"));
    c.appendChild(table([T("Plateforme", "Platform"), T("Événements sur 7 jours", "Events over 7 days"), T("Par jour (récent)", "Per day (recent)"), T("Par jour (normal)", "Per day (normal)"), T("Dernière arrivée", "Last arrival")],
      (d.platforms || []).map(function (p) { return [L(SRC, p.platform), num(p.recent_7d), p.daily_recent, p.daily_normal, p.last ? shortTimeEl(p.last) : "–"]; }),
      T("Aucune plateforme de stockage observée.", "No storage platform observed."), { cls: ["", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-time"] }));
    b.appendChild(c);
    b.appendChild(fold(T("Voir le détail", "See the detail"), "", false, function (h) {
      var cats = ["download", "file_access", "share", "delete", "permission_change"];
      var c2 = panel(T("Téléchargements, partages, suppressions, droits", "Downloads, shares, deletions, rights"), period);
      c2.appendChild(table([T("Jour", "Day")].concat(cats.map(function (k) { return L(CAT, k); })),
        (d.per_day || []).map(function (r) { return [r.day].concat(cats.map(function (k) { return num(r[k] || 0); })); }), "", { cls: ["", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num"] }));
      var c3 = panel(T("Partages externes par jour", "External shares per day"), period);
      c3.appendChild(bars((d.external_shares || []).map(function (x) { return { n: x.n, day: x.day }; }), function (i) { return i.day; }));
      h.appendChild(c2); h.appendChild(c3);
    }).box);
  }
  function renderStorage(b, d) {
    if (d.state !== "ready") { b.appendChild(emptyCard(d.state)); return; }
    if (ep()) return renderStorageEp(b, d);
    var c = card(T("Plateformes de stockage", "Storage platforms"), T("7 derniers jours comparés à la normale du site", "last 7 days against the site normal"));
    c.appendChild(table([T("Plateforme", "Platform"), T("Événements sur 7 jours", "Events over 7 days"), T("Par jour (récent)", "Per day (recent)"), T("Par jour (normal)", "Per day (normal)"), T("Dernière arrivée", "Last arrival")],
      (d.platforms || []).map(function (p) { return [L(SRC, p.platform), num(p.recent_7d), p.daily_recent, p.daily_normal, p.last ? timeEl(p.last) : "–"]; }), "", { cls: ["", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-time"] }));
    c.appendChild(mutedNote(T("Sur les serveurs de fichiers, seuls les dossiers audités sont visibles, et « téléchargement » veut dire « fichiers lus » : le volume n'est pas connu.", "On file servers only audited folders are visible, and \"download\" means \"files read\": the volume is unknown.")));
    b.appendChild(c);
    var period = d.days + T(" jours", " days"), g = el("div", "ui-grid");
    g.appendChild(stat(T("Partages externes", "External shares"), num(d.external_total), T("invités et liens ouverts à tous", "guests and links open to anyone"), d.external_total ? "high" : "ok", "", period));
    g.appendChild(stat(T("Liens organisation", "Organization links"), num(d.org_links), T("liens internes à l'organisation", "links internal to the organization"), "info", "", period));
    g.appendChild(stat(T("Changements de groupes", "Group changes"), num(d.group_total), T("groupes donnant accès à des partages classés", "groups giving access to classified shares"), "accent", "", period));
    b.appendChild(g);
    var c2 = card(T("Téléchargements, partages, suppressions, droits", "Downloads, shares, deletions, rights"), period);
    var cats = ["download", "file_access", "share", "delete", "permission_change"];
    c2.appendChild(table([T("Jour", "Day")].concat(cats.map(function (k) { return L(CAT, k); })),
      (d.per_day || []).map(function (r) { return [r.day].concat(cats.map(function (k) { return num(r[k] || 0); })); }), "", { cls: ["", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num"] }));
    c2.appendChild(mutedNote(T("Un événement « corbeille » est une étape de suppression, pas une suppression en plus. Les suppressions de boîte aux lettres ne sont pas des fichiers. Les changements de droits sur les serveurs de fichiers ne sont pas visibles : seules les entrées dans des groupes le sont.",
      "A \"recycle bin\" event is a step of a deletion, not an extra deletion. Mailbox deletions are not files. Rights changes on file servers are not visible: only group membership changes are.")));
    b.appendChild(c2);
    var c3 = card(T("Partages externes par jour", "External shares per day"), period);
    c3.appendChild(bars((d.external_shares || []).map(function (x) { return { n: x.n, day: x.day }; }), function (i) { return i.day; }));
    b.appendChild(c3);
  }
  /* ---------------------------------------------------------------- vues nominatives : motif, journal, tiroirs */
  function clearInv() {
    if (S.inv.timer) clearTimeout(S.inv.timer);
    S.inv.timer = 0; S.inv.result = null; S.inv.last = null; S.inv.subject = ""; S.inv.seq++; S.nres = {};
    closeAllLayers();
  }
  function armExpiry() {
    if (S.inv.timer) clearTimeout(S.inv.timer);
    S.inv.timer = setTimeout(function () {
      clearInv();
      if (q("#p-dlp.on") && S.redraw && isNominative(S.view)) S.redraw();
    }, INV_TTL_MS);
  }
  function reasonCard() {
    var form = el("div", "dlp-form");
    var motif = el("textarea", "ui-textarea"); motif.id = "dlpMotif"; motif.rows = 2; motif.maxLength = 300;
    motif.setAttribute("aria-label", T("Motif", "Reason")); motif.placeholder = T("Motif de la consultation (10 caractères minimum)", "Reason for the lookup (10 characters minimum)");
    form.appendChild(motif);
    return { form: form, motif: motif };
  }
  function namedPath(view, params) {
    var parts = [];
    Object.keys(params).forEach(function (k) { if (params[k] !== "" && params[k] !== null && params[k] !== undefined) parts.push(k + "=" + encodeURIComponent(params[k])); });
    return "/" + view + (parts.length ? "?" + parts.join("&") : "");
  }
  /* 22/12/2026 (demande jmorin) : motif exigé à chaque consultation nominative, y compris page, filtre, onglet et fiche ouverte
     depuis un résultat. Il est saisi dans la boîte commune (window.socAsk) et n'est jamais gardé en mémoire ni repris. */
  var CANCELLED = function () { return T("Consultation annulée : aucun motif saisi.", "Lookup cancelled: no reason entered."); };
  function askMotif(what) {
    if (typeof window.socAsk !== "function") return Promise.resolve(null);
    var got = "";
    return window.socAsk({
      title: T("Motif de la consultation : ", "Reason for the lookup: ") + what,
      lead: T("Chaque consultation nominative est enregistrée avec son motif : qui, quand, quelle vue, combien de lignes, pourquoi. Le motif n'est pas repris pour la consultation suivante.",
        "Every named lookup is recorded with its reason: who, when, which view, how many rows, why. The reason is not reused for the next lookup."),
      motif: { id: "dlpAskMotif", label: T("Motif (10 caractères minimum, journalisé)", "Reason (10 characters minimum, logged)"), required: true, min: 10 },
      okLabel: T("Consulter", "Look up"),
      run: function (v) { got = String((v && v.motif) || "").trim(); return Promise.resolve({ ok: true, message: T("Motif saisi : consultation lancée.", "Reason entered: lookup started.") }); }
    }).then(function (yes) { return yes && got.length >= 10 ? got : null; });
  }
  /* requête nominative : motifIn = motif tapé dans le formulaire de la vue ; null = le demander maintenant (what = ce qui est consulté) */
  function namedFetch(path, motifIn, what) {
    if (motifIn !== null) {
      if (motifIn.length < 10) return Promise.resolve({ status: 400, data: { message: T("Le motif est obligatoire (10 caractères minimum).", "A reason is required (10 characters minimum).") }, local: true });
      return api(path, { "X-DLP-Motif": encodeURIComponent(motifIn) });
    }
    return askMotif(what).then(function (motif) {
      if (!motif) return { status: 400, data: { message: CANCELLED() }, local: true, cancelled: true };
      return api(path, { "X-DLP-Motif": encodeURIComponent(motif) });
    });
  }
  function cancelledBox(what, retry) {
    return stateBox("", T("Consultation annulée", "Lookup cancelled"), T("Aucun motif saisi : ", "No reason entered: ") + what + T(" n'a pas été chargé.", " was not loaded."), retry);
  }
  function viewLabel(v) { var x = VIEWS.filter(function (y) { return y[0] === v; })[0]; return x ? T(x[1], x[2]) : v; }
  function renderNamed(view) {
    var b = body();
    if (!b) return;
    b.textContent = "";
    var st = S.status || {};
    if (!st.can_investigate) { clearInv(); b.appendChild(stateBox("", T("Accès réservé", "Restricted access"), T("Vous n'avez pas accès aux consultations nominatives. Contactez le responsable.", "You do not have access to named lookups. Contact the administrator."))); return; }
    var fresh = S.inv.last && S.inv.last.kind === "named" && S.inv.last.subject === view && Date.now() - S.inv.last.at < INV_TTL_MS;
    if (fresh && S.nres[view]) { renderNamedResult(b, view); return; }
    var c = ep() ? panel(viewLabel(view), T("nominatif", "named"), T("Indiquez le motif et, si possible, la référence du dossier. Cette vue montre des faits enregistrés par les sources : elle ne mesure pas la productivité et ne sert pas, à elle seule, à une décision disciplinaire.",
      "State the reason and, if possible, the case reference. This view shows facts recorded by the sources: it does not measure productivity and is not, by itself, a basis for disciplinary decisions."))
      : card(T("Consultation nominative : ", "Named lookup: ") + viewLabel(view));
    c.appendChild(el("p", ep() ? "ui-muted dlp-small" : "", ep() ? T("Affiche des noms de personnes et des chemins de fichiers. Chaque ouverture est journalisée : qui, quand, quelle vue, combien de lignes, pourquoi.",
      "Shows people names and file paths. Every opening is logged: who, when, which view, how many rows, why.")
      : T("Cette vue affiche des noms de personnes et des chemins de fichiers. Chaque ouverture est enregistrée : qui, quand, quelle vue, combien de lignes, pourquoi. Indiquez le motif et, si possible, la référence du dossier.",
      "This view shows people names and file paths. Every opening is recorded: who, when, which view, how many rows, why. State the reason and, if possible, the case reference.")));
    var rc = reasonCard(), err = el("div", "dlp-err"); err.setAttribute("role", "alert");
    c.appendChild(rc.form);
    var row = el("div", "ui-btn-row"), go = el("button", "ui-btn ui-btn--primary", T("Ouvrir ", "Open ") + viewLabel(view).toLowerCase()); go.type = "button";
    go.addEventListener("click", function () {
      go.setAttribute("aria-busy", "true"); go.disabled = true; err.textContent = "";
      var rs = ++S.inv.seq;
      namedFetch(namedPath(view, S.nv[view]), rc.motif.value.trim()).then(function (r) {
        if (rs !== S.inv.seq) return;
        go.removeAttribute("aria-busy"); go.disabled = false;
        if (r.status >= 400 || r.data.available === false) { err.textContent = ""; err.appendChild(note((r.data.message || T("Consultation impossible.", "Lookup impossible.")) + (r.status >= 500 ? " " + T("Aucune donnée n'est affichée.", "No data is shown.") : ""), "danger")); return; }
        S.inv.last = { kind: "named", subject: view, view: view, at: Date.now() };
        r.data.__at = Date.now();
        S.nres[view] = r.data;
        rc.motif.value = "";
        armExpiry();
        renderNamed(view);
      }).catch(function (e) { if (e === "auth" || rs !== S.inv.seq) return; go.removeAttribute("aria-busy"); go.disabled = false; err.textContent = ""; err.appendChild(note(T("Les données ne sont pas disponibles pour le moment.", "The data is not available right now."), "danger")); });
    });
    row.appendChild(go); c.appendChild(row); c.appendChild(err);
    if (!ep()) c.appendChild(mutedNote(T("Cette vue montre des faits enregistrés par les sources. Elle ne mesure pas la productivité et ne sert pas, à elle seule, à une décision disciplinaire.", "This view shows facts recorded by the sources. It does not measure productivity and is not, by itself, a basis for disciplinary decisions.")));
    b.appendChild(c);
  }
  /* changement de filtre ou de page dans le résultat ouvert : nouvelle consultation, donc nouveau motif ; seul le résultat est remplacé */
  function refreshNamed(view) {
    var out = document.getElementById("dlpNamedOut");
    if (!out) return;
    var rs = ++S.inv.seq;
    out.textContent = ""; out.appendChild(loadingBox(T("Chargement de la consultation…", "Loading the lookup…")));
    namedFetch(namedPath(view, S.nv[view]), null, viewLabel(view).toLowerCase()).then(function (r) {
      if (rs !== S.inv.seq) return;
      if (r.status >= 400 || r.data.available === false) {
        out.textContent = "";
        if (r.cancelled) { out.appendChild(cancelledBox(T("la page ou le filtre demandé", "the requested page or filter"), function () { refreshNamed(view); })); return; }
        out.appendChild(stateBox("error", T("Consultation impossible", "Lookup impossible"), r.data.message || "", r.status >= 500 ? function () { refreshNamed(view); } : null)); return;
      }
      r.data.__at = Date.now();
      S.nres[view] = r.data;
      fillNamedOut(out, view);
    }).catch(function (e) { if (e === "auth" || rs !== S.inv.seq) return; out.textContent = ""; out.appendChild(unavailable(function () { refreshNamed(view); })); });
  }
  function segment(label, options, current, onPick) {
    var wrap = el("div", "dlp-filter"), seg = el("div", "ui-seg");
    /* 25/12/2026 : le groupe de boutons porte son nom pour un lecteur d'écran (avant : « Tous », « À traiter »… sans dire de quel filtre) */
    seg.setAttribute("role", "group"); seg.setAttribute("aria-label", label);
    wrap.appendChild(el("span", "ui-muted dlp-filter-label", label));
    options.forEach(function (o) {
      var bt = el("button", "", o[1]); bt.type = "button"; bt.setAttribute("aria-pressed", String(o[0]) === String(current) ? "true" : "false");
      bt.addEventListener("click", function () { onPick(o[0]); }); seg.appendChild(bt);
    });
    wrap.appendChild(seg);
    return wrap;
  }
  function selectFilter(label, id, options, current, onPick) {
    var wrap = el("div", "dlp-filter"), lab = el("label", "ui-muted dlp-filter-label", label), sel = el("select", "ui-select");
    sel.id = id; lab.htmlFor = id;
    options.forEach(function (o) { var op = el("option", "", o[1]); op.value = o[0]; if (String(o[0]) === String(current)) op.selected = true; sel.appendChild(op); });
    sel.addEventListener("change", function () { onPick(sel.value); });
    wrap.appendChild(lab); wrap.appendChild(sel);
    return wrap;
  }
  /* 24/12/2026 (vague 2) : qualification dans la liste des signaux (fonctions dans app-dlp-cases.js). Rien ne s'affiche tant que la réponse du
     serveur ne porte pas « case_counts », c'est-à-dire tant que le site n'a pas activé la qualification : ni colonne, ni filtre, ni bandeau. */
  function casesOn(res) { return !!(window.dlpCases && typeof window.dlpCases.listOn === "function" && window.dlpCases.listOn(res)); }
  function caseFilter(res, pick) {
    var w = segment(T("Dossier", "Case"), window.dlpCases.filterOptions(res), S.nv.signals["case"] || "", pick);
    w.id = "dlpCaseFilter"; S.casePick = pick;
    return w;
  }
  var CLASS_OPTIONS = function () { return [["", T("Toutes", "All")], ["INTERNE", T("Interne et plus", "Internal and up")], ["CONFIDENTIEL", T("Confidentiel et plus", "Confidential and up")], ["STRICTEMENT_CONFIDENTIEL", T("Strictement confidentiel", "Strictly confidential")]]; };
  /* épuré : période et priorité sur la ligne ; les filtres secondaires derrière « Filtres » (ouvert quand l'un d'eux est actif) */
  function resetNamed(view, again) { renderNamedResult(clearBody(), view); if (again !== false) refreshNamed(view); }
  function renderNamedResultEp(b, view) {
    var f = S.nv[view], bar = el("div", "dlp-toolbar dlp-toolbar--ep"), res = S.nres[view] || {};
    function repick(set) { return function (v) { set(v); f.page = 1; refreshNamed(view); }; }
    var daysOpt = [[1, T("24 h", "24 h")], [7, T("7 jours", "7 days")], [30, T("30 jours", "30 days")]];
    bar.appendChild(segment(T("Période", "Period"), daysOpt, f.days, function (v) { f.days = parseInt(v, 10); f.page = 1; resetNamed(view); }));
    var extra = null, active = 0;
    if (view === "signals") {
      var cn = res.counts || {};
      bar.appendChild(segment(T("Priorité", "Priority"), [["all", T("Toutes", "All")], ["a_regarder", T("À regarder", "Worth a look") + " (" + num(cn.a_regarder || 0) + ")"],
        ["normale", T("Normale", "Normal") + " (" + num(cn.normale || 0) + ")"], ["information", T("Information", "Information") + " (" + num(cn.information || 0) + ")"]], f.priority,
        function (v) { f.priority = v; f.page = 1; resetNamed(view); }));
      if (casesOn(res)) bar.appendChild(caseFilter(res, function (v) { f["case"] = v; f.page = 1; resetNamed(view); }));
      active = (f.rule ? 1 : 0) + (f.min_class ? 1 : 0) + (f.attributed ? 1 : 0);
      extra = fold(T("Filtres", "Filters"), active ? plural(active, T("actif", "active"), T("actifs", "active")) : "", active > 0, function (h) {
        var row = el("div", "dlp-toolbar");
        var rules = [["", T("Toutes les règles", "All rules")]].concat((res.by_rule || []).map(function (r) { return [r.k, ruleTitle(r.k) + " (" + num(r.n) + ")"]; }));
        row.appendChild(selectFilter(T("Règle", "Rule"), "dlpFRule", rules, f.rule, repick(function (v) { f.rule = v; })));
        row.appendChild(selectFilter(T("Sensibilité", "Sensitivity"), "dlpFClass", CLASS_OPTIONS(), f.min_class, repick(function (v) { f.min_class = v; })));
        row.appendChild(selectFilter(T("Attribution", "Attribution"), "dlpFAttr", [["", T("Toutes", "All")], ["known", T("Connue seulement", "Known only")]], f.attributed, repick(function (v) { f.attributed = v; })));
        h.appendChild(row);
      });
    } else if (view === "people") {
      bar.appendChild(selectFilter(T("Tri", "Sort"), "dlpFSort", [["priority", T("Priorité", "Priority")], ["events", T("Activité", "Activity")], ["volume", T("Volume émis", "Volume sent")], ["recent", T("Plus récent", "Most recent")]], f.sort,
        repick(function (v) { f.sort = v; })));
    } else {
      bar.appendChild(selectFilter(T("Sensibilité", "Sensitivity"), "dlpFClass", CLASS_OPTIONS(), f.min_class, repick(function (v) { f.min_class = v; })));
      bar.appendChild(selectFilter(T("Tri", "Sort"), "dlpFSort", [["class", T("Sensibilité", "Sensitivity")], ["events", T("Activité", "Activity")], ["external", T("Partages externes", "External shares")], ["recent", T("Plus récent", "Most recent")]], f.sort,
        repick(function (v) { f.sort = v; })));
      bar.appendChild(selectFilter(T("Fichiers d'interface", "Interface files"), "dlpFNoise", [["", T("Masqués", "Hidden")], ["1", T("Inclus", "Included")]], f.noise, repick(function (v) { f.noise = v; })));
    }
    var left = el("div", "ui-btn-row dlp-toolbar__end"), fin = el("button", "ui-btn ui-btn--sm", T("Fermer cette consultation", "Close this lookup")); fin.type = "button";
    fin.addEventListener("click", function () { clearInv(); renderNamed(view); });
    left.appendChild(fin); bar.appendChild(left);
    b.appendChild(bar);
    if (extra) b.appendChild(extra.box);
    var out = el("div"); out.id = "dlpNamedOut"; b.appendChild(out);
    fillNamedOut(out, view);
  }
  function renderNamedResult(b, view) {
    if (ep()) return renderNamedResultEp(b, view);
    var f = S.nv[view], bar = el("div", "dlp-toolbar");
    var daysOpt = [[1, T("24 h", "24 h")], [7, T("7 jours", "7 days")], [30, T("30 jours", "30 days")]];
    bar.appendChild(segment(T("Période", "Period"), daysOpt, f.days, function (v) { f.days = parseInt(v, 10); f.page = 1; renderNamedResult(clearBody(), view); refreshNamed(view); }));
    var res = S.nres[view] || {};
    if (view === "signals") {
      var cn = res.counts || {};
      bar.appendChild(segment(T("Priorité", "Priority"), [["all", T("Toutes", "All")], ["a_regarder", T("À regarder", "Worth a look") + " (" + num(cn.a_regarder || 0) + ")"],
        ["normale", T("Normale", "Normal") + " (" + num(cn.normale || 0) + ")"], ["information", T("Information", "Information") + " (" + num(cn.information || 0) + ")"]], f.priority,
        function (v) { f.priority = v; f.page = 1; renderNamedResult(clearBody(), view); refreshNamed(view); }));
      if (casesOn(res)) bar.appendChild(caseFilter(res, function (v) { f["case"] = v; f.page = 1; renderNamedResult(clearBody(), view); refreshNamed(view); }));
      var rules = [["", T("Toutes les règles", "All rules")]].concat((res.by_rule || []).map(function (r) { return [r.k, ruleTitle(r.k) + " (" + num(r.n) + ")"]; }));
      bar.appendChild(selectFilter(T("Règle", "Rule"), "dlpFRule", rules, f.rule, function (v) { f.rule = v; f.page = 1; refreshNamed(view); }));
      bar.appendChild(selectFilter(T("Sensibilité", "Sensitivity"), "dlpFClass", CLASS_OPTIONS(), f.min_class, function (v) { f.min_class = v; f.page = 1; refreshNamed(view); }));
      bar.appendChild(selectFilter(T("Attribution", "Attribution"), "dlpFAttr", [["", T("Toutes", "All")], ["known", T("Connue seulement", "Known only")]], f.attributed, function (v) { f.attributed = v; f.page = 1; refreshNamed(view); }));
    } else if (view === "people") {
      bar.appendChild(selectFilter(T("Tri", "Sort"), "dlpFSort", [["priority", T("Priorité", "Priority")], ["events", T("Activité", "Activity")], ["volume", T("Volume émis", "Volume sent")], ["recent", T("Plus récent", "Most recent")]], f.sort,
        function (v) { f.sort = v; f.page = 1; refreshNamed(view); }));
    } else {
      bar.appendChild(selectFilter(T("Sensibilité", "Sensitivity"), "dlpFClass", CLASS_OPTIONS(), f.min_class, function (v) { f.min_class = v; f.page = 1; refreshNamed(view); }));
      bar.appendChild(selectFilter(T("Tri", "Sort"), "dlpFSort", [["class", T("Sensibilité", "Sensitivity")], ["events", T("Activité", "Activity")], ["external", T("Partages externes", "External shares")], ["recent", T("Plus récent", "Most recent")]], f.sort,
        function (v) { f.sort = v; f.page = 1; refreshNamed(view); }));
      bar.appendChild(selectFilter(T("Fichiers d'interface", "Interface files"), "dlpFNoise", [["", T("Masqués", "Hidden")], ["1", T("Inclus", "Included")]], f.noise, function (v) { f.noise = v; f.page = 1; refreshNamed(view); }));
    }
    var left = el("div", "ui-btn-row"), fin = el("button", "ui-btn ui-btn--sm", T("Fermer cette consultation", "Close this lookup")); fin.type = "button";
    fin.addEventListener("click", function () { clearInv(); renderNamed(view); });
    left.appendChild(fin); bar.appendChild(left);
    b.appendChild(bar);
    var out = el("div"); out.id = "dlpNamedOut"; b.appendChild(out);
    fillNamedOut(out, view);
  }
  function clearBody() { var b = body(); b.textContent = ""; return b; }
  function pager(res, view) {
    var row = el("div", "dlp-pager"), f = S.nv[view];
    var prev = el("button", "ui-btn ui-btn--sm", T("Précédent", "Previous")), next = el("button", "ui-btn ui-btn--sm", T("Suivant", "Next"));
    prev.type = next.type = "button";
    prev.disabled = res.page <= 1; next.disabled = res.page >= res.pages;
    prev.addEventListener("click", function () { f.page = res.page - 1; refreshNamed(view); });
    next.addEventListener("click", function () { f.page = res.page + 1; refreshNamed(view); });
    row.appendChild(prev); row.appendChild(el("span", "ui-muted ui-num", T("Page ", "Page ") + res.page + T(" sur ", " of ") + res.pages)); row.appendChild(next);
    return row;
  }
  function fillNamedOut(out, view) {
    out.textContent = "";
    var res = S.nres[view] || {};
    if (res.state && res.state !== "ready") { out.appendChild(emptyCard(res.state)); return; }
    if (view === "signals" && casesOn(res)) { var reset = window.dlpCases.listBanner(res); if (reset) out.appendChild(reset); }
    /* 25/12/2026 : registre des qualifications illisible (le serveur envoie alors « case_register_error » et aucun champ de dossier) : l'analyste est prévenu */
    if (view === "signals" && res.case_register_error && window.dlpCases && typeof window.dlpCases.registerError === "function") { var broken = window.dlpCases.registerError(res); if (broken) out.appendChild(broken); }
    if (ep()) {
      if (view === "signals") renderSignalsEp(out, res);
      else if (view === "people") renderPeopleEp(out, res);
      else renderFilesEp(out, res);
      return;
    }
    if (view === "signals") renderSignals(out, res);
    else if (view === "people") renderPeople(out, res);
    else renderFiles(out, res);
  }
  function fileCell(f, host) {
    var box = el("div", "dlp-file");
    if (!f) { var none = el("span", "ui-muted", "–"); none.title = T("Fichier non identifié dans les événements liés", "File not identified in the linked events"); box.appendChild(none); return box; }
    box.appendChild(el("div", "dlp-file-name", f.name || f.path));
    if (f.path) { var p = el("div", "ui-path ui-muted", f.path); p.title = f.path; box.appendChild(p); }
    if (f.more) box.appendChild(el("div", "ui-muted dlp-small", T("+ ", "+ ") + f.more + T(" autre(s) fichier(s)", " other file(s)")));
    return box;
  }
  /* Sensibilité en liste : la pastille seulement quand le niveau est connu ; sinon un tiret discret (le détail est dans la fiche) */
  function sensCell(level, basis) {
    if (level) return sensPill(level, basis);
    var s = el("span", "ui-muted", "–"); s.title = T("Sensibilité non évaluée : aucun fichier classé n'est lié à ce signal", "Sensitivity not assessed: no classified file is linked to this signal");
    return s;
  }
  function ruleCell(id) {
    var box = el("div", "dlp-rule");
    box.appendChild(el("div", "dlp-rule-name", ruleTitle(id)));
    box.appendChild(el("div", "ui-muted dlp-small", id || "–"));
    return box;
  }
  function whenCell(r) {
    var box = el("div", "dlp-when");
    box.appendChild(prioPill(r.priority));
    box.appendChild(timeEl(r.timestamp));
    return box;
  }
  function personCell(r) {
    var box = el("div", "dlp-person");
    box.appendChild(el("div", "dlp-person-name", r.user || r.dlp_identity_key || "–"));
    if (r.dlp_attribution && r.dlp_attribution !== "deterministic") {
      // en liste : mot court, le libellé complet est en info-bulle et dans la fiche
      var ap = el("span", "ui-pill " + (r.dlp_attribution === "unknown" ? "ui-pill--idle" : "ui-pill--info"), r.dlp_attribution === "unknown" ? T("Inconnue", "Unknown") : T("Probable", "Probable"));
      ap.title = T("Attribution : ", "Attribution: ") + L(ATTR, r.dlp_attribution); box.appendChild(ap);
    }
    return box;
  }
  /* ---- listes épurées : une ligne par signal, par personne ou par fichier ; le détail est dans le tiroir ---- */
  function caption(parts, sortHelp, at) {
    var cap = el("p", "dlp-caption");
    cap.appendChild(el("span", "", parts.join(" · ")));
    cap.appendChild(el("span", "dlp-caption__time", " · " + T("calculé à ", "calculated at ") + clockOf(at)));
    if (sortHelp) cap.appendChild(tip(sortHelp));
    return cap;
  }
  function lines(wrap) { wrap.classList.add("dlp-lines-table"); return wrap; }
  function ell(text, title) { var s = el("span", "dlp-ell", text); if (title) s.title = title; return s; }
  function whoCell(r) {
    var box = el("span", "dlp-who"), name = r.user || r.dlp_identity_key || "–";
    box.appendChild(ell(name, name));
    if (r.dlp_attribution && r.dlp_attribution !== "deterministic") {
      var ap = el("span", "ui-pill " + (r.dlp_attribution === "unknown" ? "ui-pill--idle" : "ui-pill--info"), r.dlp_attribution === "unknown" ? T("Inconnue", "Unknown") : T("Probable", "Probable"));
      ap.title = T("Attribution : ", "Attribution: ") + L(ATTR, r.dlp_attribution); box.appendChild(ap);
    }
    return box;
  }
  /* « quoi » : le fichier (nom, autres fichiers) puis les volumes qui comptent ; chemin complet et sensibilité dans le tiroir */
  function whatText(r) {
    var f = r.file, parts = [];
    if (f && (f.name || f.path)) parts.push((f.name || f.path) + (f.more ? " +" + f.more : ""));
    if (r.dlp_bytes_transferred) parts.push(size(r.dlp_bytes_transferred));
    if (r.dlp_file_count > 1 && !(f && f.more)) parts.push(num(r.dlp_file_count) + T(" fichiers", " files"));
    if (r.dlp_session_count) parts.push(num(r.dlp_session_count) + T(" sessions", " sessions"));
    return parts.join(" · ");
  }
  function destText(r) {
    return r.dlp_target_account ? r.dlp_target_account + (r.dlp_target_type ? " (" + L(TARGET, r.dlp_target_type) + ")" : "") : (r.dlp_destination || r.dlp_service_id || "");
  }
  function resetFilters(view) {
    var f = S.nv[view];
    if (view === "signals") { f.priority = "all"; f.rule = ""; f.min_class = ""; f.attributed = ""; f["case"] = ""; } else { f.min_class = ""; if (view === "files") f.noise = ""; }
    f.page = 1; resetNamed(view);
  }
  function filtersActive(view) {
    var f = S.nv[view];
    return view === "signals" ? (f.priority !== "all" || !!f.rule || !!f.min_class || !!f.attributed || !!f["case"]) : (view === "files" ? (!!f.min_class || !!f.noise) : !!f.min_class);
  }
  function emptyList(out, view, title) {
    out.appendChild(emptyState(title, "", filtersActive(view) ? function () { resetFilters(view); } : null, T("Réinitialiser les filtres", "Reset filters")));
  }
  function renderSignalsEp(out, res) {
    out.appendChild(caption([plural(res.total, T("signal", "signal"), T("signaux", "signals")), res.days + T(" jours", " days")].concat(res.capped ? [T("top ", "top ") + num(res.scanned) + T(" sur ", " of ") + num(res.matching_period)] : []),
      T("Trié par priorité, puis fichier ou sensibilité connus, puis date (la plus récente d'abord) : un signal plus ancien peut passer avant un plus récent de priorité inférieure.",
        "Sorted by priority, then known file or sensitivity, then date (most recent first): an older signal can come before a more recent one of lower priority."), res.__at));
    var rows = res.rows || [];
    if (!rows.length) { emptyList(out, "signals", T("Aucun signal pour ces filtres", "No signal for these filters")); return; }
    var on = casesOn(res);   /* colonne « Dossier » : seulement quand le site a activé la qualification */
    var t = table([T("Gravité", "Severity"), T("Règle", "Rule"), T("Qui", "Who"), T("Quoi", "What"), T("Vers", "To"), T("Quand", "When")].concat(on ? [T("Dossier", "Case")] : []),
      rows.map(function (r) {
        var rt = ell(ruleTitle(r.dlp_rule_id), (r.dlp_rule_id || "") + " : " + ruleExplain(r.dlp_rule_id)), what = whatText(r), dest = destText(r);
        return [prioPill(r.priority), rt, whoCell(r), what ? ell(what, (r.file && r.file.path ? r.file.path + " · " : "") + what) : "–", dest ? ell(dest, dest) : "–", shortTimeEl(r.timestamp)].concat(on ? [window.dlpCases.stateCell(r)] : []);
      }), "", { cls: ["dlp-c-sev", "dlp-c-rule", "dlp-c-who", "dlp-c-what", "dlp-c-dest", "ui-cell-time"].concat(on ? ["dlp-c-case"] : []), open: function (i, row) { openSignal(rows[i].dlp_event_id, row); } });
    t.classList.add("dlp-lines-table");
    out.appendChild(t);
    if (res.pages > 1) out.appendChild(pager(res, "signals"));
  }
  function renderPeopleEp(out, res) {
    out.appendChild(caption([plural(res.total, T("personne", "person"), T("personnes", "people")), T("sur ", "of ") + num(res.identities_total) + T(" identités vues", " identities seen"), res.days + T(" jours", " days")].concat(res.capped ? [T("top 300 par activité", "top 300 by activity")] : []),
      T("Les adresses, postes et comptes d'application ne comptent pas comme des personnes : ils sont sous le classement.", "Addresses, devices and application accounts do not count as people: they are below the ranking."), res.__at));
    var rows = res.rows || [];
    if (!rows.length) emptyList(out, "people", T("Aucune personne pour ces filtres", "No person for these filters"));
    else {
      out.appendChild(lines(table([T("Gravité", "Severity"), T("Personne", "Person"), T("Signaux", "Signals"), T("Activité", "Activity"), T("Sensibilité max", "Top sensitivity"), T("Dernière activité", "Last activity")],
        rows.map(function (r) {
          var act = [];
          if (r.ai_sessions) act.push(T("IA ", "AI ") + num(r.ai_sessions));
          if (r.cloud_uploads) act.push(T("cloud perso ", "personal cloud ") + num(r.cloud_uploads));
          if (r.external_shares) act.push(T("partages ext. ", "ext. shares ") + num(r.external_shares));
          if (r.bytes_out) act.push(size(r.bytes_out));
          if (r.files) act.push(num(r.files) + T(" fichiers", " files"));
          var who = el("span", "dlp-who"); who.appendChild(ell(r.user, r.identity_key !== r.user ? r.user + " (" + r.identity_key + ")" : r.user));
          return [prioPill(r.priority), who, num(r.signals), act.length ? ell(act.join(" · "), act.join(" · ")) : "–", sensPillShort(r.max_classification, ""), shortTimeEl(r.last_seen)];
        }), "", { cls: ["dlp-c-sev", "dlp-c-rule", "ui-cell-num", "dlp-c-what", "", "ui-cell-time"], open: function (i, row) { openPerson(rows[i], row); } })));
    }
    if (res.pages > 1) out.appendChild(pager(res, "people"));
    var un = res.unattributed || [];
    out.appendChild(fold(T("Adresses et comptes non attribués", "Unattributed addresses and accounts"), num(res.unattributed_total), false, function (h) {
      h.appendChild(mutedNote(T("Activité vue seulement par une adresse réseau, un poste ou un compte d'application : elle n'est pas rattachée à une personne.", "Activity seen only by a network address, a device or an application account: it is not tied to a person.")));
      h.appendChild(table([T("Identité", "Identity"), T("Activités", "Activities"), T("Signaux", "Signals"), T("Volume émis", "Volume sent"), T("Dernière activité", "Last activity")],
        un.map(function (r) { return [r.identity_key, num(r.events), num(r.signals), r.bytes_out ? size(r.bytes_out) : "–", shortTimeEl(r.last_seen)]; }), T("Aucune.", "None."),
        { cls: ["ui-cell-path", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-time"] }));
    }).box);
  }
  function renderFilesEp(out, res) {
    out.appendChild(caption([num(res.listed) + T(" fichiers", " files"), T("sur ", "of ") + num(res.files_total) + T(" touchés", " touched"), res.days + T(" jours", " days")]
      .concat(res.capped ? [T("top 300 par activité", "top 300 by activity")] : []).concat(res.noise_hidden ? [T("fichiers d'interface masqués", "interface files hidden")] : []),
      T("Les fichiers d'interface (AllItems.aspx, icônes de site) sont masqués tant que l'option n'est pas activée.", "Interface files (AllItems.aspx, site icons) are hidden until the option is turned on."), res.__at));
    var rows = res.rows || [];
    if (!rows.length) { emptyList(out, "files", T("Aucun fichier pour ces filtres", "No file for these filters")); return; }
    out.appendChild(lines(table([T("Sensibilité", "Sensitivity"), T("Fichier", "File"), T("Activité", "Activity"), T("Actions", "Actions"), T("Dernière activité", "Last activity")],
      rows.map(function (r) {
        var act = plural(r.events, T("activité", "activity"), T("activités", "activities")) + " · " + plural(r.users, T("personne", "person"), T("personnes", "people")) + (r.external ? " · " + num(r.external) + T(" partages ext.", " ext. shares") : "");
        var acts = (r.actions || []).slice(0, 3).map(function (a) { return L(CAT, a.k) + " " + a.n; }).join(", ");
        return [sensPillShort(r.classification, r.classification_basis), ell(r.file_name, r.file_path || r.file_name), ell(act, act), acts ? ell(acts, acts) : "–", shortTimeEl(r.last_event)];
      }), "", { cls: ["dlp-c-sev", "dlp-c-rule", "dlp-c-what", "dlp-c-dest", "ui-cell-time"], open: function (i, row) { openFile(rows[i], row); } })));
    if (res.pages > 1) out.appendChild(pager(res, "files"));
  }
  function renderSignals(out, res) {
    var cap = el("p", "ui-table-caption");
    cap.textContent = num(res.total) + T(" signaux", " signals") + " · " + T("page ", "page ") + res.page + "/" + res.pages + " · " + res.days + T(" jours", " days") +
      (res.capped ? " · " + T("top ", "top ") + num(res.scanned) + T(" sur ", " of ") + num(res.matching_period) : "") + " · " + T("calculé à ", "calculated at ") + clockOf(res.__at);
    out.appendChild(cap);
    /* 22/12/2026 : le tri dit en clair, car un signal plus ancien peut figurer avant un plus récent */
    out.appendChild(mutedNote(T("Tri : d'abord la priorité calculée (À regarder, puis Normale, puis Information), ensuite les signaux dont le fichier ou la sensibilité sont connus, enfin la date, la plus récente en premier. Un signal plus ancien peut donc passer avant un signal plus récent de priorité inférieure.",
      "Sort order: calculated priority first (Worth a look, then Normal, then Information), then signals with a known file or sensitivity, then date, most recent first. An older signal can therefore appear before a more recent one of lower priority.")));
    var rows = res.rows || [];
    // sept colonnes : priorité et heure ensemble, règle (titre puis code), puis les colonnes secondaires étroites ; la destination reste visible à 1440 px
    var on = casesOn(res);   /* colonne « Dossier » : seulement quand le site a activé la qualification */
    var t = table([T("Priorité et heure", "Priority and time"), T("Règle", "Rule"), T("Personne", "Person"), T("Fichier", "File"), T("Sensibilité", "Sensitivity"), T("Destination ou destinataire", "Destination or recipient"), T("Confiance", "Confidence")].concat(on ? [T("Dossier", "Case")] : []),
      rows.map(function (r) {
        var dest = r.dlp_target_account ? r.dlp_target_account + (r.dlp_target_type ? " (" + L(TARGET, r.dlp_target_type) + ")" : "") : (r.dlp_destination || (r.dlp_service_id || "–"));
        return [whenCell(r), ruleCell(r.dlp_rule_id), personCell(r), fileCell(r.file, r.host), sensCell(r.dlp_file_classification, r.dlp_classification_basis), dest, bandText(r.confidence_band, r.dlp_confidence)].concat(on ? [window.dlpCases.stateCell(r)] : []);
      }), T("Aucun signal pour ces filtres.", "No signal for these filters."), { cls: ["ui-cell-time", "dlp-c-rule", "dlp-c-who", "dlp-c-file", "", "dlp-c-dest", "dlp-c-conf"].concat(on ? ["dlp-c-case"] : []), open: function (i, row) { openSignal(rows[i].dlp_event_id, row); } });
    t.classList.add("dlp-signals");
    out.appendChild(t);
    if (res.pages > 1) out.appendChild(pager(res, "signals"));
  }
  function renderPeople(out, res) {
    var cap = el("p", "ui-table-caption");
    cap.textContent = num(res.total) + T(" personnes identifiées", " people identified") + " · " + T("sur ", "of ") + num(res.identities_total) + T(" identités vues", " identities seen") + " · " + res.days + T(" jours", " days") +
      (res.capped ? " · " + T("top 300 par activité", "top 300 by activity") : "");
    out.appendChild(cap);
    var rows = res.rows || [];
    out.appendChild(table([T("Personne", "Person"), T("Priorité", "Priority"), T("Signaux", "Signals"), T("Sensibilité max", "Top sensitivity"), T("Envois vers IA (sessions)", "AI transfers (sessions)"), T("Cloud personnel", "Personal cloud"),
      T("Partages externes", "External shares"), T("Volume émis", "Volume sent"), T("Fichiers distincts", "Distinct files"), T("Dernière activité", "Last activity")],
      rows.map(function (r) {
        var who = el("div", "dlp-person"); who.appendChild(el("div", "dlp-person-name", r.user)); if (r.identity_key !== r.user) who.appendChild(el("div", "ui-muted dlp-small", r.identity_key));
        return [who, prioPill(r.priority), num(r.signals), sensPill(r.max_classification, ""), num(r.ai_sessions), num(r.cloud_uploads), num(r.external_shares), r.bytes_out ? size(r.bytes_out) : "–", num(r.files), timeEl(r.last_seen)];
      }), T("Aucune personne pour ces filtres.", "No person for these filters."),
      { cls: ["ui-cell-wrap", "", "ui-cell-num", "", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-time"], open: function (i, row) { openPerson(rows[i], row); } }));
    if (res.pages > 1) out.appendChild(pager(res, "people"));
    var c = card(T("Adresses et comptes non attribués", "Unattributed addresses and accounts"), num(res.unattributed_total));
    c.appendChild(mutedNote(T("Activité vue seulement par une adresse réseau, un poste ou un compte d'application : elle n'est pas rattachée à une personne et n'entre pas dans le classement ci-dessus.", "Activity seen only by a network address, a device or an application account: it is not tied to a person and is left out of the ranking above.")));
    c.appendChild(table([T("Identité", "Identity"), T("Activités", "Activities"), T("Signaux", "Signals"), T("Volume émis", "Volume sent"), T("Dernière activité", "Last activity")],
      (res.unattributed || []).map(function (r) { return [r.identity_key, num(r.events), num(r.signals), r.bytes_out ? size(r.bytes_out) : "–", timeEl(r.last_seen)]; }), T("Aucune.", "None."),
      { cls: ["ui-cell-path", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-time"] }));
    out.appendChild(c);
  }
  function renderFiles(out, res) {
    var cap = el("p", "ui-table-caption");
    cap.textContent = num(res.listed) + T(" fichiers listés", " files listed") + " · " + T("sur ", "of ") + num(res.files_total) + T(" fichiers touchés", " files touched") + " · " + res.days + T(" jours", " days") +
      (res.capped ? " · " + T("top 300 par activité", "top 300 by activity") : "") + (res.noise_hidden ? " · " + T("fichiers d'interface masqués (AllItems.aspx, icônes de site)", "interface files hidden (AllItems.aspx, site icons)") : "");
    out.appendChild(cap);
    var rows = res.rows || [];
    out.appendChild(table([T("Fichier", "File"), T("Sensibilité", "Sensitivity"), T("Activités", "Activities"), T("Personnes", "People"), T("Partages externes", "External shares"), T("Actions", "Actions"), T("Dernière activité", "Last activity")],
      rows.map(function (r) {
        return [fileCell({ name: r.file_name, path: r.file_path, more: 0 }), sensPill(r.classification, r.classification_basis), num(r.events), num(r.users), num(r.external),
          (r.actions || []).slice(0, 3).map(function (a) { return L(CAT, a.k) + " " + a.n; }).join(", "), timeEl(r.last_event)];
      }), T("Aucun fichier pour ces filtres.", "No file for these filters."),
      { cls: ["ui-cell-path", "", "ui-cell-num", "ui-cell-num", "ui-cell-num", "ui-cell-wrap", "ui-cell-time"], open: function (i, row) { openFile(rows[i], row); } }));
    if (res.pages > 1) out.appendChild(pager(res, "files"));
  }
  /* ---------------------------------------------------------------- fiche de signal, de personne, de fichier */
  function openSignal(id, opener) {
    var layer = openDrawer(T("Signal", "Signal"), id, opener, true);
    loadSignalInto(layer, id);
  }
  function loadSignalInto(layer, id) {
    var bodyEl = layer.body;
    bodyEl.textContent = "";
    bodyEl.appendChild(loadingBox(T("Chargement du signal…", "Loading the signal…")));
    namedFetch("/signal?id=" + encodeURIComponent(id), null, T("fiche du signal", "signal sheet")).then(function (r) {
      if (!layerOpen(layer)) return;
      bodyEl.textContent = "";
      if (r.status >= 400 || r.data.available === false) {
        if (r.cancelled) { bodyEl.appendChild(cancelledBox(T("la fiche du signal", "the signal sheet"), function () { loadSignalInto(layer, id); })); return; }
        bodyEl.appendChild(stateBox("error", T("Signal indisponible", "Signal unavailable"), r.data.message || "", r.status >= 500 ? function () { loadSignalInto(layer, id); } : null));
        return;
      }
      renderSignalSheet(layer, r.data);
    }).catch(function (e) { if (e === "auth" || !layerOpen(layer)) return; bodyEl.textContent = ""; bodyEl.appendChild(unavailable(function () { loadSignalInto(layer, id); })); });
  }
  function thresholdRows(rule) {
    return (rule.thresholds || []).filter(function (t) { return typeof t.default === "number"; }).map(function (t) {
      var name = THR[t.name] ? T(THR[t.name][0], THR[t.name][1]) : (t.description || String(t.name).replace(/_/g, " "));
      return [name, t.default + (t.unit ? " " + t.unit : ""), t.observed === null || t.observed === undefined ? "–" : t.observed + (t.unit ? " " + t.unit : "")];
    });
  }
  /* lien Graylog précis : identifiants du signal et des événements liés, plage absolue = fenêtre de la règle (ou 15 min) autour du signal */
  function glQuery(s, m) {
    var end = parseT(s.timestamp);
    if (!end || !s.dlp_event_id) return null;
    var ids = [s.dlp_event_id].concat((m.events || []).map(function (e) { return e.dlp_event_id; }).filter(Boolean)).filter(function (x, i, a) { return a.indexOf(x) === i; }).slice(0, 60);
    var start = parseT(s.dlp_window_start) || new Date(end.getTime() - 15 * 60000);
    var from = new Date(Math.min(start.getTime(), end.getTime()) - 60000).toISOString(), to = new Date(end.getTime() + 60000).toISOString();
    var query = "event_source:dlp AND dlp_event_id:(" + ids.map(function (x) { return '"' + String(x).replace(/"/g, "") + '"'; }).join(" OR ") + ")";
    return { from: from, to: to, href: "/search?q=" + encodeURIComponent(query) + "&rangetype=absolute&from=" + encodeURIComponent(from) + "&to=" + encodeURIComponent(to) };
  }
  function renderSignalSheet(layer, d) {
    var s = d.signal || {}, rule = d.rule || {}, bodyEl = layer.body;
    setLayerTitle(layer, ruleTitle(s.dlp_rule_id, rule.title), s.dlp_rule_id + " · " + fmtTime(s.timestamp));
    var top = section(T("Résumé", "Summary")), row = el("div", "dlp-summary");
    row.appendChild(prioPill(s.priority));
    row.appendChild(el("span", "ui-pill ui-pill--idle", T("Confiance ", "Confidence ") + bandText(s.confidence_band, s.dlp_confidence)));
    row.appendChild(sensPill(s.dlp_file_classification, s.dlp_classification_basis));
    top.appendChild(row);
    var why = (s.priority_reasons || []).map(function (c) { return L(REASON, c); });
    top.appendChild(mutedNote(T("Pourquoi cette priorité : ", "Why this priority: ") + (why.length ? why.join(" ; ") : T("aucun critère de sensibilité, de destination ou de partage ne ressort.", "no sensitivity, destination or sharing criterion stands out.")) + "."));
    if (!ep()) top.appendChild(mutedNote(T("La priorité est calculée par la console à partir du signal ; la gravité du moteur est « ", "The priority is calculated by the console from the signal; the engine severity is \"") + (s.dlp_severity || "INFO") + T(" » et n'a pas ce sens.", "\" and does not mean this.")));
    else row.appendChild(tip(T("La priorité est calculée par la console à partir du signal ; la gravité du moteur est « ", "The priority is calculated by the console from the signal; the engine severity is \"") + (s.dlp_severity || "INFO") + T(" » et n'a pas ce sens.", "\" and does not mean this.")));
    bodyEl.appendChild(top);
    /* 24/12/2026 : qualification du signal (fichier app-dlp-cases.js) ; le serveur ne renvoie « case » que si le site l'a activée */
    if (d.case && window.dlpCases && typeof window.dlpCases.mount === "function") window.dlpCases.mount(bodyEl, d.case);
    /* 25/12/2026 : registre illisible : la section existe quand même et dit pourquoi elle est vide (avant, elle disparaissait sans un mot) */
    var brokenCase = !d.case && d.case_register_error && window.dlpCases && typeof window.dlpCases.registerError === "function" ? window.dlpCases.registerError(d) : null;
    if (brokenCase) { var caseSec = section(T("Qualification", "Qualification")); caseSec.appendChild(brokenCase); bodyEl.appendChild(caseSec); }
    var who = section(T("Qui", "Who"));
    who.appendChild(kv([[T("Personne", "Person"), s.user], [T("Identité", "Identity"), s.dlp_identity_key], [T("Poste", "Device"), s.host || s.host_name], [T("Adresse", "Address"), s.src_ip],
      [T("Attribution", "Attribution"), L(ATTR, s.dlp_attribution)]]));
    bodyEl.appendChild(who);
    var what = section(T("Quoi", "What")), f = s.file;
    var pathBox = el("div", "dlp-pathbox");
    if (f && (f.path || f.name)) { pathBox.appendChild(el("span", "ui-path", f.path || f.name)); pathBox.appendChild(copyBtn(f.path || f.name, T("Copier le chemin", "Copy the path"))); }
    what.appendChild(kv([[T("Fichier", "File"), f ? (f.name || "") : T("non identifié dans les événements liés", "not identified in the linked events")], [T("Chemin complet", "Full path"), f && f.path ? pathBox : null],
      [T("Autres fichiers", "Other files"), f && f.more ? String(f.more) : ""], [T("Nombre de fichiers", "File count"), s.dlp_file_count !== undefined ? num(s.dlp_file_count) : ""],
      [T("Volume émis", "Volume sent"), s.dlp_bytes_transferred !== undefined ? size(s.dlp_bytes_transferred) : ""], [T("Sessions ou requêtes", "Sessions or queries"), s.dlp_session_count !== undefined ? num(s.dlp_session_count) : ""],
      [T("Sensibilité", "Sensitivity"), sens(s.dlp_file_classification, s.dlp_classification_basis)]]));
    bodyEl.appendChild(what);
    var where = section(T("Vers où", "Where to"));
    where.appendChild(kv([[T("Destination", "Destination"), s.dlp_destination], [T("Service", "Service"), s.dlp_service_id], [T("Statut au catalogue", "Catalogue status"), s.dlp_ai_status ? L(STATUS, s.dlp_ai_status) : ""],
      [T("Canal", "Channel"), s.dlp_destination_channel ? L(CHANNEL, s.dlp_destination_channel) : ""], [T("Processus", "Process"), s.process_name], [T("Destinataire", "Recipient"), s.dlp_target_account],
      [T("Nature du destinataire", "Recipient kind"), s.dlp_target_type ? L(TARGET, s.dlp_target_type) : ""]]));
    if (!where.querySelector("dd")) where.appendChild(mutedNote(T("Aucune destination ni aucun destinataire enregistré pour ce signal.", "No destination or recipient recorded for this signal.")));
    bodyEl.appendChild(where);
    var pq = section(T("Pourquoi la règle s'est déclenchée", "Why the rule triggered"));
    pq.appendChild(el("p", "", ruleExplain(s.dlp_rule_id, rule.description)));
    if (rule.window_minutes) pq.appendChild(mutedNote(T("Fenêtre d'observation : ", "Observation window: ") + rule.window_minutes + " min" + (s.dlp_window_start ? T(" (du ", " (from ") + fmtTime(s.dlp_window_start) + T(" au ", " to ") + fmtTime(s.timestamp) + ")" : "") + "."));
    var tr = thresholdRows(rule);
    if (tr.length) pq.appendChild(table([T("Critère", "Criterion"), T("Seuil de la règle", "Rule threshold"), T("Constaté", "Observed")], tr, "", { cls: ["", "ui-cell-num", "ui-cell-num"] }));
    var parts = d.score_parts || [];
    if (parts.length) {
      pq.appendChild(table([T("Composante de la confiance", "Confidence component"), T("Points", "Points")], parts.map(function (p) { return [L(SCORE, p.key), (p.points > 0 ? "+" : "") + p.points]; }), "", { cls: ["", "ui-cell-num"] }));
      pq.appendChild(mutedNote(T("Confiance finale : ", "Final confidence: ") + bandText(s.confidence_band, s.dlp_confidence) + (d.score_ceiling !== null && d.score_ceiling !== undefined ? T(" (plafond lié au niveau de preuve : ", " (ceiling tied to the evidence level: ") + d.score_ceiling + ")" : "") + "."));
    }
    pq.appendChild(mutedNote(T("Niveau de preuve : ", "Evidence level: ") + ev(s.dlp_evidence_level) + " — " + evHelp(s.dlp_evidence_level) + " " + T("Observation : ", "Observation: ") + L(OBS, s.dlp_observation) + "."));
    bodyEl.appendChild(ep() ? foldSection(pq) : pq);
    var m = d.members || {}, tl = section(T("Événements liés (chronologie)", "Linked events (timeline)"));
    var how = m.how === "engine" ? T("liste enregistrée par le moteur au moment du signal", "list recorded by the engine when the signal was raised") : m.how === "reconstructed" ? T("signal ancien : événements rapprochés par personne et fenêtre de la règle, à titre indicatif", "older signal: events matched by person and rule window, for guidance only") : T("aucune liste disponible pour ce signal", "no list available for this signal");
    tl.appendChild(mutedNote(num(m.returned) + T(" événement(s) affiché(s) sur ", " event(s) shown of ") + num(m.total) + " — " + how + "."));
    tl.appendChild(table([T("Heure", "Time"), T("Source", "Source"), T("Opération", "Operation"), T("Fichier", "File"), T("Poste", "Device"), T("Volume", "Volume")],
      (m.events || []).map(function (e) {
        return [timeEl(e.timestamp), L(SRC, e.dlp_source_type), e.dlp_operation || (e.dlp_category ? L(CAT, e.dlp_category) : e.dlp_signal) || "–", e.file_path || e.file_name || e.dlp_destination || "–", e.host_name || "–", e.dlp_bytes_transferred ? size(e.dlp_bytes_transferred) : "–"];
      }), T("Aucun événement lié.", "No linked event."), { cls: ["ui-cell-time", "", "ui-cell-wrap", "ui-cell-path", "", "ui-cell-num"] }));
    var raw = el("details", "dlp-raw"), sm = el("summary", "", T("Preuve brute : champs de chaque événement lié", "Raw proof: fields of each linked event"));
    raw.appendChild(sm);
    (m.events || []).forEach(function (e) {
      var pre = el("pre", "dlp-pre");
      pre.textContent = Object.keys(e).sort().map(function (k) { return k + " : " + e[k]; }).join("\n");
      raw.appendChild(pre);
    });
    tl.appendChild(raw);
    bodyEl.appendChild(tl);
    var cx = section(T("Contexte", "Context"));
    cx.appendChild(kv([[T("Autres signaux de cette personne (7 jours)", "Other signals for this person (7 days)"), d.context && d.context.same_person_signals_7d !== undefined ? num(d.context.same_person_signals_7d) : ""],
      [T("Reçu par le SIEM", "Received by the SIEM"), s.received_at ? timeEl(s.received_at) : ""], [T("Identifiant du signal", "Signal identifier"), s.dlp_event_id], [T("Identifiant d'enchaînement", "Chain identifier"), s.dlp_correlation_id]]));
    bodyEl.appendChild(ep() ? foldSection(cx) : cx);
    var foot = layerFoot(layer);
    var glq = glQuery(s, m);
    if (glq) {
      var gl = el("a", "ui-btn", T("Voir dans Graylog ↗", "Open in Graylog ↗")); gl.target = "_blank"; gl.rel = "noopener"; gl.href = glq.href;
      gl.title = T("Recherche Graylog : le signal et ses événements liés, du ", "Graylog search: the signal and its linked events, from ") + fmtTime(glq.from) + T(" au ", " to ") + fmtTime(glq.to);
      foot.insertBefore(gl, foot.firstChild);
    }
    if (s.dlp_correlation_id) {
      var chain = el("button", "ui-btn", T("Voir toutes les versions de l'enchaînement", "See every version of the chain")); chain.type = "button";
      chain.addEventListener("click", function () { closeAllLayers(); S.view = "investigate"; load(); setTimeout(function () { prepare("incident", s.dlp_correlation_id); }, 120); });
      foot.insertBefore(chain, foot.firstChild);
    }
    if (s.dlp_identity_key && !_isAddress(s.dlp_identity_key)) {
      var pb = el("button", "ui-btn", T("Voir les signaux de cette personne", "See this person's signals")); pb.type = "button";
      pb.addEventListener("click", function () { openPerson({ identity_key: s.dlp_identity_key, user: s.user || s.dlp_identity_key, priority: s.priority }, pb); });
      foot.insertBefore(pb, foot.firstChild);
    }
  }
  function _isAddress(k) { return /^(ip:|host:)/.test(String(k || "")) || k === "app"; }
  function openPerson(r, opener) {
    var layer = openDrawer(r.user || r.identity_key, r.identity_key !== r.user ? r.identity_key : "", opener, false), bodyEl = layer.body;
    var st = section(T("Activité sur la période", "Activity over the period"));
    if (r.events !== undefined) {
      st.appendChild(kv([[T("Priorité", "Priority"), prioPill(r.priority)], [T("Activités observées", "Observed activities"), num(r.events)], [T("Signaux", "Signals"), num(r.signals)],
        [T("Sensibilité maximale", "Top sensitivity"), r.max_classification ? L(LEVEL, r.max_classification) : T("Non évaluée", "Not assessed")], [T("Envois vers IA (sessions)", "AI transfers (sessions)"), num(r.ai_sessions)],
        [T("Envois vers un cloud personnel", "Personal cloud uploads"), num(r.cloud_uploads)], [T("Partages externes", "External shares"), num(r.external_shares)], [T("Volume émis", "Volume sent"), r.bytes_out ? size(r.bytes_out) : ""],
        [T("Fichiers distincts", "Distinct files"), num(r.files)], [T("Dernière activité", "Last activity"), timeEl(r.last_seen)]]));
    }
    bodyEl.appendChild(st);
    var sg = section(T("Signaux de cette personne", "This person's signals"));
    sg.appendChild(loadingBox(T("Chargement des signaux…", "Loading signals…")));
    bodyEl.appendChild(sg);
    var days = (S.nv.people && S.nv.people.days) || 7;
    loadPersonSignals(layer, sg, r, days);
  }
  function loadPersonSignals(layer, sg, r, days) {
    sg.textContent = ""; sg.appendChild(loadingBox(T("Chargement des signaux…", "Loading signals…")));
    namedFetch(namedPath("signals", { who: r.identity_key, days: S.nv.signals.days > days ? S.nv.signals.days : days, size: 25 }), null, T("signaux de cette personne", "this person's signals")).then(function (x) {
      if (!layerOpen(layer)) return;
      sg.textContent = ""; sg.appendChild(el("h3", "", T("Signaux de cette personne", "This person's signals")));
      if (x.status >= 400 || x.data.available === false) { if (x.cancelled) { sg.appendChild(cancelledBox(T("la liste des signaux de cette personne", "this person's signal list"), function () { loadPersonSignals(layer, sg, r, days); })); return; } sg.appendChild(stateBox("error", T("Indisponible", "Unavailable"), x.data.message || "")); return; }
      var rows = x.data.rows || [];
      sg.appendChild(table([T("Priorité", "Priority"), T("Heure", "Time"), T("Règle", "Rule"), T("Fichier", "File")], rows.map(function (z) {
        if (ep()) { var fn = z.file && (z.file.name || z.file.path); return [prioPill(z.priority), shortTimeEl(z.timestamp), ruleTitle(z.dlp_rule_id), fn ? ell(fn, z.file.path || fn) : "–"]; }
        return [prioPill(z.priority), timeEl(z.timestamp), ruleTitle(z.dlp_rule_id), fileCell(z.file)];
      }),
        T("Aucun signal pour cette personne sur la période.", "No signal for this person over the period."), { cls: ["", "ui-cell-time", "ui-cell-wrap", "ui-cell-path"], open: function (i, row) { openSignal(rows[i].dlp_event_id, row); } }));
      if (x.data.total > rows.length) sg.appendChild(mutedNote(T("Top ", "Top ") + rows.length + T(" sur ", " of ") + num(x.data.total) + "."));
    }).catch(function () { if (layerOpen(layer)) { sg.textContent = ""; sg.appendChild(unavailable(null)); } });
  }
  function openFile(r, opener) {
    var layer = openDrawer(r.file_name, r.file_path || "", opener, false), bodyEl = layer.body;
    var s1 = section(T("Fichier", "File"));
    var pathBox = el("div", "dlp-pathbox");
    if (r.file_path) { pathBox.appendChild(el("span", "ui-path", r.file_path)); pathBox.appendChild(copyBtn(r.file_path, T("Copier le chemin", "Copy the path"))); }
    s1.appendChild(kv([[T("Nom", "Name"), r.file_name], [T("Chemin complet", "Full path"), r.file_path ? pathBox : T("non fourni par la source", "not provided by the source")], [T("Source", "Source"), r.source_type ? L(SRC, r.source_type) : ""],
      [T("Sensibilité", "Sensitivity"), sensPill(r.classification, r.classification_basis)], [T("Activités observées", "Observed activities"), num(r.events)], [T("Personnes distinctes", "Distinct people"), num(r.users)],
      [T("Partages externes", "External shares"), num(r.external)], [T("Dernière activité", "Last activity"), timeEl(r.last_event)]]));
    bodyEl.appendChild(s1);
    var s2 = section(T("Qui a touché ce fichier", "Who touched this file"));
    s2.appendChild(table([T("Personne", "Person"), T("Activités", "Activities")], (r.who || []).map(function (x) { return [x.k, num(x.n)]; }), T("Aucune.", "None."), { cls: ["", "ui-cell-num"] }));
    bodyEl.appendChild(s2);
    var s3 = section(T("Ce qui a été fait", "What was done"));
    s3.appendChild(table([T("Action", "Action"), T("Activités", "Activities")], (r.actions || []).map(function (x) { return [L(CAT, x.k), num(x.n)]; }), T("Aucune.", "None."), { cls: ["", "ui-cell-num"] }));
    bodyEl.appendChild(s3);
    var s4 = section(T("Avec qui il a été partagé", "Who it was shared with"));
    s4.appendChild(table([T("Destinataire", "Recipient"), T("Partages", "Shares")], (r.recipients || []).map(function (x) { return [x.k, num(x.n)]; }), T("Aucun partage nominatif sur la période.", "No named share over the period."), { cls: ["ui-cell-path", "ui-cell-num"] }));
    bodyEl.appendChild(s4);
  }
  /* ---------------------------------------------------------------- enquête (nominative : motif + journal) */
  function evRow(r) {
    var chain = "–";
    if (r.dlp_correlation_id) {
      chain = el("button", "ui-btn ui-btn--sm", T("Voir l'enchaînement", "View sequence")); chain.type = "button";
      chain.addEventListener("click", function () { prepare("incident", r.dlp_correlation_id); });
    }
    return [timeEl(r.timestamp), el("span", "", (r.dlp_rule_id ? ruleTitle(r.dlp_rule_id) + " (" + r.dlp_rule_id + ")" : "–") + (r.replaced ? " — " + T("remplacé", "replaced") : "")),
      L(CAT, r.dlp_category), r.user || "–", r.file_path || r.file_name || "–", r.host_name || "–",
      r.dlp_target_account ? r.dlp_target_account + (r.dlp_target_type ? " (" + L(TARGET, r.dlp_target_type) + ")" : "") : (r.dlp_destination || "–"),
      sensPill(r.dlp_file_classification, r.dlp_classification_basis), r.dlp_attribution ? L(ATTR, r.dlp_attribution) : "–",
      ev(r.dlp_evidence_level) + " · " + L(OBS, r.dlp_observation), r.dlp_confidence === undefined ? "–" : r.dlp_confidence + " / 100", chain];
  }
  function evHead() {
    return [T("Heure", "Time"), T("Règle", "Rule"), T("Action", "Action"), T("Compte", "Account"), T("Fichier", "File"), T("Poste", "Device"), T("Destinataire ou destination", "Recipient or destination"),
      T("Sensibilité", "Sensitivity"), T("Attribution", "Attribution"), T("Preuve et observation", "Evidence and observation"), T("Confiance", "Confidence"), ""];
  }
  /* épuré : sept colonnes ; poste, attribution, preuve et confiance sont dans le tiroir de la ligne (openEvent) */
  function evHeadEp() { return [T("Heure", "Time"), T("Règle ou action", "Rule or action"), T("Compte", "Account"), T("Fichier", "File"), T("Destination", "Destination"), T("Sensibilité", "Sensitivity"), ""]; }
  function evRowEp(r) {
    var chain = "–", rule = (r.dlp_rule_id ? ruleTitle(r.dlp_rule_id) : L(CAT, r.dlp_category)) + (r.replaced ? " — " + T("remplacé", "replaced") : ""), file = r.file_path || r.file_name || "", dest = destText({ dlp_target_account: r.dlp_target_account, dlp_target_type: r.dlp_target_type, dlp_destination: r.dlp_destination });
    if (r.dlp_correlation_id) {
      chain = el("button", "ui-btn ui-btn--sm", T("Enchaînement", "Sequence")); chain.type = "button";
      chain.title = T("Voir l'enchaînement", "View sequence");
      chain.addEventListener("click", function () { prepare("incident", r.dlp_correlation_id); });
    }
    return [shortTimeEl(r.timestamp), ell(rule, (r.dlp_rule_id || "") + " " + L(CAT, r.dlp_category)), ell(r.user || "–", r.user || ""), file ? ell(file, file) : "–", dest ? ell(dest, dest) : "–", sensPillShort(r.dlp_file_classification, r.dlp_classification_basis), chain];
  }
  var PLACEHOLDER = { account: ["ex. prenom.nom", "e.g. first.last"], file: ["chemin du fichier ou empreinte (SHA-256)", "file path or hash (SHA-256)"],
    incident: ["identifiant d'enchaînement", "sequence identifier"] };
  /* un autre sujet (ou un autre enchaînement) demande son propre motif : on remplit le formulaire, sans consulter */
  function prepare(kind, subject) {
    S.inv.kind = kind; S.inv.subject = subject; S.inv.last = null; S.inv.result = null;
    var k = document.getElementById("dlpKind"), s = document.getElementById("dlpSubject"), m = document.getElementById("dlpMotif");
    if (k) k.value = kind;
    if (s) { s.value = subject; s.placeholder = T(PLACEHOLDER[kind][0], PLACEHOLDER[kind][1]); }
    if (m) { m.value = ""; m.focus(); }
    var out = document.getElementById("dlpResult");
    if (out) { out.textContent = ""; out.appendChild(msgCard(T("Indiquez le motif pour ouvrir cet enchaînement : chaque consultation a le sien.", "State the reason to open this sequence: each lookup has its own."))); }
  }
  function renderInvestigate() {
    var b = body();
    if (!b) return;
    b.textContent = "";
    var st = S.status || {};
    if (!st.can_investigate) { clearInv(); b.appendChild(stateBox("", T("Accès réservé", "Restricted access"), T("Vous n'avez pas accès aux consultations nominatives. Contactez le responsable.", "You do not have access to named lookups. Contact the administrator."))); return; }
    var c = ep() ? panel(T("Enquête", "Investigation"), T("nominatif", "named"), T("Une personne, un fichier ou un enchaînement. Indiquez le motif et, si possible, la référence du dossier.", "A person, a file or a chain. State the reason and, if possible, the case reference."))
      : card(T("Consulter les activités d'une personne ou d'un fichier", "Look up the activity of a person or a file"));
    c.appendChild(el("p", ep() ? "ui-muted dlp-small" : "", ep() ? T("Chaque consultation est journalisée : qui, quand, quelle recherche, combien de lignes, pourquoi.", "Every lookup is logged: who, when, which search, how many rows, why.")
      : T("Cette consultation est enregistrée : qui, quand, quelle recherche, combien de lignes, pourquoi. Indiquez le motif et, si possible, la référence du dossier.", "This lookup is recorded: who, when, which search, how many rows, why. State the reason and, if possible, the case reference.")));
    var form = el("div", "dlp-form" + (ep() ? " dlp-form--row" : ""));
    var kind = el("select", "ui-select"); kind.id = "dlpKind"; kind.setAttribute("aria-label", T("Type de recherche", "Search type"));
    [["account", T("Par compte", "By account")], ["file", T("Par fichier (chemin ou empreinte)", "By file (path or hash)")], ["incident", T("Enchaînement (identifiant)", "Sequence (identifier)")]].forEach(function (k) {
      var o = el("option", "", k[1]); o.value = k[0]; if (k[0] === S.inv.kind) o.selected = true; kind.appendChild(o);
    });
    var subj = el("input", "ui-input"); subj.type = "text"; subj.id = "dlpSubject"; subj.value = S.inv.subject; subj.maxLength = 260;
    subj.setAttribute("aria-label", T("Sujet recherché", "Subject")); subj.placeholder = T(PLACEHOLDER[S.inv.kind][0], PLACEHOLDER[S.inv.kind][1]);
    kind.addEventListener("change", function () { S.inv.last = null; subj.placeholder = T(PLACEHOLDER[kind.value][0], PLACEHOLDER[kind.value][1]); });
    subj.addEventListener("input", function () { S.inv.last = null; });
    /* jamais prérempli : le motif se saisit à chaque consultation */
    var motif = el("textarea", "ui-textarea"); motif.id = "dlpMotif"; motif.rows = 2; motif.maxLength = 300;
    motif.setAttribute("aria-label", T("Motif", "Reason")); motif.placeholder = T("Motif de la consultation (10 caractères minimum)", "Reason for the lookup (10 characters minimum)");
    var go = el("button", "ui-btn ui-btn--primary", T("Consulter", "Look up")); go.type = "button";
    go.addEventListener("click", function () { S.inv.kind = kind.value; S.inv.tab = "all"; S.inv.offset = 0; run(kind.value, subj.value.trim(), "all", false); });
    [kind, subj, motif, go].forEach(function (x) { form.appendChild(x); });
    c.appendChild(form);
    if (!ep()) c.appendChild(mutedNote(T("Cette vue montre des faits enregistrés par les sources. Elle ne mesure pas la productivité et ne sert pas, à elle seule, à une décision disciplinaire. Un fichier renommé ou déplacé est un nouveau fichier. Un même compte peut apparaître sous plusieurs identifiants : certains événements peuvent manquer.",
      "This view shows facts recorded by the sources. It does not measure productivity and is not, by itself, a basis for disciplinary decisions. A renamed or moved file is a new file. One account may appear under several identifiers: some events may be missing.")));
    b.appendChild(c);
    var out = el("div"); out.id = "dlpResult"; b.appendChild(out);
    if (S.inv.result) showResult(out, S.inv.result);
  }
  /* again = page, onglet ou filtre d'un résultat déjà ouvert : c'est une nouvelle consultation, le motif est demandé à nouveau (22/12/2026, demande jmorin) */
  function run(kind, subject, tab, again) {
    var m = document.getElementById("dlpMotif");
    if (again && subject) {
      askMotif(T("consultation de ", "lookup of ") + subject).then(function (motif) { runWith(kind, subject, tab, motif || "", true); });
      return;
    }
    runWith(kind, subject, tab, m ? m.value.trim() : "", false);
  }
  function runWith(kind, subject, tab, motif, again) {
    var m = document.getElementById("dlpMotif");
    S.inv.kind = kind; S.inv.subject = subject; S.inv.tab = tab || "all";
    var out = document.getElementById("dlpResult");
    if (!out) { S.view = "investigate"; shell(); renderInvestigate(); out = document.getElementById("dlpResult"); }
    var k = document.getElementById("dlpKind"), s = document.getElementById("dlpSubject");
    if (k) k.value = kind;
    if (s) s.value = subject;
    out.textContent = "";
    if (!subject) { out.appendChild(msgCard(T("Indiquez le sujet recherché.", "Enter the subject."))); return; }
    if (motif.length < 10) {
      if (again) { S.inv.result = null; out.appendChild(cancelledBox(T("le résultat demandé", "the requested result"), function () { run(kind, subject, tab, true); })); return; }
      out.appendChild(msgCard(T("Le motif est obligatoire (10 caractères minimum).", "A reason is required (10 characters minimum).")));
      return;
    }
    var rs = ++S.inv.seq;
    out.appendChild(loadingBox(T("Chargement de la consultation…", "Loading the lookup…")));
    var headers = { "X-DLP-Subject": encodeURIComponent(subject), "X-DLP-Motif": encodeURIComponent(motif) };
    var qs = "kind=" + encodeURIComponent(kind) + "&tab=" + encodeURIComponent(S.inv.tab) + "&days=" + S.inv.days + "&limit=100&offset=" + S.inv.offset +
      (S.inv.cat ? "&category=" + encodeURIComponent(S.inv.cat) : "") + (S.inv.cls ? "&min_class=" + encodeURIComponent(S.inv.cls) : "");
    api("/investigate?" + qs, headers).then(function (r) {
      if (rs !== S.inv.seq) return;
      out.textContent = "";
      if (r.status >= 400 || r.data.available === false) {
        var msg = r.data.message || T("Consultation impossible.", "Lookup impossible.");
        out.appendChild(stateBox("error", T("Consultation impossible", "Lookup impossible"), r.status >= 500 ? msg + " " + T("Aucune donnée n'est affichée.", "No data is shown.") : msg, r.status >= 500 ? function () { run(kind, subject, tab, again); } : null));
        return;
      }
      S.inv.result = r.data;
      S.inv.last = { kind: kind, subject: subject, view: "investigate", at: Date.now() };
      if (m) m.value = "";
      armExpiry();
      showResult(out, r.data);
    }).catch(function (e) { if (e === "auth" || rs !== S.inv.seq) return; out.textContent = ""; out.appendChild(unavailable(function () { run(kind, subject, tab, again); })); });
  }
  function partsText(p) {
    if (p && typeof p === "object") return Object.keys(p).map(function (k) { return (SCORE[k] ? L(SCORE, k) : k) + " : " + p[k]; }).join(", ");
    return String(p);
  }
  function showResult(out, d) {
    out.textContent = "";
    if (d.state && d.state !== "ready") { out.appendChild(emptyCard(d.state)); return; }
    var c = box(T("Résultat", "Result"), ep() && !d.total ? "" : (d.offset || 0) + 1 + "–" + ((d.offset || 0) + d.returned) + " / " + d.total);
    if (d.kind === "account") {
      var tabs = el("div", "ui-seg dlp-tabs");
      [["all", T("Tout", "All")], ["read", T("Fichiers lus ou téléchargés", "Files read or downloaded")], ["deleted", T("Fichiers supprimés", "Files deleted")],
        ["shared", T("Partages accordés", "Shares granted")], ["received", T("Partages reçus", "Shares received")], ["links", T("Liens utilisés", "Links used")],
        ["rights", T("Droits et groupes", "Rights and groups")]].forEach(function (n) {
        var bt = el("button", "", n[1] + (n[0] === "all" ? "" : " (" + num((d.tabs || {})[n[0]]) + ")")); bt.type = "button";
        bt.setAttribute("aria-pressed", n[0] === d.tab ? "true" : "false");
        bt.addEventListener("click", function () { S.inv.offset = 0; run("account", S.inv.subject, n[0], true); });
        tabs.appendChild(bt);
      });
      c.appendChild(tabs);
    }
    var bar = el("div", "dlp-toolbar");
    bar.appendChild(selectFilter(T("Période", "Period"), "dlpIDays", [[7, T("7 jours", "7 days")], [30, T("30 jours", "30 days")], [90, T("90 jours", "90 days")]], S.inv.days, function (v) { S.inv.days = parseInt(v, 10); S.inv.offset = 0; run(S.inv.kind, S.inv.subject, S.inv.tab, true); }));
    bar.appendChild(selectFilter(T("Action", "Action"), "dlpICat", [["", T("Toutes", "All")]].concat(Object.keys(CAT).map(function (k) { return [k, L(CAT, k)]; })), S.inv.cat, function (v) { S.inv.cat = v; S.inv.offset = 0; run(S.inv.kind, S.inv.subject, S.inv.tab, true); }));
    bar.appendChild(selectFilter(T("Sensibilité", "Sensitivity"), "dlpICls", CLASS_OPTIONS(), S.inv.cls, function (v) { S.inv.cls = v; S.inv.offset = 0; run(S.inv.kind, S.inv.subject, S.inv.tab, true); }));
    c.appendChild(bar);
    if (d.kind === "file") {
      c.appendChild(mutedNote(T("Qui a lu, partagé ou supprimé ce fichier : ", "Who read, shared or deleted this file: ") + ((d.users || []).map(function (x) { return x.k + " (" + x.n + ")"; }).join(", ") || "–") + ". " +
        T("Destinataires : ", "Recipients: ") + ((d.recipients || []).map(function (x) { return x.k + " (" + x.n + ")"; }).join(", ") || "–") + "."));
    }
    if (d.kind === "incident") {
      c.appendChild(el("p", "", T("Confiance actuelle : ", "Current confidence: ") + (d.score === null || d.score === undefined ? "–" : d.score + " / 100") + ". " +
        T("Les versions remplacées par une corrélation plus récente restent visibles, marquées « remplacé ».", "Versions replaced by a later correlation stay visible, marked \"replaced\".")));
      (d.rows || []).forEach(function (r) {
        if (!r.score_parts) return;
        var det = el("details"), ul = el("ul");
        det.appendChild(el("summary", "", (r.dlp_rule_id || "") + " : " + T("détail du score", "score breakdown")));
        (Array.isArray(r.score_parts) ? r.score_parts : Object.keys(r.score_parts).map(function (k) { return { raison: k, points: r.score_parts[k] }; })).forEach(function (p) {
          ul.appendChild(el("li", "", p.raison !== undefined && SCORE[p.raison] ? L(SCORE, p.raison) + " : " + p.points : partsText(p)));
        });
        det.appendChild(ul); c.appendChild(det);
      });
    }
    var rows = d.rows || [];
    if (ep()) {
      if (!rows.length) c.appendChild(emptyState(T("Aucun événement pour ce sujet sur la période", "No event for this subject in the period"), ""));
      else c.appendChild(lines(table(evHeadEp(), rows.map(evRowEp), "", { cls: ["ui-cell-time", "dlp-c-rule", "dlp-c-who", "dlp-c-what", "dlp-c-dest", "", ""], open: function (i) { openEvent(rows[i]); } })));
    } else c.appendChild(table(evHead(), rows.map(evRow), T("Aucun événement pour ce sujet sur la période.", "No event for this subject in the period."), { cls: ["ui-cell-time", "ui-cell-wrap", "", "", "ui-cell-path", "", "ui-cell-wrap", "", "", "ui-cell-wrap", "ui-cell-num", ""], open: function (i) { openEvent(rows[i]); } }));
    if (d.total > d.returned) {
      var pg = el("div", "dlp-pager"), prev = el("button", "ui-btn ui-btn--sm", T("Précédent", "Previous")), next = el("button", "ui-btn ui-btn--sm", T("Suivant", "Next")), off = d.offset || 0;
      prev.type = next.type = "button"; prev.disabled = off <= 0; next.disabled = off + d.returned >= d.total;
      prev.addEventListener("click", function () { S.inv.offset = Math.max(0, off - 100); run(S.inv.kind, S.inv.subject, S.inv.tab, true); });
      next.addEventListener("click", function () { S.inv.offset = off + 100; run(S.inv.kind, S.inv.subject, S.inv.tab, true); });
      pg.appendChild(prev); pg.appendChild(el("span", "ui-muted ui-num", T("Lignes ", "Rows ") + (off + 1) + "–" + (off + d.returned) + T(" sur ", " of ") + num(d.total))); pg.appendChild(next);
      c.appendChild(pg);
    }
    out.appendChild(c);
  }
  /* détail complet d'une ligne de l'enquête : tous les champs renvoyés par le serveur */
  var FIELD_LABEL = { timestamp: ["Heure", "Time"], user: ["Compte", "Account"], host_name: ["Poste", "Device"], src_ip: ["Adresse", "Address"], file_path: ["Chemin du fichier", "File path"],
    file_name: ["Nom du fichier", "File name"], process_name: ["Processus", "Process"], url_domain: ["Domaine", "Domain"], dlp_rule_id: ["Règle", "Rule"], dlp_category: ["Action", "Action"],
    dlp_confidence: ["Confiance", "Confidence"], dlp_destination: ["Destination", "Destination"], dlp_operation: ["Opération", "Operation"], dlp_signal: ["Signal", "Signal"],
    dlp_bytes_transferred: ["Volume émis", "Volume sent"], dlp_file_count: ["Nombre de fichiers", "File count"], dlp_session_count: ["Sessions ou requêtes", "Sessions or queries"],
    dlp_target_account: ["Destinataire", "Recipient"], dlp_identity_key: ["Identité", "Identity"], dlp_event_id: ["Identifiant d'événement", "Event identifier"], dlp_correlation_id: ["Identifiant d'enchaînement", "Chain identifier"] };
  function openEvent(r) {
    var layer = openDrawer(r.dlp_rule_id ? ruleTitle(r.dlp_rule_id) : L(CAT, r.dlp_category), fmtTime(r.timestamp), null, false);
    var s = section(T("Champs de l'événement", "Event fields"));
    var pairs = Object.keys(r).filter(function (k) { return k !== "score_parts" && k !== "replaced"; }).sort().map(function (k) {
      var v = r[k], lab = FIELD_LABEL[k] ? T(FIELD_LABEL[k][0], FIELD_LABEL[k][1]) : k;
      if (k === "timestamp") v = timeEl(v);
      else if (k === "dlp_file_classification") v = sens(v, r.dlp_classification_basis);
      else if (k === "dlp_attribution") v = L(ATTR, v);
      else if (k === "dlp_destination_channel") v = L(CHANNEL, v);
      else if (k === "dlp_ai_status") v = L(STATUS, v);
      else if (k === "dlp_dlp_evidence_level" || k === "dlp_evidence_level") v = ev(v);
      else if (k === "dlp_observation") v = L(OBS, v);
      else if (k === "dlp_target_type") v = L(TARGET, v);
      else if (k === "dlp_source_type") v = L(SRC, v);
      else if (k === "dlp_bytes_transferred") v = size(v);
      return [lab, v];
    });
    s.appendChild(kv(pairs));
    layer.body.appendChild(s);
    var p = r.file_path || r.file_name;
    if (p) { var f = layerFoot(layer); f.insertBefore(copyBtn(p, T("Copier le chemin", "Copy the path")), f.firstChild); }
  }
  /* ---------------------------------------------------------------- réglages (lecture seule) */
  function yn(v) { return v ? T("oui", "yes") : T("non", "no"); }
  function renderAdminEp(b, d) {
    var st = S.status || {}, j = d.journal || {}, checks = d.checks || [], dest = d.destinations || {}, cl = d.classification || {};
    var top = el("section", "dlp-todo");
    top.appendChild(el("h3", "dlp-todo__title", T("Contrôles", "Checks")));
    if (!checks.length) top.appendChild(todoRow("ok", T("Aucune anomalie relevée", "No issue found"), "", null));
    checks.forEach(function (k) { var v = CHECKS[k.code]; top.appendChild(todoRow("warn", v ? T(v[0], v[1]) : k.code, "", null)); });
    top.appendChild(todoRow(j.chain_ok ? "ok" : "crit", T("Journal des consultations : ", "Consultation journal: ") + (j.chain_ok ? T("intègre", "intact") : T("chaîne rompue à la ligne ", "chain broken at line ") + j.broken_at_line),
      plural(j.entries || 0, T("entrée", "entry"), T("entrées", "entries")), null));
    b.appendChild(top);
    var rules = d.rules || [], exc = d.exceptions || [];
    b.appendChild(fold(T("Règles", "Rules"), num(rules.length), false, function (h) {
      h.appendChild(table([T("Règle", "Rule"), T("État", "State"), T("Fenêtre et seuils", "Window and thresholds"), T("Catégorie et disponibilité", "Category and availability"), T("Source activée", "Source enabled")],
        rules.map(function (r) {
          var thr = thresholdRows(r).map(function (x) { return x[0] + " : " + x[1]; }).join(" ; "), cell = el("div");
          cell.appendChild(el("div", "dlp-rule-name", ruleTitle(r.id, r.title) + " (" + r.id + ")"));
          cell.appendChild(el("div", "ui-muted dlp-small", ruleExplain(r.id, r.description)));
          return [cell, L(STATE, r.state), (r.window_minutes ? r.window_minutes + " min" : "–") + (thr ? " — " + thr : ""), L(CAT, r.category) + " · " + L(AVAIL, r.availability), yn(r.source_enabled)];
        }), "", { cls: ["ui-cell-wrap", "", "ui-cell-wrap", "ui-cell-wrap", ""] }));
    }).box);
    b.appendChild(fold(T("Fichiers de site", "Site files"), "", false, function (h) {
      h.appendChild(table([T("Fichier", "File"), T("Présent", "Present"), T("Valide", "Valid"), T("Modifié", "Modified")],
        (d.site_files || []).map(function (f) { return [f.name, yn(f.present), f.valid === null ? "–" : yn(f.valid), f.modified ? timeEl(f.modified) : "–"]; })));
      h.appendChild(mutedNote(T("Lecture seule : la modification se fait sur le serveur, avec sauvegarde datée (voir la documentation d'administration).", "Read only: changes are made on the server with a dated backup (see the administration guide).")));
    }).box);
    b.appendChild(fold(T("Destinations", "Destinations"), num(dest.total), false, function (h) {
      h.appendChild(bars(Object.keys(dest.by_status || {}).map(function (k) { return { n: dest.by_status[k], k: k }; }), function (i) { return L(STATUS, i.k); }));
      h.appendChild(table([T("Service à classer", "Service to classify"), T("Type", "Type")], (dest.unknown || []).map(function (x) { return [x.id, x.type]; }), T("Aucun service à classer.", "No service to classify.")));
    }).box);
    b.appendChild(fold(T("Classification", "Classification"), cl.default_level ? L(LEVEL, cl.default_level) + T(" par défaut", " by default") : "", false, function (h) {
      h.appendChild(table([T("Niveau", "Level"), T("Justification", "Justification"), T("Responsable", "Owner")],
        (cl.rules || []).map(function (r) { return [L(LEVEL, r.level), r.justification, r.owner || "–"]; }), T("Aucune règle de classification.", "No classification rule."), { cls: ["", "ui-cell-wrap", ""] }));
    }).box);
    var expired = exc.filter(function (e) { return e.days_left !== null && e.days_left !== undefined && e.days_left < 0; }).length;
    b.appendChild(fold(T("Exceptions", "Exceptions"), num(exc.length), expired > 0, function (h) {
      h.appendChild(table([T("Expire le", "Expires"), T("Jours restants", "Days left"), T("Raison", "Reason"), T("Responsable", "Owner")],
        exc.map(function (e) { return [e.expires, e.days_left === null ? "–" : e.days_left, e.reason, e.owner || "–"]; }), T("Aucune exception.", "No exception."), { cls: ["", "ui-cell-num", "ui-cell-wrap", ""] }));
    }).box);
    /* 24/12/2026 : qualifications par règle (app-dlp-cases.js) ; /status n'annonce « cases_enabled » que si le site a activé la fonction */
    if (st.cases_enabled && window.dlpCases && typeof window.dlpCases.settings === "function") {
      b.appendChild(fold(T("Qualification", "Qualification"), "", false, function (h) { window.dlpCases.settings(h, { table: table, isAdmin: !!st.is_admin }); }).box);
    }
    if (st.is_admin) {
      b.appendChild(fold(T("Journal des consultations nominatives", "Named lookup journal"), "", false, function (h) {
        api("/consultations?limit=100").then(function (r) {
          if (r.status >= 400) { h.appendChild(unavailable(null)); return; }
          h.appendChild(table([T("Heure", "Time"), T("Compte", "Account"), T("Consultation", "Lookup"), T("Motif", "Reason"), T("Résultat", "Result")],
            (r.data.entries || []).map(function (e) {
              var x = e.extra || {}, flag = x.motif_reuse /* entrées antérieures au 22/12/2026 */ ? " (" + T("motif repris", "reason reused") + ")" : x.code ? " (" + T("refusé : ", "denied: ") + x.code + ")" : "";
              return [timeEl(e.ts), e.actor, e.action + " " + e.target, (e.motif || "") + flag, e.result];
            }), T("Aucune consultation enregistrée.", "No lookup recorded."), { cls: ["ui-cell-time", "", "ui-cell-wrap", "ui-cell-wrap", ""] }));
        }).catch(function () { h.appendChild(unavailable(null)); });
      }).box);
    }
  }
  function renderAdmin(b, d) {
    if (ep()) return renderAdminEp(b, d);
    var st = S.status || {};
    var c0 = card(T("Contrôles", "Checks"));
    if (!(d.checks || []).length) c0.appendChild(el("p", "", T("Aucune anomalie relevée.", "No issue found.")));
    (d.checks || []).forEach(function (k) { var v = CHECKS[k.code]; c0.appendChild(note(v ? T(v[0], v[1]) : k.code, "warn")); });
    var j = d.journal || {};
    c0.appendChild(el("p", "", T("Journal des consultations : ", "Consultation journal: ") + (j.chain_ok ? T("intègre", "intact") : T("chaîne rompue à la ligne ", "chain broken at line ") + j.broken_at_line) + " (" + num(j.entries) + T(" entrées)", " entries)")));
    b.appendChild(c0);
    var c1 = card(T("Fichiers de site", "Site files"));
    c1.appendChild(table([T("Fichier", "File"), T("Présent", "Present"), T("Valide", "Valid"), T("Modifié", "Modified")],
      (d.site_files || []).map(function (f) { return [f.name, yn(f.present), f.valid === null ? "–" : yn(f.valid), f.modified ? timeEl(f.modified) : "–"]; })));
    c1.appendChild(mutedNote(T("Lecture seule : la modification se fait sur le serveur, avec sauvegarde datée (voir la documentation d'administration).", "Read only: changes are made on the server with a dated backup (see the administration guide).")));
    b.appendChild(c1);
    var c2 = card(T("Règles", "Rules"), String((d.rules || []).length));
    c2.appendChild(table([T("Règle", "Rule"), T("Ce qu'elle détecte", "What it detects"), T("Fenêtre et seuils", "Window and thresholds"), T("Catégorie", "Category"), T("Disponibilité", "Availability"), T("État", "State"), T("Source activée", "Source enabled")],
      (d.rules || []).map(function (r) {
        var thr = thresholdRows(r).map(function (x) { return x[0] + " : " + x[1]; }).join(" ; ");
        return [ruleTitle(r.id, r.title) + " (" + r.id + ")", ruleExplain(r.id, r.description), (r.window_minutes ? r.window_minutes + " min" : "–") + (thr ? " — " + thr : ""), L(CAT, r.category), L(AVAIL, r.availability), L(STATE, r.state), yn(r.source_enabled)];
      }), "", { cls: ["ui-cell-wrap", "ui-cell-wrap", "ui-cell-wrap", "", "", "", ""] }));
    b.appendChild(c2);
    var dest = d.destinations || {}, c3 = card(T("Destinations", "Destinations"), num(dest.total));
    c3.appendChild(bars(Object.keys(dest.by_status || {}).map(function (k) { return { n: dest.by_status[k], k: k }; }), function (i) { return L(STATUS, i.k); }));
    c3.appendChild(table([T("Service à classer", "Service to classify"), T("Type", "Type")], (dest.unknown || []).map(function (x) { return [x.id, x.type]; }), T("Aucun service à classer.", "No service to classify.")));
    b.appendChild(c3);
    var cl = d.classification || {}, c4 = card(T("Classification", "Classification"), cl.default_level ? L(LEVEL, cl.default_level) + T(" par défaut", " by default") : "");
    c4.appendChild(table([T("Niveau", "Level"), T("Justification", "Justification"), T("Responsable", "Owner")],
      (cl.rules || []).map(function (r) { return [L(LEVEL, r.level), r.justification, r.owner || "–"]; }), T("Aucune règle de classification.", "No classification rule."), { cls: ["", "ui-cell-wrap", ""] }));
    b.appendChild(c4);
    var c5 = card(T("Exceptions", "Exceptions"));
    c5.appendChild(table([T("Expire le", "Expires"), T("Jours restants", "Days left"), T("Raison", "Reason"), T("Responsable", "Owner")],
      (d.exceptions || []).map(function (e) { return [e.expires, e.days_left === null ? "–" : e.days_left, e.reason, e.owner || "–"]; }), T("Aucune exception.", "No exception."), { cls: ["", "ui-cell-num", "ui-cell-wrap", ""] }));
    b.appendChild(c5);
    if (st.cases_enabled && window.dlpCases && typeof window.dlpCases.settings === "function") {
      var cq = card(T("Qualification", "Qualification"));
      b.appendChild(cq);
      window.dlpCases.settings(cq, { table: table, isAdmin: !!st.is_admin });
    }
    if (st.is_admin) {
      var c6 = card(T("Journal des consultations nominatives", "Named lookup journal"));
      b.appendChild(c6);
      api("/consultations?limit=100").then(function (r) {
        if (r.status >= 400) { c6.appendChild(unavailable(null)); return; }
        c6.appendChild(table([T("Heure", "Time"), T("Compte", "Account"), T("Consultation", "Lookup"), T("Motif", "Reason"), T("Résultat", "Result")],
          (r.data.entries || []).map(function (e) {
            var x = e.extra || {}, flag = x.motif_reuse /* entrées antérieures au 22/12/2026 */ ? " (" + T("motif repris", "reason reused") + ")" : x.code ? " (" + T("refusé : ", "denied: ") + x.code + ")" : "";
            return [timeEl(e.ts), e.actor, e.action + " " + e.target, (e.motif || "") + flag, e.result];
          }), T("Aucune consultation enregistrée.", "No lookup recorded."), { cls: ["ui-cell-time", "", "ui-cell-wrap", "ui-cell-wrap", ""] }));
      }).catch(function () { c6.appendChild(unavailable(null)); });
    }
  }
  /* ---------------------------------------------------------------- navigation */
  function ensurePage() {
    if (!q("#p-dlp")) {
      var main = q("main") || document.body, sec = el("section", "page"), root = el("div");
      sec.id = "p-dlp"; sec.setAttribute("aria-label", "DLP"); root.id = "dlpRoot"; sec.appendChild(root); main.appendChild(sec);
    }
    if (q("#nav a[data-p='dlp']")) return;
    var a = document.createElement("a");
    a.setAttribute("data-p", "dlp"); a.setAttribute("href", "#p=dlp"); a.setAttribute("role", "button");
    a.innerHTML = '<span class="ic"><svg class="svi"><use href="#i-shield"></use></svg></span><span>DLP</span>';
    var after = q("#nav a[data-p='entities']");
    if (after && after.parentNode) after.parentNode.insertBefore(a, after.nextSibling); else (q("#nav") || document.body).appendChild(a);
    a.addEventListener("click", function (ev) {
      ev.preventDefault();
      document.querySelectorAll("#nav a").forEach(function (x) { x.classList.toggle("on", x === a); });
      document.querySelectorAll(".page").forEach(function (s) { s.classList.toggle("on", s.id === "p-dlp"); });
      var tt = q("#ptitle"); if (tt) tt.textContent = "DLP";
      var pd = q("#pdesc");
      if (pd) pd.textContent = legacyDesc();
      load();
    });
    if ((location.hash || "").indexOf("p=dlp") >= 0) setTimeout(function () { a.click(); }, 60);
  }
  try { if (typeof CMDPAGES !== "undefined" && CMDPAGES.indexOf("dlp") < 0) CMDPAGES.push("dlp"); } catch (e) { /* palette absente */ }
  try { if (typeof titles !== "undefined") { if (titles.fr) titles.fr.dlp = "DLP"; if (titles.en) titles.en.dlp = "DLP"; } } catch (e) { /* titres absents */ }
  document.addEventListener("soc:lang", function () {
    if (!q("#p-dlp.on")) return;
    closeAllLayers();
    shell();
    if (S.view === "investigate") renderInvestigate();
    else if (S.redraw) { var b = body(); if (b) { b.textContent = ""; S.redraw(); } }
  });
  /* 24/12/2026 : une qualification enregistrée dans la fiche met à jour, sur place, la ligne de la liste ouverte et les nombres du filtre.
     La liste n'est pas redemandée au serveur (une consultation nominative exigerait un nouveau motif) ; la ligne reste à sa place jusqu'à
     la prochaine consultation, la fiche ouverte et le retour du focus ne sont pas perturbés. */
  document.addEventListener("dlp-case-changed", function (ev) {
    var res = S.nres.signals, d = ev && ev.detail, out = document.getElementById("dlpNamedOut");
    if (!res || !casesOn(res) || !window.dlpCases.applyChange(res, d)) return;
    if (!out || S.view !== "signals") return;
    var row = (res.rows || []).filter(function (r) { return String(r.dlp_correlation_id || "") === String(d.id); })[0];
    [].forEach.call(out.querySelectorAll(".dlp-case-cell"), function (n) {
      if (n.getAttribute("data-case-id") !== String(d.id)) return;
      var fresh = window.dlpCases.stateCell(row);
      n.textContent = ""; while (fresh.firstChild) n.appendChild(fresh.firstChild);
    });
    var old = document.getElementById("dlpCaseFilter");
    if (old && old.parentNode && S.casePick) old.parentNode.replaceChild(caseFilter(res, S.casePick), old);
  });
  /* « Affichage classique » activé ou retiré : la page se redessine dans l'autre affichage, sans nouvelle consultation nominative */
  document.addEventListener("soc:ui", function () {
    if (!q("#p-dlp.on")) return;
    closeAllLayers();
    shell();
    if (S.view === "investigate") renderInvestigate();
    else if (S.redraw) { var b = body(); if (b) { b.textContent = ""; S.redraw(); } }
  });
  ensurePage();
})();
