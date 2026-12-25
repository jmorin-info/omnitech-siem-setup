/* Console SOC — file d'incidents regroupée (GET /m/api/case-groups), détail d'un groupe (GET /m/api/case-detail),
 * tiroir de détail commun (incident et dossier d'entité : Fermer, Retour, Échap par couche, jamais reconstruit
 * pendant une saisie), confirmation uniforme, recherche globale et raccourcis clavier.
 * CSP stricte : aucun gestionnaire ni style en ligne ; les clics du tiroir passent par data-cs-act (délégation),
 * ceux de la liste par data-onclick vers des fonctions window.soc* (voir app-csp.js).
 * Refonte du 21/12/2026 (lot incidents) : styles dans app-cases.css, jetons dans app-tokens.css. */
(function () {
"use strict";
var EN = function () { try { return LANG === "en"; } catch (e) { return false; } };
var T = function (fr, en) { return EN() ? en : fr; };
var q1 = function (s) { return document.querySelector(s); };
var LS = { get: function (k, d) { try { var v = localStorage.getItem(k); return v == null ? d : v; } catch (e) { return d; } },
           set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) { /* stockage indisponible */ } } };
var CG = null, GROUPS = [], VIEW = [], SEL = {}, OPEN_KEY = "", ME = "", SEEN = null, NOTIFY_KEY = "", BUSY = false, PAL_T = 0, READ_AT = 0;
var STACK = [];            // pile du tiroir : { t: "case", key } ou { t: "ent", full, label, size }
var DETAIL = { key: "", tok: 0, state: "idle", data: null, err: 0 };
var HIST = false, PENDING_BACK = 0, NOPUSH = false, CONF = null, CONF_N = 0, DRAFTS = {};   // DRAFTS : saisie en cours par groupe, gardée quand on change de couche
var FILTERS = ["todo", "hot", "new", "mine", "closed", "all"];
var F = LS.get("soc.inc.filter", "todo"); if (FILTERS.indexOf(F) < 0) F = "todo";
var SORT = LS.get("soc.inc.sort", "prio"); if (["prio", "recent", "volume"].indexOf(SORT) < 0) SORT = "prio";
var QUERY = LS.get("soc.inc.q", "");
var PAD_MS = 15 * 60000;
var CSS_HREF = (function () { try { var s = document.currentScript && document.currentScript.src; return s ? new URL("app-cases.css?v=2026122101", s).href : "/soc/app-cases.css?v=2026122101"; } catch (e) { return "/soc/app-cases.css?v=2026122101"; } })();

/* 22/12/2026 (console épurée, lot E2) : l'affichage épuré (par défaut) ; « Affichage classique » garde la liste et les libellés d'avant */
function epure() { try { return !(window.socUi && window.socUi.classic()); } catch (e) { return true; } }
function pl(n, fr1, frN, en1, enN) { return n + " " + (n > 1 ? T(frN, enN) : T(fr1, en1)); }
var MORE = false, SECOND = ["new", "mine", "closed"];   // filtres rangés sous « Plus de filtres » en affichage épuré
function curPage() { var a = q1("#nav a.on"); return a ? a.getAttribute("data-p") : "overview"; }
function sev(g) { return sevClass(g.severity); }
function hot(g) { var s = sev(g); return s === "critical" || s === "high"; }
function sevLbl(c) { return (EN() ? { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW" } : { critical: "CRIT", high: "HAUT", medium: "MOY", low: "BAS" })[c] || c; }
function sevUi(c) { return '<span class="ui-sev' + (c === "critical" ? "" : " ui-sev--" + c) + '">' + esc(sevLbl(c)) + '</span>'; }
function sevVar(s) { return "var(--sev-" + sevClass(s || "") + ")"; }
function stLbl(s) { return (EN() ? { "new": "New", in_progress: "In progress", closed: "Closed" } : { "new": "Nouveau", in_progress: "En cours", closed: "Clos" })[s] || s; }
function stPill(s, extra) { var k = s === "in_progress" ? "info" : s === "closed" ? "idle" : "warn"; return '<span class="ui-pill ui-pill--' + k + '">' + esc(stLbl(s)) + (extra ? " " + esc(extra) : "") + '</span>'; }
function dispLbl(v) { return v === "false_positive" ? T("faux positif", "false positive") : v === "true_positive" ? T("vrai positif", "true positive") : v === "mixed" ? T("qualifications mixtes", "mixed verdicts") : ""; }
function titleOf(g) { var t = g.title && g.title !== "None" ? g.title : ""; try { if (!t || EN()) t = window.socCaseTitle ? socCaseTitle(g) : t; } catch (e) { /* titre brut */ } return t || T("Incident corrélé", "Correlated incident"); }
function rank(c) { return { critical: 4, high: 3, medium: 2, low: 1 }[c] || 0; }
function allIds(g) { return (g.members || []).map(function (m) { return m.id; }); }
function targetIds(g) { return (g.open_ids && g.open_ids.length) ? g.open_ids : allIds(g); }
function nlist(n, one, many) { return n + " " + (n > 1 ? many : one); }

/* ---------- dates : une seule forme (heure locale, date complète, secondes) ---------- */
function tsMs(t, local) {
  if (!t) return NaN; var s = String(t).trim().replace(" ", "T");
  if (/(Z|[+-]\d\d:?\d\d)$/.test(s)) return Date.parse(s);
  return Date.parse(local ? s : s + "Z");     // Graylog et OpenSearch écrivent en UTC, sans indication de fuseau
}
function fmtMs(ms) { if (isNaN(ms)) return ""; try { return new Date(ms).toLocaleString(EN() ? "en-GB" : "fr-FR", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }); } catch (e) { return String(ms); } }
function fmt(t, local) { return fmtMs(tsMs(t, local)); }
function timeHtml(t, local) { var ms = tsMs(t, local); if (isNaN(ms)) return '<span class="ui-muted">—</span>'; return '<time datetime="' + esc(new Date(ms).toISOString()) + '">' + esc(fmtMs(ms)) + '</time>'; }
function clock(ms) { try { return new Date(ms).toLocaleTimeString(EN() ? "en-GB" : "fr-FR", { hour12: false }); } catch (e) { return ""; } }

/* ---------- liens Graylog précis : requête sur les entités et plage absolue ---------- */
function glAbs(q, w) { return "/search?q=" + encodeURIComponent(q || "*") + "&rangetype=absolute&from=" + encodeURIComponent(w.from) + "&to=" + encodeURIComponent(w.to); }
function glFor(q, w) { return w ? glAbs(q, w) : glSearch(q); }
function winOfGroup(g) {
  var d = DETAIL.key === g.key && DETAIL.state === "ok" && DETAIL.data && DETAIL.data.window;
  if (d) return { from: d.from, to: d.to };
  var a = tsMs(g.first_ts), b = tsMs(g.last_ts);
  if (isNaN(a) || isNaN(b)) return null;
  return { from: new Date(a - PAD_MS).toISOString(), to: new Date(b + PAD_MS).toISOString() };
}
function winAround(t, pad) { var ms = tsMs(t); if (isNaN(ms)) return null; return { from: new Date(ms - pad).toISOString(), to: new Date(ms + pad).toISOString() }; }
function qEnt(v) { return '"' + String(v).replace(/"/g, "") + '"'; }
function winLabel(w) { return w ? fmtMs(Date.parse(w.from)) + " → " + fmtMs(Date.parse(w.to)) : T("7 derniers jours", "last 7 days"); }

/* ---------- données : forme regroupée, ou ancienne liste (backend antérieur) ---------- */
function fromLegacy(list) {
  var groups = (list || []).map(function (x) {
    var open = x.status !== "closed" && x.status !== "resolved";
    return { key: String(x.id), id: x.id, title: x.title, rule: x.rule, severity: x.severity, entities: x.entities || [], mitre: x.mitre,
             narrative: x.narrative, remediation: x.remediation, last_ts: x.ts, first_ts: x.ts, count: 1, open: open ? 1 : 0,
             status: x.status || "new", assignee: x["assignée"] || "", disposition: x.disposition || "", dispositions: {},
             notes: x.notes || [], open_ids: open ? [x.id] : [], members: [{ id: x.id, ts: x.ts, status: x.status || "new", disposition: x.disposition || "" }] };
  });
  return { groups: groups, incidents: groups.length, window_days: 7, legacy: true,
           open_groups: groups.filter(function (g) { return g.open; }).length, open_incidents: groups.filter(function (g) { return g.open; }).length };
}
window.renderCases = function (payload) {
  CG = Array.isArray(payload) ? fromLegacy(payload) : (payload || { groups: [] });
  window.SOC_CG = CG; READ_AT = Date.now();
  GROUPS = CG.groups || [];
  // compatibilité : liens #case=<id> et anciens appels (CASES = incidents à plat)
  var flat = [];
  GROUPS.forEach(function (g) { (g.members || []).forEach(function (m) { flat.push({ id: m.id, key: g.key, title: titleOf(g), severity: g.severity, status: m.status, entities: g.entities, mitre: g.mitre }); }); });
  try { CASES = flat; } catch (e) { /* app.js absent (tests) */ }
  var keep = {}; GROUPS.forEach(function (g) { if (SEL[g.key]) keep[g.key] = true; }); SEL = keep;
  render();
  notify();
  refreshOpen();   // met à jour le tiroir sans jamais le reconstruire (la saisie en cours est conservée)
  try { if (window.socCasesLoaded) socCasesLoaded(); } catch (e) { /* routage indisponible */ }
};
function byKey(k) { for (var i = 0; i < GROUPS.length; i++) if (GROUPS[i].key === k) return GROUPS[i]; return null; }
function reload() { return j("/case-groups").then(window.renderCases); }

/* ---------- filtres, tri, rendu de la liste ---------- */
function match(g) {
  if (F === "todo" && !g.open) return false;
  if (F === "hot" && !(g.open && hot(g))) return false;
  if (F === "new" && !(g.open && g.status === "new")) return false;
  if (F === "mine" && !(g.open && ME && String(g.assignee || "").toLowerCase() === ME.toLowerCase())) return false;
  if (F === "closed" && g.open) return false;
  var q = QUERY.trim().toLowerCase();
  if (q) {
    var hay = [titleOf(g), g.rule, (g.entities || []).join(" "), g.mitre, (g.signals || []).join(" "), g.assignee, g.severity].join(" ").toLowerCase();
    if (hay.indexOf(q) < 0) return false;
  }
  return true;
}
function sorted(list) {
  var out = list.slice();
  if (SORT === "recent") out.sort(function (a, b) { return String(b.last_ts || "").localeCompare(String(a.last_ts || "")); });
  else if (SORT === "volume") out.sort(function (a, b) { return (b.open - a.open) || (b.count - a.count); });
  else out.sort(function (a, b) { return ((b.open ? 1 : 0) - (a.open ? 1 : 0)) || (rank(sev(b)) - rank(sev(a))) || String(b.last_ts || "").localeCompare(String(a.last_ts || "")); });
  return out;
}
function chipsHtml() {
  var L = { todo: T("À traiter", "To handle"), hot: T("Critiques + élevés", "Critical + high"), "new": T("Non qualifiés", "Untriaged"),
            mine: T("Mes incidents", "Mine"), closed: T("Clos", "Closed"), all: T("Tous", "All") };
  var ep = epure(), open = ep && moreOpen();
  var html = FILTERS.map(function (f) { return '<button type="button" class="fchip' + (ep && SECOND.indexOf(f) >= 0 ? " fchip--more" : "") + '" aria-pressed="' + (f === F) + '" data-onclick="socIncFilter(\'' + f + '\')">' + esc(L[f]) + '</button>'; }).join("");
  if (ep) html += '<button type="button" class="fchip fchip--toggle" aria-expanded="' + open + '" data-onclick="socIncMore()">' + esc(open ? T("Moins de filtres", "Fewer filters") : T("Plus de filtres", "More filters")) + '</button>';
  return html;
}
function moreOpen() { return MORE || SECOND.indexOf(F) >= 0; }
var ALLNEW = false;   // 21/12/2026 : tous les groupes sont « Nouveau » : le badge n'apporte rien et disparaît
/* Entité vide ou locale : libellée au lieu d'être affichée telle quelle (« Aucun », 127.0.0.1). Null = à ne pas afficher. */
function entLabel(e) {
  var s = String(e == null ? "" : e).trim();
  if (!s || /^(aucun|aucune|none|null|n\/a|-|—)$/i.test(s)) return null;
  if (/^(127\.0\.0\.1|::1|localhost)$/i.test(s)) return T("hôte local", "local host") + " (" + s + ")";
  return s;
}
/* ---------- libellés lisibles des signaux et des techniques (le code reste en info-bulle) ---------- */
var SIGLBL = {
  S_ADCS_ABUSE: ["Abus des certificats AD CS", "AD CS certificate abuse"], S_ADMINSDHOLDER: ["Modification d'AdminSDHolder", "AdminSDHolder change"],
  S_ADMINSHARE: ["Accès aux partages d'administration", "Administrative share access"], S_AUDIT_TAMPER: ["Altération de la journalisation d'audit", "Audit log tampering"],
  S_BRUTEFORCE_VPN: ["Force brute sur le VPN", "VPN brute force"], S_BRUTEFORCE_WIN: ["Force brute sur un compte Windows", "Windows account brute force"],
  S_CANARY: ["Leurre déclenché", "Canary triggered"], S_DCSYNC: ["Réplication AD suspecte (DCSync)", "Suspicious AD replication (DCSync)"],
  S_DECOY_IDENTITY: ["Compte leurre utilisé", "Decoy account used"], S_DECOY_KERBEROAST: ["Ticket Kerberos demandé pour un compte leurre", "Kerberos ticket requested for a decoy account"],
  S_DEFENSE_OFF: ["Défense désactivée", "Defence turned off"], S_EXPLICIT_CRED: ["Identifiants explicites utilisés", "Explicit credentials used"],
  S_EXPOSITION: ["Service exposé sur Internet", "Service exposed to the Internet"], S_FORTICLIENT_AVOFF: ["Antivirus FortiClient désactivé", "FortiClient antivirus off"],
  S_FORTICLIENT_MALWARE: ["Programme malveillant vu par FortiClient", "Malware seen by FortiClient"], S_KERBEROAST: ["Kerberoasting", "Kerberoasting"],
  S_LATERAL: ["Déplacement latéral", "Lateral movement"], S_LOGON_SUCCESS: ["Connexion réussie", "Successful logon"],
  S_LOGON_SUCCESS_IP: ["Connexion réussie depuis la même adresse", "Successful logon from the same address"], S_LSASS: ["Accès à la mémoire LSASS", "LSASS memory access"],
  S_LSASS_6H: ["Accès à la mémoire LSASS (6 h)", "LSASS memory access (6 h)"], S_M365_DISTRIBUTED_ATTACK: ["Attaque répartie sur Microsoft 365", "Distributed attack on Microsoft 365"],
  S_M365_FOREIGN_SIGNIN: ["Connexion Microsoft 365 depuis l'étranger", "Microsoft 365 sign-in from abroad"], S_ML_ANOMALY_HOST: ["Comportement anormal d'un poste", "Abnormal host behaviour"],
  S_ML_ANOMALY_USER: ["Comportement anormal d'un compte", "Abnormal account behaviour"], S_NEW_ADMIN: ["Nouvel administrateur", "New administrator"],
  S_OUTBOUND_DENY_SPIKE: ["Pic de connexions sortantes refusées", "Spike of denied outbound connections"], S_PERSIST_AUTORUN: ["Persistance : démarrage automatique", "Persistence: autorun"],
  S_PERSIST_SERVICE: ["Persistance : nouveau service", "Persistence: new service"], S_PERSIST_TASK: ["Persistance : tâche planifiée", "Persistence: scheduled task"],
  S_PORTSCAN_FW: ["Balayage de ports (pare-feu)", "Port scan (firewall)"], S_PORTSCAN_NET: ["Balayage de ports (réseau)", "Port scan (network)"],
  S_PRIV_ACTION_USER: ["Action privilégiée par un compte", "Privileged action by an account"], S_PSSCRIPTBLOCK: ["Script PowerShell suspect", "Suspicious PowerShell script"],
  S_RANSOMWARE: ["Comportement de rançongiciel", "Ransomware behaviour"], S_RBCD: ["Délégation Kerberos modifiée (RBCD)", "Kerberos delegation changed (RBCD)"],
  S_SEAL_ACCOUNT_CHANGE: ["SEAL : compte modifié", "SEAL: account changed"], S_SEAL_ADMIN_OFFHOURS: ["SEAL : administration hors horaires", "SEAL: administration off hours"],
  S_SEAL_ALARM_INHIBIT: ["SEAL : alarme inhibée", "SEAL: alarm inhibited"], S_SEAL_BADGE_IN: ["SEAL : passage de badge", "SEAL: badge-in"],
  S_SEAL_CONSOLE_BRUTE: ["SEAL : force brute sur la console", "SEAL: console brute force"], S_SEAL_CONSOLE_ID: ["SEAL : identité de la console", "SEAL: console identity"],
  S_SEAL_CONSOLE_LOGON: ["SEAL : connexion à la console", "SEAL: console logon"], S_SEAL_DOOR_DENY_BURST: ["SEAL : rafale de refus de porte", "SEAL: burst of door denials"],
  S_SEAL_MASTERKEY: ["SEAL : clé maître", "SEAL: master key"], S_SHADOW_CREDS: ["Identifiants fantômes (Shadow Credentials)", "Shadow Credentials"],
  S_SPN_USER: ["SPN ajouté à un compte utilisateur", "SPN added to a user account"], S_SPRAY_WIN: ["Pulvérisation de mots de passe (plusieurs comptes)", "Password spraying (several accounts)"],
  S_UEBA_HIGH_USER: ["Risque élevé d'un compte (UEBA)", "High account risk (UEBA)"], S_USER_CREATED: ["Compte créé", "Account created"], S_ZEROLOGON: ["Tentative Zerologon", "Zerologon attempt"]
};
function sigLabel(s) {
  var k = String(s == null ? "" : s), v = SIGLBL[k];
  if (v) return T(v[0], v[1]);
  var t = k.replace(/^S_/, "").replace(/_/g, " ").toLowerCase(); return t ? t.charAt(0).toUpperCase() + t.slice(1) : k;
}
var MITRE = { T1003: "OS Credential Dumping", "T1003.001": "LSASS Memory", "T1003.006": "DCSync", T1005: "Data from Local System", T1018: "Remote System Discovery", T1021: "Remote Services",
  "T1021.002": "SMB/Windows Admin Shares", T1041: "Exfiltration Over C2 Channel", T1046: "Network Service Discovery", T1047: "Windows Management Instrumentation", "T1053.005": "Scheduled Task",
  "T1059.001": "PowerShell", T1069: "Permission Groups Discovery", T1071: "Application Layer Protocol", T1078: "Valid Accounts", "T1078.002": "Domain Accounts", "T1078.004": "Cloud Accounts",
  T1087: "Account Discovery", T1098: "Account Manipulation", "T1098.005": "Device Registration", T1110: "Brute Force", "T1110.001": "Password Guessing", "T1110.003": "Password Spraying",
  "T1110.004": "Credential Stuffing", T1134: "Access Token Manipulation", T1136: "Create Account", T1189: "Drive-by Compromise", T1190: "Exploit Public-Facing Application", T1204: "User Execution",
  T1207: "Rogue Domain Controller", T1210: "Exploitation of Remote Services", T1219: "Remote Access Software", T1484: "Domain Policy Modification", T1486: "Data Encrypted for Impact",
  T1490: "Inhibit System Recovery", T1543: "Create or Modify System Process", "T1543.003": "Windows Service", "T1547.001": "Registry Run Keys / Startup Folder", T1550: "Use Alternate Authentication Material",
  T1552: "Unsecured Credentials", T1556: "Modify Authentication Process", "T1556.005": "Reversible Encryption", T1557: "Adversary-in-the-Middle", T1558: "Steal or Forge Kerberos Tickets",
  "T1558.003": "Kerberoasting", T1562: "Impair Defenses", "T1562.001": "Disable or Modify Tools", "T1562.002": "Disable Windows Event Logging", T1566: "Phishing", T1567: "Exfiltration Over Web Service",
  T1649: "Steal or Forge Authentication Certificates" };
function techList(m) { return String(m || "").split(/[,;]\s*/).map(function (x) { return x.trim(); }).filter(Boolean); }
function techLabel(code) { var n = MITRE[String(code).toUpperCase()]; return n ? code + " · " + n : code; }
function techChips(m, max) {
  var l = techList(m), cut = max && l.length > max ? l.slice(0, max) : l;
  return cut.map(function (c) { return '<span class="cs-chip cs-tech" title="' + esc(T("Technique MITRE ATT&CK ", "MITRE ATT&CK technique ") + c) + '">' + esc(techLabel(c)) + '</span>'; }).join(" ") + (l.length > cut.length ? ' <span class="muted">+' + (l.length - cut.length) + '</span>' : "");
}
function sigChips(list, max) {
  var l = list || [], cut = max && l.length > max ? l.slice(0, max) : l;
  return cut.map(function (s) { return '<span class="cs-chip cs-sig" title="' + esc(T("Signal qui a déclenché la règle : ", "Signal that triggered the rule: ") + s) + '">' + esc(sigLabel(s)) + '</span>'; }).join(" ") + (l.length > cut.length ? ' <span class="muted">+' + (l.length - cut.length) + '</span>' : "");
}
/* Rôle d'une entité dans l'incident : la règle dit si une adresse est la source d'une attaque ; les noms de compte, de poste et de groupe se reconnaissent à leur forme. */
function entRole(e, g) {
  var s = String(e == null ? "" : e).trim();
  if (/^(\d{1,3}(\.\d{1,3}){3}|::1)$/.test(s)) {
    var attack = /SPRAY|BRUTE|PORTSCAN/i.test([g && g.rule].concat((g && g.signals) || []).join(" "));
    return attack ? T("source", "source") : T("adresse", "address");
  }
  if (/^(gg|g|gl|dl)_/i.test(s)) return T("groupe", "group");
  if (/^(bx|iv|lc|in)-[a-z0-9-]+/i.test(s) || (s.indexOf(".") > 0 && s.indexOf("@") < 0)) return T("poste", "host");
  return T("compte", "account");
}
function isLoop(e) { return /^(127\.0\.0\.1|::1|localhost)$/i.test(String(e == null ? "" : e).trim()); }
function loopTip() { return T("Adresse de bouclage : l'attaque est vue comme venant de la machine elle-même ou d'un relais local. La vraie adresse source n'est pas journalisée par cette source ; les événements bruts de l'incident indiquent le poste et le compte visés.", "Loopback address: the attack appears to come from the machine itself or a local relay. The real source address is not logged by this source; the incident's raw events show the host and account targeted."); }
function entChipHtml(e, g, k) {
  var s = String(e), loop = isLoop(s);
  return '<button type="button" class="echip" data-onclick="socCaseEnt(event,' + k.i + ',' + k.k + ')" title="' + esc((loop ? loopTip() + " " : "") + T("Dossier 360°", "360° dossier")) + '"><span class="echip__k">' + esc(entRole(s, g)) + '</span> ' + esc(s) +
    (loop ? ' <span class="echip__loop">' + esc(T("boucle locale", "loopback")) + '</span>' : "") + '</button>';
}
/* Contexte du formulaire « Proposer une réponse » (app-interactions.js) déduit des entités d'un incident ou d'une entité. */
function respondCtx(list, incident, motif) {
  var ctx = { motif: motif || "" }; if (incident) ctx.incident = incident;
  (list || []).forEach(function (e) {
    var s = String(e || "").trim(); if (!s || entLabel(s) === null || /^(127\.0\.0\.1|::1|localhost)$/i.test(s)) return;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) { if (!ctx.ip) ctx.ip = s; }
    else if (s.indexOf("@") > 0) { if (!ctx.upn) ctx.upn = s; }
    else if (/^(bx|iv|lc|in)-[a-z0-9-]+$/i.test(s)) { if (!ctx.hote) ctx.hote = s; }
    else if (!ctx.compte) ctx.compte = s.split("\\").pop();
  });
  return ctx;
}
function canRespond() { return typeof window.socRespond === "function" && !!q1("#nav a[data-p='interactions']"); }
function respondBtn(act) { return canRespond() ? '<button type="button" class="ui-btn" data-cs-act="' + act + '" title="' + esc(T("Ouvre le formulaire de réponse, prérempli ; rien n'est envoyé avant votre validation", "Opens the pre-filled response form; nothing is sent before you confirm")) + '">' + esc(T("Proposer une réponse", "Propose a response")) + '</button>' : ""; }
function rowHtml(g, i) {
  var c = sev(g), sel = !!SEL[g.key], tt = titleOf(g);
  var ents = (g.entities || []).slice(0, 4).map(function (e, k) { return entLabel(e) === null ? "" : entChipHtml(e, g, { i: i, k: k }); }).join("");
  if (!ents) ents = '<span class="muted">' + esc(T("aucune entité identifiée", "no entity identified")) + '</span>';
  if ((g.entities || []).length > 4) ents += '<span class="muted"> +' + (g.entities.length - 4) + '</span>';
  var sigs = sigChips(g.signals, 3);
  var disp = g.disposition === "false_positive" ? '<b class="dfp">' + T("Faux positif", "False positive") + '</b>' : g.disposition === "true_positive" ? '<b class="dvp">' + T("Vrai positif", "True positive") + '</b>' :
             g.disposition === "mixed" ? '<span class="muted">' + T("qualifications mixtes", "mixed verdicts") + '</span>' : "";
  var acts = g.open ? '<button type="button" class="ui-btn ui-btn--sm ui-btn--primary" data-onclick="socCaseQuick(event,' + i + ',\'take\')" title="' + esc(T("M'assigner et passer en cours (t)", "Assign to me and start (t)")) + '">' + esc(T("Prendre en charge", "Take")) + '</button>' : "";   // une seule action par ligne ; clore, Graylog et le reste sont dans le tiroir
  var win = winOfGroup(g);
  return '<div class="inc grp sev-' + c + (sel ? " sel" : "") + (g.open ? "" : " done") + '" data-onclick="socCaseOpen(' + i + ')" data-i="' + i + '">' +
    '<div class="top"><input type="checkbox" class="gsel" aria-label="' + esc(T("Sélectionner", "Select")) + " : " + esc(tt) + '" data-onclick="socCaseSel(event,' + i + ')"' + (sel ? " checked" : "") + '>' +
    sevUi(c) + '<span class="ttl">' + esc(tt) + '</span>' +
    (g.count > 1 ? '<span class="gcount" title="' + esc(g.count + T(" incidents identiques (même règle, mêmes entités)", " identical incidents (same rule, same entities)")) + '">×' + g.count + '</span>' : "") +
    (ALLNEW && !(g.open && g.open < g.count) ? "" : stPill(g.status, g.open && g.open < g.count ? g.open + "/" + g.count : "")) +
    '<span class="ts" title="' + esc(fmt(g.last_ts)) + '">' + esc(ago(g.last_ts)) + '</span></div>' +
    '<div class="meta">' + ents + (g.mitre ? '<span class="gmitre">' + techChips(g.mitre, 2) + '</span>' : "") + sigs + (g.assignee ? '<span class="gwho">' + esc(g.assignee) + '</span>' : "") + disp + '</div>' +
    (acts ? '<div class="gacts">' + acts + '</div>' : "") + '</div>';
}
function bulkHtml() {
  var keys = Object.keys(SEL); if (!keys.length) return "";
  var n = 0; keys.forEach(function (k) { var g = byKey(k); if (g) n += targetIds(g).length; });
  return '<b>' + pl(keys.length, "groupe", "groupes", "group", "groups") + " · " + pl(n, "incident", "incidents", "incident", "incidents") + '</b>' +
    '<input id="incBulkNote" class="ui-input motif" maxlength="300" placeholder="' + esc(T("Motif (facultatif, ajouté aux incidents)", "Reason (optional, added to the incidents)")) + '" aria-label="' + esc(T("Motif", "Reason")) + '">' +
    '<button type="button" class="ui-btn ui-btn--sm" data-onclick="socCaseBulk(\'take\')">' + esc(T("Prendre en charge", "Take")) + '</button>' +
    '<button type="button" class="ui-btn ui-btn--sm ui-btn--strong" data-onclick="socCaseBulk(\'fp\')">' + esc(T("Clore comme faux positif…", "Close as false positive…")) + '</button>' +
    '<button type="button" class="ui-btn ui-btn--sm ui-btn--ok" data-onclick="socCaseBulk(\'tp\')">' + esc(T("Clore comme vrai positif…", "Close as true positive…")) + '</button>' +
    '<button type="button" class="ui-btn ui-btn--sm" data-onclick="socCaseSelNone()">' + esc(T("Désélectionner", "Clear")) + '</button>';
}
function render() {
  var feed = q1("#incFeed"); if (!feed) return;
  var chips = q1("#incChips"); if (chips) chips.innerHTML = chipsHtml();
  var so = q1("#incSort");
  if (so) { so.innerHTML = [["prio", T("Tri : priorité", "Sort: priority")], ["recent", T("Tri : plus récents", "Sort: most recent")], ["volume", T("Tri : volume", "Sort: volume")]]
      .map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === SORT ? " selected" : "") + '>' + esc(o[1]) + '</option>'; }).join(""); }
  var qi = q1("#incQ"); if (qi) { if (document.activeElement !== qi && qi.value !== QUERY) qi.value = QUERY; qi.placeholder = T("Filtrer les incidents", "Filter incidents"); qi.title = T("Cherche dans le titre, l'entité, la technique, le signal et la personne assignée", "Searches title, entity, technique, signal and assignee"); qi.setAttribute("aria-label", qi.title); }
  if (!CG) return;   // avant la première lecture : squelette de chargement (jamais « aucun incident »)
  ALLNEW = GROUPS.length > 1 && GROUPS.every(function (x) { return x.status === "new"; });
  VIEW = sorted(GROUPS.filter(match));
  var sum = q1("#incSum");
  if (sum && CG) {
    var nInc = pl(CG.open_incidents || 0, "incident", "incidents", "incident", "incidents"), win = (CG.window_days || 7) + T(" j", " d");
    var txt = epure()
      ? pl(CG.open_groups || 0, "situation à traiter", "situations à traiter", "situation to handle", "situations to handle") + " · " + nInc + " · " + win +
        (VIEW.length !== (CG.open_groups || 0) ? " · " + T("affichées : ", "shown: ") + VIEW.length : "")
      : pl(CG.incidents || 0, "incident", "incidents", "incident", "incidents") + T(" sur ", " over ") + win + " · " + pl(GROUPS.length, "groupe", "groupes", "group", "groups") + " · " +
        (CG.open_groups || 0) + T(" à traiter (", " to handle (") + nInc + ")" + " · " + T("affichés : ", "shown: ") + VIEW.length +
        (READ_AT ? " · " + T("lu à ", "read at ") + clock(READ_AT) : "");
    sum.textContent = txt;
    if (CG.truncated) { var w = document.createElement("div"); w.className = "incwarn"; w.textContent = T("Fenêtre limitée aux " + CG.limit + " incidents les plus récents : les plus anciens ne sont pas affichés.", "Window limited to the " + CG.limit + " most recent incidents: older ones are not shown."); sum.appendChild(w); }
    if (CG.legacy) { var l = document.createElement("div"); l.className = "incwarn"; l.textContent = T("Backend antérieur : 50 incidents au plus, sans regroupement.", "Older backend: at most 50 incidents, not grouped."); sum.appendChild(l); }
  }
  var tag = q1("#incWin"); if (tag && CG) tag.textContent = (CG.window_days || 7) + T(" j · regroupés par règle et entités", " d · grouped by rule and entities");
  var bulk = q1("#incBulk"); if (bulk) { var bh = bulkHtml(); bulk.hidden = !bh; if (bh) { var note = q1("#incBulkNote"); var keepNote = note ? note.value : ""; bulk.innerHTML = bh; if (keepNote) q1("#incBulkNote").value = keepNote; } }
  var bar = q1(".incbar"); if (bar) bar.classList.toggle("incbar--more", epure() && moreOpen());
  var ep = epure() && typeof window.socEmpty === "function";
  if (!GROUPS.length) {
    if (ep) socEmpty(feed, { title: T("Aucun incident", "No incident"), text: T("Aucun incident corrélé sur la période.", "No correlated incident over the period.") });
    else feed.innerHTML = '<div class="empty">' + esc(T("Aucun incident corrélé sur la période.", "No correlated incident over the period.")) + '</div>';
    badges(); return;
  }
  if (VIEW.length) feed.innerHTML = VIEW.map(rowHtml).join("");
  else if (ep) socEmpty(feed, { title: T("Rien dans ce filtre", "Nothing in this filter"), text: T("Aucune situation ne correspond.", "No situation matches."), action: { label: T("Tout afficher", "Show all"), run: function () { window.socIncFilter("all", true); } } });
  else feed.innerHTML = '<div class="empty">' + esc(T("Aucun groupe pour ce filtre.", "No group for this filter.")) + ' <button type="button" class="ui-btn ui-btn--sm" data-onclick="socIncFilter(\'all\',true)">' + esc(T("Tout afficher", "Show all")) + '</button></div>';
  badges();
}
function badges() {
  var n = GROUPS.filter(function (g) { return g.open && hot(g); }).length;
  var b = q1("#bbInc");
  if (b) { b.hidden = !n; b.textContent = n > 99 ? "99+" : String(n); b.setAttribute("aria-label", pl(n, "groupe critique ou élevé à traiter", "groupes critiques ou élevés à traiter", "critical or high group to handle", "critical or high groups to handle")); }
  var a = q1('#nav a[data-p="incidents"]');
  if (a) { var s = a.querySelector(".navbadge"); if (n) { if (!s) { s = document.createElement("span"); s.className = "navbadge"; a.appendChild(s); } s.textContent = n > 99 ? "99+" : String(n); s.title = pl(n, "groupe critique ou élevé à traiter", "groupes critiques ou élevés à traiter", "critical or high group to handle", "critical or high groups to handle") + T(" ; ", "; ") + (CG && CG.open_groups != null ? pl(CG.open_groups, "groupe à traiter en tout (", "groupes à traiter en tout (", "group to handle in total (", "groups to handle in total (") + pl(CG.open_incidents || 0, "incident", "incidents", "incident", "incidents") + T(", tous niveaux)", ", all levels)") : ""); } else if (s) s.remove(); }
  try { if (navigator.setAppBadge) { if (n) navigator.setAppBadge(n); else navigator.clearAppBadge(); } } catch (e) { /* non pris en charge */ }
  window.SOC_HOT_GROUPS = n;
  var t = document.title.replace(/^\(\d+\+?\) /, "");
  document.title = (n ? "(" + (n > 99 ? "99+" : n) + ") " : "") + t;
}
window.socTitlePrefix = function () { var n = window.SOC_HOT_GROUPS || 0; return n ? "(" + (n > 99 ? "99+" : n) + ") " : ""; };

/* ---------- notification dans la page : nouveaux groupes critiques ou élevés ---------- */
function notify() {
  var now = {};
  GROUPS.forEach(function (g) { if (g.open && hot(g)) now[g.key] = g.open; });
  if (SEEN) {
    var fresh = Object.keys(now).filter(function (k) { return !(k in SEEN) || now[k] > SEEN[k]; });
    if (fresh.length) {
      var g = byKey(fresh[0]); NOTIFY_KEY = fresh[0];
      var msg = fresh.length > 1 ? fresh.length + T(" groupes d'incidents nouveaux ou en hausse", " new or growing incident groups") : titleOf(g) + ((g.entities || []).length ? " · " + g.entities.slice(0, 2).join(", ") : "");
      try {
        var el = toastWarn(msg, { title: T("Nouvel incident à traiter", "New incident to handle"), ttl: 15000 });
        var tb = el && el.querySelector(".tb");
        if (tb) { var bt = document.createElement("button"); bt.type = "button"; bt.className = "shbtn tview"; bt.textContent = T("Ouvrir", "Open"); bt.setAttribute("data-onclick", "socCaseOpenNotified()"); tb.appendChild(bt); }
      } catch (e) { /* toasts indisponibles */ }
    }
  }
  SEEN = now;
}
window.socCaseOpenNotified = function () { var g = byKey(NOTIFY_KEY); if (!g) return; if (curPage() !== "incidents") goNav("incidents"); showCase(g, "fresh"); };

/* ---------- interactions de la liste ---------- */
window.socIncFilter = function (f, clear) { if (FILTERS.indexOf(f) < 0) return; F = f; LS.set("soc.inc.filter", f); if (clear) { QUERY = ""; LS.set("soc.inc.q", ""); var qi = q1("#incQ"); if (qi) qi.value = ""; } render(); };
window.socIncMore = function () { if (moreOpen() && SECOND.indexOf(F) >= 0) { F = "todo"; LS.set("soc.inc.filter", F); MORE = false; } else MORE = !MORE; render(); };
document.addEventListener("soc:ui", function () { if (CG) render(); });
window.socIncSort = function (s) { SORT = s; LS.set("soc.inc.sort", s); render(); };
window.socIncQuery = function (v) { QUERY = String(v || ""); LS.set("soc.inc.q", QUERY); render(); };
/* 25/12/2026 : fin de session (déconnexion ou session expirée) : le texte de recherche est oublié aussi en mémoire. Ce fichier l'a lu au
   chargement de la page ; sans cela, une connexion faite sans recharger la page le montrait au compte suivant. La liste n'est pas redessinée
   (l'écran de connexion la remplace) : elle le sera au prochain chargement des incidents. */
window.socIncForget = function () { QUERY = ""; var qi = q1("#incQ"); if (qi) qi.value = ""; };
window.socCaseSel = function (ev, i) { if (ev) ev.stopPropagation(); var g = VIEW[i]; if (!g) return; if (SEL[g.key]) delete SEL[g.key]; else SEL[g.key] = true; render(); focusRow(i); };
window.socCaseSelNone = function () { SEL = {}; render(); };
window.socCaseEnt = function (ev, i, k) { if (ev) ev.stopPropagation(); var g = VIEW[i]; var e = g && (g.entities || [])[k]; if (e) openEntity(e, String(e).split("\\").pop()); };
window.socCaseOpen = function (i) { var g = VIEW[i]; if (g) showCase(g, "fresh"); };

/* ---------- actions : confirmation uniforme, retour visible (en cours, réussi, échec) ---------- */
function confirmDialog(o) {
  return new Promise(function (resolve) {
    closeConfirm(null);
    var modal = q1("#emodal.on"), host = modal || document.body, id = "csCf" + (++CONF_N);
    var wrap = document.createElement("div"); wrap.className = "cs-confirm" + (modal ? "" : " cs-confirm--page");
    var lines = (o.lines || []).map(function (l) { return '<p class="cs-confirm__line">' + esc(l) + '</p>'; }).join("");
    var items = (o.items && o.items.length) ? '<ul class="cs-confirm__list">' + o.items.map(function (x) { return '<li>' + esc(x) + '</li>'; }).join("") + '</ul>' : "";
    var note = o.noteShown ? '<div class="cs-confirm__note"><span class="ui-muted">' + esc(T("Motif joint : ", "Reason attached: ")) + '</span>' + esc(o.noteShown) + '</div>' : "";
    var ask = o.askNote ? '<label class="cs-confirm__ask" for="' + id + 'n">' + esc(T("Motif (facultatif, ajouté aux incidents)", "Reason (optional, added to the incidents)")) + '</label><input id="' + id + 'n" class="ui-input" maxlength="300" autocomplete="off">' : "";
    wrap.innerHTML = '<div class="cs-confirm__scrim" data-cf="cancel"></div>' +
      '<div class="cs-confirm__box" role="alertdialog" aria-modal="true" aria-labelledby="' + id + 't" aria-describedby="' + id + 'd">' +
      '<h3 class="cs-confirm__title" id="' + id + 't">' + esc(o.title) + '</h3>' +
      '<div id="' + id + 'd" class="cs-confirm__body">' + lines + items + note + ask + '</div>' +
      '<div class="ui-btn-row ui-btn-row--end"><button type="button" class="ui-btn" data-cf="cancel">' + esc(T("Annuler", "Cancel")) + '</button>' +
      '<button type="button" class="ui-btn ' + (o.tone === "primary" ? "ui-btn--primary" : o.tone === "ok" ? "ui-btn--ok" : o.tone === "neutral" ? "ui-btn--strong" : "ui-btn--danger") + '" data-cf="ok">' + esc(o.confirm || T("Confirmer", "Confirm")) + '</button></div></div>';
    host.appendChild(wrap);
    var emc = q1("#emc"); if (modal && emc) emc.setAttribute("inert", "");
    CONF = { wrap: wrap, resolve: resolve, opener: document.activeElement, id: id, inert: !!modal };
    wrap.addEventListener("click", function (e) {
      var b = e.target.closest ? e.target.closest("[data-cf]") : null; if (!b) return;
      if (b.getAttribute("data-cf") === "ok") { var inp = q1("#" + id + "n"); closeConfirm({ note: inp ? inp.value.trim() : "" }); } else closeConfirm(null);
    });
    wrap.addEventListener("keydown", function (e) {
      if (e.key !== "Tab") return;
      var f = [].slice.call(wrap.querySelectorAll("button,input")); if (!f.length) return;
      var first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });
    var focusEl = o.askNote ? q1("#" + id + "n") : wrap.querySelector(o.tone === "primary" ? 'button[data-cf="ok"]' : 'button[data-cf="cancel"]');
    setTimeout(function () { try { if (focusEl) focusEl.focus(); } catch (e) { /* focus impossible */ } }, 20);
  });
}
function closeConfirm(result) {
  if (!CONF) return false;
  var c = CONF; CONF = null;
  if (c.wrap.parentNode) c.wrap.parentNode.removeChild(c.wrap);
  var emc = q1("#emc"); if (c.inert && emc) emc.removeAttribute("inert");
  try { if (c.opener && c.opener.isConnected && c.opener.focus) c.opener.focus(); } catch (e) { /* focus impossible */ }
  c.resolve(result);
  return true;
}
function titlesOf(groups) { var t = groups.slice(0, 6).map(function (g) { return titleOf(g) + ((g.entities || []).length ? " — " + g.entities.slice(0, 2).join(", ") : "") + (g.count > 1 ? " (×" + g.count + ")" : ""); }); if (groups.length > 6) t.push("+ " + pl(groups.length - 6, "autre groupe", "autres groupes", "more group", "more groups")); return t; }
function closeAsk(verdict, groups, n, note, askNote) {
  var fp = verdict === "false_positive";
  return confirmDialog({ title: fp ? T("Clore comme faux positif ?", "Close as false positive?") : T("Clore comme vrai positif traité ?", "Close as handled true positive?"),
    lines: [nlist(n, T("incident ouvert sera clos", "open incident will be closed"), T("incidents ouverts seront clos", "open incidents will be closed")) + T(" et qualifié(s) « ", " and marked “") + dispLbl(verdict) + T(" ».", "”."),
            T("Cette qualification alimente le modèle de réduction des faux positifs. Elle reste annulable : « Rouvrir » remet les incidents en cours.", "This verdict feeds the false-positive reduction model. It can be undone: “Reopen” puts the incidents back in progress.")],
    items: titlesOf(groups), noteShown: note, askNote: askNote, tone: fp ? "neutral" : "ok", confirm: T("Clore ", "Close ") + nlist(n, T("incident", "incident"), T("incidents", "incidents")) });
}
function act(ids, action, value, note, okMsg, btn) {
  if (BUSY || !ids.length) { if (BUSY) { try { toastInfo(T("Une action est déjà en cours.", "An action is already running.")); } catch (e) { /* toasts */ } } return Promise.resolve(false); }
  setBusy(true, btn);
  return fetch(API + "/case", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids: ids.slice(0, 500), action: action, value: value, note: note || "" }) })
    .then(function (r) { if (r.status === 401) throw "auth"; if (!r.ok) throw { http: r.status }; return r.json(); })
    .then(function (r) { if (!r || r.ok === false) throw { refus: (r && r.error) || "" }; toastOk(okMsg || T("Incident mis à jour.", "Incident updated.")); return reload().then(function () { return true; }, function () { return true; }); })
    .catch(function (e) {
      if (e === "auth") { toastWarn(T("Session expirée — reconnexion…", "Session expired — signing in again…"), { title: "Session" }); setTimeout(function () { location.reload(); }, 1100); }
      else if (e && e.refus) toastErr(T("Refusé par le serveur : ", "Refused by the server: ") + e.refus + T(" Votre saisie est conservée.", " Your input is kept."));
      else toastErr(T("Échec de la mise à jour (", "Update failed (") + (e && e.http ? "HTTP " + e.http : T("réseau", "network")) + T("). Votre saisie est conservée, réessayez.", "). Your input is kept, please retry."));
      return false;
    })
    .finally(function () { setBusy(false, btn); });
}
function setBusy(on, btn) {
  BUSY = on;
  [].forEach.call(document.querySelectorAll("#emc [data-cs-act], #incBulk button, #incFeed .gacts button"), function (b) { if (on) b.setAttribute("aria-disabled", "true"); else b.removeAttribute("aria-disabled"); });
  if (btn && btn.getAttribute) {
    if (on) { btn.__html = btn.innerHTML; btn.setAttribute("aria-busy", "true"); btn.textContent = T("En cours…", "Working…"); }
    else { btn.removeAttribute("aria-busy"); if (btn.__html != null) { btn.innerHTML = btn.__html; btn.__html = null; } }
  }
}
window.socCaseQuick = function (ev, i, what) {
  if (ev) ev.stopPropagation(); var g = VIEW[i]; if (!g) return;
  var btn = ev && ev.target && ev.target.closest ? ev.target.closest("button") : null;
  if (what === "take") { act(targetIds(g), "take", "", "", T("Pris en charge.", "Taken."), btn); return; }
  var ids = targetIds(g);
  closeAsk("false_positive", [g], ids.length, "", true).then(function (res) {
    if (res) act(ids, "disposition", "false_positive", res.note, T("Qualifié faux positif et clos.", "Marked false positive and closed."));
  });
};
window.socCaseBulk = function (what) {
  var keys = Object.keys(SEL), ids = [], groups = [];
  keys.forEach(function (k) { var g = byKey(k); if (g) { groups.push(g); ids = ids.concat(targetIds(g)); } });
  if (!ids.length) return;
  var note = ((q1("#incBulkNote") || {}).value || "").trim();
  var done = function (ok) { if (ok) { SEL = {}; render(); } };
  if (what === "take") { act(ids, "take", "", note, T("Pris en charge : ", "Taken: ") + ids.length).then(done); return; }
  var v = what === "tp" ? "true_positive" : "false_positive";
  closeAsk(v, groups, ids.length, note, false).then(function (res) {
    if (res) act(ids, "disposition", v, note, T("Qualifiés et clos : ", "Marked and closed: ") + ids.length).then(done);
  });
};

/* ---------- tiroir commun : incident (groupe) et dossier d'entité ---------- */
var emcEl = function () { return q1("#emc"); };
function setHtml(el, html) { if (el && el.__h !== html) { el.innerHTML = html; el.__h = html; } }
function kv(rows) { return '<dl class="ui-kv">' + rows.filter(function (r) { return r[1] !== "" && r[1] != null; }).map(function (r) { return '<dt>' + esc(r[0]) + '</dt><dd>' + r[1] + '</dd>'; }).join("") + '</dl>'; }
function chipList(list, cls) { return (list || []).map(function (s) { return '<span class="' + (cls || "cs-chip") + '">' + esc(s) + '</span>'; }).join(" "); }
function relatedGroups(g) {
  var mine = {}; (g.entities || []).forEach(function (e) { mine[String(e).toLowerCase()] = 1; });
  return GROUPS.filter(function (x) { return x.key !== g.key && (x.entities || []).some(function (e) { return mine[String(e).toLowerCase()]; }); })
    .sort(function (a, b) { return ((b.open ? 1 : 0) - (a.open ? 1 : 0)) || (rank(sev(b)) - rank(sev(a))); }).slice(0, 6);
}
/* Ligne d'incident lié : titre, puis ce qui la distingue des autres (date, autres entités du groupe avec leur rôle), statut et nombre. `excl` = noms déjà connus du lecteur. */
function groupBtn(x, excl) {
  var skip = {}; (excl || []).forEach(function (v) { v = String(v || "").toLowerCase(); if (v) { skip[v] = 1; skip[v.split("\\").pop()] = 1; } });
  var others = (x.entities || []).filter(function (e) { var s = String(e).toLowerCase(); return entLabel(e) !== null && !skip[s] && !skip[s.split("\\").pop()]; }).slice(0, 3)
    .map(function (e) { return entRole(e, x) + " " + e; });
  var tail = [ago(x.last_ts)].concat(others.length ? [T("avec ", "with ") + others.join(", ")] : []).concat([stLbl(x.status) + (x.count > 1 ? " · ×" + x.count : "")]);
  return '<button type="button" class="cs-rel" data-cs-act="open-group" data-key="' + esc(x.key) + '" title="' + esc(fmt(x.last_ts)) + '">' + sevUi(sev(x)) + ' <span class="cs-rel__t">' + esc(titleOf(x)) + '</span><span class="ui-muted cs-rel__w"> ' + esc(tail.join(" · ")) + '</span></button>';
}

/* Source et cibles : adresses de l'incident (rôle « source » quand la règle porte sur une adresse), puis postes et comptes lus dans les détections liées une fois chargées. */
function evValues(field) {
  var d = DETAIL.state === "ok" && DETAIL.data ? DETAIL.data.events || [] : [], seen = {}, out = [];
  d.forEach(function (e) { var v = String(e[field] || "").trim(); if (v && !isLoop(v) && !seen[v.toLowerCase()]) { seen[v.toLowerCase()] = 1; out.push(v); } });
  return out;
}
function srcHtml(g) {
  var ips = (g.entities || []).filter(function (e) { return entRole(e, g) === T("source", "source"); });
  if (!ips.length) return "";
  return ips.map(function (e) { return '<span class="ui-mono">' + esc(e) + '</span>' + (isLoop(e) ? ' <span class="ui-muted">(' + esc(T("boucle locale", "loopback")) + ')</span>' : ""); }).join(", ") +
    (ips.some(isLoop) ? '<div class="ui-muted cs-note-small">' + esc(loopTip()) + '</div>' : "");
}
function targetHtml(g) {
  var hosts = evValues("host").slice(0, 8), users = evValues("user").slice(0, 8);
  var fromEnt = (g.entities || []).filter(function (e) { var r = entRole(e, g); return r === T("poste", "host") || r === T("compte", "account"); });
  var all = (hosts.length || users.length) ? hosts.concat(users) : fromEnt;
  if (!all.length) return DETAIL.state === "loading" ? '<span class="ui-muted">' + esc(T("chargement…", "loading…")) + '</span>' : "";
  return all.map(function (v) { return '<span class="ui-mono">' + esc(v) + '</span>'; }).join(", ");
}
function summaryHtml(g) {
  var d = g.dispositions || {}, dl = [];
  if (d.false_positive) dl.push(d.false_positive + " " + T("faux positif", "false positive")); if (d.true_positive) dl.push(d.true_positive + " " + T("vrai positif", "true positive"));
  var win = winOfGroup(g);
  return kv([
    [T("Règle", "Rule"), '<span class="ui-mono">' + esc(g.rule || "—") + '</span>'],
    [T("Gravité", "Severity"), sevUi(sev(g))],
    [T("Statut", "Status"), stPill(g.status) + (g.assignee ? ' <span class="ui-muted">' + esc(T("assigné à ", "assigned to ")) + '</span>' + esc(g.assignee) : ' <span class="ui-muted">' + esc(T("non assigné", "unassigned")) + '</span>')],
    [T("Techniques MITRE", "MITRE techniques"), g.mitre ? techChips(g.mitre) : ""],
    [T("Tactiques", "Tactics"), chipList(g.tactics)],
    [T("Signaux déclencheurs", "Triggering signals"), sigChips(g.signals)],
    [T("Source de l'attaque", "Attack source"), srcHtml(g)],
    [T("Postes et comptes visés", "Hosts and accounts targeted"), targetHtml(g)],
    [T("Premier incident", "First incident"), timeHtml(g.first_ts) + ' <span class="ui-muted">(' + esc(ago(g.first_ts)) + ')</span>'],
    [T("Dernier incident", "Last incident"), timeHtml(g.last_ts) + ' <span class="ui-muted">(' + esc(ago(g.last_ts)) + ')</span>'],
    [T("Incidents du groupe", "Group incidents"), g.count + T(" dont ", " of which ") + g.open + T(g.open > 1 ? " ouverts" : " ouvert", " open") + (dl.length ? " · " + esc(dl.join(", ")) : "")],
    [T("Fenêtre analysée", "Analysed window"), win ? '<span class="ui-muted">' + esc(winLabel(win)) + '</span>' : ""]
  ]);
}
function linkedHtml(g) {
  var win = winOfGroup(g);
  var ents = (g.entities || []).map(function (e, k) {
    return '<div class="cs-ent"><button type="button" class="ui-btn ui-btn--sm" data-cs-act="entity" data-k="' + k + '" title="' + esc(T("Ouvrir le dossier 360° de cette entité", "Open this entity's 360° dossier")) + '"><span class="echip__k">' + esc(entRole(e, g)) + '</span> <span class="ui-mono">' + esc(e) + '</span>' + (isLoop(e) ? ' <span class="echip__loop">' + esc(T("boucle locale", "loopback")) + '</span>' : "") + '</button>' +
      '<a class="ui-btn ui-btn--sm" href="' + esc(glFor(qEnt(e), win)) + '" target="_blank" rel="noopener" title="' + esc(T("Graylog, fenêtre de l'incident : ", "Graylog, incident window: ") + winLabel(win)) + '">Graylog ↗</a></div>';
  }).join("") || '<span class="ui-muted">—</span>';
  var rel = relatedGroups(g);
  return '<div class="cs-lbl">' + esc(T("Entités concernées", "Entities involved")) + '</div><div class="cs-ents">' + ents + '</div>' +
    (rel.length ? '<div class="cs-lbl">' + esc(T("Autres incidents sur les mêmes entités", "Other incidents on the same entities")) + '</div><div class="cs-rels">' + rel.map(function (x) { return groupBtn(x, g.entities); }).join("") + '</div>' : "");
}
function analysisHtml(g) {
  var h = "";
  if (g.narrative) h += '<div class="cs-lbl">' + esc(T("Analyse", "Analysis")) + '</div><div class="emsg cgnar">' + esc(g.narrative) + '</div>';
  if (g.remediation) h += '<div class="cs-lbl">' + esc(T("Remédiation", "Remediation")) + '</div><div class="emsg cs-rem">' + esc(g.remediation) + '</div>';
  try { if (typeof guidanceForMitre === "function") h += guidanceForMitre(g.mitre) || ""; } catch (e) { /* guide MITRE indisponible */ }
  return h;
}
function notesHtml(g) {
  return (g.notes || []).slice().reverse().map(function (n) { return '<div class="erow"><span class="ts">' + timeHtml(n.ts, true) + " · " + esc(n.by || "") + '</span><div class="cs-note">' + esc(n.text) + '</div></div>'; }).join("") || '<div class="ui-muted">' + esc(T("Aucune note", "No note")) + '</div>';
}
function membersHtml(g) {
  return (g.members || []).map(function (m) { return '<div class="cgm"><span class="ui-mono">' + esc(fmt(m.ts)) + '</span>' + stPill(m.status) + (m.disposition ? '<span class="ui-muted">' + esc(dispLbl(m.disposition)) + '</span>' : "") + (m.assignee ? '<span class="ui-muted">' + esc(m.assignee) + '</span>' : "") + '</div>'; }).join("") +
    (g.count > (g.members || []).length ? '<div class="ui-muted">… ' + (g.count - g.members.length) + T(" plus anciens non listés", " older not listed") + '</div>' : "");
}
function histText(h) {
  var by = h.by ? T(" par ", " by ") + h.by : "", n = h.n > 1 ? " (×" + h.n + ")" : "";
  if (h.action === "assign") return T("Assigné à ", "Assigned to ") + (h.value || "—") + by + n;
  if (h.action === "status") return T("Statut : ", "Status: ") + stLbl(h.value) + by + n;
  if (h.action === "disposition") return T("Qualification : ", "Verdict: ") + (dispLbl(h.value) || "—") + by + n;
  return String(h.action || "") + by;
}
function timelineHtml(g, d) {
  var it = [], first = tsMs(g.first_ts), last = tsMs(g.last_ts);
  it.push({ ms: first, dot: "var(--sev-info)", t: T("Premier incident du groupe", "First incident of the group"), s: "" });
  if (g.count > 1) it.push({ ms: last, dot: "var(--sev-info)", t: T("Dernier incident du groupe", "Last incident of the group") + " (×" + g.count + ")", s: "" });
  (g.notes || []).forEach(function (n) { it.push({ ms: tsMs(n.ts, true), dot: "var(--accent)", t: T("Note de ", "Note by ") + (n.by || "?"), s: n.text }); });
  if (d.state === "ok" && d.data) {
    (d.data.events || []).forEach(function (e) { it.push({ ms: tsMs(e.ts), dot: sevVar(e.sev), t: String(e.tag || "").replace(/_/g, " ") + (e.tech ? " · " + e.tech : ""), s: [e.user, e.host, e.ip].filter(Boolean).join(" · ") }); });
    (d.data.history || []).forEach(function (h) { it.push({ ms: tsMs(h.ts), dot: "var(--accent)", t: histText(h), s: "" }); });
  }
  it = it.filter(function (x) { return !isNaN(x.ms); }).sort(function (a, b) { return a.ms - b.ms; });
  var cut = it.length > 80 ? it.length - 80 : 0; it = it.slice(cut);
  var html = '<ol class="ui-timeline">' + it.map(function (x) { return '<li style="--ui-dot:' + x.dot + '"><time datetime="' + esc(new Date(x.ms).toISOString()) + '">' + esc(fmtMs(x.ms)) + '</time><b>' + esc(x.t) + '</b>' + (x.s ? ' <span class="ui-muted">' + esc(String(x.s).slice(0, 160)) + '</span>' : "") + '</li>'; }).join("") + '</ol>';
  if (cut) html = '<p class="ui-muted">' + esc(T("Les ", "The ") + cut + T(" événements les plus anciens ne sont pas affichés.", " oldest events are not shown.")) + '</p>' + html;
  if (d.state === "loading") html += '<p class="ui-muted">' + esc(T("Chargement des détections de la fenêtre…", "Loading the detections of the window…")) + '</p>';
  return html;
}
function evHtml(e, k) {
  var who = [e.user, e.host, e.ip].filter(Boolean), c = sevClass(e.sev || "");
  var gw = [e.user, e.host, e.ip].filter(Boolean).map(function (v) { return qEnt(String(v).split("\\").pop()); }).join(" OR ");
  var gl = gw ? '<a class="ui-btn ui-btn--sm" href="' + esc(glFor(gw, winAround(e.ts, 120000))) + '" target="_blank" rel="noopener" title="' + esc(T("Graylog, ±2 minutes autour de l'événement", "Graylog, ±2 minutes around the event")) + '">' + esc(T("Voir dans Graylog (±2 min)", "Open in Graylog (±2 min)")) + ' ↗</a>' : "";
  return '<details class="cs-ev"><summary>' + timeHtml(e.ts) + (e.sev ? " " + sevUi(c) : "") + ' <b>' + nice(e.tag) + '</b>' + (e.tech ? ' <span class="cs-chip">' + esc(e.tech) + '</span>' : "") + (who.length ? ' <span class="ui-muted">' + esc(who.join(" · ")) + '</span>' : "") + '</summary>' +
    '<div class="cs-ev__body">' + kv([[T("Règle", "Rule"), e.tag ? '<span class="ui-mono">' + esc(e.tag) + '</span>' : ""], [T("Source", "Source"), esc(e.source || "")], [T("Tactique", "Tactic"), esc(e.tactic || "")],
      [T("Score de risque", "Risk score"), e.score == null ? "" : esc(String(e.score))], [T("Compte", "Account"), esc(e.user || "")], [T("Poste", "Host"), esc(e.host || "")], [T("Adresse IP", "IP address"), esc(e.ip || "")],
      [T("Identifiant d'événement", "Event id"), esc(e.event_id || "")], [T("Processus", "Process"), e.process ? '<span class="ui-path">' + esc(e.process) + '</span>' : ""],
      [T("Ligne de commande", "Command line"), e.command ? '<span class="ui-path">' + esc(e.command) + '</span>' : ""], [T("Fichier", "File"), e.file ? '<span class="ui-path">' + esc(e.file) + '</span>' : ""]]) +
    (e.msg ? '<pre class="cs-raw">' + esc(e.msg) + '</pre>' : "") +
    '<div class="ui-btn-row">' + gl + (e.msg ? '<button type="button" class="ui-btn ui-btn--sm" data-cs-act="copy-ev" data-i="' + k + '">' + esc(T("Copier le message", "Copy message")) + '</button>' : "") + '</div></div></details>';
}
function eventsHtml(g, d) {
  if (d.state === "loading") return '<div class="ui-state ui-state--loading"><p class="ui-state__text">' + esc(T("Chargement des événements…", "Loading events…")) + '</p></div>';
  if (d.state === "err") return '<div class="ui-state ui-state--error" role="alert"><div class="ui-state__title">' + esc(T("Événements indisponibles", "Events unavailable")) + '</div><div class="ui-state__text">' + esc(typeof socErrText === "function" ? socErrText(d.err) : "") + '</div><div class="ui-state__actions"><button type="button" class="ui-btn ui-btn--sm" data-cs-act="retry-detail">' + esc(T("Réessayer", "Retry")) + '</button></div></div>';
  if (d.state === "missing") return '<div class="ui-state"><div class="ui-state__text">' + esc(T("Ce groupe n'est plus dans la fenêtre analysée : les événements ne peuvent plus être relus ici.", "This group is no longer in the analysed window: its events can no longer be read here.")) + '</div></div>';
  if (d.state !== "ok" || !d.data) return "";
  var D = d.data, ev = D.events || [];
  var cap = ev.length ? T("Détections liées aux entités du groupe, du plus ancien au plus récent : ", "Detections tied to the group's entities, oldest first: ") + ev.length + (D.events_total > ev.length ? T(" affichées sur ", " shown of ") + D.events_total.toLocaleString(EN() ? "en" : "fr") + T(" (les ", " (the ") + D.events_max + T(" plus récentes)", " most recent)") : "") : "";
  if (!ev.length) return '<div class="ui-state"><div class="ui-state__text">' + esc(!(g.entities || []).length ? T("Ce groupe n'a pas d'entité exploitable : aucune détection ne peut lui être rattachée.", "This group has no usable entity: no detection can be tied to it.") :
    T("Aucune détection rattachée aux entités du groupe dans la fenêtre (du ", "No detection tied to the group's entities in the window (from ") + fmtMs(Date.parse(D.window.from)) + T(" au ", " to ") + fmtMs(Date.parse(D.window.to)) + "). " + T("Seules les détections qui portent un compte, un poste ou une adresse IP du groupe lui sont rattachées.", "Only detections carrying an account, host or IP address of the group are tied to it.")) + '</div></div>';
  return '<p class="ui-table-caption">' + esc(cap) + (D.window.clamped ? " " + esc(T("Fenêtre limitée à 7 jours.", "Window limited to 7 days.")) : "") + '</p>' + ev.map(evHtml).join("");
}
function renderDetail(g) {
  var d = DETAIL.key === g.key ? DETAIL : { state: "idle" };
  setHtml(q1("#csTimeline"), timelineHtml(g, d));
  setHtml(q1("#csEvents"), eventsHtml(g, d));
  setHtml(q1("#csSummary"), summaryHtml(g));
  setHtml(q1("#csLinked"), linkedHtml(g));
  var gl = q1("#csGl"); if (gl) { var w = winOfGroup(g); gl.href = glFor(caseQuery(g), w); gl.title = T("Fenêtre : ", "Window: ") + winLabel(w); }
}
function loadDetail(g, force) {
  if (!force && DETAIL.key === g.key && (DETAIL.state === "ok" || DETAIL.state === "loading")) { renderDetail(g); return; }
  var tok = ++DETAIL.tok; DETAIL.key = g.key; DETAIL.state = "loading"; DETAIL.data = null; DETAIL.err = 0;
  renderDetail(g);
  var key = g.key;
  j("/case-detail?id=" + encodeURIComponent(g.id) + "&days=" + ((CG && CG.window_days) || 14)).then(function (d) {
    if (tok !== DETAIL.tok) return;
    DETAIL.state = d && d.found ? "ok" : "missing"; DETAIL.data = d;
    var cur = byKey(key); if (cur && OPEN_KEY === key) renderDetail(cur);
  }).catch(function (e) {
    if (tok !== DETAIL.tok) return;
    if (e === "auth") { location.reload(); return; }
    DETAIL.state = "err"; DETAIL.err = (e && e.status) || 0;
    var cur = byKey(key); if (cur && OPEN_KEY === key) renderDetail(cur);
  });
}

function caseShell(g) {
  var me = ME ? esc(ME) : "";
  return '<div class="cs-wrap" data-cs="case">' +
    '<div class="ui-drawer__head cs-head"><button type="button" class="ui-btn ui-btn--sm" id="csBack" data-cs-act="back" hidden>' + esc(T("← Retour", "← Back")) + '</button>' +
    '<div class="cs-head__main"><div class="cs-head__line" id="csBadges"></div><h2 class="ui-drawer__title" id="csTitle"></h2><div class="ui-drawer__subtitle" id="csSub"></div></div>' +
    '<div class="cs-head__btns"><button type="button" class="ui-btn ui-btn--sm ui-btn--icon" id="csPrev" data-cs-act="step" data-d="-1" title="k" aria-label="' + esc(T("Incident précédent (k)", "Previous incident (k)")) + '">←</button>' +
    '<button type="button" class="ui-btn ui-btn--sm ui-btn--icon" id="csNext" data-cs-act="step" data-d="1" title="j" aria-label="' + esc(T("Incident suivant (j)", "Next incident (j)")) + '">→</button>' +
    '<button type="button" class="ui-btn ui-btn--sm" data-cs-act="close" aria-label="' + esc(T("Fermer le détail (Échap)", "Close the detail (Esc)")) + '">' + esc(T("Fermer", "Close")) + '</button></div></div>' +
    '<div class="ui-drawer__body cs-body">' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Résumé", "Summary")) + '</h3><div id="csSummary"></div></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Décision", "Decision")) + '</h3>' +
    '<textarea id="cgNote" class="ui-textarea" rows="2" maxlength="1000" placeholder="' + esc(T("Motif ou note d'investigation (facultatif, joint à l'action)", "Reason or investigation note (optional, attached to the action)")) + '" aria-label="' + esc(T("Motif ou note", "Reason or note")) + '"></textarea>' +
    '<div class="cs-grp"><div class="cs-lbl">' + esc(T("Prise en charge", "Ownership")) + '</div>' +
    '<div class="ui-btn-row cs-acts"><button type="button" class="ui-btn ui-btn--primary" id="cgTake" data-cs-act="take" title="t"></button></div>' +
    '<div class="ui-btn-row cs-assign"><label class="ui-muted" for="cgAsg">' + esc(T("Assigner à", "Assign to")) + '</label><input id="cgAsg" class="ui-input" autocomplete="off" list="cgAsgList" placeholder="' + esc(T("compte à assigner (suggestions : personnes déjà assignées)", "account to assign (suggestions: people already assigned)")) + '">' +
    '<datalist id="cgAsgList"></datalist><button type="button" class="ui-btn" data-cs-act="assign">' + esc(T("Assigner", "Assign")) + '</button></div></div>' +
    '<div class="cs-grp"><div class="cs-lbl">' + esc(T("Clôture", "Closure")) + '</div>' +
    '<div class="ui-btn-row cs-acts">' +
    '<button type="button" class="ui-btn ui-btn--ok" id="cgTp" data-cs-act="tp" title="v">' + esc(T("Clore comme vrai positif traité…", "Close as handled true positive…")) + ' <kbd class="cs-kbd">v</kbd></button>' +
    '<button type="button" class="ui-btn ui-btn--strong" id="cgFp" data-cs-act="fp" title="f">' + esc(T("Clore comme faux positif…", "Close as false positive…")) + ' <kbd class="cs-kbd">f</kbd></button>' +
    '<button type="button" class="ui-btn" id="cgReopen" data-cs-act="reopen" hidden>' + esc(T("Rouvrir", "Reopen")) + '</button></div></div>' +
    '<div class="cs-grp"><div class="cs-lbl">' + esc(T("Autres actions", "Other actions")) + '</div>' +
    '<div class="ui-btn-row cs-acts">' + respondBtn("respond") +
    '<button type="button" class="ui-btn" id="cgNoteBtn" data-cs-act="note" title="n">' + esc(T("Ajouter la note", "Add note")) + ' <kbd class="cs-kbd">n</kbd></button></div></div>' +
    '<p class="cs-hint">' + esc(T("Clore applique la qualification aux incidents ouverts du groupe, après confirmation. Raccourcis : t, f, v, n pour aller au bouton, j / k pour changer d'incident, Échap pour fermer.", "Closing applies the verdict to the open incidents of the group, after confirmation. Shortcuts: t, f, v, n to jump to a button, j / k to change incident, Esc to close.")) + '</p></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Objets liés", "Linked objects")) + '</h3><div id="csLinked"></div></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Analyse et remédiation", "Analysis and remediation")) + '</h3><div id="csAnalysis"></div></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Chronologie", "Timeline")) + '</h3><div id="csTimeline"></div></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Événements bruts", "Raw events")) + '</h3><div id="csEvents"></div></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Occurrences", "Occurrences")) + '</h3><details class="cgmem"><summary id="csMemSum"></summary><div id="csMembers"></div></details></section>' +
    '<section class="ui-drawer__section"><h3>' + esc(T("Notes", "Notes")) + '</h3><div id="csNotes"></div></section></div>' +
    '<div class="ui-drawer__foot cs-foot"><a class="ui-btn" id="csGl" href="#" target="_blank" rel="noopener">' + esc(T("Ouvrir dans Graylog (fenêtre de l'incident) ↗", "Open in Graylog (incident window) ↗")) + '</a>' +
    '<button type="button" class="ui-btn" data-cs-act="copy-link">' + esc(T("Copier le lien", "Copy link")) + '</button>' +
    '<button type="button" class="ui-btn" data-cs-act="refresh-detail">' + esc(T("Actualiser les événements", "Refresh events")) + '</button></div></div>';
}
function saveDraft() {
  var emc = emcEl(), key = emc && emc.getAttribute("data-cs-key"), n = q1("#cgNote");
  if (!key || !n || !emc.classList.contains("cs-case")) return;
  var a = q1("#cgAsg"), body = q1("#emc .cs-body");
  DRAFTS[key] = { note: n.value, asg: a ? a.value : "", top: body ? body.scrollTop : 0 };
}
function buildCase(g) {
  var emc = emcEl(); if (!emc) return;
  try { window.ENT_TOK = (window.ENT_TOK || 0) + 1; } catch (e) { /* réponse d'entité en retard ignorée */ }
  emc.className = "emc cs-case"; emc.setAttribute("data-cs-key", g.key);
  emc.innerHTML = caseShell(g);
  var asg = q1("#cgAsg"); if (asg) { asg.value = g.assignee || ""; asg.setAttribute("data-init", g.assignee || ""); }
  var dr = DRAFTS[g.key], n = q1("#cgNote");
  if (dr && n) { n.value = dr.note || ""; if (asg && dr.asg !== (g.assignee || "")) asg.value = dr.asg; }
  refreshCase(g);
  var body = q1("#emc .cs-body"); if (body) body.scrollTop = dr ? dr.top : 0;
}
/* Mise à jour sans reconstruction : seuls les blocs en lecture seule sont réécrits, les champs saisis ne sont jamais touchés. */
function refreshCase(g) {
  var c = sev(g), pos = VIEW.findIndex(function (x) { return x.key === g.key; });
  setHtml(q1("#csBadges"), sevUi(c) + " " + stPill(g.status, g.open && g.open < g.count ? g.open + "/" + g.count : ""));
  var t = q1("#csTitle"); if (t) t.textContent = titleOf(g);
  var sub = q1("#csSub"); if (sub) sub.textContent = [g.rule || "", techList(g.mitre).join(", "), pl(g.count, "incident", "incidents", "incident", "incidents") + " · " + g.open + T(g.open > 1 ? " ouverts" : " ouvert", " open")].filter(Boolean).join(" · ");
  var back = q1("#csBack"); if (back) back.hidden = STACK.length < 2;
  var pv = q1("#csPrev"), nx = q1("#csNext"); if (pv) pv.setAttribute("aria-disabled", pos <= 0 ? "true" : "false"); if (nx) nx.setAttribute("aria-disabled", (pos < 0 || pos >= VIEW.length - 1) ? "true" : "false");
  var take = q1("#cgTake"); if (take && !take.getAttribute("aria-busy")) { take.hidden = !g.open; setHtml(take, esc(T("Prendre en charge", "Take")) + (ME ? " (" + esc(ME) + ")" : "") + ' <kbd class="cs-kbd">t</kbd>'); }
  var fp = q1("#cgFp"), tp = q1("#cgTp"); if (fp) fp.hidden = !g.open; if (tp) tp.hidden = !g.open;
  var ro = q1("#cgReopen"); if (ro) ro.hidden = !!g.open;
  var who = {}; GROUPS.forEach(function (x) { if (x.assignee) who[x.assignee] = 1; (x.notes || []).forEach(function (n) { if (n.by) who[n.by] = 1; }); }); if (ME) who[ME] = 1;
  setHtml(q1("#cgAsgList"), Object.keys(who).sort().map(function (a) { return '<option value="' + esc(a) + '">'; }).join(""));
  var asg = q1("#cgAsg"); if (asg && document.activeElement !== asg && asg.value === asg.getAttribute("data-init")) { asg.value = g.assignee || ""; asg.setAttribute("data-init", g.assignee || ""); }
  setHtml(q1("#csAnalysis"), analysisHtml(g));
  setHtml(q1("#csNotes"), notesHtml(g));
  setHtml(q1("#csMembers"), membersHtml(g));
  var ms = q1("#csMemSum"); if (ms) ms.textContent = T("Occurrences du groupe", "Group occurrences") + " (" + g.count + ")";
  var em = q1("#emodal"); if (em) em.setAttribute("aria-label", T("Incident : ", "Incident: ") + titleOf(g));
  renderDetail(g);
}
function refreshOpen() {
  var top = STACK[STACK.length - 1];
  if (!OPEN_KEY || !top || top.t !== "case" || !q1("#emodal.on")) return;
  var g = byKey(OPEN_KEY); if (g) refreshCase(g);
}
function showCase(g, mode) {
  var emc = emcEl(), modal = q1("#emodal"); if (!emc || !modal) return;
  var open = modal.classList.contains("on");
  if (emc.getAttribute("data-cs-key") !== g.key) saveDraft();
  if (mode === "fresh" || !open || !STACK.length) STACK = [{ t: "case", key: g.key }];
  else if (mode === "push") STACK.push({ t: "case", key: g.key });
  else STACK[STACK.length - 1] = { t: "case", key: g.key };
  OPEN_KEY = g.key;
  var same = emc.getAttribute("data-cs-key") === g.key && emc.querySelector("#cgNote") && emc.classList.contains("cs-case");
  if (same) refreshCase(g); else buildCase(g);
  loadDetail(g);
  modal.classList.add("on"); pushHist();
}

/* ---------- pile de navigation, historique du navigateur, fermeture ---------- */
function pushHist() { if (HIST) return; try { history.pushState({ socDrawer: 1 }, "", location.href); HIST = true; } catch (e) { /* historique indisponible */ } }
function popHist() { if (!HIST) return; HIST = false; if (history.state && history.state.socDrawer) { PENDING_BACK++; try { history.back(); } catch (e) { PENDING_BACK--; } } }
window.addEventListener("popstate", function () {
  if (PENDING_BACK > 0) { PENDING_BACK--; return; }
  if (HIST) { HIST = false; hideDrawer(); }     // bouton Précédent du navigateur : ferme le tiroir au lieu de quitter la page
});
function hideDrawer() { STACK = []; OPEN_KEY = ""; closeConfirm(null); var m = q1("#emodal"); if (m) m.classList.remove("on"); }
function closeAll() { saveDraft(); hideDrawer(); popHist(); }
(function () { var m = q1("#emodal"); if (!m || !window.MutationObserver) return;
  new MutationObserver(function () { if (!m.classList.contains("on")) { STACK = []; OPEN_KEY = ""; DETAIL.tok++; closeConfirm(null); popHist(); try { window.ENT_TOK = (window.ENT_TOK || 0) + 1; } catch (e) { /* ignoré */ } } }).observe(m, { attributes: true, attributeFilter: ["class"] }); })();
window.closeEnt = function () { closeAll(); };   // le fond cliquable, Échap et les anciens appels passent par la même fermeture
function showTop() {
  var top = STACK[STACK.length - 1];
  if (!top) { closeAll(); return; }
  if (top.t === "case") { var g = byKey(top.key); if (g) { OPEN_KEY = g.key; buildCase(g); loadDetail(g); } else { STACK.pop(); showTop(); } return; }
  OPEN_KEY = ""; NOPUSH = true;
  try { _openEntity(top.full, top.label, top.size); } finally { NOPUSH = false; }
}
function goBack() { saveDraft(); if (STACK.length > 1) { STACK.pop(); showTop(); } else closeAll(); }
window.socDrawerBack = goBack;
var _openEntity = window.openEntity;
if (typeof _openEntity === "function") {
  window.openEntity = function (full, label, size) {
    var emc = emcEl(); saveDraft();
    if (!NOPUSH) {
      var top = STACK[STACK.length - 1], open = q1("#emodal.on");
      if (!open || !STACK.length) STACK = [{ t: "ent", full: full, label: label, size: size || 20 }];
      else if (top.t === "ent" && top.full === full) { top.size = size || 20; top.label = label; }   // « Charger plus », « Réessayer » : même objet
      else STACK.push({ t: "ent", full: full, label: label, size: size || 20 });
      pushHist();
    }
    OPEN_KEY = ""; DETAIL.tok++;
    if (emc) { emc.className = "emc"; emc.removeAttribute("data-cs-key"); }
    var em = q1("#emodal"); if (em) em.setAttribute("aria-label", T("Dossier 360° : ", "360° dossier: ") + String(label || full || ""));
    return _openEntity.apply(this, arguments);
  };
}
/* Dossier d'entité : l'application écrit tout son contenu dans #emc ; on y pose, à chaque réécriture, l'en-tête commun
   (Retour, Copier le lien, Graylog, Fermer) et la liste des incidents liés. */
var ENT_GL = "";   // 23/12/2026 : lien Graylog du dossier ouvert, posé dans la rangée d'actions en affichage épuré
function epureUi() { try { return !(window.socUi && window.socUi.classic && window.socUi.classic()); } catch (e) { return true; } }
function entHead(top) {
  var prev = STACK.length > 1 ? STACK[STACK.length - 2] : null, pg = prev && prev.t === "case" ? byKey(prev.key) : null;
  var w = pg ? winOfGroup(pg) : null, names = [top.full, top.label].filter(function (v, i, a) { return v && a.indexOf(v) === i; });
  var q = names.map(function (v) { return qEnt(v); }).join(" OR ");
  var glA = '<a class="ui-btn ui-btn--sm" href="' + esc(glFor(q, w)) + '" target="_blank" rel="noopener" title="' + esc(T("Graylog, fenêtre : ", "Graylog, window: ") + winLabel(w)) + '">Graylog ↗</a>';
  ENT_GL = glA.replace("ui-btn ui-btn--sm", "ui-btn");
  var el = document.createElement("div"); el.className = "ui-drawer__head cs-ehead";
  el.innerHTML = (prev ? '<button type="button" class="ui-btn ui-btn--sm" data-cs-act="back" aria-label="' + esc(T("Retour à ", "Back to ") + (pg ? titleOf(pg) : String(prev.label || prev.full || ""))) + '">' + esc(T("← Retour", "← Back")) + '</button>' : "") +
    '<div class="cs-head__main"><div class="cs-lbl">' + esc(T("Dossier 360° · entité", "360° dossier · entity")) + '</div><h2 class="ui-drawer__title">' + esc(top.label || top.full || "") + '</h2></div>' +
    '<div class="cs-head__btns">' + (epureUi() ? "" : glA) +
    /* 24/12/2026 : export Markdown du dossier, seulement si le site l'a activé (le serveur l'annonce dans /m/api/site) */
    (window.socFeature && window.socFeature("entity_dossier_export") && typeof window.socDownload === "function" ? '<button type="button" class="ui-btn ui-btn--sm" data-cs-act="export-ent" title="' + esc(T("Télécharge le dossier en Markdown (14 jours) ; l'export est écrit dans le journal d'audit", "Downloads the dossier as Markdown (14 days); the export is written to the audit journal")) + '">' + esc(T("Exporter", "Export")) + '</button>' : "") +
    '<button type="button" class="ui-btn ui-btn--sm" data-cs-act="copy-ent">' + esc(T("Copier le lien", "Copy link")) + '</button>' +
    '<button type="button" class="ui-btn ui-btn--sm" data-cs-act="close" aria-label="' + esc(T("Fermer le détail (Échap)", "Close the detail (Esc)")) + '">' + esc(T("Fermer", "Close")) + '</button></div>';
  return el;
}
function chromeEnt() {
  var top = STACK[STACK.length - 1], emc = emcEl();
  if (!emc || !top || top.t !== "ent" || emc.classList.contains("cs-case")) return;
  if (!emc.firstElementChild || !emc.firstElementChild.classList.contains("cs-ehead")) emc.insertBefore(entHead(top), emc.firstChild);
  var ehd = emc.querySelector(".ehd");
  if (ehd && !emc.querySelector(".cs-linked")) {
    var list = GROUPS.filter(function (g) { return (g.entities || []).some(function (e) { var a = String(e).toLowerCase(); return a === String(top.full || "").toLowerCase() || a === String(top.label || "").toLowerCase() || a.split("\\").pop() === String(top.label || "").toLowerCase(); }); })
      .sort(function (a, b) { return ((b.open ? 1 : 0) - (a.open ? 1 : 0)) || (rank(sev(b)) - rank(sev(a))); }).slice(0, 8);
    var box = document.createElement("div"); box.className = "cs-linked blk";
    var epure = epureUi(), rb = canRespond() && !epure ? '<div class="ui-btn-row">' + respondBtn("respond-ent") + '</div>' : "";
    box.innerHTML = '<div class="lbl">' + esc(T("Incidents liés à cette entité", "Incidents tied to this entity")) + '</div>' + (list.length ? '<div class="cs-rels">' + list.map(function (x) { return groupBtn(x, [top.full, top.label]); }).join("") + '</div>' : '<div class="ui-muted">' + esc(T("Aucun incident corrélé sur la période.", "No correlated incident over the period.")) + '</div>') + rb;
    var anchor = ehd;
    if (epure) {
      // affichage épuré : identité, score, puis UNE rangée d'actions (Surveiller, Proposer une réponse, Graylog), puis les incidents liés
      ["idu", "riskbanner", "escRow"].forEach(function (c) { var n = emc.querySelector("." + c); if (n) anchor = n; });
      var acts = document.createElement("div"); acts.className = "ent-acts";
      var wb = emc.querySelector("#watchBtn"); if (wb) acts.appendChild(wb);
      var tmp = document.createElement("div"); tmp.innerHTML = respondBtn("respond-ent") + ENT_GL;
      while (tmp.firstChild) acts.appendChild(tmp.firstChild);
      anchor.parentNode.insertBefore(acts, anchor.nextSibling); anchor = acts;
    }
    anchor.parentNode.insertBefore(box, anchor.nextSibling);
  }
}
(function () { var emc = emcEl(); if (!emc) return;
  if (window.MutationObserver) new MutationObserver(chromeEnt).observe(emc, { childList: true });
  emc.addEventListener("click", onDrawerClick);
  emc.addEventListener("keydown", function (e) { if (e.key === "Enter" && e.target && e.target.id === "cgAsg") { e.preventDefault(); drawerAct("assign", null); } });
})();

/* ---------- actions du tiroir (délégation) ---------- */
function openGroupByKey(k) { var g = byKey(k); if (g) showCase(g, "push"); }
function copyLink(btn, url) { try { copyTxt(btn, url); } catch (e) { /* presse-papiers indisponible */ } }
/* 24/12/2026 : export Markdown du dossier d'entité ouvert (GET /m/api/entity-dossier, inactif sans SOC_DOSSIER_EXPORT). Même données que le
   dossier affiché ; le serveur journalise l'export. Le type (compte, poste, adresse) est celui du dossier ouvert. */
function exportEnt(btn, top) {
  if (btn.disabled) return;
  var kind = "user"; try { if (typeof ENT_CUR !== "undefined" && ENT_CUR && ENT_CUR.full === top.full && ENT_CUR.kind) kind = ENT_CUR.kind; } catch (e) { /* type inconnu : compte */ }
  btn.disabled = true; btn.setAttribute("aria-busy", "true");
  var done = function () { btn.disabled = false; btn.removeAttribute("aria-busy"); };
  window.socDownload("/m/api/entity-dossier?u=" + encodeURIComponent(top.full || top.label) + "&kind=" + encodeURIComponent(kind) + "&days=14&lang=" + (EN() ? "en" : "fr"), null, "dossier.md").then(function (r) {
    done();
    try { if (r.ok) toastOk(T("Dossier exporté : ", "Dossier exported: ") + r.name); else toastWarn(T("Export impossible : ", "Export failed: ") + (r.message || "")); } catch (x) { /* toasts */ }
  }, function (e) { done(); if (e === "auth") return; try { toastNet(); } catch (x) { /* toasts */ } });
}
function onDrawerClick(e) {
  var b = e.target && e.target.closest ? e.target.closest("[data-cs-act]") : null; if (!b) return;
  var a = b.getAttribute("data-cs-act");
  if (BUSY && /^(take|fp|tp|note|assign|reopen)$/.test(a)) { e.preventDefault(); try { toastInfo(T("Une action est déjà en cours.", "An action is already running.")); } catch (x) { /* toasts */ } return; }
  if (a === "close") return closeAll();
  if (a === "back") return goBack();
  if (a === "step") return window.socCaseStep(+b.getAttribute("data-d"));
  if (a === "entity") { var g = byKey(OPEN_KEY), en = g && (g.entities || [])[+b.getAttribute("data-k")]; if (en) openEntity(en, String(en).split("\\").pop()); return; }
  if (a === "open-group") return openGroupByKey(b.getAttribute("data-key"));
  if (a === "copy-link") { var gg = byKey(OPEN_KEY); if (gg) copyLink(b, location.origin + "/soc/#p=incidents&case=" + encodeURIComponent(gg.id)); return; }
  if (a === "copy-ent") { var t = STACK[STACK.length - 1]; if (t && t.t === "ent") copyLink(b, location.origin + "/soc/#e=" + encodeURIComponent(t.full || t.label)); return; }
  if (a === "export-ent") { var tx = STACK[STACK.length - 1]; if (tx && tx.t === "ent") exportEnt(b, tx); return; }
  if (a === "respond-ent") { var te = STACK[STACK.length - 1]; if (te && te.t === "ent" && window.socRespond) window.socRespond(respondCtx([te.full || te.label], "", T("Entité ", "Entity ") + (te.label || te.full || ""))); return; }
  if (a === "copy-ev") { var ev = DETAIL.data && DETAIL.data.events && DETAIL.data.events[+b.getAttribute("data-i")]; if (ev) copyLink(b, ev.msg || ""); return; }
  if (a === "refresh-detail" || a === "retry-detail") { var cg = byKey(OPEN_KEY); if (cg) loadDetail(cg, true); return; }
  drawerAct(a, b);
}
function drawerAct(what, btn) {
  var g = byKey(OPEN_KEY); if (!g) return;
  var noteEl = q1("#cgNote"), note = ((noteEl || {}).value || "").trim();
  var done = function (clear) { return function (ok) { if (ok && clear && noteEl && noteEl.isConnected) noteEl.value = ""; if (ok) { delete DRAFTS[g.key]; var cur = byKey(g.key); if (cur && OPEN_KEY === cur.key) loadDetail(cur, true); } return ok; }; };
  if (what === "respond") { if (window.socRespond) window.socRespond(respondCtx(g.entities, g.id, T("Incident : ", "Incident: ") + titleOf(g))); return; }
  if (what === "take") return act(targetIds(g), "take", "", note, T("Pris en charge.", "Taken."), btn).then(done(true));
  if (what === "fp" || what === "tp") {
    var v = what === "fp" ? "false_positive" : "true_positive", ids = targetIds(g);
    return closeAsk(v, [g], ids.length, note, false).then(function (res) {
      if (res) return act(ids, "disposition", v, note, what === "fp" ? T("Qualifié faux positif et clos.", "Marked false positive and closed.") : T("Qualifié vrai positif et clos.", "Marked true positive and closed."), btn).then(done(true));
    });
  }
  if (what === "note") { if (!note) { toastInfo(T("Saisissez une note.", "Type a note.")); if (noteEl) noteEl.focus(); return; } return act([g.id], "note", note, "", T("Note ajoutée.", "Note added."), btn).then(done(true)); }
  if (what === "assign") { var who = ((q1("#cgAsg") || {}).value || "").trim(); return act(targetIds(g), "assign", who, note, T("Assignation enregistrée.", "Assignment saved."), btn).then(done(true)); }
  if (what === "reopen") return act(allIds(g), "status", "in_progress", note, T("Incidents rouverts.", "Incidents reopened."), btn).then(done(true));
  if (what === "new" || what === "in_progress") return act(allIds(g), "status", what, note, T("Statut mis à jour.", "Status updated."), btn).then(done(true));
}
window.socCaseAct = function (what) { return drawerAct(what, null); };
window.socCaseStep = function (d) {
  if (!VIEW.length) return;
  var i = VIEW.findIndex(function (g) { return g.key === OPEN_KEY; }), n = VIEW[Math.max(0, Math.min(VIEW.length - 1, i + d))];
  if (n && n.key !== OPEN_KEY) showCase(n, "replace");
};
window.socCaseCopyLink = function (btn) { var g = byKey(OPEN_KEY); if (g) copyLink(btn, location.origin + "/soc/#p=incidents&case=" + encodeURIComponent(g.id)); };
// ouverture par identifiant d'incident (lien #p=incidents&case=<id>, notification push)
window.socOpenCase = function (id) {
  for (var i = 0; i < GROUPS.length; i++) {
    var g = GROUPS[i];
    if (String(g.id) === String(id) || (g.members || []).some(function (m) { return String(m.id) === String(id); })) { showCase(g, "fresh"); return true; }
  }
  return false;
};
window.openCase = function (i) { var x = (typeof CASES !== "undefined" && CASES) ? CASES[i] : null; if (x) { var g = byKey(x.key); if (g) showCase(g, "fresh"); } };

/* ---------- clavier ---------- */
function rows() { return [].slice.call(document.querySelectorAll("#incFeed .grp")); }
function focusRow(i) { var r = rows(); if (!r.length) return; var k = Math.max(0, Math.min(r.length - 1, i)); try { r[k].focus(); r[k].scrollIntoView({ block: "nearest" }); } catch (e) { /* focus impossible */ } }
function rowIndex() { var a = document.activeElement; var r = a && a.closest ? a.closest("#incFeed .grp") : null; return r ? +r.getAttribute("data-i") : -1; }
// Échap ferme une seule couche à la fois : confirmation, palette, aide, puis retour d'un niveau dans le tiroir, puis fermeture.
document.addEventListener("keydown", function (e) {
  if (e.key !== "Escape") return;
  var stop = function () { e.preventDefault(); e.stopPropagation(); };
  if (CONF) { stop(); closeConfirm(null); return; }
  if (q1("#pal.on")) { stop(); try { closePal(); } catch (x) { /* palette */ } return; }
  if (q1("#help.on")) { stop(); try { closeHelp(); } catch (x) { /* aide */ } return; }
  var sim = q1("#simModal"); if (sim && sim.style.display && sim.style.display !== "none") { stop(); try { closeSim(); } catch (x) { /* simulation */ } return; }
  if (!q1("#emodal.on")) return;
  var t = e.target;
  if (t && /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName || "") && String(t.value || "").trim()) { stop(); t.blur(); return; }   // première touche : quitter le champ sans perdre la saisie
  stop(); goBack();
}, true);
document.addEventListener("keydown", function (e) {
  if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
  var t = e.target, tn = (t && t.tagName) || "";
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(tn) || (t && t.isContentEditable)) return;
  if (q1("#pal.on") || q1("#help.on") || q1("#sheet.on") || CONF) return;
  var k = e.key;
  if (q1("#emodal.on") && OPEN_KEY) {
    var map = { t: "#cgTake", f: "#cgFp", v: "#cgTp" };
    if (map[k]) { var b = q1(map[k]); if (b && !b.hidden) { e.preventDefault(); b.focus(); } return; }   // Entrée confirme : jamais d'action sur une seule touche
    if (k === "n") { var n = q1("#cgNote"); if (n) { e.preventDefault(); n.focus(); } return; }
    if (k === "j" || k === "k") { e.preventDefault(); socCaseStep(k === "j" ? 1 : -1); }
    return;
  }
  if (k === "r") { e.preventDefault(); try { refreshNow(); } catch (x) { /* indisponible */ } return; }
  if (k === "/") { e.preventDefault(); if (curPage() === "incidents" && q1("#incQ") && !q1("#emodal.on")) q1("#incQ").focus(); else openPal(); return; }
  if (q1("#emodal.on") || curPage() !== "incidents") return;   // dossier d'entité ouvert : les raccourcis de liste ne s'appliquent pas derrière
  var i = rowIndex();
  if (k === "j" || k === "ArrowDown") { e.preventDefault(); focusRow(i + 1); }
  else if (k === "k" || k === "ArrowUp") { e.preventDefault(); focusRow(i < 0 ? 0 : i - 1); }
  else if (k === "x" && i >= 0) { e.preventDefault(); socCaseSel(null, i); }
  else if (k === "t" && i >= 0) { e.preventDefault(); var g = VIEW[i]; if (g && g.open) act(targetIds(g), "take", "", "", T("Pris en charge.", "Taken.")); }
});

/* ---------- recherche globale : incidents + entités (temporisée) + navigation clavier ---------- */
window.renderPal = function (q) {
  q = (q || "").trim(); var ql = q.toLowerCase(), list = q1("#palList"); if (!list) return;
  var cmds = CMDLIST().filter(function (c) { return c.k.toLowerCase().indexOf(ql) >= 0; });
  var html = cmds.map(function (c) { return '<div class="pi" role="option" data-onclick="goNav(\'' + c.p + '\');closePal()">▸ ' + esc(c.k) + '</div>'; }).join("");
  if (q.length >= 2) {
    var hits = GROUPS.filter(function (g) { return [titleOf(g), g.rule, (g.entities || []).join(" "), g.mitre, (g.signals || []).join(" ")].join(" ").toLowerCase().indexOf(ql) >= 0; }).slice(0, 5);
    if (hits.length) html += '<div class="palsec">' + esc(T("INCIDENTS", "INCIDENTS")) + '</div>' + hits.map(function (g) { return '<div class="pi" role="option" data-onclick="closePal();socOpenCaseKey(\'' + GROUPS.indexOf(g) + '\')">' + ic("alert") + " " + esc(titleOf(g)) + ' <span class="muted">' + esc((g.entities || []).slice(0, 2).join(", ")) + (g.count > 1 ? " · ×" + g.count : "") + '</span></div>'; }).join("");
    html += '<div class="pi" role="option" data-onclick="palSearchLogs(' + JSON.stringify(q).replace(/"/g, "&quot;") + ')">' + ic("search") + " " + esc(T("Rechercher « ", "Search “")) + esc(q) + esc(T(" » dans les journaux (2 j)", "” in the logs (2 d)")) + '</div>';
  }
  list.innerHTML = html || '<div class="muted palhint">' + esc(T("Tapez au moins 2 caractères…", "Type at least 2 characters…")) + '</div>';
  selPal(0);
  clearTimeout(PAL_T);
  if (q.length < 2) return;
  var tok = ++PALTOK;
  PAL_T = setTimeout(function () {
    j("/entity-search?q=" + encodeURIComponent(q)).then(function (r) {
      if (tok !== PALTOK || !q1("#pal.on")) return;
      PALENT = (r && r.results) || [];
      if (!PALENT.length) return;
      var ents = PALENT.map(function (e, i) { return '<div class="pi" role="option" data-onclick="openPalEnt(' + i + ')">' + (e.kind === "host" ? ic("cpu") : e.kind === "ip" ? ic("globe") : ic("key")) + " " + esc(e.entity) + ' <span class="muted">· ' + (e.n || 0).toLocaleString(EN() ? "en" : "fr") + " " + esc(t("pal_evts")) + '</span></div>'; }).join("");
      var cur = list.querySelector(".pi.sel"), idx = [].indexOf.call(list.querySelectorAll(".pi"), cur);
      list.insertAdjacentHTML("beforeend", '<div class="palsec">' + esc(T("ENTITÉS", "ENTITIES")) + '</div>' + ents);
      selPal(Math.max(0, idx));
    }).catch(function () {
      if (tok !== PALTOK) return;
      list.insertAdjacentHTML("beforeend", '<div class="muted palhint">' + esc(T("Recherche d'entités indisponible.", "Entity search unavailable.")) + '</div>');
    });
  }, 220);
};
/* 24/12/2026 : palette fermée = recherche d'entités en attente annulée (elle partait encore 220 ms après la fermeture). */
(function () { var close = window.closePal; if (typeof close !== "function") return; window.closePal = function () { clearTimeout(PAL_T); PALTOK++; return close.apply(this, arguments); }; })();
window.socOpenCaseKey = function (i) { var g = GROUPS[+i]; if (!g) return; if (curPage() !== "incidents") goNav("incidents"); showCase(g, "fresh"); };
function selPal(i) {
  var items = [].slice.call(document.querySelectorAll("#palList .pi")); if (!items.length) return;
  var k = (i + items.length) % items.length;
  items.forEach(function (el, n) { el.classList.toggle("sel", n === k); el.setAttribute("aria-selected", n === k ? "true" : "false"); if (!el.id) el.id = "palopt" + n; });
  var inp = q1("#palIn"); if (inp) { inp.setAttribute("aria-activedescendant", items[k].id); inp.setAttribute("aria-controls", "palList"); }
  try { items[k].scrollIntoView({ block: "nearest" }); } catch (e) { /* défilement impossible */ }
}
document.addEventListener("keydown", function (e) {
  if (!q1("#pal.on") || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
  var items = [].slice.call(document.querySelectorAll("#palList .pi")), cur = items.indexOf(q1("#palList .pi.sel"));
  e.preventDefault(); selPal(cur + (e.key === "ArrowDown" ? 1 : -1));
}, true);
(function () { var l = q1("#palList"); if (l) l.setAttribute("role", "listbox"); })();

/* ---------- démarrage ---------- */
function loadMe() {
  /* 24/12/2026 : le nom de la session est déjà connu quand app.js a lu /me au démarrage (une lecture au lieu de deux) */
  if (typeof window.SOC_ME_USER === "string" && window.SOC_ME_USER) { ME = window.SOC_ME_USER; render(); refreshOpen(); return; }
  j("/me").then(function (d) { ME = (d && d.user) || ""; render(); refreshOpen(); }).catch(function () { /* hors session */ }); }
document.addEventListener("soc:data-state", function once() { document.removeEventListener("soc:data-state", once); loadMe(); });
if (typeof setLang === "function") { var _sl = setLang; window.setLang = function () { var r = _sl.apply(this, arguments); render(); refreshOpen(); try { document.dispatchEvent(new Event("soc:lang")); } catch (e) { } return r; }; }
// feuille de style du lot : normalement déclarée dans index.html, ajoutée ici si elle manque
(function () { if (document.querySelector('link[href*="app-cases.css"]')) return; var l = document.createElement("link"); l.rel = "stylesheet"; l.href = CSS_HREF; document.head.appendChild(l); })();
render();
})();
