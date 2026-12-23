/* Console SOC : espace Administration (réservé aux administrateurs SOC).
 * Toutes les vérifications de sécurité sont faites par le serveur (rôle, origine,
 * jeton anti-CSRF, réseau interne, validation des entrées). Cette page ne fait
 * qu'afficher les données et préparer les demandes :
 *   1. simulation (aperçu avant/après, refus éventuel) ;
 *   2. confirmation explicite avec motif ;
 *   3. pour les actions à fort impact, validation par un second administrateur.
 * Compatible CSP stricte : aucun script en ligne, gestionnaires data-on* résolus
 * par app-csp.js ; les attributs ne contiennent que des indices entiers.
 *
 * Refonte du 21/12/2026 (lot 5) : composants communs (boutons, pastilles, tableaux, états, tiroir de détail),
 * boîte de confirmation unique (window.socAsk, aussi utilisée par app-interactions.js), libellés français et anglais,
 * dates locales complètes, contrôle de lisibilité des couleurs de l'apparence affiché à la saisie.
 */
(function () {
  "use strict";
  var ADM = { me: null, tab: "requests", data: {}, prep: null, refs: [], detq: "", auditq: "", auditev: "", appLogo: "conserver" };
  var TABS = [
    ["requests", "Validations"], ["access", "Accès"], ["fp", "Faux positifs"], ["soar", "SOAR"],
    ["detections", "Détections"], ["settings", "Paramètres"], ["appearance", "Apparence"], ["services", "Supervision"],
    ["updates", "Mises à jour"], ["audit", "Journal"]
  ];
  var TAB_EN = { requests: "Approvals", access: "Access", fp: "False positives", soar: "SOAR", detections: "Detections",
    settings: "Settings", appearance: "Appearance", services: "Monitoring", updates: "Updates", audit: "Audit log" };
  var TAB_API = { requests: "/admin/requests", access: "/admin/users", fp: "/admin/fp", soar: "/admin/soar",
    detections: "/admin/detections", settings: "/admin/settings", appearance: "/admin/appearance", services: "/admin/services", updates: "/admin/update", audit: "/admin/audit?limit=300" };
  var STATUS = { en_attente: "En attente", approuvee: "Approuvée", rejetee: "Rejetée", expiree: "Expirée",
    faite: "Faite", echec: "Échec", transmise: "Transmise à l'exécuteur", simulee: "Simulée", refusee: "Refusée" };
  var STATUS_EN = { en_attente: "Pending", approuvee: "Approved", rejetee: "Rejected", expiree: "Expired",
    faite: "Done", echec: "Failed", transmise: "Handed to the executor", simulee: "Simulated", refusee: "Refused" };
  var STATUS_KIND = { en_attente: "warn", approuvee: "ok", faite: "ok", rejetee: "danger", echec: "danger", refusee: "danger",
    expiree: "idle", transmise: "info", simulee: "info" };
  var RUN_STATUS = { en_cours: "En cours", terminee: "Terminée", terminee_avec_avertissements: "Terminée avec avertissements",
    annulee: "Échec : retour arrière automatique effectué", annulation_incomplete: "Échec : retour arrière INCOMPLET",
    refusee: "Refusée (aucune modification)", restauree: "Retour arrière effectué", restauration_incomplete: "Retour arrière INCOMPLET",
    interrompue: "Interrompue : retour arrière à lancer", echec: "Échec" };
  var RUN_STATUS_EN = { en_cours: "Running", terminee: "Completed", terminee_avec_avertissements: "Completed with warnings",
    annulee: "Failed: automatic rollback done", annulation_incomplete: "Failed: rollback INCOMPLETE",
    refusee: "Refused (nothing changed)", restauree: "Rolled back", restauration_incomplete: "Rollback INCOMPLETE",
    interrompue: "Interrupted: rollback to run", echec: "Failed" };
  var FETCH_ERR = { authentication_required: "authentification requise par le remote (dépôt devenu privé ?)",
    network_unavailable: "réseau indisponible ou délai dépassé", repository_not_found: "dépôt introuvable",
    ref_not_found: "branche introuvable", host_key_unverified: "clé d'hôte SSH non vérifiée",
    unsafe_repository: "dépôt refusé par Git (propriétaire)", remote_refuse: "remote refusé", git_error: "erreur Git" };
  var CAT_LABEL = { code: "Code", robots: "Robots", unites: "Unités systemd", console: "Console", scripts_numerotes: "Scripts numérotés (jamais lancés)",
    revue_manuelle: "Revue manuelle obligatoire", non_deployes: "Non déployés automatiquement", integrations: "Intégrations",
    documentation_tests: "Documentation et tests", autres: "Autres" };
  var EVENT = { simulation: "Simulation", demande: "Demande", approbation: "Approbation", rejet: "Rejet",
    execution: "Exécution", execution_privilegiee: "Exécution privilégiée", refus: "Refus" };
  var EVENT_EN = { simulation: "Simulation", demande: "Request", approbation: "Approval", rejet: "Rejection",
    execution: "Execution", execution_privilegiee: "Privileged execution", refus: "Refusal" };
  var EVENT_KIND = { simulation: "idle", demande: "warn", approbation: "ok", rejet: "danger", execution: "ok", execution_privilegiee: "ok", refus: "danger" };

  /* ------------------------------------------------------------ aides générales */
  function T(fr, en) { return document.documentElement.lang === "en" ? en : fr; }
  function pick(fr, en, k) { return (document.documentElement.lang === "en" ? en : fr)[k] || fr[k] || k; }
  function h(s) {
    return (s == null ? "" : String(s)).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function q(sel) { return document.querySelector(sel); }
  function val(id) { var el = document.getElementById(id); return el ? String(el.value || "").trim() : ""; }
  function lcl() { return document.documentElement.lang === "en" ? "en-GB" : "fr-FR"; }
  /* Date quelle que soit sa forme (ISO, +0100 sans deux-points, secondes Unix) ; null si illisible. */
  function toDate(v) {
    if (v == null || v === "") return null;
    var d;
    if (typeof v === "number") d = new Date(v < 1e12 ? v * 1000 : v);
    else d = new Date(String(v).trim().replace(" ", "T").replace(/([+-]\d{2})(\d{2})$/, "$1:$2"));
    return isNaN(d.getTime()) ? null : d;
  }
  /* Une seule forme d'heure : locale, date complète avec l'année, secondes ; le fuseau est dans l'info-bulle. */
  function fmtDate(v) {
    var d = toDate(v);
    if (!d) return v ? String(v) : "";
    try { return d.toLocaleString(lcl(), { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
    catch (e) { return String(v); }
  }
  function timeTag(v) {
    var d = toDate(v);
    if (!d) return h(v || "—");
    return '<time datetime="' + h(d.toISOString()) + '" title="' + h(T("Heure locale du navigateur. UTC : ", "Browser local time. UTC: ") + d.toISOString()) + '">' + h(fmtDate(v)) + "</time>";
  }
  function show(v) {
    if (v == null || v === "") return "—";
    if (Array.isArray(v)) return v.length ? v.join(", ") : "—";
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  }
  function note(kind, text) {
    try {
      if (kind === "ok") toastOk(text); else if (kind === "warn") toastWarn(text); else toastErr(text);
    } catch (e) { /* toasts indisponibles */ }
  }
  function ref(obj) { ADM.refs.push(obj); return ADM.refs.length - 1; }

  /* La feuille app-admin.css est déclarée par index.html (intégrateur) ; à défaut elle est ajoutée ici. */
  (function ensureCss() {
    if (document.querySelector('link[href*="app-admin.css"]') || !document.head) return;
    var l = document.createElement("link");
    l.rel = "stylesheet"; l.href = "/soc/app-admin.css?v=2026122101";
    document.head.appendChild(l);
  })();

  // Code technique de l'API -> phrase lisible (le code brut reste dans le journal serveur)
  function errText(m) {
    m = String(m || "");
    var s = /^HTTP (\d+)$/.exec(m);
    var code = s ? "" : m;
    return window.socErrText ? window.socErrText(s ? +s[1] : 0, code) : m;
  }
  /* Refus du serveur : phrase connue, sinon le texte ou le code renvoyé (jamais « erreur inattendue » seule). */
  function humanErr(r) {
    var c = r && r.error;
    if (!c) return T("Refusé par le serveur.", "Refused by the server.");
    c = String(c);
    if (!/^[a-z0-9_ ]+$/.test(c) || c.indexOf(" ") >= 0) return c;
    var t = errText(c);
    return t === errText("zz_unknown_zz") ? c : t;
  }
  function netMsg(e) {
    return T("Connexion au SIEM interrompue", "Connection to the SIEM interrupted") +
      (e && e.message && e.message !== "auth" && e.message !== "timeout" ? " (" + e.message + ")" : "") +
      (e && e.message === "timeout" ? T(" : délai dépassé", ": timed out") : "") + ".";
  }
  function get(path) {
    var ctl = window.AbortController ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctl) ctl.abort(); }, 20000);
    return fetch("/m/api" + path, { credentials: "same-origin", headers: { Accept: "application/json" }, signal: ctl ? ctl.signal : undefined })
      .then(function (r) {
        clearTimeout(timer);
        if (r.status === 401) { location.reload(); throw new Error("auth"); }
        return r.json().then(function (d) { if (!r.ok) throw new Error((d && d.error) || ("HTTP " + r.status)); return d; });
      }, function (e) { clearTimeout(timer); throw (e && e.name === "AbortError" ? new Error("timeout") : e); });
  }
  function post(path, body) {
    return fetch("/m/api" + path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-SOC-CSRF": (ADM.me && ADM.me.csrf) || "" },
      body: JSON.stringify(body)
    }).then(function (r) {
      if (r.status === 401) { location.reload(); throw new Error("auth"); }
      return r.json().then(function (d) { d = d || {}; d._status = r.status; return d; });
    });
  }

  /* ------------------------------------------------------------ briques communes (HTML) */
  function pill(kind, text, title) {
    return '<span class="ui-pill' + (kind ? " ui-pill--" + kind : "") + '"' + (title ? ' title="' + h(title) + '"' : "") + ">" + h(text) + "</span>";
  }
  function btn(label, handler, kind, attrs) {
    return '<button type="button" class="ui-btn' + (kind === "pri" ? " ui-btn--primary" : (kind === "danger" ? " ui-btn--danger" : "")) +
      '" data-onclick="' + handler + '"' + (attrs || "") + ">" + h(label) + "</button>";
  }
  function stateEmpty(title, text) {
    return '<div class="ui-state"><div class="ui-state__title">' + h(title) + "</div>" + (text ? '<p class="ui-state__text">' + h(text) + "</p>" : "") + "</div>";
  }
  function stateLoading() {
    return '<div class="ui-state ui-state--loading" aria-busy="true"><p class="ui-state__text">' + h(T("Chargement…", "Loading…")) + "</p></div>";
  }
  function stateError(msg, retry) {
    return '<div class="ui-state ui-state--error" role="alert"><div class="ui-state__title">' + h(T("Données indisponibles", "Data unavailable")) + "</div>" +
      '<p class="ui-state__text">' + h(msg) + "</p>" +
      (retry ? '<div class="ui-state__actions">' + btn(T("Réessayer", "Retry"), retry, "pri") + "</div>" : "") + "</div>";
  }
  function card(title, tag, inner) {
    return '<div class="card adm-card"><h3><span>' + h(title) + "</span>" + (tag ? '<span class="tag">' + h(tag) + "</span>" : "") + "</h3>" + inner + "</div>";
  }
  function row(main, meta, actions) {
    return '<div class="adm-row"><div class="adm-main">' + main + (meta ? '<div class="adm-meta">' + meta + "</div>" : "") +
      "</div>" + (actions ? '<div class="adm-actions">' + actions + "</div>" : "") + "</div>";
  }
  function field(id, label, input) {
    return '<label class="adm-field" for="' + id + '"><span>' + h(label) + "</span>" + input + "</label>";
  }
  function input(id, ph, max, type) {
    return '<input id="' + id + '" type="' + (type || "text") + '" maxlength="' + (max || 120) + '" placeholder="' + h(ph || "") + '" autocomplete="off">';
  }
  function levelPill(lv) {
    return lv === "ok" ? pill("ok", T("En service", "Running")) : (lv === "crit" ? pill("danger", T("En échec", "Failed")) : pill("warn", T("À surveiller", "Watch")));
  }

  /* ------------------------------------------------------------ tiroir de détail commun (une couche à la fois) */
  var DR = [];
  function drawerHost() {
    var host = document.getElementById("admDrawerHost");
    if (!DR.length) { if (host && host.parentNode) host.parentNode.removeChild(host); return null; }
    if (!host) { host = document.createElement("div"); host.id = "admDrawerHost"; document.body.appendChild(host); }
    return host;
  }
  function drawerRender() {
    var host = drawerHost();
    if (!host) return;
    var scrolls = [].map.call(host.querySelectorAll(".ui-drawer__body"), function (b) { return b.scrollTop; });   // 22/12/2026 : un nouvel empilement ne remet pas les couches du dessous en haut
    host.innerHTML = DR.map(function (L, k) {
      var top = k === DR.length - 1, nested = k > 0;
      return '<div class="ui-scrim' + (nested ? " ui-scrim--nested" : "") + '" role="presentation" tabindex="-1" data-onclick="admDrawerClose()"></div>' +
        '<div class="ui-drawer ui-drawer--wide' + (nested ? " ui-drawer--nested" : "") + '" role="dialog" aria-modal="true" aria-labelledby="admDrT' + k + '"' +
        (top ? "" : ' aria-hidden="true" inert') + ">" +
        '<div class="ui-drawer__head">' + (nested ? '<button type="button" class="ui-btn ui-btn--sm" data-onclick="admDrawerBack()">' + h(T("Retour", "Back")) + "</button>" : "") +
        '<div class="ui-drawer__title" id="admDrT' + k + '" role="heading" aria-level="2">' + h(L.title) + (L.sub ? '<div class="ui-drawer__subtitle">' + L.sub + "</div>" : "") + "</div>" +
        '<button type="button" class="ui-btn ui-btn--sm" data-onclick="admDrawerClose()">' + h(T("Fermer", "Close")) + "</button></div>" +
        '<div class="ui-drawer__body">' + L.body + "</div>" +
        (L.foot ? '<div class="ui-drawer__foot">' + L.foot + "</div>" : "") + "</div>";
    }).join("");
    [].forEach.call(host.querySelectorAll(".ui-drawer__body"), function (b, k) { if (scrolls[k]) b.scrollTop = scrolls[k]; });
    var tops = host.querySelectorAll(".ui-drawer");
    var topEl = tops[tops.length - 1];
    if (topEl) { var f = topEl.querySelector(".ui-drawer__head .ui-btn:last-child") || topEl; try { f.focus(); } catch (e) { /* focus impossible */ } }
  }
  /* o = { title, sub (HTML sûr), body (HTML sûr), foot (HTML sûr), onClose (appelée quand la couche est fermée) } */
  function drawerOpen(o) {
    o.opener = document.activeElement;
    o.openerKey = o.opener && o.opener.getAttribute ? o.opener.getAttribute("data-onclick") : null;   // la couche du dessous est redessinée : on retrouve le bouton d'origine par son gestionnaire
    DR.push(o);
    drawerRender();
  }
  function runOnClose(L) {
    if (L && typeof L.onClose === "function") { try { L.onClose(); } catch (e) { /* un rappel défaillant ne bloque pas la fermeture */ } }
  }
  function drawerBack() {
    var L = DR.pop();
    drawerRender();
    runOnClose(L);   // 22/12/2026 : l'option onClose du tiroir est enfin appelée à la fermeture de la couche
    if (!DR.length && typeof window.socCrumb === "function") window.socCrumb("");   // le dernier niveau du fil d'Ariane suit le dernier tiroir
    if (L && L.opener && !DR.length) { try { L.opener.focus(); } catch (e) { /* élément disparu */ } }
    else if (L && L.openerKey && DR.length && !(L.opener && L.opener.isConnected)) {
      var tl = document.querySelectorAll("#admDrawerHost .ui-drawer"), tel = tl[tl.length - 1], again = null;
      if (tel) [].forEach.call(tel.querySelectorAll("[data-onclick]"), function (x) { if (!again && x.getAttribute("data-onclick") === L.openerKey) again = x; });
      if (again) { try { again.focus(); } catch (e) { /* élément disparu */ } }
    }
  }
  function drawerCloseAll() {
    var first = DR[0], all = DR.slice();
    DR = [];
    drawerRender();
    for (var i = all.length - 1; i >= 0; i--) runOnClose(all[i]);   // du dessus vers le dessous
    if (typeof window.socCrumb === "function") window.socCrumb("");
    if (first && first.opener) { try { first.opener.focus(); } catch (e) { /* élément disparu */ } }
  }
  window.admDrawerClose = function () { drawerCloseAll(); };
  window.admDrawerBack = function () { drawerBack(); };
  window.socDrawer = drawerOpen;

  /* Valeur d'un champ dans un tiroir : date, nombre, liste ou objet lisible (jamais « [object Object] »). */
  var DATE_KEY = /(^|_)(ts|date|le|expire|echeance|since|started|generated_at|requested_at|decided_at|created|updated_at)(_|$)|_le$/;
  function kvValue(k, v) {
    if (v == null || v === "") return "—";
    if (DATE_KEY.test(k) && (typeof v === "number" || /^\d{4}-\d{2}-\d{2}/.test(String(v)))) return timeTag(v);
    if (typeof v === "boolean") return h(v ? T("oui", "yes") : T("non", "no"));
    if (Array.isArray(v) && v.every(function (x) { return x == null || typeof x !== "object"; })) return h(v.join(", ") || "—");
    if (typeof v === "object") return '<pre class="adm-pre">' + h(JSON.stringify(v, null, 2)) + "</pre>";
    return h(v);
  }
  /* Tous les champs d'un objet, avec des libellés connus en tête. labels = { cle: "Libellé" }, order = clés prioritaires. */
  function kvList(obj, labels, order, skip) {
    obj = obj || {}; labels = labels || {}; skip = skip || [];
    var keys = (order || []).filter(function (k) { return k in obj; });
    Object.keys(obj).forEach(function (k) { if (keys.indexOf(k) < 0 && skip.indexOf(k) < 0) keys.push(k); });
    keys = keys.filter(function (k) {      /* pas de ligne pour un objet ou une liste vide */
      var v = obj[k];
      return !(v && typeof v === "object" && (Array.isArray(v) ? !v.length : !Object.keys(v).length));
    });
    return '<dl class="ui-kv">' + keys.map(function (k) {
      return "<dt>" + h(labels[k] || k) + "</dt><dd>" + kvValue(k, obj[k]) + "</dd>";
    }).join("") + "</dl>";
  }
  window.socTime = timeTag;
  window.socDateText = fmtDate;
  window.socDetail = function (title, sub, obj, labels, order, foot) {
    drawerOpen({ title: title, sub: sub, body: '<section class="ui-drawer__section"><h3>' + h(T("Détail complet", "Full detail")) + "</h3>" + kvList(obj, labels, order) + "</section>", foot: foot || "" });
  };

  /* ------------------------------------------------------------ boîte de confirmation commune */
  var ASK = null;
  function askHtml(o) {
    var lvl = o.level === "fort" ? pill("danger", T("Impact fort", "High impact")) : (o.level === "eleve" ? pill("warn", T("Impact élevé", "Elevated impact")) :
      (o.level === "normal" ? pill("info", T("Impact modéré", "Moderate impact")) : ""));
    var body = "";
    if (o.lead) body += "<p>" + h(o.lead) + "</p>";
    if (o.kv && o.kv.length) body += '<dl class="ui-kv">' + o.kv.map(function (p) { return "<dt>" + h(p[0]) + "</dt><dd>" + h(show(p[1])) + "</dd>"; }).join("") + "</dl>";
    if (o.before !== undefined || o.after !== undefined)
      body += '<div class="adm-diff"><div><span>' + h(T("Avant", "Before")) + "</span><b>" + h(show(o.before)) + "</b></div><div><span>" +
        h(T("Après", "After")) + "</span><b>" + h(show(o.after)) + "</b></div></div>";
    if (o.effects && o.effects.length) body += "<ul>" + o.effects.map(function (x) { return "<li>" + h(x) + "</li>"; }).join("") + "</ul>";
    (o.warnings || []).forEach(function (x) { body += '<div class="ui-note ui-note--warn">' + h(x) + "</div>"; });
    if (o.refus) body += '<div class="ui-note ui-note--danger" role="alert">' + h(T("Action impossible : ", "Action not possible: ")) + h(o.refus) + "</div>";
    else {
      if (o.motif) {
        var mid = o.motif.id || "admMotif";
        body += '<label class="adm-ask-field" for="' + mid + '"><span class="adm-ask-lab">' + h(o.motif.label || T("Motif (obligatoire, journalisé)", "Reason (required, logged)")) + "</span>" +
          '<textarea id="' + mid + '" class="ui-textarea" maxlength="300" rows="2" aria-describedby="admAskErr"></textarea></label>';
      }
      if (o.html) body += o.html;
      if (o.check) body += '<label class="adm-ask-check"><input type="checkbox" id="' + o.check.id + '"><span>' + h(o.check.label) + "</span></label>";
      if (o.rev) body += '<label class="adm-ask-field" for="' + o.rev.id + '"><span class="adm-ask-lab">' + h(o.rev.label) + "</span>" +
        input(o.rev.id, o.rev.expected, 12).replace("<input ", '<input class="ui-input" aria-describedby="admAskErr" ') + "</label>";
    }
    body += '<div id="admAskErr" class="adm-ask-err" role="alert" aria-live="assertive"></div>';
    var foot = o.refus ? '<button type="button" class="ui-btn" data-onclick="admAskNo()">' + h(T("Fermer", "Close")) + "</button>" :
      '<button type="button" class="ui-btn" id="admAskCancel" data-onclick="admAskNo()">' + h(o.cancelLabel || T("Annuler", "Cancel")) + "</button>" +
      '<button type="button" class="ui-btn' + (o.tone === "danger" ? " ui-btn--danger" : (o.tone === "neutral" ? "" : " ui-btn--primary")) +
      '" id="admAskOk" data-onclick="admAskOk()">' + h(o.okLabel || T("Confirmer", "Confirm")) + "</button>";
    return '<div class="ui-scrim adm-askscrim" role="presentation" tabindex="-1" data-onclick="admAskNo()"></div>' +
      '<div class="adm-modal" role="dialog" aria-modal="true" aria-labelledby="admAskT" aria-describedby="admAskB" id="admAskBox">' +
      '<div class="adm-modal__head"><h2 class="adm-modal__title" id="admAskT">' + h(o.title) + "</h2>" + lvl + "</div>" +
      '<div class="adm-modal__body" id="admAskB">' + body + "</div>" +
      '<div class="adm-modal__foot">' + foot + "</div></div>";
  }
  function askClose(res) {
    if (!ASK) return;
    var a = ASK; ASK = null;
    if (a.host && a.host.parentNode) a.host.parentNode.removeChild(a.host);
    if (a.opener && a.opener.isConnected) { try { a.opener.focus(); } catch (e) { /* élément disparu */ } }
    a.resolve(res);
  }
  function askErr(msg, id) {
    var box = document.getElementById("admAskErr");
    if (box) box.innerHTML = '<div class="ui-note ui-note--danger">' + h(msg) + "</div>";
    if (id) { var el = document.getElementById(id); if (el) { el.setAttribute("aria-invalid", "true"); try { el.focus(); } catch (e) { /* focus impossible */ } } }
  }
  function askBusy(on) {
    var ok = document.getElementById("admAskOk"), no = document.getElementById("admAskCancel");
    if (ok) { if (on) { ok.setAttribute("aria-busy", "true"); ok.setAttribute("aria-disabled", "true"); } else { ok.removeAttribute("aria-busy"); ok.removeAttribute("aria-disabled"); } }
    if (no) { if (on) no.setAttribute("aria-disabled", "true"); else no.removeAttribute("aria-disabled"); }
  }
  /* o = { title, level, lead, kv, before, after, effects, warnings, refus, motif:{id,label,required,min}, html, check:{id,label},
     rev:{id,label,expected}, okLabel, tone, validate(v) -> message|null, run(v) -> Promise<{ok,error,message}> }.
     Résultat : Promise<boolean> (vrai si l'action a été acceptée par le serveur). Le formulaire reste ouvert après un refus. */
  function ask(o) {
    if (ASK) askClose(false);
    return new Promise(function (resolve) {
      var host = document.createElement("div");
      host.id = "admAskHost"; host.innerHTML = askHtml(o);
      document.body.appendChild(host);
      ASK = { o: o, resolve: resolve, host: host, opener: document.activeElement, busy: false };
      var first = o.refus ? null : (o.motif ? document.getElementById(o.motif.id || "admMotif") : null);
      var tgt = first || (o.tone === "danger" && document.getElementById("admAskCancel")) || document.getElementById("admAskOk") || host.querySelector(".adm-modal");
      try { tgt.focus(); } catch (e) { /* focus impossible */ }
    });
  }
  window.socAsk = ask;
  window.admAskNo = function () { if (ASK && !ASK.busy) askClose(false); };
  window.admAskOk = function () {
    if (!ASK || ASK.busy) return;
    var o = ASK.o, v = {}, box = document.getElementById("admAskErr");
    if (box) box.innerHTML = "";
    ["admMotif"].concat(o.motif && o.motif.id ? [o.motif.id] : []).forEach(function (id) { var el = document.getElementById(id); if (el) el.removeAttribute("aria-invalid"); });
    if (o.motif) {
      var mid = o.motif.id || "admMotif", min = o.motif.min || 4;
      v.motif = val(mid);
      if (o.motif.required !== false && v.motif.length < min) { askErr(T("Indiquer un motif (" + min + " caractères minimum).", "Enter a reason (" + min + " characters minimum)."), mid); return; }
    }
    if (o.check) {
      var c = document.getElementById(o.check.id);
      if (!c || !c.checked) { askErr(T("Cocher « ", "Tick “") + o.check.label + T(" ».", "”."), o.check.id); return; }
    }
    if (o.rev) {
      v.rev = val(o.rev.id).toLowerCase();
      if (v.rev !== String(o.rev.expected || "").toLowerCase()) { askErr(T("Révision de confirmation incorrecte.", "Wrong confirmation revision."), o.rev.id); return; }
    }
    if (o.validate) { var m = o.validate(v); if (m) { askErr(m.msg || m, m.id); return; } }
    ASK.busy = true; askBusy(true);
    var cur = ASK;
    Promise.resolve(o.run ? o.run(v) : { ok: true }).then(function (r) {
      if (ASK !== cur) return;
      cur.busy = false; askBusy(false);
      if (r && r.ok === false) { askErr(r.error || T("Refusé par le serveur.", "Refused by the server.")); return; }
      note("ok", (r && r.message) || T("Action effectuée.", "Done."));
      askClose(true);
    }).catch(function (e) {
      if (ASK !== cur) return;
      cur.busy = false; askBusy(false);
      askErr(netMsg(e));
    });
  };
  /* Échap ferme une couche à la fois ; Tab reste dans la couche du dessus. */
  function trapTab(e, root) {
    var f = [].slice.call(root.querySelectorAll('button:not([aria-disabled="true"]):not([disabled]),input:not([disabled]),select,textarea,a[href],[tabindex="0"]'))
      .filter(function (x) { return x.offsetParent !== null; });
    if (!f.length) { e.preventDefault(); return; }
    var i = f.indexOf(document.activeElement);
    if (e.shiftKey && i <= 0) { e.preventDefault(); f[f.length - 1].focus(); }
    else if (!e.shiftKey && (i === f.length - 1 || i < 0)) { e.preventDefault(); f[0].focus(); }
  }
  document.addEventListener("keydown", function (e) {
    if (!ASK && !DR.length) return;
    if (e.key === "Escape") {
      e.preventDefault(); e.stopPropagation();
      if (ASK) { if (!ASK.busy) askClose(false); } else drawerBack();
      return;
    }
    if (e.key === "Tab") {
      var root = ASK ? document.getElementById("admAskBox") : (function () { var l = document.querySelectorAll("#admDrawerHost .ui-drawer"); return l[l.length - 1]; })();
      if (root) trapTab(e, root);
    }
  }, true);

  /* ------------------------------------------------------------ navigation */
  function navLabel() { return T("Administration", "Administration"); }
  function pageTitle() { return T("Administration SOC", "SOC administration"); }
  function pageDesc() {
    return "<b>" + h(pageTitle()) + "</b> — " + h(T(
      "rôles, faux positifs, SOAR, détections, paramètres et supervision. Chaque action est simulée avant confirmation, journalisée, et les actions à fort impact exigent la validation d'un second administrateur.",
      "roles, false positives, SOAR, detections, settings and monitoring. Every action is simulated before confirmation and logged; high-impact actions need a second administrator's approval."));
  }
  function setHeading() {
    var tt = q("#ptitle"); if (tt) tt.textContent = pageTitle();
    var pd = q("#pdesc"); if (pd) pd.innerHTML = pageDesc();
  }
  function ensureNav() {
    if (q("#nav a[data-p='admin']")) return;
    var a = document.createElement("a");
    a.setAttribute("data-p", "admin"); a.setAttribute("href", "#p=admin"); a.setAttribute("role", "button");
    a.innerHTML = '<span class="ic"><svg class="svi"><use href="#i-key"></use></svg></span><span class="adm-navlabel">' + h(navLabel()) + "</span>";
    var after = q("#nav a[data-p='ops']");
    if (after && after.parentNode) after.parentNode.insertBefore(a, after.nextSibling); else q("#nav").appendChild(a);
    a.addEventListener("click", function (ev) {
      ev.preventDefault();
      document.querySelectorAll("#nav a").forEach(function (x) { x.classList.toggle("on", x === a); });
      document.querySelectorAll(".page").forEach(function (s) { s.classList.toggle("on", s.id === "p-admin"); });
      setHeading();
      render();
    });
    if ((location.hash || "").indexOf("p=admin") >= 0) setTimeout(function () { a.click(); }, 50);
  }
  /* Changement de langue : libellé du menu, titre, description et contenu de la page. */
  function onLang() {
    var l = q("#nav a[data-p='admin'] .adm-navlabel"); if (l) l.textContent = navLabel();
    var on = q("#p-admin.on");
    if (on) { setHeading(); render(); }
    updateBanner();
  }
  if (typeof window.setLang === "function") {
    var prevSetLang = window.setLang;
    window.setLang = function () { var r = prevSetLang.apply(this, arguments); try { onLang(); } catch (e) { /* page absente */ } return r; };
  }

  /* bandeau global « Mise à jour disponible » (administrateurs uniquement) */
  function updateBanner() {
    var m = ADM.me || {}, old = q("#admUpdBanner");
    if (old) old.parentNode.removeChild(old);
    if (!m.update_available) return;
    var main = q("main");
    if (!main) return;
    var div = document.createElement("div");
    div.id = "admUpdBanner"; div.className = "adm-banner ui-note ui-note--warn"; div.setAttribute("role", "status");
    div.innerHTML = '<span class="ui-pill ui-pill--warn">' + h(T("Mise à jour disponible : révision ", "Update available: revision ")) + h(m.update_short) +
      (m.update_can_apply ? "" : h(T(" (vérifications bloquantes)", " (blocking checks)"))) + "</span>" +
      btn(T("Ouvrir Administration > Mises à jour", "Open Administration > Updates"), "admUpdOpen()");
    main.insertBefore(div, main.firstChild);
  }

  function init() {
    get("/admin/me").then(function (me) {
      ADM.me = me;
      if (me && me.is_admin) { ensureNav(); updateBanner(); }
    }).catch(function () { /* non connecté ou backend ancien : pas d'espace Administration */ });
  }

  /* ------------------------------------------------------------ rendu */
  function banner() {
    var m = ADM.me || {}, items = [];
    items.push(pill("", T("Compte : ", "Account: ") + (m.user || "") + " (" + (m.role_label || m.role || "") + ")"));
    items.push(pill(m.writes_allowed ? "ok" : "danger", T("Réseau : ", "Network: ") + (m.client_internal ? T("interne", "internal") : T("externe", "external")) +
      (m.writes_allowed ? T(" — écritures autorisées", " — writes allowed") : T(" — écritures refusées (réseaux internes uniquement)", " — writes refused (internal networks only)"))));
    if (m.dry_run) items.push(pill("warn", T("Mode simulation global : aucune action n'est appliquée", "Global simulation mode: no action is applied")));
    items.push(pill("info", m.self_approve ? T("Auto-validation autorisée", "Self-approval allowed") : T("Validation par un second administrateur", "Approval by a second administrator")));
    if (!m.self_approve && (m.admins || 0) < 2)
      items.push(pill("warn", T("Un seul administrateur : les actions à fort impact ne pourront pas être validées", "Only one administrator: high-impact actions cannot be approved")));
    return '<div class="adm-banner">' + items.join("") + "</div>";
  }

  function tabLabel(t) { return document.documentElement.lang === "en" ? (TAB_EN[t[0]] || t[1]) : t[1]; }
  function tabs() {
    var pend = ((ADM.data.requests || {}).requests || []).filter(function (r) { return r.status === "en_attente"; }).length;
    return '<div class="adm-tabs" role="tablist" aria-label="' + h(T("Rubriques d'administration", "Administration sections")) + '">' + TABS.map(function (t, i) {
      var sel = ADM.tab === t[0];
      return '<button type="button" role="tab" id="admTabB' + i + '" class="adm-tab" aria-selected="' + sel + '" aria-controls="admBody" tabindex="' + (sel ? 0 : -1) +
        '" data-onclick="admTab(' + i + ')" data-onkeydown="admTabKey(event,' + i + ')">' + h(tabLabel(t)) +
        (t[0] === "requests" && pend ? ' <span class="adm-count" title="' + h(T("Demandes en attente de décision", "Requests waiting for a decision")) + '">' + pend + "</span>" : "") + "</button>";
    }).join("") + "</div>";
  }

  /* Met à jour le compteur de demandes en attente sans reconstruire les onglets (le focus clavier est conservé). */
  function refreshTabs() {
    var pend = ((ADM.data.requests || {}).requests || []).filter(function (r) { return r.status === "en_attente"; }).length;
    var b = document.getElementById("admTabB" + TABS.map(function (t) { return t[0]; }).indexOf("requests"));
    if (!b) return;
    var c = b.querySelector(".adm-count");
    if (pend) {
      if (c) c.textContent = String(pend);
      else b.insertAdjacentHTML("beforeend", ' <span class="adm-count" title="' + h(T("Demandes en attente de décision", "Requests waiting for a decision")) + '">' + pend + "</span>");
    } else if (c && c.parentNode) c.parentNode.removeChild(c);
  }

  function render() {
    var root = q("#admRoot");
    if (!root) return;
    if (!ADM.me || !ADM.me.is_admin) { root.innerHTML = stateEmpty(T("Espace réservé aux administrateurs SOC.", "Area reserved for SOC administrators.")); return; }
    var i = TABS.map(function (t) { return t[0]; }).indexOf(ADM.tab);
    root.innerHTML = banner() + tabs() + '<div id="admPanel"></div><div id="admBody" role="tabpanel" aria-labelledby="admTabB' + i + '" tabindex="-1">' + stateLoading() + "</div>";
    load(ADM.tab);
  }

  function load(tab) {
    var path = TAB_API[tab];
    get(path).then(function (d) {
      ADM.data[tab] = d;
      if (ADM.tab !== tab) return;
      ADM.refs = [];
      var body = q("#admBody");
      if (body) body.innerHTML = RENDER[tab](d);
      if (tab === "requests") refreshTabs();
      if (tab === "updates") updPoll(d);
    }).catch(function (e) {
      var body = q("#admBody");
      if (tab === "updates" && ADM.updPolling) {        /* backend redémarré par la mise à jour : on réessaie */
        var w = q("#admUpdLive"); if (w) w.textContent = T("Backend momentanément indisponible (redémarrage) : nouvelle tentative…", "Backend briefly unavailable (restarting): trying again…");
        updPoll({ in_progress: true });
        return;
      }
      if (body && ADM.tab === tab) body.innerHTML = stateError(e && e.message === "timeout" ? T("Le serveur n'a pas répondu à temps.", "The server did not answer in time.") : errText(e.message), "admRetry()");
    });
    if (tab !== "requests") get(TAB_API.requests).then(function (d) { ADM.data.requests = d; refreshTabs(); }).catch(function () { /* compteur seulement */ });
  }
  window.admRetry = function () { var b = q("#admBody"); if (b) b.innerHTML = stateLoading(); load(ADM.tab); };

  var RENDER = {
    requests: function (d) {
      var rs = (d.requests || []).slice().sort(function (a, b) { return (b.status === "en_attente") - (a.status === "en_attente"); });
      if (!rs.length) return card(T("Demandes d'administration", "Administration requests"), "",
        stateEmpty(T("Aucune demande.", "No request."), T("Les actions à fort impact apparaissent ici pour validation par un second administrateur.", "High-impact actions appear here for approval by a second administrator.")));
      var me = (ADM.me.user || "").toLowerCase();
      return card(T("Demandes d'administration", "Administration requests"),
        T("validité ", "valid for ") + Math.round((d.approval_ttl_s || 86400) / 3600) + T(" h · revalidées avant exécution", " h · revalidated before execution"),
        rs.map(function (r) {
          var p = r.preview || {}, i = ref(r), mine = String(r.requested_by || "").toLowerCase() === me;
          var exe = r.execution ? " · " + T("exécuteur : ", "executor: ") + h(pick(STATUS, STATUS_EN, r.execution.status)) + (r.execution.resultat ? " (" + h(r.execution.resultat) + ")" : "") : "";
          var res = r.result && (r.result.error || r.result.message) ? " · " + h(r.result.error || r.result.message) : "";
          var actions = "";
          if (r.status === "en_attente") {
            actions = (mine && !d.self_approve) ? '<span class="adm-meta">' + h(T("En attente d'un second administrateur", "Waiting for a second administrator")) + "</span>" :
              btn(T("Approuver", "Approve"), "admDecide(" + i + ",'approuver')", "pri") + btn(T("Rejeter", "Reject"), "admDecide(" + i + ",'rejeter')");
          }
          actions += btn(T("Détail", "Detail"), "admReqView(" + i + ")");
          return row(pill(STATUS_KIND[r.status] || "", pick(STATUS, STATUS_EN, r.status)) + " <b>" + h(r.label || r.action) + "</b> " +
              '<span class="ui-mono">' + h(show(r.params && (r.params.user || r.params.ip || r.params.value || r.params.key || r.params.unit || r.params.id || r.params.entity))) + "</span>",
            T("Avant : ", "Before: ") + h(show(p.before)) + T(" · Après : ", " · After: ") + h(show(p.after)) + "<br>" + T("Motif : ", "Reason: ") + h(r.motif) +
              T(" · demandé par ", " · requested by ") + h(r.requested_by) + T(" le ", " on ") + timeTag(r.requested_at) +
              (r.status === "en_attente" ? T(" · expire le ", " · expires on ") + timeTag(r.expires_ts) : "") +
              (r.decided_by ? T(" · décision de ", " · decided by ") + h(r.decided_by) + (r.decision_motif ? " (" + h(r.decision_motif) + ")" : "") : "") + exe + res,
            actions);
        }).join(""));
    },

    access: function (d) {
      var us = d.users || [];
      var list = us.map(function (u) {
        var i = ref(u);
        return row("<b>" + h(u.user) + "</b> " + pill(u.role === "administrateur" ? "warn" : "info", u.role),
          u.source === "configuration" ? h(T("Défini dans la configuration du serveur (SOC_ADMINS), non modifiable ici", "Set in the server configuration (SOC_ADMINS), cannot be changed here")) :
            h(T("Attribué par ", "Granted by ")) + h(u.by) + T(" le ", " on ") + timeTag(u.ts) + (u.motif ? " · " + h(u.motif) : ""),
          u.modifiable ? btn(T("Modifier", "Edit"), "admRoleEdit(" + i + ")") : "");
      }).join("") || stateEmpty(T("Aucun rôle explicite.", "No explicit role."));
      var form = '<div class="adm-form">' + field("admRoleUser", T("Compte (identifiant Graylog)", "Account (Graylog username)"), input("admRoleUser", T("ex. jdupont", "e.g. jdoe"), 64)) +
        field("admRoleRole", T("Rôle", "Role"), '<select id="admRoleRole" class="ui-select"><option value="lecteur">' + h(T("Lecteur", "Reader")) + '</option><option value="analyste">' + h(T("Analyste", "Analyst")) + "</option>" +
          '<option value="administrateur">' + h(T("Administrateur", "Administrator")) + '</option><option value="aucun">' + h(T("Retirer le rôle explicite", "Remove the explicit role")) + "</option></select>") +
        btn(T("Simuler la modification", "Simulate the change"), "admRoleSet()", "pri") + "</div>";
      return card(T("Comptes et rôles", "Accounts and roles"), T("rôle par défaut des autres comptes : ", "default role of other accounts: ") + d.default_role, list) +
        card(T("Attribuer un rôle", "Grant a role"), T("l'ajout ou le retrait d'un administrateur exige une validation", "adding or removing an administrator needs an approval"), form +
          '<p class="adm-meta adm-help">' + h(T("Lecteur : consultation seule. Analyste : incidents, notes, faux positifs depuis les détections, surveillance d'entités. Administrateur : espace Administration, demandes SOAR, notifications. L'authentification reste assurée par Graylog.",
            "Reader: read-only. Analyst: incidents, notes, false positives from detections, entity watching. Administrator: Administration area, SOAR requests, notifications. Authentication remains handled by Graylog.")) + "</p>");
    },

    fp: function (d) {
      var rs = d.rules || [];
      var list = rs.map(function (r) {
        var i = ref(r);
        return row('<span class="ui-mono">' + h(r.entity) + "</span> " + pill("idle", r.tag || r.title_sub || T("toutes détections non critiques", "all non-critical detections")),
          h(T("Jusqu'au ", "Until ")) + timeTag(Number(r.until)) + T(" · par ", " · by ") + h(r.by) + (r.justification ? " · " + h(r.justification) : " · " + h(T("justification non tracée (règle antérieure ou ajoutée hors console)", "justification not recorded (older rule or added outside the console)"))),
          btn(T("Retirer", "Remove"), "admFpRemove(" + i + ")"));
      }).join("") || stateEmpty(T("Aucun faux positif actif.", "No active false positive."));
      var form = '<div class="adm-form">' + field("admFpEnt", T("Entité (clé=valeur)", "Entity (key=value)"), input("admFpEnt", T("ex. src_ip=203.0.113.9 ou user=jdupont", "e.g. src_ip=203.0.113.9 or user=jdoe"), 200)) +
        field("admFpTag", T("Étiquette de détection (recommandé)", "Detection tag (recommended)"), input("admFpTag", T("ex. waf_scan", "e.g. waf_scan"), 60)) +
        field("admFpSub", T("ou extrait du titre", "or part of the title"), input("admFpSub", T("facultatif", "optional"), 80)) +
        field("admFpTtl", T("Durée (jours, 1 à 90)", "Duration (days, 1 to 90)"), '<input id="admFpTtl" type="number" min="1" max="90" value="30">') +
        field("admFpJust", T("Justification (10 caractères minimum)", "Justification (10 characters minimum)"), input("admFpJust", T("ex. scanner autorisé du prestataire X, ticket 1234", "e.g. authorised scanner of vendor X, ticket 1234"), 300)) +
        btn(T("Simuler l'ajout", "Simulate the addition"), "admFpAdd()", "pri") + "</div>";
      return (d.error ? '<div class="ui-note ui-note--danger" role="alert">' + h(d.error) + "</div>" : "") +
        card(T("Faux positifs actifs (service de triage)", "Active false positives (triage service)"), d.note || "", list) +
        card(T("Déclarer un faux positif", "Declare a false positive"), T("sourdine du mail, l'alerte reste visible", "mail muted, the alert stays visible"), form);
    },

    soar: function (d) {
      var p = d.params || {}, spec = d.param_spec || {};
      var head = '<div class="adm-banner">' + pill(d.mode === "simulation" ? "warn" : "ok", T("Moteur SOAR : mode ", "SOAR engine: mode ") + (d.mode || T("inconnu", "unknown"))) +
        pill("", T("IP bloquées : ", "Blocked IPs: ") + d.count) + "</div>";
      var active = (d.active || []).map(function (x) {
        var i = ref(x);
        return row('<span class="ui-mono">' + h(x.ip) + "</span>" + (x.pays ? " " + pill("idle", x.pays) : ""),
          h(x.detection || x.motif || T("détection SOAR", "SOAR detection")) + T(" · reste ", " · ") + h(x.remaining_h) + T(" h", " h left"), btn(T("Débloquer", "Unblock"), "admSoarUnblock(" + i + ")"));
      }).join("") || stateEmpty(T("Aucune IP bloquée.", "No blocked IP."));
      var block = '<div class="adm-form">' + field("admBlockIp", T("IPv4 publique", "Public IPv4"), input("admBlockIp", "ex. 203.0.113.10", 15)) +
        btn(T("Simuler le blocage", "Simulate the block"), "admSoarBlock()", "pri") + "</div>";
      var ex = d.static_exclusions;
      var exl = ex == null ? stateEmpty(T("Liste fixe illisible depuis la console.", "The fixed list cannot be read from the console.")) : (ex.map(function (e) {
        var i = ref(e);
        return row('<span class="ui-mono">' + h(e.value) + "</span>", h(e.motif), btn(T("Retirer", "Remove"), "admExclRemove(" + i + ")"));
      }).join("") || stateEmpty(T("Liste fixe vide.", "Fixed list is empty.")));
      var exf = '<div class="adm-form">' + field("admExclVal", T("IP ou réseau public (CIDR /16 minimum)", "Public IP or network (CIDR /16 minimum)"), input("admExclVal", "ex. 203.0.113.0/24", 43)) +
        btn(T("Simuler l'ajout", "Simulate the addition"), "admExclAdd()", "pri") + "</div>";
      return head + card(T("IP bloquées", "Blocked IPs"), T("levée automatique, liste lue par les FortiGate", "automatic release, list read by the FortiGates"), active) +
        card(T("Blocage manuel", "Manual block"), T("fort impact : validation par un second administrateur", "high impact: approval by a second administrator"), block) +
        card(T("Exclusions fixes", "Fixed exclusions"), T("jamais bloquées automatiquement", "never blocked automatically"), exl + exf) +
        card(T("Paramètres du moteur SOAR", "SOAR engine settings"), d.env_readable ? T("fichier soar.env", "soar.env file") : T("fichier illisible depuis la console", "file not readable from the console"), paramForm("soar", spec, p));
    },

    detections: function (d) {
      if (!d.available) return card(T("Détections Graylog", "Graylog detections"), "", stateError(d.error || T("Indisponible", "Unavailable"), "admRetry()"));
      ADM.dets = d.definitions || [];
      return card(T("Détections Graylog", "Graylog detections"), d.enabled + T(" actives · ", " active · ") + d.disabled + T(" désactivées", " disabled"),
        '<div class="adm-toolbar"><input id="admDetQ" class="search ui-input" placeholder="' + h(T("Filtrer par titre", "Filter by title")) + '" aria-label="' + h(T("Filtrer par titre", "Filter by title")) +
        '" data-oninput="admDetFilter(this.value)" autocomplete="off" value="' + h(ADM.detq) + '"></div>' +
        '<div id="admDetList">' + detList() + "</div>");
    },

    settings: function (d) {
      return card(T("Triage des alertes", "Alert triage"), d.triage_readable ? T("fichier de configuration du triage", "triage configuration file") : T("fichier illisible depuis la console (droits du backend)", "file not readable from the console (backend permissions)"),
          paramForm("triage", d.triage_spec || {}, d.triage || {})) +
        '<p class="adm-section-note">' + h(d.note || "") + " " + h(T("Les valeurs sont bornées côté serveur et réécrites par l'exécuteur privilégié, avec sauvegarde du fichier. La console n'affiche ni ne pilote la couche LLM du triage : son état n'est pas vérifié ici ; sans elle, la zone grise est décidée par le score.",
          "Values are bounded on the server and rewritten by the privileged executor, with a backup of the file. The console neither shows nor drives the triage LLM layer: its state is not checked here; without it the grey zone is decided by the score.")) + "</p>";
    },

    services: function (d) {
      var us = (d.units || []).slice().sort(function (a, b) { var r = { crit: 0, warn: 1, ok: 2 }; return (r[a.level] != null ? r[a.level] : 3) - (r[b.level] != null ? r[b.level] : 3); });
      var hb = d.executor_heartbeat_age_s;
      var head = '<div class="adm-banner">' + pill(d.failed ? "danger" : "ok", d.failed + T(d.failed > 1 ? " unités en échec sur " : " unité en échec sur ", d.failed === 1 ? " unit failed out of " : " units failed out of ") + us.length) +
        pill(hb != null && hb < 900 ? "ok" : "warn", T("Exécuteur : ", "Executor: ") + (hb == null ? T("jamais exécuté", "never run") : T("dernier passage il y a ", "last run ") + Math.round(hb / 60) + T(" min", " min ago"))) +
        pill("", T("Console ", "Console ") + (d.versions || {}).console_build + T(" · backend ", " · backend ") + (d.versions || {}).backend_sha256) + "</div>";
      var list = us.map(function (u) {
        var i = ref(u);
        return row(levelPill(u.level) + ' <span class="ui-mono">' + h(u.unit) + "</span> " + pill("idle", u.active + "/" + u.sub),
          h(u.description) + (u.result && u.result !== "success" ? T(" · résultat : ", " · result: ") + h(u.result) : "") +
            (u.last_trigger ? T(" · dernier déclenchement : ", " · last trigger: ") + h(u.last_trigger) : "") + (u.next ? T(" · prochain : ", " · next: ") + h(u.next) : "") +
            (u.started ? T(" · démarré : ", " · started: ") + h(u.started) : ""),
          btn(T("Détail", "Detail"), "admSvcView(" + i + ")") + (u.restartable ? btn(T("Redémarrer", "Restart"), "admRestart(" + i + ")") : ""));
      }).join("") || stateEmpty(T("Aucune unité omni-* ou oms-* trouvée.", "No omni-* or oms-* unit found."));
      return head + card(T("Services et timers", "Services and timers"), T("lecture seule · redémarrage uniquement pour la liste blanche (", "read-only · restart only for the allow-list (") + ((d.restartable || []).length ? d.restartable.join(", ") : T("vide", "empty")) + ")", list);
    },

    updates: function (d) {
      var st = d.status, run = d.run, out = "";
      if (!d.configured) {
        out += card(T("Mises à jour", "Updates"), T("non configuré", "not configured"),
          '<p class="adm-section-note">' + h(T("Aucun état publié : installer et activer omni-console-update-check.timer et .path (docs/updating.md, section 13).", "No state published: install and enable omni-console-update-check.timer and .path (docs/updating.md, section 13).")) + "</p>" +
          '<div class="adm-actions">' + btn(T("Rechercher maintenant", "Check now"), "admUpdCheck()", "pri") + "</div>");
        return out + updRun(run, d);
      }
      var inst = st.installed || {}, av = st.available || {}, f = st.fetch || {};
      var head = '<div class="adm-banner">' +
        pill("", T("Installée : ", "Installed: ") + (inst.short || "")) +
        pill(st.update_available ? "warn" : "ok", st.update_available ? T("Disponible : ", "Available: ") + (av.short || "") + " (" + (st.commit_count || 0) + T(" commit(s))", " commit(s))") : T("À jour", "Up to date")) +
        pill(f.ok === false ? "danger" : "", T("Dernière recherche : ", "Last check: ") + fmtDate(st.generated_at) +
          (f.ok === false ? T(" — échec : ", " — failed: ") + (FETCH_ERR[f.error] || f.error) : "")) +
        (d.check_pending_since_s != null ? pill("warn", T("Recherche en cours…", "Check running…")) : "") + "</div>";
      out += card(T("Mise à jour de l'environnement", "Environment update"), (st.remote || "") + T(" · branche ", " · branch ") + (st.branch || ""),
        head + "<p>" + h(inst.subject) + "</p>" + '<div class="adm-actions">' + btn(T("Rechercher maintenant", "Check now"), "admUpdCheck()") + "</div>");
      out += updRun(run, d);
      if (!st.update_available) return out;
      var checks = (st.checks || []).map(function (c) {
        var lv = c.status === "ok" ? "ok" : (c.status === "echec" ? "crit" : "warn");
        return row(levelPill(lv) + " <b>" + h(c.label) + "</b>" + (c.level !== "bloquant" ? " " + pill("idle", c.level) : ""), h(c.detail), "");
      }).join("");
      out += card(T("Vérifications préalables", "Preliminary checks"), st.can_apply ? T("aucun blocage", "nothing blocking") : T("mise à jour en un clic refusée", "one-click update refused"), checks +
        (st.can_apply ? "" : '<div class="ui-note ui-note--danger" role="alert">' + h(T("Bloquant : ", "Blocking: ")) + h((st.blocking || []).join(" ; ")) + "</div>"));
      var cats = (st.changes || {}).categories || {};
      var cl = Object.keys(CAT_LABEL).filter(function (k) { return (cats[k] || []).length; }).map(function (k) {
        return "<details><summary>" + h(CAT_LABEL[k]) + " (" + cats[k].length + ")</summary><div class=\"adm-meta ui-mono\">" +
          cats[k].map(h).join("<br>") + "</div></details>";
      }).join("");
      var dep = st.deploy || {};
      out += card(T("Changements", "Changes"), (st.changes || {}).total + T((st.changes || {}).total > 1 ? " fichiers" : " fichier", (st.changes || {}).total === 1 ? " file" : " files"), cl +
        '<div class="adm-meta">' + h(T("Fichiers déployés : ", "Deployed files: ")) + h((dep.files || []).length) + T(" · console : ", " · console: ") + h(dep.console_files || 0) +
        T(" · services redémarrés : ", " · restarted services: ") + h(show(st.restarts)) + (st.restarts_manual && st.restarts_manual.length ? T(" · à redémarrer manuellement : ", " · to restart manually: ") + h(show(st.restarts_manual)) : "") + "</div>");
      out += card(T("Commits", "Commits"), "", (st.commits || []).slice(0, 40).map(function (c) {
        return row('<span class="ui-mono">' + h(c.short) + "</span> " + h(c.subject), h(c.author) + " · " + timeTag(c.date), "");
      }).join("") || stateEmpty(T("Aucun commit.", "No commit.")));
      if ((st.changelog || []).length)
        out += card(T("Extrait du CHANGELOG", "CHANGELOG excerpt"), "", '<pre class="adm-pre">' + h(st.changelog.join("\n")) + "</pre>");
      var t = st.tests || {};
      if (t.status && t.status !== "ok")
        out += card(T("Tests hors ligne du candidat", "Candidate offline tests"), t.status, '<pre class="adm-pre">' + h((t.tail || []).join("\n")) + "</pre>");
      var o = st.options || {}, mods = o.modules || [];
      ADM.updMods = mods;
      var opt = '<div class="adm-form">' +
        '<label class="adm-field adm-ask-check"><input type="checkbox" id="admUpdConsole"' + ((o.console || {}).default ? " checked" : "") +
          ((o.console || {}).available ? "" : " disabled") + "><span><b>" + h(T("Publier la console", "Publish the console")) + "</b><br><small>" + h((o.console || {}).detail) + "</small></span></label>" +
        '<label class="adm-field adm-ask-check"><input type="checkbox" id="admUpdRestart"' + ((o.restart || {}).default !== false ? " checked" : "") +
          "><span><b>" + h(T("Redémarrer les services concernés", "Restart the affected services")) + "</b><br><small>" + h((o.restart || {}).detail) + "</small></span></label>" +
        mods.map(function (m, i) {
          return '<label class="adm-field adm-ask-check"><input type="checkbox" id="admUpdMod' + i + '"' + (m.installable ? "" : " disabled") + "><span><b>" +
            h(T("Module ", "Module ") + m.name + T(" (révision ", " (revision ") + m.revision + ")") + "</b><br><small>" + h(m.detail) + "</small></span></label>";
        }).join("") + "</div>" +
        '<p class="adm-meta adm-help">' + h(T("Un module non coché n'est jamais installé. Les scripts numérotés ne sont jamais lancés. La mise à jour est revalidée par le service privilégié, puis appliquée avec retour arrière automatique en cas d'échec. Action en libre-service : motif et confirmation de la révision obligatoires, sans second administrateur.",
          "A module left unticked is never installed. Numbered scripts are never run. The update is revalidated by the privileged service, then applied with automatic rollback on failure. Self-service action: reason and revision confirmation required, no second administrator.")) + "</p>" +
        '<div class="adm-actions">' + btn(T("Préparer la mise à jour", "Prepare the update"), "admUpdPrepare()", "pri") + "</div>";
      out += card(T("Options et lancement", "Options and launch"), T("impact élevé", "elevated impact"), opt);
      return out;
    },

    appearance: function (d) {
      ADM.app = d; ADM.appLogo = "conserver";
      var def = d.defaults || {}, lim = d.limits || {}, labels = d.labels || {};
      var head = '<div class="adm-banner">' + (d.file_ok === false ? pill("danger", T("Fichier de configuration illisible : thème d'origine appliqué", "Configuration file unreadable: default theme applied")) : "") +
        pill("", d.updated_at ? T("Modifiée le ", "Changed on ") + fmtDate(d.updated_at) + T(" par ", " by ") + (d.updated_by || "") : T("Valeurs d'origine", "Default values")) +
        pill("info", T("Contraste minimal ", "Minimum contrast ") + lim.min_contrast + ":1 (WCAG AA)") + "</div>";
      var ident = '<div class="adm-form">' +
        field("admAppName", T("Nom de la console (", "Console name (") + lim.name_max + T(" caractères maximum)", " characters maximum)"), '<input id="admAppName" type="text" maxlength="' + h(lim.name_max) + '" placeholder="' + h(def.name) + '" value="' + h(d.name) + '" autocomplete="off">') +
        field("admAppSub", T("Sous-titre (", "Subtitle (") + lim.subtitle_max + T(" caractères maximum)", " characters maximum)"), '<input id="admAppSub" type="text" maxlength="' + h(lim.subtitle_max) + '" placeholder="' + h(def.subtitle) + '" value="' + h(d.subtitle) + '" autocomplete="off">') +
        field("admAppTheme", T("Thème par défaut", "Default theme"), '<select id="admAppTheme" class="ui-select">' + [["system", T("Système (préférence de l'appareil)", "System (device preference)")], ["dark", T("Sombre", "Dark")], ["light", T("Clair", "Light")]].map(function (t) {
          return '<option value="' + t[0] + '"' + (d.theme_default === t[0] ? " selected" : "") + ">" + h(t[1]) + "</option>";
        }).join("") + "</select>") + "</div>" +
        '<p class="adm-meta adm-help">' + h(T("Nom et sous-titre vides : valeurs d'origine (", "Empty name and subtitle: default values (")) + h(def.name) + ", " + h(def.subtitle) + "). " +
        h(T("Le choix personnel de thème d'un utilisateur reste prioritaire.", "A user's own theme choice always wins.")) + "</p>";
      var logo = '<div class="adm-row"><div class="adm-logo-box" id="admAppLogoBox">' + logoPreview() + "</div>" +
        '<div class="adm-main"><b>Logo</b><div class="adm-meta">' + h(T("PNG, JPEG ou WebP, ", "PNG, JPEG or WebP, ")) + Math.round((lim.logo_max_bytes || 0) / 1024) + T(" Ko maximum, ", " KB maximum, ") +
        h(lim.logo_min_px) + T(" à ", " to ") + h(lim.logo_max_px) + T(" px de côté. SVG refusé. Format contrôlé par le serveur sur la signature du fichier.", " px per side. SVG refused. Format checked by the server from the file signature.") +
        (d.logo_meta ? "<br>" + h(T("Actuel : ", "Current: ")) + h(d.logo_meta.type) + " " + h(d.logo_meta.width) + " x " + h(d.logo_meta.height) + " px" : "<br>" + h(T("Actuel : logo d'origine", "Current: default logo"))) + "</div></div>" +
        '<div class="adm-actions"><input id="admAppLogo" type="file" accept="image/png,image/jpeg,image/webp" aria-label="' + h(T("Choisir un logo", "Choose a logo")) + '" data-onchange="admAppLogo(this)">' +
        btn(T("Logo d'origine", "Default logo"), "admAppLogoReset()") + "</div></div>";
      var colors = ["dark", "light"].map(function (m) {
        var cur = (d.colors || {})[m] || {}, base = (def.colors || {})[m] || {};
        return '<h4 class="adm-key">' + h(m === "dark" ? T("Mode sombre", "Dark mode") : T("Mode clair", "Light mode")) + "</h4><div class=\"adm-colors\">" + Object.keys(base).map(function (k, n) {
          var v = cur[k] || base[k], id = "admAppC_" + m + "_" + n;
          return '<label class="adm-color" id="' + id + '_w" for="' + id + '"><input id="' + id + '" type="color" value="' + h(v) + '" data-oninput="admAppCheck()" aria-describedby="admAppContrast">' +
            "<span>" + h(labels[k] || k) + '<br><span class="ui-mono" id="' + id + '_v">' + h(v) + "</span>" + (cur[k] ? "" : T(" (origine)", " (default)")) + "</span></label>";
        }).join("") + "</div>";
      }).join("");
      var actions = '<div class="adm-actions">' + btn(T("Prévisualiser", "Preview"), "admAppPreview()") + btn(T("Annuler l'aperçu", "Cancel the preview"), "admAppEndPreview()") +
        btn(T("Vérifier et enregistrer", "Check and save"), "admAppSave()", "pri", ' id="admAppSaveBtn"') + btn(T("Rétablir les valeurs d'origine", "Restore the defaults"), "admAppReset()") + "</div>";
      return head + card(T("Identité", "Identity"), T("nom affiché, onglet du navigateur, en-tête", "displayed name, browser tab, header"), ident + logo) +
        card(T("Couleurs", "Colours"), T("variables du thème existant ; contrôle de lisibilité à la saisie", "existing theme variables; legibility check as you type"),
          colors + '<div id="admAppContrast" aria-live="polite">' + contrastHtml() + "</div>") +
        card(T("Appliquer", "Apply"), T("aperçu local, puis simulation, motif et journalisation", "local preview, then simulation, reason and logging"), actions +
          '<p class="adm-meta adm-help">' + h(T("L'aperçu ne s'applique qu'à cette page. L'enregistrement s'applique à tous les utilisateurs au prochain chargement de la console.", "The preview only applies to this page. Saving applies to all users at the next console load.")) + "</p>");
    },

    audit: function (d) {
      ADM.audit = d.entries || [];
      ADM.auditTotal = d.total;
      var evs = Object.keys(EVENT).map(function (k) { return '<option value="' + k + '"' + (ADM.auditev === k ? " selected" : "") + ">" + h(pick(EVENT, EVENT_EN, k)) + "</option>"; }).join("");
      return '<div class="adm-banner">' + pill(d.chain_ok ? "ok" : "danger", d.chain_ok ? T("Chaîne d'intégrité vérifiée", "Integrity chain verified") : T("Chaîne d'intégrité rompue à la ligne ", "Integrity chain broken at line ") + d.broken_at_line) +
        pill("", d.total + T(" entrée(s)", " entries")) + "</div>" +
        card(T("Journal d'audit de l'administration", "Administration audit log"), T("ajout seul · chaînage SHA-256 · copie GELF", "append-only · SHA-256 chain · GELF copy"),
          '<div class="adm-toolbar"><input id="admAuditQ" class="search ui-input" placeholder="' + h(T("Filtrer (compte, action, cible)", "Filter (account, action, target)")) + '" aria-label="' + h(T("Filtrer le journal", "Filter the log")) +
          '" data-oninput="admAuditFilter(this.value)" autocomplete="off" value="' + h(ADM.auditq) + '">' +
          '<select id="admAuditEv" class="ui-select" aria-label="' + h(T("Type d'événement", "Event type")) + '" data-onchange="admAuditEvent(this.value)"><option value="">' + h(T("Tous les événements", "All events")) + "</option>" + evs + "</select></div>" +
          '<div id="admAuditList">' + auditList() + "</div>");
    }
  };

  function paramForm(kind, spec, cur) {
    var keys = Object.keys(spec);
    return keys.map(function (k, n) {
      var s = spec[k], id = "admP_" + kind + "_" + n, inp;
      if (s.type === "enum") inp = '<select id="' + id + '" class="ui-select" aria-label="' + h(s.label || k) + '">' + s.values.map(function (v) { return '<option value="' + h(v) + '"' + (cur[k] === v ? " selected" : "") + ">" + h(v) + "</option>"; }).join("") + "</select>";
      else if (s.type === "int") inp = '<input id="' + id + '" class="ui-input" type="number" aria-label="' + h(s.label || k) + '" min="' + s.min + '" max="' + s.max + '" value="' + h(cur[k] || "") + '">';
      else inp = '<input id="' + id + '" class="ui-input" type="text" aria-label="' + h(s.label || k) + '" maxlength="500" value="' + h(cur[k] || "") + '">';
      var i = ref({ kind: kind, key: k, id: id });
      return row("<b>" + h(s.label || k) + '</b> <span class="ui-mono adm-key">' + h(k) + "</span>",
        h(T("Valeur actuelle : ", "Current value: ")) + h(cur[k] != null ? cur[k] : T("non définie dans ce fichier (valeur par défaut du service)", "not set in this file (service default)")) + (s.type === "int" ? h(T(" · bornes ", " · range ")) + s.min + T(" à ", " to ") + s.max : ""),
        inp + btn(T("Simuler", "Simulate"), "admParam(" + i + ")"));
    }).join("");
  }

  function detList() {
    var qv = ADM.detq.toLowerCase();
    var all = (ADM.dets || []).filter(function (x) { return !qv || String(x.title).toLowerCase().indexOf(qv) >= 0; });
    var ds = all.slice(0, 200);
    return (all.length > ds.length ? '<p class="ui-table-caption">' + h(T("Affichage de ", "Showing ") + ds.length + T(" sur ", " of ") + all.length + T(" détections : affiner le filtre.", " detections: refine the filter.")) + "</p>" : "") +
      (ds.map(function (x) {
        var i = ref(x), on = x.state === "ENABLED";
        return row(pill(on ? "ok" : "warn", on ? T("Active", "Enabled") : T("Désactivée", "Disabled")) + " " + h(x.title),
          h(T("Priorité ", "Priority ")) + h(x.priority) + (x.description ? " · " + h(x.description) : ""),
          btn(on ? T("Désactiver", "Disable") : T("Activer", "Enable"), "admDetToggle(" + i + ")"));
      }).join("") || stateEmpty(T("Aucune détection.", "No detection.")));
  }

  function auditFiltered() {
    var qv = ADM.auditq.toLowerCase(), ev = ADM.auditev;
    return (ADM.audit || []).filter(function (e) {
      if (ev && e.event !== ev) return false;
      return !qv || [e.actor, e.action, e.target, e.event, e.motif].join(" ").toLowerCase().indexOf(qv) >= 0;
    });
  }
  function auditList() {
    var all = auditFiltered(), es = all.slice(0, 300);
    if (!es.length) return stateEmpty(T("Aucune entrée.", "No entry."), (ADM.auditq || ADM.auditev) ? T("Aucune entrée ne correspond au filtre.", "No entry matches the filter.") : "");
    var cap = '<p class="ui-table-caption">' + h(T("Affichage de ", "Showing ") + es.length + T(" sur ", " of ") + all.length + T(" entrées lues", " entries read")) +
      (ADM.auditTotal != null && ADM.auditTotal > (ADM.audit || []).length ? h(T(" (le journal en contient ", " (the log holds ")) + h(ADM.auditTotal) + h(T(", seules les plus récentes sont chargées)", ", only the most recent are loaded)")) : "") + "</p>";
    return cap + '<div class="ui-tablewrap"><table class="ui-table ui-table--compact ui-table--cards"><thead><tr><th scope="col">' + h(T("Date", "Date")) + '</th><th scope="col">' + h(T("Événement", "Event")) +
      '</th><th scope="col">' + h(T("Action et cible", "Action and target")) + '</th><th scope="col">' + h(T("Compte", "Account")) + '</th><th scope="col">' + h(T("Résultat", "Result")) +
      '</th><th scope="col"><span class="ui-sr">' + h(T("Détail", "Detail")) + "</span></th></tr></thead><tbody>" + es.map(function (e) {
        var i = ref(e);
        return "<tr><td class=\"ui-cell-time\" data-label=\"" + h(T("Date", "Date")) + '">' + timeTag(e.ts) + '</td><td data-label="' + h(T("Événement", "Event")) + '">' + pill(EVENT_KIND[e.event] || "", pick(EVENT, EVENT_EN, e.event)) +
          '</td><td class="ui-cell-wrap" data-label="' + h(T("Action", "Action")) + '"><b>' + h(e.action) + '</b> <span class="ui-mono ui-cell-path" title="' + h(e.target) + '">' + h(e.target) + "</span></td>" +
          '<td data-label="' + h(T("Compte", "Account")) + '">' + h(e.actor) + (e.ip ? ' <span class="adm-meta">(' + h(e.ip) + ")</span>" : "") + '</td><td class="ui-cell-wrap" data-label="' + h(T("Résultat", "Result")) + '">' + h(e.result || "") + "</td>" +
          '<td class="ui-cell-actions">' + btn(T("Détail", "Detail"), "admAuditView(" + i + ")", "", ' aria-label="' + h(T("Détail de l'entrée n° ", "Detail of entry no. ") + e.seq) + '"') + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }

  /* ------------------------------------------------------------ apparence : contrôle de lisibilité (V12) */
  function ratio(a, b) {
    if (window.socAppearance && typeof window.socAppearance.contrast === "function") return window.socAppearance.contrast(a, b);
    function lum(hex) {
      var c = [1, 3, 5].map(function (i) {
        var v = parseInt(hex.substr(i, 2), 16) / 255;
        return v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
    }
    var x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
  }
  function appColors() {
    var d = ADM.app || {}, def = (d.defaults || {}).colors || {}, out = { dark: {}, light: {} };
    ["dark", "light"].forEach(function (m) {
      Object.keys(def[m] || {}).forEach(function (k, n) {
        var el = document.getElementById("admAppC_" + m + "_" + n);
        var v = el ? String(el.value || "").toLowerCase() : String((((d.colors || {})[m] || {})[k]) || "").toLowerCase();
        if (/^#[0-9a-f]{6}$/.test(v) && v !== def[m][k]) out[m][k] = v;
      });
    });
    return out;
  }
  /* Toutes les paires texte / fond, avec leur rapport. Même règle que le serveur : seules les paires touchant une couleur
     modifiée sont bloquantes ; les autres sont montrées pour information. */
  function contrastPairs(colors) {
    var d = ADM.app || {}, def = (d.defaults || {}).colors || {}, min = (d.limits || {}).min_contrast || (window.socAppearance && window.socAppearance.minContrast) || 4.5, out = [];
    ["dark", "light"].forEach(function (m) {
      var over = colors[m] || {}, eff = {};
      Object.keys(def[m] || {}).forEach(function (k) { eff[k] = over[k] || def[m][k]; });
      (d.pairs || []).forEach(function (p) {
        var fg = p.fg.charAt(0) === "#" ? p.fg : eff[p.fg], bg = eff[p.bg];
        if (!fg || !bg) return;
        var r = ratio(fg, bg), touched = !!(over[p.fg] || over[p.bg]);
        out.push({ mode: m, label: p.label, fg: fg, bg: bg, fgk: p.fg, bgk: p.bg, ratio: r, touched: touched, bad: touched && r < min, min: min });
      });
    });
    return out;
  }
  function contrastIssues(colors) {
    return contrastPairs(colors).filter(function (p) { return p.bad; }).map(function (p) {
      return (p.mode === "dark" ? T("Mode sombre", "Dark mode") : T("Mode clair", "Light mode")) + " : " + p.label + " = " + p.ratio.toFixed(2) + ":1";
    });
  }
  function contrastHtml() {
    if (!ADM.app) return "";
    var pairs = contrastPairs(appColors()), bad = pairs.filter(function (p) { return p.bad; }), min = pairs.length ? pairs[0].min : 4.5;
    var msg = bad.length ?
      '<div class="ui-note ui-note--danger" role="alert"><div><b>' + h(T("Lisibilité insuffisante : l'enregistrement est refusé.", "Legibility too low: saving is refused.")) + "</b><br>" +
        h(T("Texte et fond doivent atteindre ", "Text and background must reach ")) + min + h(T(":1. Une personnalisation sous ce seuil serait de toute façon ignorée par la console. À corriger :", ":1. A customisation below this threshold would be ignored by the console anyway. To fix:")) +
        "<ul>" + bad.map(function (p) { return "<li>" + h((p.mode === "dark" ? T("Mode sombre", "Dark mode") : T("Mode clair", "Light mode")) + " : " + p.label) + " = <b>" + p.ratio.toFixed(2) + ":1</b></li>"; }).join("") + "</ul></div></div>" :
      '<div class="ui-note ui-note--info">' + h(pairs.some(function (p) { return p.touched; }) ? T("Contrastes conformes pour les couleurs modifiées.", "Contrast is compliant for the changed colours.") : T("Aucune couleur modifiée : valeurs d'origine, conformes.", "No colour changed: default values, compliant.")) + "</div>";
    var table = '<details class="adm-section-note"><summary>' + h(T("Détail des paires texte / fond (", "Text / background pairs (")) + pairs.length + ")</summary>" +
      '<table class="adm-contrast"><thead><tr><th>' + h(T("Mode", "Mode")) + "</th><th>" + h(T("Paire", "Pair")) + "</th><th>" + h(T("Aperçu", "Sample")) + "</th><th>" + h(T("Rapport", "Ratio")) + "</th><th>" + h(T("Verdict", "Verdict")) + "</th></tr></thead><tbody>" +
      pairs.map(function (p) {
        return "<tr><td>" + h(p.mode === "dark" ? T("Sombre", "Dark") : T("Clair", "Light")) + "</td><td>" + h(p.label) + '</td><td><span class="adm-sample" style="color:' + h(p.fg) + ";background:" + h(p.bg) + '">Aa</span></td>' +
          '<td class="adm-ratio">' + p.ratio.toFixed(2) + ":1</td><td>" + pill(p.bad ? "danger" : (p.ratio >= p.min ? "ok" : "idle"), p.bad ? T("Insuffisant", "Too low") : (p.ratio >= p.min ? T("Conforme", "Compliant") : T("Hors périmètre (valeur d'origine)", "Not checked (default value)"))) + "</td></tr>";
      }).join("") + "</tbody></table></details>";
    return msg + table;
  }
  /* Marque les sélecteurs de couleur fautifs (aria-invalid) et désactive visuellement l'enregistrement. */
  function markContrast(colors) {
    var d = ADM.app || {}, def = (d.defaults || {}).colors || {}, bad = contrastPairs(colors).filter(function (p) { return p.bad; });
    ["dark", "light"].forEach(function (m) {
      Object.keys(def[m] || {}).forEach(function (k, n) {
        var el = document.getElementById("admAppC_" + m + "_" + n), w = document.getElementById("admAppC_" + m + "_" + n + "_w");
        var inv = bad.some(function (p) { return p.mode === m && (p.fgk === k || p.bgk === k); });
        if (el) { if (inv) el.setAttribute("aria-invalid", "true"); else el.removeAttribute("aria-invalid"); }
        if (w) w.classList.toggle("adm-color--bad", inv);
      });
    });
    var sb = document.getElementById("admAppSaveBtn");
    if (sb) { if (bad.length) { sb.setAttribute("aria-disabled", "true"); sb.title = T("Enregistrement impossible : contraste insuffisant", "Cannot save: contrast too low"); } else { sb.removeAttribute("aria-disabled"); sb.removeAttribute("title"); } }
  }
  function logoPreview() {
    var d = ADM.app || {}, l = ADM.appLogo;
    if (l && l.src) return '<img alt="' + h(T("Aperçu du nouveau logo", "Preview of the new logo")) + '" src="' + h(l.src) + '">';
    if (l === "origine" || !d.logo) return "<span>" + h(T("Logo d'origine", "Default logo")) + "</span>";
    return '<img alt="' + h(T("Logo actuel", "Current logo")) + '" src="' + h(d.logo.url) + '">';
  }
  function appParams() {
    var l = ADM.appLogo;
    return { name: val("admAppName"), subtitle: val("admAppSub"), theme_default: val("admAppTheme") || "system",
      colors: appColors(), logo: l && l.data ? { data: l.data } : (l === "origine" ? "origine" : "conserver") };
  }
  window.admAppCheck = function () {
    var d = ADM.app || {}, def = (d.defaults || {}).colors || {};
    ["dark", "light"].forEach(function (m) {
      Object.keys(def[m] || {}).forEach(function (k, n) {
        var el = document.getElementById("admAppC_" + m + "_" + n), lab = document.getElementById("admAppC_" + m + "_" + n + "_v");
        if (el && lab) lab.textContent = String(el.value || "").toLowerCase();
      });
    });
    var colors = appColors(), box = q("#admAppContrast");
    if (box) box.innerHTML = contrastHtml();
    markContrast(colors);
  };
  window.admAppLogo = function (el) {
    var f = el && el.files && el.files[0], lim = (ADM.app || {}).limits || {};
    if (!f) return;
    if ((lim.logo_types || []).indexOf(f.type) < 0) { note("err", T("Format refusé : PNG, JPEG ou WebP uniquement.", "Format refused: PNG, JPEG or WebP only.")); el.value = ""; return; }
    if (f.size > (lim.logo_max_bytes || 0)) { note("err", T("Logo trop volumineux (", "Logo too large (") + Math.round(lim.logo_max_bytes / 1024) + T(" Ko maximum).", " KB maximum).")); el.value = ""; return; }
    var rd = new FileReader();
    rd.onload = function () {
      var src = String(rd.result || "");
      ADM.appLogo = { src: src, data: src.split(",", 2)[1] || "" };
      var box = q("#admAppLogoBox"); if (box) box.innerHTML = logoPreview();
    };
    rd.onerror = function () { note("err", T("Lecture du fichier impossible.", "Cannot read the file.")); };
    rd.readAsDataURL(f);
  };
  window.admAppLogoReset = function () {
    ADM.appLogo = "origine";
    var el = document.getElementById("admAppLogo"); if (el) el.value = "";
    var box = q("#admAppLogoBox"); if (box) box.innerHTML = logoPreview();
  };
  window.admAppPreview = function () {
    var issues = contrastIssues(appColors());
    if (issues.length) note("warn", T("Aperçu affiché, mais l'enregistrement sera refusé : contraste insuffisant.", "Preview shown, but saving will be refused: contrast too low."));
    if (!window.socAppearance) { note("err", T("Module d'apparence indisponible.", "Appearance module unavailable.")); return; }
    var p = appParams(), cur = (ADM.app || {}).logo, l = ADM.appLogo;
    window.socAppearance.preview({ name: p.name, subtitle: p.subtitle, theme_default: p.theme_default, colors: p.colors,
      logo: l && l.src ? { src: l.src } : (l === "origine" ? null : cur) });
  };
  window.admAppEndPreview = function () { if (window.socAppearance) window.socAppearance.endPreview(); };
  window.admAppSave = function () {
    var issues = contrastIssues(appColors());
    if (issues.length) {
      var box = q("#admAppContrast");
      if (box) { box.innerHTML = contrastHtml(); try { box.scrollIntoView({ behavior: "smooth", block: "center" }); } catch (e) { /* ancien navigateur */ } }
      markContrast(appColors());
      note("err", T("Contraste insuffisant : corriger les couleurs signalées.", "Contrast too low: fix the highlighted colours."));
      return;
    }
    prepare("appearance_set", appParams(), "/admin/appearance");
  };
  window.admAppReset = function () { prepare("appearance_set", { reset: true }, "/admin/appearance"); };

  /* ------------------------------------------------------------ mises à jour : suivi */
  function updRun(run, d) {
    if (!run) return "";
    var steps = (run.steps || []).map(function (s) {
      var lv = s.status === "ok" ? "ok" : (s.status === "en_cours" || s.status === "avertissement" ? "warn" : "crit");
      return row(levelPill(lv) + " " + h(s.label), h(s.status) + (s.detail ? " · " + h(s.detail) : "") + " · " + timeTag(s.started), "");
    }).join("");
    var la = d.last_apply;
    var rb = la && la.prev_rev && ["terminee", "terminee_avec_avertissements", "interrompue"].indexOf(la.status) >= 0 && !d.in_progress;
    ADM.updRun = la;
    return card(run.kind === "rollback" ? T("Dernier retour arrière", "Last rollback") : T("Dernière mise à jour", "Last update"),
      pick(RUN_STATUS, RUN_STATUS_EN, run.status) + " · " + (run.requested_by || ""),
      '<p id="admUpdLive" class="adm-meta">' + (d.in_progress ? h(T("Opération en cours : suivi automatique.", "Operation running: automatic follow-up.")) : h(run.result || "")) + "</p>" +
      (run.target ? '<div class="adm-meta">' + h(T("Cible ", "Target ")) + h(String(run.target).slice(0, 12)) + (run.prev_rev ? h(T(" · révision précédente ", " · previous revision ")) + h(String(run.prev_rev).slice(0, 12)) : "") + "</div>" : "") +
      steps + (rb ? '<div class="adm-actions">' + btn(T("Retour arrière de la mise à jour ", "Roll back update ") + String(la.target || "").slice(0, 12), "admUpdRollback()") + "</div>" : ""));
  }
  function updPoll(d) {
    clearTimeout(ADM.updTimer);
    ADM.updPolling = !!(d && d.in_progress);
    if (ADM.updPolling && ADM.tab === "updates") ADM.updTimer = setTimeout(function () { if (ADM.tab === "updates") load("updates"); }, 4000);
  }
  window.admUpdOpen = function () {
    var a = q("#nav a[data-p='admin']"); if (!a) return;
    a.click();
    var i = TABS.map(function (t) { return t[0]; }).indexOf("updates"); if (i >= 0) window.admTab(i);
  };
  window.admUpdCheck = function () { prepare("update_check", {}); };
  window.admUpdPrepare = function () {
    var st = ((ADM.data.updates || {}).status || {}), av = st.available || {};
    var mods = (ADM.updMods || []).filter(function (m, i) { var el = document.getElementById("admUpdMod" + i); return el && el.checked && m.installable; })
      .map(function (m) { return m.id; });
    var c = document.getElementById("admUpdConsole"), r = document.getElementById("admUpdRestart");
    prepare("update_apply", { target: av.rev, console: !!(c && c.checked), restart: !!(r && r.checked), modules: mods });
  };
  window.admUpdRollback = function () { var run = ADM.updRun; if (run) prepare("update_rollback", { run_id: run.id }); };

  /* ------------------------------------------------------------ simulation puis confirmation */
  function prepare(action, params, path) {
    if (ADM.me && !ADM.me.writes_allowed) { note("err", T("Écritures d'administration refusées depuis ce réseau.", "Administration writes are refused from this network.")); return; }
    if (ADM.preparing) return;
    path = path || "/admin/action";
    ADM.preparing = true;
    post(path, { action: action, params: params, simulate: true }).then(function (r) {
      ADM.preparing = false;
      if (!r.ok) { note("err", humanErr(r)); return; }
      var p = r.preview || {}, fort = p.impact === "fort", eleve = p.impact === "eleve", conf = p.confirmation;
      ADM.prep = { action: action, params: params, preview: r.preview, label: r.label, path: path };
      ask({
        title: T("Simulation : ", "Simulation: ") + r.label,
        level: fort ? "fort" : (eleve ? "eleve" : "normal"),
        lead: fort ? T("Fort impact : cette demande sera soumise à la validation d'un second administrateur.", "High impact: this request will be submitted for a second administrator's approval.") :
          T("Exécution immédiate après confirmation. Rien n'a encore été modifié : ceci est une simulation.", "Runs immediately after confirmation. Nothing has been changed yet: this is a simulation."),
        before: p.before, after: p.after, effects: p.effects, warnings: p.warnings, refus: p.refus,
        motif: { id: "admMotif", min: 4 },
        check: conf ? { id: "admConfRead", label: T('J\'ai lu le plan et les vérifications', 'I have read the plan and the checks') } : null,
        rev: conf ? { id: "admConfRev", label: conf.label + " : " + conf.expected, expected: conf.expected } : null,
        okLabel: fort ? T("Soumettre à validation", "Submit for approval") : (eleve ? T("Lancer", "Run") : T("Confirmer l'action", "Confirm the action")),
        tone: (fort || eleve) ? "danger" : "primary",
        run: function (v) {
          var send = params;
          if (conf) { send = JSON.parse(JSON.stringify(params)); send.confirm = v.rev; send.plan_read = true; }
          return post(path, { action: action, params: send, motif: v.motif }).then(function (res) {
            return { ok: !!res.ok, error: humanErr(res), message: res.message || (res.pending ? T("Demande enregistrée.", "Request recorded.") : T("Action effectuée.", "Done.")) };
          });
        }
      }).then(function (done) {
        ADM.prep = null;
        if (!done) return;
        if (action === "appearance_set" && window.socAppearance) window.socAppearance.reload();
        load(ADM.tab);
      });
    }).catch(function (e) { ADM.preparing = false; note("err", netMsg(e)); });
  }
  window.admCancel = function () { ADM.prep = null; if (ASK) window.admAskNo(); };

  window.admTab = function (i) {
    var t = TABS[i]; if (!t) return;
    if (ADM.tab === "appearance" && t[0] !== "appearance") window.admAppEndPreview();
    clearTimeout(ADM.updTimer); ADM.updPolling = false;
    ADM.tab = t[0]; window.admCancel(); render();
    var b = document.getElementById("admTabB" + i); if (b) { try { b.focus(); } catch (e) { /* focus impossible */ } }
  };
  /* Flèches gauche et droite, Début et Fin entre rubriques (modèle d'onglets WAI-ARIA). */
  window.admTabKey = function (ev, i) {
    var k = ev && ev.key, n = TABS.length, j = -1;
    if (k === "ArrowRight") j = (i + 1) % n; else if (k === "ArrowLeft") j = (i + n - 1) % n; else if (k === "Home") j = 0; else if (k === "End") j = n - 1;
    if (j < 0) return;
    ev.preventDefault();
    window.admTab(j);
  };
  window.admDecide = function (i, decision) {
    var r = ADM.refs[i]; if (!r) return;
    var p = r.preview || {}, approve = decision === "approuver";
    ask({
      title: (approve ? T("Approuver et exécuter", "Approve and run") : T("Rejeter", "Reject")) + " : " + (r.label || r.action),
      level: approve ? "normal" : null,
      lead: approve ? T("La demande de " + r.requested_by + " sera exécutée immédiatement et revalidée avant exécution.", "The request from " + r.requested_by + " will run immediately and is revalidated first.") :
        T("La demande de " + r.requested_by + " sera rejetée ; elle ne pourra plus être exécutée.", "The request from " + r.requested_by + " will be rejected and can no longer run."),
      kv: [[T("Demandé par", "Requested by"), r.requested_by], [T("Motif de la demande", "Request reason"), r.motif]],
      before: p.before, after: p.after, effects: p.effects, warnings: p.warnings,
      motif: { id: "admDecMotif", min: 4, required: !approve, label: approve ? T("Motif de la décision (facultatif, journalisé)", "Decision reason (optional, logged)") : T("Motif du rejet (obligatoire, journalisé)", "Rejection reason (required, logged)") },
      okLabel: approve ? T("Approuver et exécuter", "Approve and run") : T("Rejeter la demande", "Reject the request"),
      tone: approve ? "primary" : "danger",
      run: function (v) {
        return post("/admin/decide", { id: r.id, decision: decision, motif: v.motif || "" }).then(function (res) {
          return { ok: !!res.ok, error: humanErr(res), message: res.message || (approve ? T("Demande approuvée.", "Request approved.") : T("Demande rejetée.", "Request rejected.")) };
        });
      }
    }).then(function (done) { if (done) { drawerCloseAll(); load("requests"); } });
  };
  window.admReqView = function (i) {
    var r = ADM.refs[i]; if (!r) return;
    var p = r.preview || {}, me = (ADM.me.user || "").toLowerCase(), mine = String(r.requested_by || "").toLowerCase() === me;
    var tl = [[r.requested_at, T("Demande déposée par ", "Request filed by ") + (r.requested_by || "?"), "--ui-dot:var(--sev-medium)"]];
    if (r.decided_by) tl.push([r.decided_at, T("Décision de ", "Decision by ") + r.decided_by + (r.decision_motif ? " : " + r.decision_motif : ""), "--ui-dot:var(--" + (r.status === "rejetee" ? "sev-critical" : "ok") + ")"]);
    if (r.execution) tl.push([r.execution.ts, T("Exécution : ", "Execution: ") + pick(STATUS, STATUS_EN, r.execution.status) + (r.execution.resultat ? " (" + r.execution.resultat + ")" : ""), "--ui-dot:var(--ok)"]);
    var body = '<section class="ui-drawer__section"><h3>' + h(T("Résumé", "Summary")) + "</h3>" + pill(STATUS_KIND[r.status] || "", pick(STATUS, STATUS_EN, r.status)) +
      '<dl class="ui-kv" style="margin-top:var(--sp-3)"><dt>' + h(T("Action", "Action")) + "</dt><dd>" + h(r.label || r.action) + "</dd><dt>" + h(T("Avant", "Before")) + "</dt><dd>" + h(show(p.before)) + "</dd><dt>" + h(T("Après", "After")) + "</dt><dd>" + h(show(p.after)) +
      "</dd><dt>" + h(T("Motif", "Reason")) + "</dt><dd>" + h(r.motif) + "</dd><dt>" + h(T("Expire le", "Expires on")) + "</dt><dd>" + timeTag(r.expires_ts) + "</dd></dl></section>" +
      '<section class="ui-drawer__section"><h3>' + h(T("Chronologie", "Timeline")) + '</h3><ul class="ui-timeline">' + tl.map(function (x) { return '<li style="' + h(x[2]) + '"><time>' + h(fmtDate(x[0])) + "</time>" + h(x[1]) + "</li>"; }).join("") + "</ul></section>" +
      '<section class="ui-drawer__section"><h3>' + h(T("Paramètres de la demande", "Request parameters")) + '</h3><pre class="adm-pre">' + h(JSON.stringify(r.params || {}, null, 2)) + "</pre></section>" +
      (p.effects && p.effects.length ? '<section class="ui-drawer__section"><h3>' + h(T("Effets attendus", "Expected effects")) + "</h3><ul>" + p.effects.map(function (x) { return "<li>" + h(x) + "</li>"; }).join("") + "</ul></section>" : "") +
      '<section class="ui-drawer__section"><h3>' + h(T("Tous les champs", "All fields")) + "</h3>" + kvList(r, {}, ["id", "action", "status", "requested_by", "requested_at", "decided_by", "decision_motif"], ["preview", "params"]) + "</section>";
    var foot = (r.status === "en_attente" && !(mine && !(ADM.data.requests || {}).self_approve)) ?
      btn(T("Rejeter", "Reject"), "admDecide(" + i + ",'rejeter')") + btn(T("Approuver", "Approve"), "admDecide(" + i + ",'approuver')", "pri") : "";
    drawerOpen({ title: r.label || r.action, sub: h(T("Demande n° ", "Request no. ") + (r.id || "")), body: body, foot: foot });
  };
  window.admAuditView = function (i) {
    var e = ADM.audit && ADM.audit[0] && ADM.refs[i]; if (!e) return;
    var rb = e.extra && e.extra.rollback, shown = {};
    Object.keys(e).forEach(function (k) { shown[k] = e[k]; });
    shown.event = pick(EVENT, EVENT_EN, e.event);          /* libellé lisible plutôt que le code */
    var labels = { seq: T("N° d'ordre", "Sequence no."), ts: T("Date", "Date"), actor: T("Compte", "Account"), ip: T("Adresse IP", "IP address"), event: T("Événement", "Event"), action: T("Action", "Action"),
      target: T("Cible", "Target"), motif: T("Motif", "Reason"), result: T("Résultat", "Result"), before: T("Avant", "Before"), after: T("Après", "After"), hash: T("Empreinte", "Hash"), prev: T("Empreinte précédente", "Previous hash") };
    drawerOpen({
      title: e.action + " · " + pick(EVENT, EVENT_EN, e.event), sub: h(T("Entrée n° ", "Entry no. ") + e.seq) + " · " + timeTag(e.ts),
      body: '<section class="ui-drawer__section"><h3>' + h(T("Détail complet", "Full detail")) + "</h3>" + kvList(shown, labels, ["seq", "ts", "event", "action", "target", "actor", "ip", "motif", "result", "before", "after"]) + "</section>",
      foot: rb && e.event === "execution" ? btn(T("Préparer le retour arrière", "Prepare the rollback"), "admRollback(" + ref(rb) + ")", "danger") : ""
    });
  };
  window.admSvcView = function (i) {
    var u = ADM.refs[i]; if (!u) return;
    drawerOpen({ title: u.unit, sub: levelPill(u.level), body: '<section class="ui-drawer__section"><h3>' + h(T("Détail complet", "Full detail")) + "</h3>" +
      kvList(u, { unit: T("Unité", "Unit"), description: T("Description", "Description"), active: T("État actif", "Active state"), sub: T("Sous-état", "Sub-state"), result: T("Résultat", "Result"),
        last_trigger: T("Dernier déclenchement", "Last trigger"), next: T("Prochain déclenchement", "Next trigger"), started: T("Démarré", "Started"), restartable: T("Redémarrable depuis la console", "Restartable from the console") },
        ["unit", "description", "active", "sub", "result", "last_trigger", "next", "started", "restartable"]) + "</section>",
      foot: u.restartable ? btn(T("Redémarrer", "Restart"), "admRestart(" + i + ")", "danger") : "" });
  };
  window.admRoleEdit = function (i) {
    var u = ADM.refs[i]; if (!u) return;
    var a = document.getElementById("admRoleUser"), b = document.getElementById("admRoleRole");
    if (a) a.value = u.user; if (b) b.value = u.role; if (b) b.focus();
  };
  window.admRoleSet = function () { prepare("role_set", { user: val("admRoleUser"), role: val("admRoleRole") }); };
  window.admFpAdd = function () {
    prepare("fp_add", { entity: val("admFpEnt"), tag: val("admFpTag"), title_sub: val("admFpSub"),
      ttl_days: parseInt(val("admFpTtl"), 10), justification: val("admFpJust") });
  };
  window.admFpRemove = function (i) { var r = ADM.refs[i]; if (r) prepare("fp_remove", { entity: r.entity }); };
  window.admSoarUnblock = function (i) { var r = ADM.refs[i]; if (r) prepare("soar_unblock", { ip: r.ip }); };
  window.admSoarBlock = function () { prepare("soar_block", { ip: val("admBlockIp") }); };
  window.admExclAdd = function () { prepare("soar_exclusion_add", { value: val("admExclVal") }); };
  window.admExclRemove = function (i) { var r = ADM.refs[i]; if (r) prepare("soar_exclusion_remove", { value: r.value }); };
  window.admParam = function (i) {
    var r = ADM.refs[i]; if (!r) return;
    prepare(r.kind === "soar" ? "soar_param" : "triage_param", { key: r.key, value: val(r.id) });
  };
  window.admDetToggle = function (i) { var x = ADM.refs[i]; if (x) prepare("detection_toggle", { id: x.id, enabled: x.state !== "ENABLED" }); };
  window.admDetFilter = function (v) { ADM.detq = String(v || ""); var el = q("#admDetList"); if (el) el.innerHTML = detList(); };
  window.admAuditFilter = function (v) { ADM.auditq = String(v || ""); ADM.refs = []; var el = q("#admAuditList"); if (el) el.innerHTML = auditList(); };
  window.admAuditEvent = function (v) { ADM.auditev = String(v || ""); ADM.refs = []; var el = q("#admAuditList"); if (el) el.innerHTML = auditList(); };
  window.admRestart = function (i) { var u = ADM.refs[i]; if (u) { drawerCloseAll(); prepare("service_restart", { unit: u.unit }); } };
  window.admRollback = function (i) { var rb = ADM.refs[i]; if (rb) { drawerCloseAll(); prepare(rb.action, rb.params || {}); } };

  /* démarrage : après l'affichage de l'application (connexion réussie ou session existante) */
  var appEl = q("#app");
  function started() { return appEl && appEl.style.display === "grid"; }
  if (started()) init();
  else if (appEl && window.MutationObserver) {
    var mo = new MutationObserver(function () { if (started()) { mo.disconnect(); init(); } });
    mo.observe(appEl, { attributes: true, attributeFilter: ["style"] });
  }
})();
