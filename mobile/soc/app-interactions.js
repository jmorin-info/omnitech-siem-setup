/* Console SOC : page « Réponse et interactions » (service omni-v5-reponse, /m/reponse/api/).
 * Réponse graduée avec validation humaine en 1 clic, actions temporaires (lever, prolonger),
 * confirmations utilisateur « Est-ce bien vous ? », signalements, brouillons de crise,
 * retour d'information à l'équipe infrastructure et journal d'audit.
 * MODE SIMULATION : le service n'exécute rien et n'envoie rien ; il journalise ce qui aurait été fait.
 * Compatible CSP stricte : aucun script en ligne, gestionnaires data-on* résolus par app-csp.js,
 * attributs limités à des indices entiers. Toutes les vérifications sont faites par le serveur.
 * Module autonome : il ajoute son entrée de navigation et sa section ; seul un <script> est à ajouter.
 *
 * Refonte du 21/12/2026 (lot 5) : composants communs (boutons, pastilles, états, tableau), confirmation unique
 * (window.socAsk de app-admin.js), formulaires conservés après un refus du serveur, verrou contre le double envoi,
 * pivots vers les entités et incidents, bouton Copier des brouillons, libellés français et anglais.
 */
(function () {
  "use strict";
  var API = "/m/reponse/api";
  var S = { etat: null, cat: null, tab: "valider", refs: [], data: {}, busy: false, prefill: null };
  var TABS = [["valider", "À valider"], ["actions", "Actions en cours"], ["proposer", "Proposer"], ["confirmations", "Confirmations"],
    ["signalements", "Signalements"], ["crise", "Crise"], ["infra", "Retour infra"], ["boite", "Boîte d'envoi"], ["journal", "Journal"]];
  var TAB_EN = { valider: "To approve", actions: "Active actions", proposer: "Propose", confirmations: "Confirmations", signalements: "Reports",
    crise: "Crisis", infra: "Infra feedback", boite: "Outbox", journal: "Audit log" };
  var LIB = { en_attente: "En attente", validee_simulee: "Validée (simulée)", refusee: "Refusée", expiree: "Expirée",
    active_simulee: "Active (simulée)", echeance_atteinte: "Échéance atteinte", annulee_auto: "Annulée à l'échéance",
    levee_simulee: "Levée", confirmee_legitime: "Confirmée par l'utilisateur", refutee: "Réfutée : compromission probable",
    sans_reponse: "Sans réponse", nouveau: "Nouveau", en_cours: "En cours", clos: "Clos", a_transmettre: "À transmettre",
    transmis: "Transmis", corrige: "Corrigé", risque_accepte: "Risque accepté", proposee: "Proposée",
    refusee_garde_fou: "Refusée (garde-fou)", refusee_plafond: "Refusée (plafond)" };
  var LIB_EN = { en_attente: "Pending", validee_simulee: "Approved (simulated)", refusee: "Refused", expiree: "Expired",
    active_simulee: "Active (simulated)", echeance_atteinte: "Deadline reached", annulee_auto: "Cancelled at deadline",
    levee_simulee: "Lifted", confirmee_legitime: "Confirmed by the user", refutee: "Denied: probable compromise",
    sans_reponse: "No answer", nouveau: "New", en_cours: "In progress", clos: "Closed", a_transmettre: "To hand over",
    transmis: "Handed over", corrige: "Fixed", risque_accepte: "Risk accepted", proposee: "Proposed",
    refusee_garde_fou: "Refused (safeguard)", refusee_plafond: "Refused (ceiling)" };
  var KIND = { en_attente: "warn", validee_simulee: "ok", refusee: "danger", expiree: "idle", active_simulee: "info", echeance_atteinte: "warn",
    annulee_auto: "idle", levee_simulee: "ok", confirmee_legitime: "ok", refutee: "danger", sans_reponse: "idle", nouveau: "warn",
    en_cours: "info", clos: "idle", a_transmettre: "warn", transmis: "info", corrige: "ok", risque_accepte: "warn", proposee: "info",
    refusee_garde_fou: "danger", refusee_plafond: "danger" };

  function T(fr, en) { return document.documentElement.lang === "en" ? en : fr; }
  function h(s) { return (s == null ? "" : String(s)).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function q(sel) { return document.querySelector(sel); }
  function val(id) { var el = document.getElementById(id); return el ? String(el.value || "").trim() : ""; }
  function lib(s) { return (document.documentElement.lang === "en" ? LIB_EN[s] : null) || LIB[s] || s || "—"; }
  function ref(o) { S.refs.push(o); return S.refs.length - 1; }
  /* Date : forme unique (locale, année et secondes) fournie par app-admin.js ; texte brut à défaut. */
  function when(v) { return window.socTime ? window.socTime(v) : h(v == null ? "—" : v); }
  function whenEpoch(e) { return when(Number(e)); }
  function note(k, t) { try { if (k === "ok") toastOk(t); else if (k === "warn") toastWarn(t); else toastErr(t); } catch (x) { /* toasts absents */ } }
  function pill(kind, text) { return '<span class="ui-pill' + (kind ? " ui-pill--" + kind : "") + '">' + h(text) + "</span>"; }
  function btn(label, handler, kind, attrs) {
    return '<button type="button" class="ui-btn' + (kind === "pri" ? " ui-btn--primary" : (kind === "danger" ? " ui-btn--danger" : "")) + '" data-onclick="' + handler + '"' + (attrs || "") + ">" + h(label) + "</button>";
  }
  function chip(s) { return pill(KIND[s] || "", lib(s)); }
  function stateEmpty(title, text) { return '<div class="ui-state"><div class="ui-state__title">' + h(title) + "</div>" + (text ? '<p class="ui-state__text">' + h(text) + "</p>" : "") + "</div>"; }
  function stateLoading() { return '<div class="ui-state ui-state--loading" aria-busy="true"><p class="ui-state__text">' + h(T("Chargement…", "Loading…")) + "</p></div>"; }
  function stateError(msg, retry) {
    return '<div class="ui-state ui-state--error" role="alert"><div class="ui-state__title">' + h(T("Données indisponibles", "Data unavailable")) + "</div>" +
      '<p class="ui-state__text">' + h(msg) + "</p>" + (retry ? '<div class="ui-state__actions">' + btn(T("Réessayer", "Retry"), retry, "pri") + "</div>" : "") + "</div>";
  }
  function errText(m) {
    m = String(m || "");
    var s = /^HTTP (\d+)$/.exec(m);
    if (m === "timeout") return T("le service n'a pas répondu à temps", "the service did not answer in time");
    return window.socErrText ? window.socErrText(s ? +s[1] : 0, s ? "" : m) : m;
  }
  /* Refus du service : phrase connue, sinon le texte ou le code renvoyé. */
  function humanErr(r) {
    var c = r && r.error;
    if (!c) return T("Refusé par le service.", "Refused by the service.");
    c = String(c);
    if (!/^[a-z0-9_]+$/.test(c)) return c;
    var t = errText(c);
    return t === errText("zz_unknown_zz") ? c : t;
  }

  /* La feuille app-admin.css est déclarée par index.html (intégrateur) ; à défaut elle est ajoutée ici. */
  (function ensureCss() {
    if (document.querySelector('link[href*="app-admin.css"]') || !document.head) return;
    var l = document.createElement("link");
    l.rel = "stylesheet"; l.href = "/soc/app-admin.css?v=2026122101";
    document.head.appendChild(l);
  })();

  function get(path) {
    var ctl = window.AbortController ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctl) ctl.abort(); }, 20000);
    return fetch(API + path, { credentials: "same-origin", headers: { Accept: "application/json" }, signal: ctl ? ctl.signal : undefined }).then(function (r) {
      clearTimeout(timer);
      if (r.status === 401) throw new Error("auth");
      return r.json().then(function (d) { if (!r.ok) { var er = new Error((d && d.error) || ("HTTP " + r.status)); er.status = r.status; throw er; } return d; },
        function (err) { if (!r.ok) { var er2 = new Error("HTTP " + r.status); er2.status = r.status; throw er2; } throw err; });
    }, function (e) { clearTimeout(timer); throw (e && e.name === "AbortError" ? new Error("timeout") : e); });
  }
  function post(path, body) {
    return fetch(API + path, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Omni-CSRF": (S.etat && S.etat.csrf) || "" }, body: JSON.stringify(body || {})
    }).then(function (r) { return r.json().then(function (d) { d = d || {}; d._status = r.status; return d; }); });
  }
  /* Réponse du service -> { ok, error, message } pour la boîte de confirmation. */
  function norm(msg) {
    return function (r) {
      if (r.ok === false || r._status >= 400) return { ok: false, error: humanErr(r) };
      return { ok: true, message: r.message || msg };
    };
  }
  function netFail(e) {
    return { ok: false, error: T("Service de réponse injoignable", "Response service unreachable") + (e && e.message && e.message !== "Failed to fetch" ? " (" + e.message + ")" : "") + "." };
  }
  /* Confirmation commune ; à défaut du module d'administration, confirm() natif (comportement d'avant). */
  function askUi(o) {
    if (window.socAsk) return window.socAsk(o);
    var ok = window.confirm(o.title + (o.lead ? "\n" + o.lead : ""));
    if (!ok) return Promise.resolve(false);
    return Promise.resolve(o.run ? o.run({}) : { ok: true }).then(function (r) { if (r && r.ok === false) { note("err", r.error); return false; } note("ok", (r && r.message) || ""); return true; });
  }
  /* Action sans confirmation (réversible, sans effet externe) : verrou, retour visible, rechargement seulement en cas de succès. */
  function quick(label, path, body, okMsg) {
    if (S.busy) return;
    S.busy = true;
    post(path, body).then(norm(okMsg)).catch(netFail).then(function (r) {
      S.busy = false;
      if (r.ok) { note("ok", r.message); load(S.tab); } else note("err", r.error);
    });
  }

  /* ------------------------------------------------------------ navigation et section */
  function navLabel() { return T("Réponse et interactions", "Response and interactions"); }
  function pageDesc() {
    return "<b>" + h(T("Réponse graduée et interactions", "Graded response and interactions")) + "</b> — " + h(T(
      "validation humaine en 1 clic, actions temporaires, confirmations « Est-ce bien vous ? », signalements, crise et retour infra. Mode simulation : rien n'est exécuté ni envoyé.",
      "one-click human approval, temporary actions, “Is this really you?” confirmations, reports, crisis and infra feedback. Simulation mode: nothing is run or sent."));
  }
  function setHeading() {
    var tt = q("#ptitle"); if (tt) tt.textContent = navLabel();
    var pd = q("#pdesc"); if (pd) pd.innerHTML = pageDesc();
  }
  function ensurePage() {
    if (!q("#p-interactions")) {
      var main = q("main") || document.body, sec = document.createElement("section");
      sec.className = "page"; sec.id = "p-interactions"; sec.setAttribute("aria-label", navLabel());
      main.appendChild(sec);
    }
    if (q("#nav a[data-p='interactions']")) return;
    var a = document.createElement("a");
    a.setAttribute("data-p", "interactions"); a.setAttribute("href", "#p=interactions"); a.setAttribute("role", "button");
    a.innerHTML = '<span class="ic"><svg class="svi"><use href="#i-alert"></use></svg></span><span class="ix-navlabel">' + h(navLabel()) + '</span><b class="navbadge" id="ixBadge" hidden></b>';
    var after = q("#nav a[data-p='soar']");
    if (after && after.parentNode) after.parentNode.insertBefore(a, after.nextSibling); else (q("#nav") || document.body).appendChild(a);
    a.addEventListener("click", function (ev) {
      ev.preventDefault();
      document.querySelectorAll("#nav a").forEach(function (x) { x.classList.toggle("on", x === a); });
      document.querySelectorAll(".page").forEach(function (s) { s.classList.toggle("on", s.id === "p-interactions"); });
      setHeading();
      render();
    });
    if ((location.hash || "").indexOf("p=interactions") >= 0) setTimeout(function () { a.click(); }, 60);
  }
  function badge() {
    var b = q("#ixBadge"), c = (S.etat && S.etat.compteurs) || {}, n = (c.en_attente || 0) + (c.signalements_ouverts || 0);
    if (b) { b.hidden = !n; b.textContent = n ? String(n) : ""; b.title = T("Demandes à valider et signalements ouverts", "Requests to approve and open reports"); }
  }
  /* Changement de langue : libellé du menu, titre, description et contenu de la page. */
  function onLang() {
    var l = q("#nav a[data-p='interactions'] .ix-navlabel"); if (l) l.textContent = navLabel();
    var sec = q("#p-interactions"); if (sec) sec.setAttribute("aria-label", navLabel());
    if (sec && sec.classList.contains("on")) { setHeading(); render(); }
  }
  if (typeof window.setLang === "function") {
    var prevSetLang = window.setLang;
    window.setLang = function () { var r = prevSetLang.apply(this, arguments); try { onLang(); } catch (e) { /* page absente */ } return r; };
  }

  /* ------------------------------------------------------------ rendu */
  function banner() {
    var e = S.etat || {}, sw = e.interrupteurs || {};
    return '<div class="ui-note ui-note--warn"><div><b>' + h(T("MODE SIMULATION", "SIMULATION MODE")) + "</b> — " +
      h(T("aucune action sur le SI, aucun message envoyé ; tout est journalisé (Graylog ", "no action on the IT system, no message sent; everything is logged (Graylog ")) + "<code>event_source:reponse</code>)." +
      '<div class="ix-switches">' + pill("", T("Compte : ", "Account: ") + (e.user || "") + " (" + (e.role || "") + ")") +
      (e.administrateur ? pill("info", T("valideur SOC", "SOC approver")) : "") +
      pill(e.separation ? "ok" : "warn", T("séparation demandeur / valideur : ", "requester / approver separation: ") + (e.separation ? T("oui", "yes") : T("non", "no"))) +
      pill("", T("valideurs : ", "approvers: ") + (e.validateurs == null ? "—" : e.validateurs)) +
      Object.keys(sw).map(function (k) { return pill("idle", k + " = " + sw[k]); }).join("") + "</div></div></div>";
  }
  function tabCount(k) {
    var c = (S.etat && S.etat.compteurs) || {};
    return k === "valider" ? (c.en_attente || 0) : (k === "signalements" ? (c.signalements_ouverts || 0) : 0);
  }
  /* la boîte d'envoi est réservée aux administrateurs SOC (la route répond 403 aux autres) */
  function tabOn(t) { return t[0] !== "boite" || !!(S.etat && S.etat.administrateur); }
  function tabs() {
    return '<div class="adm-tabs" role="tablist" aria-label="' + h(T("Rubriques de la réponse", "Response sections")) + '">' + TABS.map(function (t, i) {
      if (!tabOn(t)) return "";
      var sel = S.tab === t[0], n = tabCount(t[0]);
      return '<button type="button" role="tab" id="ixTabB' + i + '" class="adm-tab" aria-selected="' + sel + '" aria-controls="ixBody" tabindex="' + (sel ? 0 : -1) +
        '" data-onclick="ixTab(' + i + ')" data-onkeydown="ixTabKey(event,' + i + ')">' + h(document.documentElement.lang === "en" ? TAB_EN[t[0]] : t[1]) +
        (n ? ' <span class="adm-count">' + n + "</span>" : "") + "</button>";
    }).join("") + "</div>";
  }
  /* Met à jour les compteurs des rubriques sans reconstruire les onglets (le focus clavier est conservé). */
  function refreshCounts() {
    TABS.forEach(function (t, i) {
      var b = document.getElementById("ixTabB" + i); if (!b) return;
      var n = tabCount(t[0]), c = b.querySelector(".adm-count");
      if (n) { if (c) c.textContent = String(n); else b.insertAdjacentHTML("beforeend", ' <span class="adm-count">' + n + "</span>"); }
      else if (c && c.parentNode) c.parentNode.removeChild(c);
    });
  }
  function render() {
    var root = q("#p-interactions"); if (!root) return;
    var i = TABS.map(function (t) { return t[0]; }).indexOf(S.tab);
    root.innerHTML = '<div class="ix-wrap">' + banner() + tabs() + '<div id="ixBody" class="card" role="tabpanel" aria-labelledby="ixTabB' + i + '" tabindex="-1">' + stateLoading() + "</div></div>";
    load(S.tab);
  }
  function body(html) { var b = q("#ixBody"); if (b) b.innerHTML = html; }

  var LOADERS = {
    valider: function () { return get("/demandes").then(function (d) { S.data.demandes = d.demandes || []; return vValider(); }); },
    actions: function () { return get("/actions").then(function (d) { S.data.actions = d.actions || []; return vActions(); }); },
    proposer: function () { return Promise.resolve(vProposer()); },
    confirmations: function () { return get("/confirmations").then(function (d) { S.data.conf = d.confirmations || []; return vConf(); }); },
    signalements: function () { return get("/signalements").then(function (d) { S.data.sig = d.signalements || []; return vSig(); }); },
    crise: function () { return Promise.resolve(vCrise()); },
    infra: function () { return get("/retour-infra").then(function (d) { S.data.infra = d; return vInfra(); }); },
    boite: function () { return get("/boite-envoi").then(function (d) { S.data.boite = d; return vBoite(); }); },
    journal: function () { return get("/audit?limite=150").then(function (d) { S.data.audit = d; return vJournal(); }); }
  };
  function load(tab) {
    S.refs = [];
    var f = LOADERS[tab] || LOADERS.valider;
    get("/etat").then(function (e) {
      S.etat = e; badge();
      refreshCounts();
      return f();
    }).then(function (html) { if (S.tab === tab) body(html); }).catch(function (e) {
      if (e && e.message === "auth") { location.reload(); return; }
      if (S.tab === tab) body(stateError(errText(e && e.status ? "HTTP " + e.status : (e && e.message ? e.message : "erreur")), "ixRetry()"));
    });
  }
  window.ixRetry = function () { body(stateLoading()); load(S.tab); };

  /* Identifiant cliquable : ouvre le dossier de l'entité ou de l'incident (si la console le permet), sinon texte. */
  function pivot(kind, value) {
    if (value == null || value === "") return "";
    var can = kind === "incident" || typeof window.openEntity === "function";
    if (!can) return '<span class="ui-mono">' + h(value) + "</span>";
    return '<button type="button" class="adm-link ui-mono" title="' + h(kind === "incident" ? T("Ouvrir l'incident", "Open the incident") : T("Ouvrir le dossier de l'entité", "Open the entity file")) +
      '" data-onclick="ixPivot(' + ref({ k: kind, v: String(value) }) + ')">' + h(value) + "</button>";
  }
  window.ixPivot = function (i) {
    var p = S.refs[i]; if (!p) return;
    if (p.k === "incident") {
      var ok = false;
      try { ok = typeof window.socOpenCase === "function" && window.socOpenCase(p.v); } catch (e) { ok = false; }
      if (!ok) location.hash = "#p=incidents&case=" + encodeURIComponent(p.v);
      return;
    }
    if (typeof window.openEntity === "function") window.openEntity(p.v, String(p.v).split("\\").pop());
  };
  /* Cibles d'une demande ou d'une étape : compte, UPN, poste, IP, incident. */
  function targets(d) {
    var c = d.cibles || {}, out = [];
    [["compte", T("Compte", "Account")], ["upn", "UPN"], ["hote", T("Poste", "Host")], ["ip", "IP"]].forEach(function (x) {
      if (c[x[0]]) out.push(x[1] + " : " + pivot("entite", c[x[0]]));
    });
    if (d.incident) out.push(T("Incident", "Incident") + " : " + pivot("incident", d.incident));
    return out.join(" · ");
  }

  function etapes(d) {
    return '<ul class="ix-steps">' + (d.etapes || []).map(function (e) {
      return "<li>" + h(e.libelle) + " : <b class=\"ui-mono\">" + h(e.cible) + "</b> " + chip(e.statut) +
        (e.garde_fou ? ' <span class="adm-meta">' + h(e.garde_fou) + "</span>" : "") +
        (e.duree_h ? ' <span class="adm-meta">(' + h(e.duree_h) + T(" h, à échéance : ", " h, at deadline: ") + h(e.a_echeance) + ")</span>" : "") + "</li>";
    }).join("") + "</ul>" + ((d.manuelles || []).length ? '<div class="adm-meta">' + h(T("Étapes manuelles : ", "Manual steps: ")) + d.manuelles.map(h).join(" · ") + "</div>" : "");
  }
  function viewBtn(o, title) { return btn(T("Détail", "Detail"), "ixView(" + ref({ o: o, t: title }) + ")"); }

  function vValider() {
    var ds = S.data.demandes, adm = S.etat && S.etat.administrateur, now = Date.now() / 1000;
    var att = ds.filter(function (d) { return (d.statut || "en_attente") === "en_attente" && d.expire > now; });
    var hist = ds.filter(function (d) { return att.indexOf(d) < 0; }).slice(0, 30);
    return '<h3 class="ix-h">' + h(T("Demandes à valider", "Requests to approve")) + " (" + att.length + ")</h3>" + (att.length ? '<div class="ix-list">' + att.map(function (d) {
      var i = ref(d);
      return '<div class="ix-card ix-card--high"><div class="ix-head"><span class="ix-title">' + h(d.playbook || (d.etapes && d.etapes[0] && d.etapes[0].libelle) || d.action) +
        (d.niveau ? " · " + h(T("niveau ", "level ")) + h(d.niveau) : "") + "</span>" + pill("warn", T("En attente", "Pending")) + '<span class="ix-when">' + h(T("par ", "by ")) + h(d.demandeur) + " · " + when(d.cree_le) +
        " · " + h(T("expire ", "expires ")) + whenEpoch(d.expire) + '</span></div><div class="ix-meta">' + h(d.motif) + (d.contexte ? " · " + h(d.contexte) : "") +
        (targets(d) ? "<br>" + targets(d) : "") + "</div>" + etapes(d) +
        '<div class="ix-actions">' + (adm ?
          '<label for="ixDur' + i + '">' + h(T("Durée des actions temporaires (h)", "Duration of temporary actions (h)")) + '</label><input id="ixDur' + i + '" type="number" min="1" max="72" placeholder="' + h(T("défaut", "default")) + '">' +
          btn(T("Valider (simulation)", "Approve (simulation)"), "ixDecide(" + i + ",'valider')", "pri") + btn(T("Refuser", "Refuse"), "ixDecide(" + i + ",'refuser')") :
          '<span class="adm-meta">' + h(T("Validation réservée aux administrateurs SOC.", "Approval is reserved for SOC administrators.")) + "</span>") + viewBtn(d, d.playbook || d.action) + "</div></div>";
    }).join("") + "</div>" : stateEmpty(T("Aucune demande en attente", "No pending request"), T("Les demandes proposées par les analystes ou créées par un playbook apparaissent ici.", "Requests proposed by analysts or created by a playbook appear here."))) +
      '<h3 class="ix-h">' + h(T("Historique", "History")) + "</h3>" + (hist.length ? '<div class="ix-list">' + hist.map(function (d) {
        return '<div class="ix-card"><div class="ix-head"><span class="ix-title">' + h(d.playbook || d.action) + "</span>" + chip(d.statut || (d.utilise ? "validee_simulee" : "expiree")) +
          '<span class="ix-when">' + h(d.demandeur) + (d.valideur ? " → " + h(d.valideur) : "") + " · " + when(d.cree_le) + "</span></div>" + etapes(d) + '<div class="ix-actions">' + viewBtn(d, d.playbook || d.action) + "</div></div>";
      }).join("") + "</div>" : stateEmpty(T("Historique vide", "No history yet")));
  }
  function vActions() {
    var as = S.data.actions, adm = S.etat && S.etat.administrateur, now = Date.now() / 1000;
    return '<h3 class="ix-h">' + h(T("Actions temporaires", "Temporary actions")) + "</h3>" + (as.length ? '<div class="ix-list">' + as.map(function (a) {
      var i = ref(a), on = a.statut === "active_simulee" || a.statut === "echeance_atteinte";
      var reste = Math.max(0, Math.round((a.echeance_ts - now) / 60));
      return '<div class="ix-card' + (on ? " ix-card--high" : "") + '"><div class="ix-head"><span class="ix-title">' + h(a.libelle) + ' : ' + pivot("entite", a.cible) + "</span>" + chip(a.statut) +
        '<span class="ix-when">' + h(T("échéance ", "deadline ")) + whenEpoch(a.echeance_ts) + (on ? " (" + (reste > 120 ? Math.round(reste / 60) + " h" : reste + " min") + ")" : "") +
        T(" · à échéance : ", " · at deadline: ") + h(a.a_echeance) + "</span></div>" +
        '<div class="ix-actions">' + (on && adm ? '<label for="ixPro' + i + '">' + h(T("Prolonger de (heures)", "Extend by (hours)")) + '</label><input id="ixPro' + i + '" type="number" min="1" max="72" placeholder="' + h(T("heures", "hours")) + '">' +
          btn(T("Prolonger", "Extend"), "ixProlonger(" + i + ")") + btn(T("Lever maintenant", "Lift now"), "ixLever(" + i + ")", "pri") : "") + viewBtn(a, a.libelle) + "</div></div>";
    }).join("") + "</div>" : stateEmpty(T("Aucune action", "No action"), T("Les actions temporaires validées (blocage, désactivation…) sont suivies ici jusqu'à leur échéance.", "Approved temporary actions (block, disable…) are tracked here until their deadline.")));
  }
  function opts(obj, labelKey) { return Object.keys(obj || {}).map(function (k) { var v = obj[k]; return '<option value="' + h(k) + '">' + h(labelKey ? v[labelKey] : v) + "</option>"; }).join(""); }
  function fld(id, label, inner, wide) { return '<label class="adm-field' + (wide ? " adm-field--wide" : "") + '" for="' + id + '"><span>' + h(label) + "</span>" + inner + "</label>"; }
  function inp(id, max, extra) { return '<input id="' + id + '" class="ui-input" maxlength="' + max + '" autocomplete="off"' + (extra || "") + ">"; }
  function sel(id, optsHtml) { return '<select id="' + id + '" class="ui-select">' + optsHtml + "</select>"; }
  function pv(v) { return v ? ' value="' + h(v) + '"' : ""; }
  function vProposer() {
    var c = S.cat || {}, p = S.prefill || {}, pre = !!(p.compte || p.upn || p.hote || p.ip || p.incident);
    S.prefill = null;
    return '<h3 class="ix-h">' + h(T("Proposer un playbook gradué", "Propose a graded playbook")) + "</h3>" +
      (pre ? '<div class="ui-note ui-note--info">' + h(T("Formulaire prérempli depuis le contexte ouvert : vérifier chaque champ avant de créer la demande.", "Form prefilled from the open context: check every field before creating the request.")) + "</div>" : "") + '<div class="ix-form">' +
      fld("ixPb", T("Playbook", "Playbook"), sel("ixPb", opts(c.playbooks, "libelle"))) +
      fld("ixNiv", T("Niveau", "Level"), sel("ixNiv", '<option value="1">' + h(T("1 — Vérifier", "1 — Check")) + '</option><option value="2" selected>' + h(T("2 — Contenir (réversible)", "2 — Contain (reversible)")) +
        '</option><option value="3">' + h(T("3 — Contenir fortement", "3 — Contain strongly")) + "</option>")) +
      fld("ixCpt", T("Compte (sAMAccountName)", "Account (sAMAccountName)"), inp("ixCpt", 64, pv(p.compte))) + fld("ixUpn", "UPN", inp("ixUpn", 120, pv(p.upn))) +
      fld("ixHote", T("Poste", "Host"), inp("ixHote", 64, pv(p.hote))) + fld("ixIp", T("IP publique", "Public IP"), inp("ixIp", 45, pv(p.ip))) +
      fld("ixInc", T("Incident ou alerte", "Incident or alert"), inp("ixInc", 80, pv(p.incident))) +
      fld("ixMotif", T("Motif (obligatoire)", "Reason (required)"), inp("ixMotif", 300, ' aria-describedby="ixFormErr" aria-required="true"' + pv(p.motif)), true) +
      '<div id="ixFormErr" class="ix-err" role="alert" style="grid-column:1/-1"></div>' +
      '<div class="ui-btn-row" style="grid-column:1/-1">' + btn(T("Créer la demande", "Create the request"), "ixPropose()", "pri") + "</div></div>" +
      '<p class="adm-meta">' + h(T("Chaque étape passe les garde-fous ; une étape refusée est affichée et jamais exécutée. Les valideurs sont prévenus (notification simulée).", "Every step goes through the safeguards; a refused step is shown and never run. Approvers are notified (simulated notification).")) + "</p>";
  }
  function vConf() {
    var c = S.cat || {}, cs = S.data.conf, adm = S.etat && S.etat.administrateur;
    return '<h3 class="ix-h">' + h(T("Demander une confirmation « Est-ce bien vous ? »", "Ask for an “Is this really you?” confirmation")) + '</h3><div class="ix-form">' +
      fld("ixCType", T("Type", "Type"), sel("ixCType", opts(c.confirmations, "libelle"))) +
      fld("ixCCpt", T("Compte ou UPN", "Account or UPN"), inp("ixCCpt", 120)) + fld("ixCPays", T("Pays", "Country"), inp("ixCPays", 60)) +
      fld("ixCIp", "IP", inp("ixCIp", 45)) + fld("ixCDet", T("Détail", "Detail"), inp("ixCDet", 120)) + fld("ixCInc", T("Incident", "Incident"), inp("ixCInc", 80)) +
      '<div class="ui-btn-row" style="grid-column:1/-1">' + btn(T("Créer (message rendu, non envoyé)", "Create (message rendered, not sent)"), "ixConfirm()", "pri") + "</div></div>" +
      '<h3 class="ix-h">' + h(T("Confirmations", "Confirmations")) + "</h3>" + (cs.length ? '<div class="ix-list">' + cs.map(function (x) {
        var i = ref(x);
        return '<div class="ix-card' + (x.statut === "refutee" ? " ix-card--crit" : "") + '"><div class="ix-head"><span class="ix-title">' + h(x.libelle) + " : " + pivot("entite", x.compte) + "</span>" + chip(x.statut) +
          '<span class="ix-when">' + h(T("canal ", "channel ")) + h(x.canal) + " · " + when(x.cree_le) + '</span></div><div class="ix-meta">' + h(x.question) +
          (x.qualification ? "<br><b>" + h(T("Qualification :", "Qualification:")) + "</b> " + h(x.qualification) : "") + (x.escalade ? " · " + h(T("escalade : demande ", "escalation: request ")) + h(x.escalade) : "") + "</div>" +
          '<div class="ix-actions">' + (adm && x.canal === "appel" && x.statut === "en_attente" ? '<span class="adm-meta">' + h(T("Réponse recueillie par téléphone :", "Answer collected by phone:")) + "</span>" +
            btn(T("Oui, c'était lui", "Yes, it was them"), "ixAppel(" + i + ",'oui')") + btn(T("Non, ce n'était pas lui", "No, it was not them"), "ixAppel(" + i + ",'non')", "danger") : "") + btn(T("Proposer une réponse", "Propose a response"), "ixRespondRow(" + i + ",'conf')") + viewBtn(x, x.libelle) + "</div></div>";
      }).join("") + "</div>" : stateEmpty(T("Aucune confirmation", "No confirmation")));
  }
  function vSig() {
    var ss = S.data.sig;
    return '<p class="adm-meta">' + h(T("Formulaire utilisateur : ", "User form: ")) + '<a href="/m/reponse/signaler" target="_blank" rel="noopener">/m/reponse/signaler</a>' + h(T(" (ouverture selon REPONSE_SIGNALEMENT).", " (availability depends on REPONSE_SIGNALEMENT).")) + "</p>" +
      (ss.length ? '<div class="ix-list">' + ss.map(function (s) {
        var i = ref(s);
        return '<div class="ix-card' + (s.priorite === "P1" ? " ix-card--high" : "") + '"><div class="ix-head">' + pill(s.priorite === "P1" ? "danger" : "info", s.priorite) + '<span class="ix-title">' + h(s.reference) + " · " + h(s.libelle) + "</span>" + chip(s.statut) +
          '<span class="ix-when">' + h(s.declarant || T("anonyme", "anonymous")) + " · " + h(s.poste || "") + " · " + when(s.cree_le) + '</span></div><div class="ix-meta">' + h(s.description) +
          ((s.notes || []).length ? "<br>" + s.notes.map(function (n) { return h(n.le + " " + n.par + " : " + n.texte); }).join("<br>") : "") + "</div>" +
          '<div class="ix-actions"><input id="ixSN' + i + '" type="text" maxlength="300" aria-label="' + h(T("Note de suivi", "Follow-up note")) + '" placeholder="' + h(T("Note de suivi", "Follow-up note")) + '">' +
          btn(T("Passer en cours", "Mark in progress"), "ixSig(" + i + ",'en_cours')") + btn(T("Clore", "Close"), "ixSig(" + i + ",'clos')", "pri") + btn(T("Proposer une réponse", "Propose a response"), "ixRespondRow(" + i + ",'sig')") + viewBtn(s, s.reference) + "</div></div>";
      }).join("") + "</div>" : stateEmpty(T("Aucun signalement", "No report"), T("Les signalements de collaborateurs (hameçonnage, comportement suspect) arrivent ici.", "Staff reports (phishing, suspicious behaviour) arrive here.")));
  }
  function vCrise() {
    var c = (S.cat && S.cat.crise) || {};
    return '<h3 class="ix-h">' + h(T("Brouillons de communication de crise", "Crisis communication drafts")) + '</h3><div class="ix-form">' +
      fld("ixCrSc", T("Scénario", "Scenario"), sel("ixCrSc", opts(c))) + fld("ixCrSv", T("Services touchés", "Affected services"), inp("ixCrSv", 200)) +
      fld("ixCrCo", T("Consignes particulières", "Specific instructions"), inp("ixCrCo", 300), true) +
      '<div id="ixCrErr" class="ix-err" role="alert" style="grid-column:1/-1"></div>' +
      '<div class="ui-btn-row" style="grid-column:1/-1">' + btn(T("Générer les brouillons", "Generate the drafts"), "ixCrise()", "pri") + "</div></div>" +
      '<div id="ixCrOut" aria-live="polite"></div><p class="adm-meta">' + h(T("Aucun envoi : copier les textes dans le canal de crise (prévoir un canal hors bande si la messagerie est touchée).", "Nothing is sent: copy the texts into the crisis channel (plan an out-of-band channel if messaging is affected).")) + "</p>";
  }
  function vInfra() {
    var r = S.data.infra || {};
    return '<h3 class="ix-h">' + h(T("Retour d'information à l'équipe infrastructure", "Feedback to the infrastructure team")) + '</h3><p class="adm-meta">' + h(T("Calculé le ", "Computed on ")) + when(r.genere_le) + h(T(" · sources : ", " · sources: ")) +
      Object.keys(r.sources || {}).map(function (k) { return h(k) + " " + h(r.sources[k]); }).join(" · ") + (r.soar_ip_bloquees != null ? h(T(" · IP bloquées par le SOAR : ", " · IPs blocked by SOAR: ")) + h(r.soar_ip_bloquees) : "") + "</p>" +
      ((r.sections || []).length ? (r.sections || []).map(function (s) {
        return '<h3 class="ix-h">' + h(s.titre) + " (" + s.items.length + ")</h3>" + (s.note ? '<p class="adm-meta">' + h(s.note) + "</p>" : "") + '<div class="ix-list">' + s.items.map(function (it) {
          var i = ref(it);
          return '<div class="ix-card"><div class="ix-head"><span class="ix-title ui-mono">' + h(it.sujet) + "</span>" + chip(it.suivi && it.suivi.statut) + '</div><div class="ix-meta">' + h(it.constat) + " → " + h(it.action) +
            '</div><div class="ix-actions">' + btn(T("Marquer transmis", "Mark as handed over"), "ixInfra(" + i + ",'transmis')") + btn(T("Marquer corrigé", "Mark as fixed"), "ixInfra(" + i + ",'corrige')", "pri") +
            btn(T("Accepter le risque", "Accept the risk"), "ixInfra(" + i + ",'risque_accepte')") + viewBtn(it, it.sujet) + "</div></div>";
        }).join("") + "</div>";
      }).join("") : stateEmpty(T("Rien à signaler", "Nothing to report")));
  }
  /* boîte d'envoi (administrateurs) : les messages que le service enverrait, relisibles et copiables */
  function vBoite() {
    var b = S.data.boite || {}, ms = b.messages || [];
    return '<h3 class="ix-h">' + h(T("Boîte d'envoi", "Outbox")) + " (" + ms.length + ")</h3>" +
      '<p class="adm-meta">' + h(T("Mode ", "Mode ")) + h(b.mode || T("simulation", "simulation")) + h(T(" : ces messages sont rendus et journalisés, jamais envoyés. Les 100 plus récents.", ": these messages are rendered and logged, never sent. The 100 most recent.")) + "</p>" +
      (ms.length ? '<div class="ix-list">' + ms.map(function (m) {
        var i = ref({ name: String(m.sujet || ""), text: String(m.texte || "") });
        return '<div class="ix-card"><div class="ix-head"><span class="ix-title">' + h(m.sujet) + "</span>" + pill("idle", (m.canal || "") + (m.envoye ? T(" · envoyé", " · sent") : T(" · non envoyé", " · not sent"))) +
          '<span class="ix-when">' + h(m.cree_le) + '</span></div><div class="ix-meta">' + h(T("À : ", "To: ")) + h((m.destinataires || []).join(", ")) + (m.lien ? " · " + h(T("lien : ", "link: ")) + h(m.lien) : "") + (m.ref ? " · " + h(T("réf. ", "ref. ")) + h(m.ref) : "") + "</div>" +
          '<pre class="adm-pre">' + h(m.texte) + '</pre><div class="ix-actions">' + btn(T("Copier le message", "Copy the message"), "ixCopy(" + i + ")") + "</div></div>";
      }).join("") + "</div>" : stateEmpty(T("Boîte d'envoi vide", "Outbox empty"), T("Aucun message n'a été rendu par le service.", "The service has not rendered any message.")));
  }
  function vJournal() {
    var a = S.data.audit || {}, es = a.entrees || [];
    return '<div class="adm-banner">' + pill(a.chaine_ok ? "ok" : "danger", a.chaine_ok ? T("Chaîne d'audit intacte", "Audit chain intact") : T("Chaîne d'audit ROMPUE ligne ", "Audit chain BROKEN at line ") + (a.rupture_ligne == null ? "" : a.rupture_ligne)) +
      pill("", (a.total == null ? es.length : a.total) + T(" entrées", " entries")) + "</div>" +
      (es.length ? '<p class="ui-table-caption">' + h(T("Affichage des ", "Showing the ")) + es.length + h(T(" entrées les plus récentes sur ", " most recent entries out of ")) + h(a.total == null ? es.length : a.total) + "</p>" +
        '<div class="ui-tablewrap"><table class="ui-table ui-table--compact ui-table--cards"><thead><tr><th scope="col">' + h(T("Date", "Date")) + '</th><th scope="col">' + h(T("Étape", "Step")) + '</th><th scope="col">' + h(T("Action et cible", "Action and target")) +
        '</th><th scope="col">' + h(T("Demandeur → valideur", "Requester → approver")) + '</th><th scope="col">' + h(T("Aurait fait", "Would have done")) + '</th><th scope="col"><span class="ui-sr">' + h(T("Détail", "Detail")) + "</span></th></tr></thead><tbody>" +
        es.map(function (e) {
          return '<tr><td class="ui-cell-time" data-label="' + h(T("Date", "Date")) + '">' + when(e.ts) + '</td><td data-label="' + h(T("Étape", "Step")) + '">' + pill("idle", e.etape || "—") + '</td><td class="ui-cell-wrap" data-label="' + h(T("Action", "Action")) +
            '"><span class="ui-mono"><b>' + h(e.action) + "</b> " + h(e.cible) + '</span></td><td data-label="' + h(T("Acteurs", "Actors")) + '">' + h(e.demandeur || "") + (e.valideur ? " → " + h(e.valideur) : "") +
            '</td><td class="ui-cell-wrap" data-label="' + h(T("Aurait fait", "Would have done")) + '">' + h(e.aurait_fait || "") + '</td><td class="ui-cell-actions">' + viewBtn(e, e.action) + "</td></tr>";
        }).join("") + "</tbody></table></div>" : stateEmpty(T("Journal vide", "Empty log")));
  }

  /* ------------------------------------------------------------ gestionnaires (fonctions globales) */
  window.ixTab = function (i) {
    if (!TABS[i]) return;
    S.tab = TABS[i][0]; render();
    var b = document.getElementById("ixTabB" + i); if (b) { try { b.focus(); } catch (e) { /* focus impossible */ } }
  };
  window.ixTabKey = function (ev, i) {
    var k = ev && ev.key, n = TABS.length, j = -1;
    if (k === "ArrowRight") j = (i + 1) % n; else if (k === "ArrowLeft") j = (i + n - 1) % n; else if (k === "Home") j = 0; else if (k === "End") j = n - 1;
    var guard = n; while (j >= 0 && !tabOn(TABS[j]) && guard-- > 0) j = (k === "ArrowLeft" || k === "End") ? (j + n - 1) % n : (j + 1) % n;
    if (j < 0) return;
    ev.preventDefault();
    window.ixTab(j);
  };
  window.ixView = function (i) {
    var r = S.refs[i]; if (!r || !window.socDetail) return;
    window.socDetail(r.t || T("Détail", "Detail"), "", r.o, {}, ["id", "reference", "playbook", "action", "libelle", "statut", "demandeur", "valideur", "motif", "cible", "compte", "cree_le", "expire", "echeance_ts"]);
  };
  /* formulaire « Proposer » prérempli à partir d'une ligne (confirmation, signalement) */
  window.ixRespondRow = function (i, kind) {
    var r = S.refs[i]; if (!r) return;
    var ctx = kind === "sig" ? { hote: r.poste, motif: T("Signalement ", "Report ") + (r.reference || "") } : { compte: r.compte, incident: r.incident, motif: T("Confirmation ", "Confirmation ") + (r.libelle || "") };
    window.socRespond(ctx);
  };
  /* Point d'entrée public : le panneau d'un incident ou d'une entité appelle socRespond({compte, upn, hote, ip, incident, motif})
   * pour ouvrir cette page sur « Proposer », champs préremplis. Rien n'est envoyé : l'analyste relit puis crée la demande. */
  window.socRespond = function (ctx) {
    S.prefill = ctx || {}; S.tab = "proposer";
    var a = q("#nav a[data-p='interactions']");
    if (a) a.click(); else note("warn", T("Le service de réponse n'est pas disponible pour ce compte.", "The response service is not available for this account."));
  };
  window.ixDecide = function (i, decision) {
    var d = S.refs[i]; if (!d) return;
    var ok = decision === "valider", dur = parseFloat(val("ixDur" + i)) || null;
    askUi({
      title: (ok ? T("Valider", "Approve") : T("Refuser", "Refuse")) + " : " + (d.playbook || d.action || ""),
      level: ok ? "eleve" : null,
      lead: ok ? T("Mode simulation : rien n'est exécuté sur le SI, l'exécution est journalisée comme « aurait fait ».", "Simulation mode: nothing runs on the IT system; the execution is logged as “would have done”.") :
        T("La demande sera refusée et ne pourra plus être exécutée.", "The request will be refused and can no longer run."),
      kv: [[T("Demandeur", "Requester"), d.demandeur], [T("Motif", "Reason"), d.motif], [T("Niveau", "Level"), d.niveau], [T("Durée des actions temporaires", "Temporary action duration"), dur ? dur + " h" : T("par défaut", "default")]],
      effects: (d.etapes || []).map(function (e) { return e.libelle + " : " + e.cible; }),
      okLabel: ok ? T("Valider (simulation)", "Approve (simulation)") : T("Refuser la demande", "Refuse the request"), tone: ok ? "primary" : "danger",
      run: function () { return post("/demandes/" + d.id + "/decision", { decision: decision, duree_h: dur }).then(norm(ok ? T("Validation simulée enregistrée", "Simulated approval recorded") : T("Refus enregistré", "Refusal recorded"))).catch(netFail); }
    }).then(function (done) { if (done) { if (window.admDrawerClose) window.admDrawerClose(); load(S.tab); } });
  };
  window.ixLever = function (i) {
    var a = S.refs[i]; if (!a) return;
    askUi({
      title: T("Lever maintenant : ", "Lift now: ") + a.libelle, level: "normal",
      lead: T("L'action temporaire sera levée avant son échéance.", "The temporary action will be lifted before its deadline."),
      kv: [[T("Cible", "Target"), a.cible], [T("Échéance", "Deadline"), window.socDateText ? window.socDateText(Number(a.echeance_ts)) : a.echeance_ts], [T("À l'échéance", "At deadline"), a.a_echeance]],
      okLabel: T("Lever l'action", "Lift the action"), tone: "primary",
      run: function () { return post("/actions/" + a.id, { operation: "lever" }).then(norm(T("Levée simulée enregistrée", "Simulated lift recorded"))).catch(netFail); }
    }).then(function (done) { if (done) load(S.tab); });
  };
  window.ixProlonger = function (i) {
    var a = S.refs[i]; if (!a) return;
    var hrs = parseFloat(val("ixPro" + i)) || 0;
    if (hrs < 1) { var f = document.getElementById("ixPro" + i); if (f) { f.setAttribute("aria-invalid", "true"); try { f.focus(); } catch (e) { /* focus impossible */ } } note("warn", T("Indiquer la durée de prolongation en heures (1 à 72).", "Enter the extension in hours (1 to 72).")); return; }
    askUi({
      title: T("Prolonger : ", "Extend: ") + a.libelle, level: "eleve",
      lead: T("L'action restera active plus longtemps que prévu.", "The action will stay active longer than planned."),
      kv: [[T("Cible", "Target"), a.cible], [T("Prolongation", "Extension"), hrs + " h"], [T("Échéance actuelle", "Current deadline"), window.socDateText ? window.socDateText(Number(a.echeance_ts)) : a.echeance_ts]],
      okLabel: T("Prolonger", "Extend"), tone: "danger",
      run: function () { return post("/actions/" + a.id, { operation: "prolonger", duree_h: hrs }).then(norm(T("Prolongation enregistrée", "Extension recorded"))).catch(netFail); }
    }).then(function (done) { if (done) load(S.tab); });
  };
  function formErr(id, msg, field) {
    var b = document.getElementById(id);
    if (b) b.innerHTML = '<div class="ui-note ui-note--danger">' + h(msg) + "</div>";
    var f = field && document.getElementById(field);
    if (f) { f.setAttribute("aria-invalid", "true"); try { f.focus(); } catch (e) { /* focus impossible */ } }
  }
  function formClear(ids) { ids.forEach(function (id) { var el = document.getElementById(id); if (el) { el.value = ""; el.removeAttribute("aria-invalid"); } }); }
  window.ixPropose = function () {
    var box = document.getElementById("ixFormErr"); if (box) box.innerHTML = "";
    var m = document.getElementById("ixMotif"); if (m) m.removeAttribute("aria-invalid");
    if (!val("ixMotif")) { formErr("ixFormErr", T("Le motif est obligatoire : indiquer pourquoi cette réponse est proposée.", "The reason is required: say why this response is proposed."), "ixMotif"); return; }
    var pbSel = document.getElementById("ixPb"), pbName = pbSel && pbSel.options[pbSel.selectedIndex] ? pbSel.options[pbSel.selectedIndex].text : val("ixPb");
    var body = { playbook: val("ixPb"), niveau: parseInt(val("ixNiv"), 10), motif: val("ixMotif"), incident: val("ixInc"),
      cibles: { compte: val("ixCpt"), upn: val("ixUpn"), hote: val("ixHote"), ip: val("ixIp") } };
    askUi({
      title: T("Créer la demande de réponse", "Create the response request"), level: "normal",
      lead: T("Les valideurs seront prévenus (notification simulée) ; chaque étape passera les garde-fous avant toute exécution.", "Approvers will be notified (simulated notification); each step goes through the safeguards before anything runs."),
      kv: [[T("Playbook", "Playbook"), pbName], [T("Niveau", "Level"), body.niveau], [T("Compte", "Account"), body.cibles.compte], ["UPN", body.cibles.upn], [T("Poste", "Host"), body.cibles.hote], ["IP", body.cibles.ip],
        [T("Incident", "Incident"), body.incident], [T("Motif", "Reason"), body.motif]].filter(function (x) { return x[1] !== "" && x[1] != null && x[1] !== undefined && !(typeof x[1] === "number" && isNaN(x[1])); }),
      okLabel: T("Créer la demande", "Create the request"), tone: "primary",
      run: function () { return post("/demandes", body).then(norm(T("Demande créée", "Request created"))).catch(netFail); }
    }).then(function (done) { if (done) { formClear(["ixCpt", "ixUpn", "ixHote", "ixIp", "ixInc", "ixMotif"]); S.tab = "valider"; render(); } });
  };
  window.ixConfirm = function () {
    if (!val("ixCCpt")) { quickErrFocus("ixCCpt", T("Indiquer le compte ou l'UPN concerné.", "Enter the account or UPN concerned.")); return; }
    if (S.busy) return;
    S.busy = true;
    post("/confirmations", { type: val("ixCType"), compte: val("ixCCpt"), incident: val("ixCInc"),
      details: { pays: val("ixCPays"), ip: val("ixCIp"), detail: val("ixCDet") } }).then(norm(T("Confirmation créée (message non envoyé)", "Confirmation created (message not sent)"))).catch(netFail).then(function (r) {
      S.busy = false;
      if (r.ok) { note("ok", r.message); formClear(["ixCCpt", "ixCPays", "ixCIp", "ixCDet", "ixCInc"]); load(S.tab); } else note("err", r.error);
    });
  };
  function quickErrFocus(id, msg) {
    var f = document.getElementById(id);
    if (f) { f.setAttribute("aria-invalid", "true"); try { f.focus(); } catch (e) { /* focus impossible */ } }
    note("warn", msg);
  }
  window.ixAppel = function (i, rep) {
    var c = S.refs[i]; if (!c) return;
    var oui = rep === "oui";
    askUi({
      title: T("Enregistrer la réponse par téléphone : ", "Record the phone answer: ") + (oui ? T("oui", "yes") : T("non", "no")), level: oui ? "normal" : "eleve",
      lead: oui ? T("Un « oui » est une preuve faible : il qualifie une alerte moyenne comme bénigne ; pour une alerte haute ou critique ou une boîte aux lettres, le cas reste « à vérifier par le SOC ».", "A “yes” is weak evidence: it qualifies a medium alert as benign; for high or critical alerts or mailbox cases the case stays “to be verified by the SOC”.") :
        T("Un « non » est toujours cru et escalade immédiatement : une demande de réponse de niveau 2 est créée (à valider par un administrateur SOC) et les valideurs sont prévenus.", "A “no” is always believed and escalates immediately: a level 2 response request is created (needs SOC administrator approval) and approvers are notified."),
      kv: [[T("Type", "Type"), c.libelle], [T("Compte", "Account"), c.compte], [T("Question", "Question"), c.question]],
      okLabel: oui ? T("Enregistrer « oui »", "Record “yes”") : T("Enregistrer « non » et escalader", "Record “no” and escalate"), tone: oui ? "primary" : "danger",
      run: function () { return post("/confirmations/" + c.id + "/reponse", { reponse: rep }).then(norm(T("Réponse enregistrée", "Answer recorded"))).catch(netFail); }
    }).then(function (done) { if (done) load(S.tab); });
  };
  window.ixSig = function (i, st) {
    var s = S.refs[i]; if (!s) return;
    var noteTxt = val("ixSN" + i);
    if (st === "clos") {
      askUi({
        title: T("Clore le signalement ", "Close report ") + s.reference, level: "normal",
        lead: T("Le signalement sera marqué « clos » avec la note saisie.", "The report will be marked “closed” with the note entered."),
        kv: [[T("Signalement", "Report"), s.libelle], [T("Déclarant", "Reporter"), s.declarant || T("anonyme", "anonymous")], [T("Note de suivi", "Follow-up note"), noteTxt]],
        okLabel: T("Clore le signalement", "Close the report"), tone: "primary",
        run: function () { return post("/signalements/" + s.id, { statut: st, note: noteTxt }).then(norm(T("Signalement mis à jour", "Report updated"))).catch(netFail); }
      }).then(function (done) { if (done) load(S.tab); });
      return;
    }
    quick("sig", "/signalements/" + s.id, { statut: st, note: noteTxt }, T("Signalement mis à jour", "Report updated"));
  };
  window.ixInfra = function (i, st) {
    var it = S.refs[i]; if (!it) return;
    if (st === "risque_accepte") {
      askUi({
        title: T("Accepter le risque : ", "Accept the risk: ") + it.sujet, level: "eleve",
        lead: T("Le constat restera ouvert côté infrastructure mais sera marqué comme risque accepté.", "The finding stays open on the infrastructure side but is marked as an accepted risk."),
        kv: [[T("Constat", "Finding"), it.constat], [T("Action proposée", "Proposed action"), it.action]],
        okLabel: T("Accepter le risque", "Accept the risk"), tone: "danger",
        run: function () { return post("/retour-infra/suivi", { cle: it.cle, statut: st }).then(norm(T("Suivi enregistré", "Follow-up recorded"))).catch(netFail); }
      }).then(function (done) { if (done) load(S.tab); });
      return;
    }
    quick("infra", "/retour-infra/suivi", { cle: it.cle, statut: st }, T("Suivi enregistré", "Follow-up recorded"));
  };
  function copyText(txt) {
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = txt; ta.setAttribute("readonly", ""); ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select();
      var ok = false; try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      return ok;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(txt).then(function () { return true; }, function () { return fallback(); });
    return Promise.resolve(fallback());
  }
  window.ixCopy = function (i) {
    var d = S.refs[i]; if (!d) return;
    copyText(d.text).then(function (ok) { note(ok ? "ok" : "err", ok ? T("Brouillon copié : « ", "Draft copied: “") + d.name + T(" ».", "”.") : T("Copie impossible : sélectionner le texte à la main.", "Copy failed: select the text by hand.")); });
  };
  window.ixCrise = function () {
    var err = document.getElementById("ixCrErr"); if (err) err.innerHTML = "";
    if (S.busy) return;
    S.busy = true;
    post("/crise/brouillon", { scenario: val("ixCrSc"), variables: { services: val("ixCrSv"), consignes: val("ixCrCo") } }).then(function (r) {
      S.busy = false;
      var o = q("#ixCrOut"); if (!o) return;
      if (r.ok === false || r._status >= 400) { formErr("ixCrErr", humanErr(r)); return; }
      o.innerHTML = Object.keys(r.messages || {}).map(function (k) {
        return '<div class="ix-draft"><div class="ix-draft-head"><h3 class="ix-h">' + h(k) + "</h3>" + btn(T("Copier le texte", "Copy the text"), "ixCopy(" + ref({ name: k, text: String(r.messages[k]) }) + ")") + '</div><pre class="adm-pre">' + h(r.messages[k]) + "</pre></div>";
      }).join("") + '<h3 class="ix-h">' + h(T("Liste de contrôle", "Checklist")) + "</h3><ul>" + (r.liste || []).map(function (x) { return "<li>" + h(x) + "</li>"; }).join("") + "</ul>";
    }).catch(function (e) { S.busy = false; formErr("ixCrErr", netFail(e).error); });
  };

  /* ------------------------------------------------------------ démarrage */
  /* 22/12/2026 : quand le service de réponse est absent (404), on ne le réinterroge pas avant 10 minutes (un seul essai, puis le silence). */
  var ABSENT_KEY = "soc_ix_absent", ABSENT_MS = 600000;
  function absentRecently() { try { var t = +sessionStorage.getItem(ABSENT_KEY); return !!t && Date.now() - t < ABSENT_MS; } catch (e) { return false; } }
  function markAbsent() { try { sessionStorage.setItem(ABSENT_KEY, String(Date.now())); } catch (e) { /* stockage indisponible */ } }
  function init() {
    if (absentRecently()) return;
    get("/etat").then(function (e) {
      try { sessionStorage.removeItem(ABSENT_KEY); } catch (x) { /* ignoré */ }
      S.etat = e; ensurePage(); badge();
      return get("/catalogue").then(function (c) { S.cat = c; });
    }).catch(function (e) { if (e && e.status === 404) markAbsent(); /* service absent ou non connecté : pas de page */ });
  }
  var appEl = q("#app");
  function started() { return appEl && appEl.style.display === "grid"; }
  if (started()) init();
  else if (appEl && window.MutationObserver) {
    var mo = new MutationObserver(function () { if (started()) { mo.disconnect(); init(); } });
    mo.observe(appEl, { attributes: true, attributeFilter: ["style"] });
  }
})();
