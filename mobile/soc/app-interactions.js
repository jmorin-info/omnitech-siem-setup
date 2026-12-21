/* Console SOC : page « Réponse et interactions » (service omni-v5-reponse, /m/reponse/api/).
 * Réponse graduée avec validation humaine en 1 clic, actions temporaires (lever, prolonger),
 * confirmations utilisateur « Est-ce bien vous ? », signalements, brouillons de crise,
 * retour d'information à l'équipe infrastructure, boîte d'envoi (administrateurs) et journal d'audit.
 * MODE SIMULATION : le service n'exécute rien et n'envoie rien ; il journalise ce qui aurait été fait.
 * Compatible CSP stricte : aucun script en ligne, gestionnaires data-on* résolus par app-csp.js,
 * attributs limités à des indices entiers. Toutes les vérifications sont faites par le serveur.
 * Module autonome : il ajoute son entrée de navigation et sa section ; seul un <script> est à ajouter.
 * Refonte 21/12/2026 : boutons principal / neutre / danger (app-tokens.css), formulaire conservé après un refus,
 * verrou contre le double envoi, identifiants cliquables, formulaire « Proposer » préremplissable (window.socRespond),
 * boîte d'envoi et bouton Copier, états chargement / vide / erreur avec « Réessayer ».
 */
(function () {
  "use strict";
  var API = "/m/reponse/api";
  var S = { etat: null, cat: null, tab: "valider", refs: [], data: {}, prefill: null };
  var TABS = [["valider", "À valider"], ["actions", "Actions en cours"], ["proposer", "Proposer"], ["confirmations", "Confirmations"],
    ["signalements", "Signalements"], ["crise", "Crise"], ["infra", "Retour infra"], ["boite", "Boîte d'envoi"], ["journal", "Journal"]];
  var LIB = { en_attente: "En attente", validee_simulee: "Validée (simulée)", refusee: "Refusée", expiree: "Expirée",
    active_simulee: "Active (simulée)", echeance_atteinte: "Échéance atteinte", annulee_auto: "Annulée à l'échéance",
    levee_simulee: "Levée", confirmee_legitime: "Confirmée par l'utilisateur", refutee: "Réfutée : compromission probable",
    sans_reponse: "Sans réponse", nouveau: "Nouveau", en_cours: "En cours", clos: "Clos", a_transmettre: "À transmettre",
    transmis: "Transmis", corrige: "Corrigé", risque_accepte: "Risque accepté", proposee: "Proposée",
    refusee_garde_fou: "Refusée (garde-fou)", refusee_plafond: "Refusée (plafond)" };
  /* ton du pastille d'état : la couleur seule ne porte jamais le sens, le libellé est toujours écrit */
  var TON = { en_attente: "warn", validee_simulee: "ok", refusee: "danger", expiree: "idle", active_simulee: "warn", echeance_atteinte: "danger",
    annulee_auto: "idle", levee_simulee: "ok", confirmee_legitime: "ok", refutee: "danger", sans_reponse: "warn", nouveau: "warn", en_cours: "info",
    clos: "ok", a_transmettre: "warn", transmis: "info", corrige: "ok", risque_accepte: "idle", proposee: "info", refusee_garde_fou: "danger", refusee_plafond: "danger" };

  function h(s) { return (s == null ? "" : String(s)).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function q(sel) { return document.querySelector(sel); }
  function val(id) { var el = document.getElementById(id); return el ? String(el.value || "").trim() : ""; }
  function lib(s) { return LIB[s] || s || "—"; }
  function ref(o) { S.refs.push(o); return S.refs.length - 1; }
  /* une seule forme d'heure : locale, avec date complète */
  function ts(e) { try { return new Date(e * 1000).toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" }); } catch (x) { return ""; } }
  function note(k, t) { try { if (k === "ok") toastOk(t); else if (k === "warn") toastWarn(t); else toastErr(t); } catch (x) { /* toasts absents */ } }
  /* kind : "primary" (action principale), "danger" (refus, escalade), sinon neutre */
  function btn(label, handler, kind, tip) {
    return '<button type="button" class="ui-btn ui-btn--sm' + (kind === "ok" || kind === "primary" ? " ui-btn--primary" : kind === "danger" ? " ui-btn--danger" : "") + '"' +
      (tip ? ' title="' + h(tip) + '"' : "") + ' data-onclick="' + handler + '">' + h(label) + "</button>";
  }
  function chip(s) { return '<span class="ui-pill ui-pill--' + (TON[s] || "idle") + '">' + h(lib(s)) + "</span>"; }
  function empty(t, sub) { return '<div class="ui-state"><div class="ui-state__title">' + h(t) + "</div>" + (sub ? '<div class="ui-state__text">' + h(sub) + "</div>" : "") + "</div>"; }
  function loadingBox() { return '<div class="ui-state ui-state--loading"><p class="muted">Chargement…</p><div class="ui-skel ui-skel--row"></div><div class="ui-skel ui-skel--row"></div></div>'; }
  function errBox(title, text) {
    return '<div class="ui-state ui-state--error" role="alert"><div class="ui-state__title">' + h(title) + '</div><div class="ui-state__text">' + h(text) +
      '</div><div class="ui-state__actions">' + btn("Réessayer", "ixRetry()", "primary") + "</div></div>";
  }
  /* identifiant cliquable : ouvre le dossier de l'entité ou de l'incident (type : compte, hote, ip, incident) */
  function pivot(type, value) {
    value = value == null ? "" : String(value);
    if (!value) return "";
    return '<button type="button" class="ix-link ui-mono" title="Ouvrir le dossier : ' + h(value) + '" data-onclick="ixPivot(' + ref({ type: type, value: value }) + ')">' + h(value) + "</button>";
  }
  function kv(label, html) { return html ? '<span class="ix-kv"><span class="ix-kv__k">' + h(label) + "</span> " + html + "</span>" : ""; }

  function fetchErr(r, d) {
    var e = new Error((d && d.error) || ("HTTP " + r.status));
    e.status = r.status; e.code = d && d.error; return e;
  }
  function get(path) {
    return fetch(API + path, { credentials: "same-origin", headers: { Accept: "application/json" } }).then(function (r) {
      if (r.status === 401) throw new Error("auth");
      return r.json().catch(function () { return {}; }).then(function (d) { if (!r.ok) throw fetchErr(r, d); return d; });
    });
  }
  function post(path, body) {
    return fetch(API + path, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Omni-CSRF": (S.etat && S.etat.csrf) || "" }, body: JSON.stringify(body || {})
    }).then(function (r) { return r.json().catch(function () { return {}; }).then(function (d) { d = d || {}; d._status = r.status; return d; }); });
  }
  function errText(e) {
    var base = typeof window.socErrText === "function" ? window.socErrText(e && e.status, e && e.code) : "erreur inattendue";
    return base.charAt(0).toUpperCase() + base.slice(1) + ".";
  }

  /* Envoi d'une action : verrou contre le double clic, libellé « En cours… », rechargement SEULEMENT en cas de succès.
   * Après un refus (ou une panne) le formulaire reste tel que saisi et l'erreur s'affiche au-dessus. */
  function run(b, send, okMsg) {
    if (b && b.getAttribute("aria-busy") === "true") return;
    var label = b ? b.textContent : "";
    function release() { if (b && b.isConnected !== false) { b.removeAttribute("aria-busy"); b.disabled = false; b.textContent = label; } }
    if (b) { b.setAttribute("aria-busy", "true"); b.disabled = true; b.textContent = "En cours…"; }
    flash("");
    send().then(function (r) {
      if (r.ok === false || r._status >= 400) {
        release();
        var msg = r.error || (typeof window.socErrText === "function" ? window.socErrText(r._status, r.error) : "Refusé");
        flash(msg); note("err", msg);
        return;
      }
      note("ok", r.message || okMsg);
      load(S.tab);
    }).catch(function (e) {
      release();
      flash("Service de réponse injoignable. Rien n'a été enregistré ; le formulaire est conservé, réessayez.");
      note("err", "Service de réponse injoignable" + (e && e.message ? " (" + e.message + ")" : ""));
    });
  }
  /* message d'erreur placé en haut du corps de page, sans toucher au formulaire */
  function flash(text) {
    var b = q("#ixBody"); if (!b) return;
    var f = q("#ixFlash");
    if (!text) { if (f) f.remove(); return; }
    if (!f) { f = document.createElement("div"); f.id = "ixFlash"; f.className = "ui-note ui-note--danger"; f.setAttribute("role", "alert"); b.insertBefore(f, b.firstChild); }
    f.textContent = text;
  }

  /* ------------------------------------------------------------ navigation et section */
  function ensurePage() {
    if (!q("#p-interactions")) {
      var main = q("main") || document.body, sec = document.createElement("section");
      sec.className = "page"; sec.id = "p-interactions"; sec.setAttribute("aria-label", "Réponse et interactions");
      main.appendChild(sec);
    }
    if (q("#nav a[data-p='interactions']")) return;
    var a = document.createElement("a");
    a.setAttribute("data-p", "interactions"); a.setAttribute("href", "#p=interactions"); a.setAttribute("role", "button");
    a.innerHTML = '<span class="ic"><svg class="svi"><use href="#i-alert"></use></svg></span><span>Réponse et interactions</span><b class="navbadge" id="ixBadge" hidden></b>';
    var after = q("#nav a[data-p='soar']");
    if (after && after.parentNode) after.parentNode.insertBefore(a, after.nextSibling); else (q("#nav") || document.body).appendChild(a);
    a.addEventListener("click", function (ev) {
      ev.preventDefault();
      document.querySelectorAll("#nav a").forEach(function (x) { x.classList.toggle("on", x === a); });
      document.querySelectorAll(".page").forEach(function (s) { s.classList.toggle("on", s.id === "p-interactions"); });
      var tt = q("#ptitle"); if (tt) tt.textContent = "Réponse et interactions";
      var pd = q("#pdesc"); if (pd) pd.textContent = "Réponse graduée, validation humaine, actions temporaires, confirmations, signalements, crise et retour infra. Mode simulation : rien n'est exécuté ni envoyé.";
      render();
    });
    if ((location.hash || "").indexOf("p=interactions") >= 0) setTimeout(function () { a.click(); }, 60);
  }
  function counters() { var c = (S.etat && S.etat.compteurs) || {}; return { att: c.en_attente || 0, sig: c.signalements_ouverts || 0 }; }
  function badge() {
    var b = q("#ixBadge"), c = counters(), n = c.att + c.sig;
    if (b) { b.hidden = !n; b.textContent = n ? String(n) : ""; }
  }

  /* ------------------------------------------------------------ rendu */
  function banner() {
    var e = S.etat || {}, sw = e.interrupteurs || {};
    return '<div class="ui-note ui-note--warn ix-banner"><b>Mode simulation</b> : aucune action sur le système d\'information, aucun message envoyé ; tout est journalisé (Graylog <code>event_source:reponse</code>).' +
      '<div class="ix-banner__who">Compte <b>' + h(e.user) + "</b> (" + h(e.role) + ")" + (e.administrateur ? ' · <span class="ui-pill ui-pill--info">valideur SOC</span>' : ' · <span class="ui-pill ui-pill--idle">lecture et propositions</span>') +
      " · séparation demandeur / valideur : " + (e.separation ? "oui" : "non") + " · valideurs : " + h(e.validateurs) + "</div>" +
      '<details class="ix-banner__sw"><summary>Réglages du service</summary>' + Object.keys(sw).map(function (k) { return "<div><code>" + h(k) + "</code> = " + h(sw[k]) + "</div>"; }).join("") + "</details></div>";
  }
  function visibleTabs() { var adm = S.etat && S.etat.administrateur; return TABS.filter(function (t) { return t[0] !== "boite" || adm; }); }
  function tabs() {
    var c = counters();
    return '<div class="fchips ix-tabs" role="group" aria-label="Sections">' + visibleTabs().map(function (t) {
      var n = t[0] === "valider" ? c.att : t[0] === "signalements" ? c.sig : 0;
      return '<button type="button" class="fchip" aria-pressed="' + (S.tab === t[0]) + '" data-onclick="ixTab(\'' + t[0] + '\')">' + h(t[1]) +
        (n ? ' <span class="ui-count ui-count--high">' + n + "</span>" : "") + "</button>";
    }).join("") + "</div>";
  }
  function render() {
    var root = q("#p-interactions"); if (!root) return;
    root.innerHTML = banner() + tabs() + '<div id="ixBody" class="card ix-body">' + loadingBox() + "</div>";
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
    get("/etat").then(function (e) { S.etat = e; badge(); var t = q(".ix-tabs"); if (t) t.outerHTML = tabs(); return f(); }).then(body).catch(function (e) {
      if (e && e.message === "auth") { location.reload(); return; }
      body(errBox("Données indisponibles", errText(e) + " Le service de réponse ne répond pas comme prévu ; rien n'a été modifié."));
    });
  }

  function etapes(d) {
    return '<ul class="ix-steps">' + (d.etapes || []).map(function (e) {
      return "<li>" + h(e.libelle) + " : " + pivot(pivType(e.cible), e.cible) + " " + chip(e.statut) +
        (e.garde_fou ? ' <span class="muted">' + h(e.garde_fou) + "</span>" : "") +
        (e.duree_h ? ' <span class="muted">(' + h(e.duree_h) + " h, à échéance : " + h(e.a_echeance) + ")</span>" : "") + "</li>";
    }).join("") + "</ul>" + ((d.manuelles || []).length ? '<div class="muted">Étapes manuelles : ' + d.manuelles.map(h).join(" · ") + "</div>" : "");
  }
  /* devine le type d'une cible pour le lien : adresse IP, sinon compte ou poste */
  function pivType(v) { v = String(v || ""); return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || v.indexOf(":") > 0 && /^[0-9a-f:]+$/i.test(v) ? "ip" : "compte"; }
  function vValider() {
    var ds = S.data.demandes, adm = S.etat && S.etat.administrateur, now = Date.now() / 1000;
    var att = ds.filter(function (d) { return (d.statut || "en_attente") === "en_attente" && d.expire > now; });
    var hist = ds.filter(function (d) { return att.indexOf(d) < 0; }).slice(0, 30);
    return "<h3>Demandes à valider (" + att.length + ")</h3>" + (att.length ? att.map(function (d) {
      var i = ref(d);
      return '<div class="inc sev-high ix-item"><div class="top"><span class="ttl">' + h(d.playbook || (d.etapes && d.etapes[0] && d.etapes[0].libelle) || d.action) +
        (d.niveau ? " · niveau " + h(d.niveau) : "") + '</span><span class="ts ix-right">demandé par ' + h(d.demandeur) + " le " + h(d.cree_le) +
        " · expire le " + ts(d.expire) + '</span></div><div class="meta"><b>Motif :</b> ' + h(d.motif) + (d.contexte ? " · " + h(d.contexte) : "") +
        (d.incident ? " · " + kv("incident", pivot("incident", d.incident)) : "") + "</div>" + etapes(d) +
        (adm ? '<div class="ui-btn-row ix-actions"><label class="ix-inline">Durée des actions temporaires (h) <input class="ui-input ix-num" id="ixDur' + i + '" type="number" min="1" max="72" placeholder="défaut"></label>' +
          btn("Valider la demande (simulation)", "ixDecide(this," + i + ",'valider')", "primary") + btn("Refuser la demande", "ixDecide(this," + i + ",'refuser')", "danger") + "</div>" :
          '<div class="muted">Validation réservée aux administrateurs SOC.</div>') + "</div>";
    }).join("") : empty("Aucune demande en attente", "Les nouvelles demandes apparaissent ici ; le nombre est aussi affiché sur le menu.")) + "<h3>Historique (30 dernières)</h3>" + (hist.length ? hist.map(function (d) {
      return '<div class="inc ix-item"><div class="top"><span class="ttl">' + h(d.playbook || d.action) + "</span>" + chip(d.statut || (d.utilise ? "validee_simulee" : "expiree")) +
        '<span class="ts ix-right">' + h(d.demandeur) + (d.valideur ? " → " + h(d.valideur) : "") + " · " + h(d.cree_le) + "</span></div>" + etapes(d) + "</div>";
    }).join("") : empty("Aucun historique", "Aucune demande n'a encore été traitée."));
  }
  function vActions() {
    var as = S.data.actions, adm = S.etat && S.etat.administrateur, now = Date.now() / 1000;
    return "<h3>Actions temporaires</h3>" + (as.length ? as.map(function (a) {
      var i = ref(a), on = a.statut === "active_simulee" || a.statut === "echeance_atteinte";
      var reste = Math.max(0, Math.round((a.echeance_ts - now) / 60));
      return '<div class="inc ix-item' + (on ? " sev-high" : "") + '"><div class="top"><span class="ttl">' + h(a.libelle) + " : " + pivot(pivType(a.cible), a.cible) + "</span>" + chip(a.statut) +
        '<span class="ts ix-right">échéance le ' + ts(a.echeance_ts) + (on ? " (reste " + (reste > 120 ? Math.round(reste / 60) + " h" : reste + " min") + ")" : "") +
        " · à l'échéance : " + h(a.a_echeance) + "</span></div>" + (on && adm ? '<div class="ui-btn-row ix-actions"><label class="ix-inline">Prolonger de (h) <input class="ui-input ix-num" id="ixPro' + i + '" type="number" min="1" max="72" placeholder="heures"></label>' +
          btn("Prolonger la durée", "ixProlonger(this," + i + ")") + btn("Lever maintenant", "ixLever(this," + i + ")", "primary") + "</div>" : "") + "</div>";
    }).join("") : empty("Aucune action en cours", "Les blocages et isolements temporaires validés apparaissent ici avec leur échéance."));
  }
  function opts(obj, labelKey, sel) { return Object.keys(obj || {}).map(function (k) { var v = obj[k]; return '<option value="' + h(k) + '"' + (sel === k ? " selected" : "") + ">" + h(labelKey ? v[labelKey] : v) + "</option>"; }).join(""); }
  function field(label, id, o) {
    o = o || {};
    return '<label class="ix-field"><span>' + h(label) + (o.req ? ' <span class="ix-req">(obligatoire)</span>' : "") + "</span>" +
      '<input class="ui-input" id="' + id + '" maxlength="' + (o.max || 120) + '"' + (o.val ? ' value="' + h(o.val) + '"' : "") + (o.req ? ' aria-required="true"' : "") + (o.ph ? ' placeholder="' + h(o.ph) + '"' : "") + "></label>";
  }
  function vProposer() {
    var c = S.cat || {}, p = S.prefill || {};
    S.prefill = null;
    return "<h3>Proposer un playbook gradué</h3>" + (p.compte || p.hote || p.ip || p.incident ? '<div class="ui-note ui-note--info">Formulaire prérempli depuis le contexte ouvert : vérifiez chaque champ avant de créer la demande.</div>' : "") +
      '<div class="ix-form">' +
      '<label class="ix-field">Playbook <select class="ui-select" id="ixPb">' + opts(c.playbooks, "libelle") + "</select></label>" +
      '<label class="ix-field">Niveau <select class="ui-select" id="ixNiv"><option value="1">1 — Vérifier</option><option value="2" selected>2 — Contenir (réversible)</option><option value="3">3 — Contenir fortement</option></select></label>' +
      field("Compte (sAMAccountName)", "ixCpt", { max: 64, val: p.compte }) + field("UPN", "ixUpn", { val: p.upn }) +
      field("Poste", "ixHote", { max: 64, val: p.hote }) + field("IP publique", "ixIp", { max: 45, val: p.ip }) +
      field("Incident ou alerte", "ixInc", { max: 80, val: p.incident }) + field("Motif", "ixMotif", { max: 300, req: true, val: p.motif, ph: "Pourquoi cette réponse ?" }) +
      '<div class="ui-btn-row">' + btn("Créer la demande", "ixPropose(this)", "primary") + "</div></div>" +
      '<p class="muted">Chaque étape passe les garde-fous ; une étape refusée est affichée et jamais exécutée. Les valideurs sont prévenus (notification simulée).</p>';
  }
  function vConf() {
    var c = S.cat || {}, cs = S.data.conf, adm = S.etat && S.etat.administrateur;
    return "<h3>Demander une confirmation « Est-ce bien vous ? »</h3><div class=\"ix-form\">" +
      '<label class="ix-field">Type <select class="ui-select" id="ixCType">' + opts(c.confirmations, "libelle") + "</select></label>" +
      field("Compte ou UPN", "ixCCpt") + field("Pays", "ixCPays", { max: 60 }) + field("IP", "ixCIp", { max: 45 }) + field("Détail", "ixCDet") + field("Incident", "ixCInc", { max: 80 }) +
      '<div class="ui-btn-row">' + btn("Créer la confirmation (message rendu, non envoyé)", "ixConfirm(this)", "primary") + "</div></div><h3>Confirmations</h3>" + (cs.length ? cs.map(function (x) {
        var i = ref(x);
        return '<div class="inc ix-item' + (x.statut === "refutee" ? " sev-high" : "") + '"><div class="top"><span class="ttl">' + h(x.libelle) + " : " + pivot("compte", x.compte) + "</span>" + chip(x.statut) +
          '<span class="ts ix-right">canal ' + h(x.canal) + " · " + h(x.cree_le) + '</span></div><div class="meta">' + h(x.question) +
          (x.incident ? " · " + kv("incident", pivot("incident", x.incident)) : "") +
          (x.qualification ? "<br><b>Qualification :</b> " + h(x.qualification) : "") + (x.escalade ? " · escalade : demande " + h(x.escalade) : "") + "</div>" +
          '<div class="ui-btn-row ix-actions">' + (adm && x.canal === "appel" && x.statut === "en_attente" ? '<span class="ix-inline">Réponse recueillie par téléphone :</span>' +
            btn("L'utilisateur confirme (Oui)", "ixAppel(this," + i + ",'oui')", "primary") + btn("L'utilisateur nie (Non, escalade)", "ixAppel(this," + i + ",'non')", "danger") : "") +
          btn("Proposer une réponse", "ixRespondRow(" + i + ",'conf')") + "</div></div>";
      }).join("") : empty("Aucune confirmation", "Les demandes « Est-ce bien vous ? » créées apparaissent ici."));
  }
  function vSig() {
    var ss = S.data.sig;
    return '<p class="muted">Formulaire utilisateur : <a href="/m/reponse/signaler" target="_blank" rel="noopener">/m/reponse/signaler</a> (ouverture selon REPONSE_SIGNALEMENT).</p>' +
      (ss.length ? ss.map(function (s) {
        var i = ref(s);
        return '<div class="inc ix-item' + (s.priorite === "P1" ? " sev-high" : "") + '"><div class="top"><span class="ui-count ' + (s.priorite === "P1" ? "" : "ui-count--info") + '">' + h(s.priorite) + '</span><span class="ttl">' + h(s.reference) + " · " + h(s.libelle) + "</span>" + chip(s.statut) +
          '<span class="ts ix-right">' + h(s.declarant || "anonyme") + (s.poste ? " · " + pivot("hote", s.poste) : "") + " · " + h(s.cree_le) + '</span></div><div class="meta">' + h(s.description) +
          ((s.notes || []).length ? "<br>" + s.notes.map(function (n) { return h(n.le + " " + n.par + " : " + n.texte); }).join("<br>") : "") + "</div>" +
          '<div class="ui-btn-row ix-actions"><input class="ui-input ix-grow" id="ixSN' + i + '" maxlength="300" placeholder="Note de suivi">' + btn("Passer en cours", "ixSig(this," + i + ",'en_cours')") + btn("Clore le signalement", "ixSig(this," + i + ",'clos')", "primary") +
          btn("Proposer une réponse", "ixRespondRow(" + i + ",'sig')") + "</div></div>";
      }).join("") : empty("Aucun signalement", "Les signalements des utilisateurs apparaissent ici, classés par priorité."));
  }
  function vCrise() {
    var c = (S.cat && S.cat.crise) || {};
    return "<h3>Brouillons de communication de crise</h3><div class=\"ix-form\">" +
      '<label class="ix-field">Scénario <select class="ui-select" id="ixCrSc">' + opts(c) + "</select></label>" + field("Services touchés", "ixCrSv", { max: 200 }) +
      field("Consignes particulières", "ixCrCo", { max: 300 }) + '<div class="ui-btn-row">' + btn("Générer les brouillons", "ixCrise(this)", "primary") +
      '</div></div><div id="ixCrOut"></div><p class="muted">Aucun envoi : copier les textes dans le canal de crise (prévoir un canal hors bande si la messagerie est touchée).</p>';
  }
  function vInfra() {
    var r = S.data.infra || {};
    return "<h3>Retour d'information à l'équipe infrastructure</h3><p class=\"muted\">Calculé le " + h(r.genere_le) + " · sources : " +
      Object.keys(r.sources || {}).map(function (k) { return h(k) + " " + h(r.sources[k]); }).join(" · ") + (r.soar_ip_bloquees != null ? " · IP bloquées par le SOAR : " + h(r.soar_ip_bloquees) : "") + "</p>" +
      (r.sections || []).map(function (s) {
        return "<h3>" + h(s.titre) + " (" + s.items.length + ")</h3>" + (s.note ? '<p class="muted">' + h(s.note) + "</p>" : "") + s.items.map(function (it) {
          var i = ref(it);
          return '<div class="inc ix-item"><div class="top"><span class="ttl">' + pivot("hote", it.sujet) + "</span>" + chip(it.suivi && it.suivi.statut) + '</div><div class="meta">' + h(it.constat) + " → " + h(it.action) +
            '</div><div class="ui-btn-row ix-actions">' + btn("Marquer transmis", "ixInfra(this," + i + ",'transmis')") + btn("Marquer corrigé", "ixInfra(this," + i + ",'corrige')", "primary") + btn("Accepter le risque", "ixInfra(this," + i + ",'risque_accepte')") + "</div></div>";
        }).join("");
      }).join("");
  }
  /* boîte d'envoi (administrateurs) : les messages que le service enverrait, relisibles et copiables */
  function vBoite() {
    var b = S.data.boite || {}, ms = b.messages || [];
    return "<h3>Boîte d'envoi (" + ms.length + ")</h3><p class=\"muted\">Mode " + h(b.mode || "simulation") + " : ces messages sont rendus et journalisés, <b>jamais envoyés</b>. Les 100 plus récents.</p>" +
      (ms.length ? ms.map(function (m) {
        var i = ref({ text: String(m.texte || "") });
        return '<div class="inc ix-item"><div class="top"><span class="ttl">' + h(m.sujet) + '</span><span class="ui-pill ui-pill--idle">' + h(m.canal) + (m.envoye ? " · envoyé" : " · non envoyé") + '</span><span class="ts ix-right">' + h(m.cree_le) +
          '</span></div><div class="meta">À : ' + h((m.destinataires || []).join(", ")) + (m.lien ? " · lien : " + h(m.lien) : "") + (m.ref ? " · réf. " + h(m.ref) : "") + "</div>" +
          '<pre class="ix-pre">' + h(m.texte) + '</pre><div class="ui-btn-row">' + btn("Copier le message", "ixCopy(this," + i + ")") + "</div></div>";
      }).join("") : empty("Boîte d'envoi vide", "Aucun message n'a été rendu par le service."));
  }
  function vJournal() {
    var a = S.data.audit || {};
    return '<div class="ui-note ' + (a.chaine_ok ? "ui-note--info" : "ui-note--danger") + '"><b>Chaîne d\'audit : ' + (a.chaine_ok ? "intacte" : "ROMPUE à la ligne " + h(a.rupture_ligne)) + "</b> · " + h(a.total) + " entrées (150 dernières affichées)</div>" +
      ((a.entrees || []).length ? (a.entrees || []).map(function (e) {
        return '<div class="inc ix-item"><div class="top"><span class="ui-pill ui-pill--idle">' + h(e.etape) + '</span><span class="ttl mono">' + h(e.action) + " " + h(e.cible) +
          '</span><span class="ts ix-right">' + h(String(e.ts || "").replace("T", " ").slice(0, 16)) + " · " + h(e.demandeur || "") + (e.valideur ? " → " + h(e.valideur) : "") + "</span></div>" +
          (e.aurait_fait ? '<div class="meta">Aurait fait : ' + h(e.aurait_fait) + "</div>" : "") + "</div>";
      }).join("") : empty("Journal vide", "Aucune entrée d'audit."));
  }

  /* ------------------------------------------------------------ gestionnaires (fonctions globales) */
  window.ixTab = function (t) { S.tab = t; render(); };
  window.ixRetry = function () { var b = q("#ixBody"); if (b) b.innerHTML = loadingBox(); load(S.tab); };
  window.ixDecide = function (b, i, decision) {
    var d = S.refs[i]; if (!d) return;
    var dur = parseFloat(val("ixDur" + i)) || null;
    if (!window.confirm((decision === "valider" ? "Valider" : "Refuser") + " la demande de " + d.demandeur + " ? (simulation)")) return;
    run(b, function () { return post("/demandes/" + d.id + "/decision", { decision: decision, duree_h: dur }); }, decision === "valider" ? "Validation simulée enregistrée" : "Refus enregistré");
  };
  window.ixLever = function (b, i) { var a = S.refs[i]; if (a && window.confirm("Lever " + a.libelle + " sur " + a.cible + " ?")) run(b, function () { return post("/actions/" + a.id, { operation: "lever" }); }, "Levée simulée enregistrée"); };
  window.ixProlonger = function (b, i) { var a = S.refs[i]; if (a) run(b, function () { return post("/actions/" + a.id, { operation: "prolonger", duree_h: parseFloat(val("ixPro" + i)) || 0 }); }, "Prolongation enregistrée"); };
  window.ixPropose = function (b) {
    var m = document.getElementById("ixMotif");
    if (!val("ixMotif")) { if (m) { m.setAttribute("aria-invalid", "true"); m.focus(); } flash("Le motif est obligatoire : il est conservé dans le journal d'audit."); return; }
    if (m) m.removeAttribute("aria-invalid");
    run(b, function () {
      return post("/demandes", { playbook: val("ixPb"), niveau: parseInt(val("ixNiv"), 10), motif: val("ixMotif"), incident: val("ixInc"),
        cibles: { compte: val("ixCpt"), upn: val("ixUpn"), hote: val("ixHote"), ip: val("ixIp") } });
    }, "Demande créée");
  };
  window.ixConfirm = function (b) {
    run(b, function () {
      return post("/confirmations", { type: val("ixCType"), compte: val("ixCCpt"), incident: val("ixCInc"),
        details: { pays: val("ixCPays"), ip: val("ixCIp"), detail: val("ixCDet") } });
    }, "Confirmation créée (message non envoyé)");
  };
  window.ixAppel = function (b, i, rep) { var c = S.refs[i]; if (c) run(b, function () { return post("/confirmations/" + c.id + "/reponse", { reponse: rep }); }, "Réponse enregistrée"); };
  window.ixSig = function (b, i, st) { var s = S.refs[i]; if (s) run(b, function () { return post("/signalements/" + s.id, { statut: st, note: val("ixSN" + i) }); }, "Signalement mis à jour"); };
  window.ixInfra = function (b, i, st) { var it = S.refs[i]; if (it) run(b, function () { return post("/retour-infra/suivi", { cle: it.cle, statut: st }); }, "Suivi enregistré"); };
  window.ixCrise = function (b) {
    if (b && b.getAttribute("aria-busy") === "true") return;
    var label = b ? b.textContent : "";
    if (b) { b.setAttribute("aria-busy", "true"); b.disabled = true; b.textContent = "En cours…"; }
    flash("");
    function release() { if (b) { b.removeAttribute("aria-busy"); b.disabled = false; b.textContent = label; } }
    post("/crise/brouillon", { scenario: val("ixCrSc"), variables: { services: val("ixCrSv"), consignes: val("ixCrCo") } }).then(function (r) {
      release();
      var o = q("#ixCrOut"); if (!o) return;
      if (r.ok === false || r._status >= 400) { var m = r.error || "Refusé"; flash(m); note("err", m); return; }
      o.innerHTML = Object.keys(r.messages || {}).map(function (k) {
        var i = ref({ text: String(r.messages[k]) });
        return '<div class="ix-draft"><div class="ix-draft__head"><h3>' + h(k) + "</h3>" + btn("Copier le brouillon", "ixCopy(this," + i + ")") + '</div><pre class="ix-pre">' + h(r.messages[k]) + "</pre></div>";
      }).join("") + "<h3>Liste de contrôle</h3><ul>" + (r.liste || []).map(function (x) { return "<li>" + h(x) + "</li>"; }).join("") + "</ul>";
    }).catch(function () { release(); flash("Service de réponse injoignable. Rien n'a été généré ; réessayez."); });
  };
  /* copie dans le presse-papiers (copyTxt de la console si présent, sinon méthode de repli) */
  window.ixCopy = function (b, i) {
    var r = S.refs[i]; if (!r) return;
    if (typeof window.copyTxt === "function") { window.copyTxt(b, r.text); return; }
    var ta = document.createElement("textarea"); ta.value = r.text; ta.setAttribute("readonly", ""); ta.className = "ui-sr"; document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); note("ok", "Texte copié"); } catch (x) { note("err", "Copie impossible : sélectionnez le texte à la main"); }
    ta.remove();
  };
  /* ouvre le dossier d'un compte, d'un poste, d'une adresse ou d'un incident (adresses #p=…&e= / &case= de la console) */
  window.ixPivot = function (i) {
    var r = S.refs[i]; if (!r) return;
    if (r.type === "incident") { try { if (window.socOpenCase && window.socOpenCase(r.value)) return; } catch (x) { /* repli par l'adresse */ } location.hash = "#p=incidents&case=" + encodeURIComponent(r.value); return; }
    if (typeof window.openEntity === "function") window.openEntity(r.value, String(r.value).split("\\").pop());
    else location.hash = "#p=entities&e=" + encodeURIComponent(r.value);
  };
  /* formulaire « Proposer » prérempli à partir d'une ligne (confirmation, signalement) */
  window.ixRespondRow = function (i, kind) {
    var r = S.refs[i]; if (!r) return;
    var ctx = kind === "sig" ? { hote: r.poste, motif: "Signalement " + (r.reference || "") } : { compte: r.compte, incident: r.incident, motif: "Confirmation " + (r.libelle || "") };
    window.socRespond(ctx);
  };
  /* Point d'entrée public : le panneau d'un incident ou d'une entité appelle socRespond({compte, upn, hote, ip, incident, motif})
   * pour ouvrir cette page sur « Proposer », champs préremplis. Rien n'est envoyé : l'analyste relit puis crée la demande. */
  window.socRespond = function (ctx) {
    S.prefill = ctx || {}; S.tab = "proposer";
    var a = q("#nav a[data-p='interactions']");
    if (a) a.click(); else note("warn", "Le service de réponse n'est pas disponible pour ce compte.");
  };

  /* ------------------------------------------------------------ démarrage */
  function init() {
    get("/etat").then(function (e) {
      S.etat = e; ensurePage(); badge();
      return get("/catalogue").then(function (c) { S.cat = c; });
    }).catch(function () { /* service absent ou non connecté : pas de page */ });
  }
  var appEl = q("#app");
  function started() { return appEl && appEl.style.display === "grid"; }
  if (started()) init();
  else if (appEl && window.MutationObserver) {
    var mo = new MutationObserver(function () { if (started()) { mo.disconnect(); init(); } });
    mo.observe(appEl, { attributes: true, attributeFilter: ["style"] });
  }
})();
