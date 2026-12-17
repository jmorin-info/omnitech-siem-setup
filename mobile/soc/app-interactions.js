/* Console SOC : page « Réponse et interactions » (service omni-v5-reponse, /m/reponse/api/).
 * Réponse graduée avec validation humaine en 1 clic, actions temporaires (lever, prolonger),
 * confirmations utilisateur « Est-ce bien vous ? », signalements, brouillons de crise,
 * retour d'information à l'équipe infrastructure et journal d'audit.
 * MODE SIMULATION : le service n'exécute rien et n'envoie rien ; il journalise ce qui aurait été fait.
 * Compatible CSP stricte : aucun script en ligne, gestionnaires data-on* résolus par app-csp.js,
 * attributs limités à des indices entiers. Toutes les vérifications sont faites par le serveur.
 * Module autonome : il ajoute son entrée de navigation et sa section ; seul un <script> est à ajouter.
 */
(function () {
  "use strict";
  var API = "/m/reponse/api";
  var S = { etat: null, cat: null, tab: "valider", refs: [], data: {} };
  var TABS = [["valider", "À valider"], ["actions", "Actions en cours"], ["proposer", "Proposer"], ["confirmations", "Confirmations"],
    ["signalements", "Signalements"], ["crise", "Crise"], ["infra", "Retour infra"], ["journal", "Journal"]];
  var LIB = { en_attente: "En attente", validee_simulee: "Validée (simulée)", refusee: "Refusée", expiree: "Expirée",
    active_simulee: "Active (simulée)", echeance_atteinte: "Échéance atteinte", annulee_auto: "Annulée à l'échéance",
    levee_simulee: "Levée", confirmee_legitime: "Confirmée par l'utilisateur", refutee: "Réfutée : compromission probable",
    sans_reponse: "Sans réponse", nouveau: "Nouveau", en_cours: "En cours", clos: "Clos", a_transmettre: "À transmettre",
    transmis: "Transmis", corrige: "Corrigé", risque_accepte: "Risque accepté", proposee: "Proposée",
    refusee_garde_fou: "Refusée (garde-fou)", refusee_plafond: "Refusée (plafond)" };

  function h(s) { return (s == null ? "" : String(s)).replace(/[&<>"']/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]; }); }
  function q(sel) { return document.querySelector(sel); }
  function val(id) { var el = document.getElementById(id); return el ? String(el.value || "").trim() : ""; }
  function lib(s) { return LIB[s] || s || "—"; }
  function ref(o) { S.refs.push(o); return S.refs.length - 1; }
  function ts(e) { try { return new Date(e * 1000).toLocaleString("fr", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }); } catch (x) { return ""; } }
  function note(k, t) { try { if (k === "ok") toastOk(t); else if (k === "warn") toastWarn(t); else toastErr(t); } catch (x) { /* toasts absents */ } }
  function btn(label, handler, kind) { return '<button type="button" class="iconbtn' + (kind ? " ix-" + kind : "") + '" data-onclick="' + handler + '">' + h(label) + "</button>"; }
  function chip(s) { return '<span class="pchip">' + h(lib(s)) + "</span>"; }
  function empty(t) { return '<div class="empty">' + h(t) + "</div>"; }

  function get(path) {
    return fetch(API + path, { credentials: "same-origin", headers: { Accept: "application/json" } }).then(function (r) {
      if (r.status === 401) throw new Error("auth");
      return r.json().then(function (d) { if (!r.ok) throw new Error((d && d.error) || ("HTTP " + r.status)); return d; });
    });
  }
  function post(path, body) {
    return fetch(API + path, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Omni-CSRF": (S.etat && S.etat.csrf) || "" }, body: JSON.stringify(body || {})
    }).then(function (r) { return r.json().then(function (d) { d = d || {}; d._status = r.status; return d; }); });
  }
  function done(msg) { return function (r) { if (r.ok === false || r._status >= 400) note("err", r.error || "Refusé"); else note("ok", r.message || msg); load(S.tab); }; }
  function fail(e) { note("err", "Service de réponse injoignable" + (e && e.message ? " (" + e.message + ")" : "")); }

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
      var pd = q("#pdesc"); if (pd) pd.innerHTML = "<b>Réponse graduée et interactions</b> — validation humaine en 1 clic, actions temporaires, " +
        "confirmations « Est-ce bien vous ? », signalements, crise et retour infra. Mode simulation : rien n'est exécuté ni envoyé.";
      render();
    });
    if ((location.hash || "").indexOf("p=interactions") >= 0) setTimeout(function () { a.click(); }, 60);
  }
  function badge() {
    var b = q("#ixBadge"), c = (S.etat && S.etat.compteurs) || {}, n = (c.en_attente || 0) + (c.signalements_ouverts || 0);
    if (b) { b.hidden = !n; b.textContent = n ? String(n) : ""; }
  }

  /* ------------------------------------------------------------ rendu */
  function banner() {
    var e = S.etat || {}, sw = e.interrupteurs || {};
    return '<div class="card" style="border-left:4px solid var(--amb)"><b>MODE SIMULATION</b> — aucune action sur le SI, aucun message envoyé ; ' +
      "tout est journalisé (Graylog <code>event_source:reponse</code>). Compte : <b>" + h(e.user) + "</b> (" + h(e.role) + ")" +
      (e.administrateur ? " · valideur SOC" : "") + " · séparation demandeur/valideur : " + (e.separation ? "oui" : "non") +
      " · valideurs : " + h(e.validateurs) + '<div class="muted" style="margin-top:6px;font-size:12px">' +
      Object.keys(sw).map(function (k) { return h(k) + "=" + h(sw[k]); }).join(" · ") + "</div></div>";
  }
  function tabs() {
    return '<div class="fchips" role="group" aria-label="Filtres" style="margin:12px 0">' + TABS.map(function (t, i) {
      return '<button type="button" class="fchip" aria-pressed="' + (S.tab === t[0]) + '" data-onclick="ixTab(' + i + ')">' + h(t[1]) + "</button>";
    }).join("") + "</div>";
  }
  function render() {
    var root = q("#p-interactions"); if (!root) return;
    root.innerHTML = banner() + tabs() + '<div id="ixBody" class="card">' + empty("Chargement…") + "</div>";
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
    journal: function () { return get("/audit?limite=150").then(function (d) { S.data.audit = d; return vJournal(); }); }
  };
  function load(tab) {
    S.refs = [];
    var f = LOADERS[tab] || LOADERS.valider;
    get("/etat").then(function (e) { S.etat = e; badge(); return f(); }).then(body).catch(function (e) {
      if (e && e.message === "auth") { location.reload(); return; }
      body(empty("Données indisponibles : " + (e && e.message ? e.message : "erreur")));
    });
  }

  function etapes(d) {
    return "<ul>" + (d.etapes || []).map(function (e) {
      return "<li>" + h(e.libelle) + " : <b class=\"mono\">" + h(e.cible) + "</b> " + chip(e.statut) +
        (e.garde_fou ? ' <span class="muted">' + h(e.garde_fou) + "</span>" : "") +
        (e.duree_h ? ' <span class="muted">(' + h(e.duree_h) + " h, à échéance : " + h(e.a_echeance) + ")</span>" : "") + "</li>";
    }).join("") + "</ul>" + ((d.manuelles || []).length ? '<div class="muted">Étapes manuelles : ' + d.manuelles.map(h).join(" · ") + "</div>" : "");
  }
  function vValider() {
    var ds = S.data.demandes, adm = S.etat && S.etat.administrateur, now = Date.now() / 1000;
    var att = ds.filter(function (d) { return (d.statut || "en_attente") === "en_attente" && d.expire > now; });
    var hist = ds.filter(function (d) { return att.indexOf(d) < 0; }).slice(0, 30);
    return "<h3>Demandes à valider (" + att.length + ")</h3>" + (att.length ? att.map(function (d) {
      var i = ref(d);
      return '<div class="inc sev-high"><div class="top"><span class="ttl">' + h(d.playbook || (d.etapes && d.etapes[0] && d.etapes[0].libelle) || d.action) +
        (d.niveau ? " · niveau " + h(d.niveau) : "") + '</span><span class="ts" style="margin-left:auto">par ' + h(d.demandeur) + " · " + h(d.cree_le) +
        " · expire " + ts(d.expire) + '</span></div><div class="meta">' + h(d.motif) + (d.contexte ? " · " + h(d.contexte) : "") + "</div>" + etapes(d) +
        (adm ? '<div class="socform"><label>Durée des actions temporaires (h) <input id="ixDur' + i + '" type="number" min="1" max="72" placeholder="défaut"></label>' +
          btn("Valider (simulation)", "ixDecide(" + i + ",'valider')", "ok") + btn("Refuser", "ixDecide(" + i + ",'refuser')") + "</div>" :
          '<div class="muted">Validation réservée aux administrateurs SOC.</div>') + "</div>";
    }).join("") : empty("Aucune demande en attente")) + "<h3>Historique</h3>" + (hist.length ? hist.map(function (d) {
      return '<div class="inc"><div class="top"><span class="ttl">' + h(d.playbook || d.action) + "</span>" + chip(d.statut || (d.utilise ? "validee_simulee" : "expiree")) +
        '<span class="ts" style="margin-left:auto">' + h(d.demandeur) + (d.valideur ? " → " + h(d.valideur) : "") + " · " + h(d.cree_le) + "</span></div>" + etapes(d) + "</div>";
    }).join("") : empty("—"));
  }
  function vActions() {
    var as = S.data.actions, adm = S.etat && S.etat.administrateur, now = Date.now() / 1000;
    return "<h3>Actions temporaires</h3>" + (as.length ? as.map(function (a) {
      var i = ref(a), on = a.statut === "active_simulee" || a.statut === "echeance_atteinte";
      var reste = Math.max(0, Math.round((a.echeance_ts - now) / 60));
      return '<div class="inc' + (on ? " sev-high" : "") + '"><div class="top"><span class="ttl">' + h(a.libelle) + ' : <span class="mono">' + h(a.cible) + "</span></span>" + chip(a.statut) +
        '<span class="ts" style="margin-left:auto">échéance ' + ts(a.echeance_ts) + (on ? " (" + (reste > 120 ? Math.round(reste / 60) + " h" : reste + " min") + ")" : "") +
        " · à échéance : " + h(a.a_echeance) + "</span></div>" + (on && adm ? '<div class="socform"><input id="ixPro' + i + '" type="number" min="1" max="72" placeholder="heures">' +
          btn("Prolonger", "ixProlonger(" + i + ")") + btn("Lever maintenant", "ixLever(" + i + ")", "ok") + "</div>" : "") + "</div>";
    }).join("") : empty("Aucune action"));
  }
  function opts(obj, labelKey) { return Object.keys(obj || {}).map(function (k) { var v = obj[k]; return '<option value="' + h(k) + '">' + h(labelKey ? v[labelKey] : v) + "</option>"; }).join(""); }
  function vProposer() {
    var c = S.cat || {};
    return "<h3>Proposer un playbook gradué</h3><div class=\"socform\" style=\"display:grid;gap:8px;max-width:640px\">" +
      '<label>Playbook <select id="ixPb">' + opts(c.playbooks, "libelle") + "</select></label>" +
      '<label>Niveau <select id="ixNiv"><option value="1">1 — Vérifier</option><option value="2" selected>2 — Contenir (réversible)</option><option value="3">3 — Contenir fortement</option></select></label>' +
      '<label>Compte (sAMAccountName) <input id="ixCpt" maxlength="64"></label><label>UPN <input id="ixUpn" maxlength="120"></label>' +
      '<label>Poste <input id="ixHote" maxlength="64"></label><label>IP publique <input id="ixIp" maxlength="45"></label>' +
      '<label>Incident ou alerte <input id="ixInc" maxlength="80"></label><label>Motif (obligatoire) <input id="ixMotif" maxlength="300"></label>' +
      btn("Créer la demande", "ixPropose()", "ok") + "</div><p class=\"muted\">Chaque étape passe les garde-fous ; une étape refusée est affichée et jamais exécutée. " +
      "Les valideurs sont prévenus (notification simulée).</p>";
  }
  function vConf() {
    var c = S.cat || {}, cs = S.data.conf, adm = S.etat && S.etat.administrateur;
    return "<h3>Demander une confirmation « Est-ce bien vous ? »</h3><div class=\"socform\" style=\"display:grid;gap:8px;max-width:640px\">" +
      '<label>Type <select id="ixCType">' + opts(c.confirmations, "libelle") + "</select></label>" +
      '<label>Compte ou UPN <input id="ixCCpt" maxlength="120"></label><label>Pays <input id="ixCPays" maxlength="60"></label>' +
      '<label>IP <input id="ixCIp" maxlength="45"></label><label>Détail <input id="ixCDet" maxlength="120"></label><label>Incident <input id="ixCInc" maxlength="80"></label>' +
      btn("Créer (message rendu, non envoyé)", "ixConfirm()", "ok") + "</div><h3>Confirmations</h3>" + (cs.length ? cs.map(function (x) {
        var i = ref(x);
        return '<div class="inc' + (x.statut === "refutee" ? " sev-high" : "") + '"><div class="top"><span class="ttl">' + h(x.libelle) + ' : <span class="mono">' + h(x.compte) + "</span></span>" + chip(x.statut) +
          '<span class="ts" style="margin-left:auto">canal ' + h(x.canal) + " · " + h(x.cree_le) + '</span></div><div class="meta">' + h(x.question) +
          (x.qualification ? "<br><b>Qualification :</b> " + h(x.qualification) : "") + (x.escalade ? " · escalade : demande " + h(x.escalade) : "") + "</div>" +
          (adm && x.canal === "appel" && x.statut === "en_attente" ? '<div class="socform">Réponse recueillie par téléphone : ' + btn("Oui", "ixAppel(" + i + ",'oui')") + btn("Non", "ixAppel(" + i + ",'non')", "ok") + "</div>" : "") + "</div>";
      }).join("") : empty("Aucune confirmation"));
  }
  function vSig() {
    var ss = S.data.sig;
    return '<p class="muted">Formulaire utilisateur : <a href="/m/reponse/signaler" target="_blank" rel="noopener">/m/reponse/signaler</a> (ouverture selon REPONSE_SIGNALEMENT).</p>' +
      (ss.length ? ss.map(function (s) {
        var i = ref(s);
        return '<div class="inc' + (s.priorite === "P1" ? " sev-high" : "") + '"><div class="top"><span class="chip">' + h(s.priorite) + '</span><span class="ttl">' + h(s.reference) + " · " + h(s.libelle) + "</span>" + chip(s.statut) +
          '<span class="ts" style="margin-left:auto">' + h(s.declarant || "anonyme") + " · " + h(s.poste || "") + " · " + h(s.cree_le) + '</span></div><div class="meta">' + h(s.description) +
          ((s.notes || []).length ? "<br>" + s.notes.map(function (n) { return h(n.le + " " + n.par + " : " + n.texte); }).join("<br>") : "") + "</div>" +
          '<div class="socform"><input id="ixSN' + i + '" maxlength="300" placeholder="Note de suivi">' + btn("En cours", "ixSig(" + i + ",'en_cours')") + btn("Clore", "ixSig(" + i + ",'clos')") + "</div></div>";
      }).join("") : empty("Aucun signalement"));
  }
  function vCrise() {
    var c = (S.cat && S.cat.crise) || {};
    return "<h3>Brouillons de communication de crise</h3><div class=\"socform\" style=\"display:grid;gap:8px;max-width:640px\">" +
      '<label>Scénario <select id="ixCrSc">' + opts(c) + '</select></label><label>Services touchés <input id="ixCrSv" maxlength="200"></label>' +
      '<label>Consignes particulières <input id="ixCrCo" maxlength="300"></label>' + btn("Générer les brouillons", "ixCrise()", "ok") +
      '</div><div id="ixCrOut"></div><p class="muted">Aucun envoi : copier les textes dans le canal de crise (prévoir un canal hors bande si la messagerie est touchée).</p>';
  }
  function vInfra() {
    var r = S.data.infra || {};
    return "<h3>Retour d'information à l'équipe infrastructure</h3><p class=\"muted\">Calculé le " + h(r.genere_le) + " · sources : " +
      Object.keys(r.sources || {}).map(function (k) { return h(k) + " " + h(r.sources[k]); }).join(" · ") + (r.soar_ip_bloquees != null ? " · IP bloquées par le SOAR : " + h(r.soar_ip_bloquees) : "") + "</p>" +
      (r.sections || []).map(function (s) {
        return "<h3>" + h(s.titre) + " (" + s.items.length + ")</h3>" + (s.note ? '<p class="muted">' + h(s.note) + "</p>" : "") + s.items.map(function (it) {
          var i = ref(it);
          return '<div class="inc"><div class="top"><span class="ttl mono">' + h(it.sujet) + "</span>" + chip(it.suivi && it.suivi.statut) + '</div><div class="meta">' + h(it.constat) + " → " + h(it.action) +
            '</div><div class="socform">' + btn("Transmis", "ixInfra(" + i + ",'transmis')") + btn("Corrigé", "ixInfra(" + i + ",'corrige')") + btn("Risque accepté", "ixInfra(" + i + ",'risque_accepte')") + "</div></div>";
        }).join("");
      }).join("");
  }
  function vJournal() {
    var a = S.data.audit || {};
    return '<p><b>Chaîne d\'audit : ' + (a.chaine_ok ? "intacte" : "ROMPUE ligne " + h(a.rupture_ligne)) + "</b> · " + h(a.total) + " entrées</p>" +
      (a.entrees || []).map(function (e) {
        return '<div class="inc"><div class="top"><span class="chip">' + h(e.etape) + '</span><span class="ttl mono">' + h(e.action) + " " + h(e.cible) +
          '</span><span class="ts" style="margin-left:auto">' + h(String(e.ts || "").replace("T", " ").slice(0, 16)) + " · " + h(e.demandeur || "") + (e.valideur ? " → " + h(e.valideur) : "") + "</span></div>" +
          (e.aurait_fait ? '<div class="meta">Aurait fait : ' + h(e.aurait_fait) + "</div>" : "") + "</div>";
      }).join("");
  }

  /* ------------------------------------------------------------ gestionnaires (fonctions globales) */
  window.ixTab = function (i) { S.tab = TABS[i][0]; render(); };
  window.ixDecide = function (i, decision) {
    var d = S.refs[i]; if (!d) return;
    var dur = parseFloat(val("ixDur" + i)) || null;
    if (!window.confirm((decision === "valider" ? "Valider" : "Refuser") + " la demande de " + d.demandeur + " ? (simulation)")) return;
    post("/demandes/" + d.id + "/decision", { decision: decision, duree_h: dur }).then(done(decision === "valider" ? "Validation simulée enregistrée" : "Refus enregistré")).catch(fail);
  };
  window.ixLever = function (i) { var a = S.refs[i]; if (a && window.confirm("Lever " + a.libelle + " sur " + a.cible + " ?")) post("/actions/" + a.id, { operation: "lever" }).then(done("Levée simulée enregistrée")).catch(fail); };
  window.ixProlonger = function (i) { var a = S.refs[i]; if (a) post("/actions/" + a.id, { operation: "prolonger", duree_h: parseFloat(val("ixPro" + i)) || 0 }).then(done("Prolongation enregistrée")).catch(fail); };
  window.ixPropose = function () {
    post("/demandes", { playbook: val("ixPb"), niveau: parseInt(val("ixNiv"), 10), motif: val("ixMotif"), incident: val("ixInc"),
      cibles: { compte: val("ixCpt"), upn: val("ixUpn"), hote: val("ixHote"), ip: val("ixIp") } }).then(done("Demande créée")).catch(fail);
  };
  window.ixConfirm = function () {
    post("/confirmations", { type: val("ixCType"), compte: val("ixCCpt"), incident: val("ixCInc"),
      details: { pays: val("ixCPays"), ip: val("ixCIp"), detail: val("ixCDet") } }).then(done("Confirmation créée (message non envoyé)")).catch(fail);
  };
  window.ixAppel = function (i, rep) { var c = S.refs[i]; if (c) post("/confirmations/" + c.id + "/reponse", { reponse: rep }).then(done("Réponse enregistrée")).catch(fail); };
  window.ixSig = function (i, st) { var s = S.refs[i]; if (s) post("/signalements/" + s.id, { statut: st, note: val("ixSN" + i) }).then(done("Signalement mis à jour")).catch(fail); };
  window.ixInfra = function (i, st) { var it = S.refs[i]; if (it) post("/retour-infra/suivi", { cle: it.cle, statut: st }).then(done("Suivi enregistré")).catch(fail); };
  window.ixCrise = function () {
    post("/crise/brouillon", { scenario: val("ixCrSc"), variables: { services: val("ixCrSv"), consignes: val("ixCrCo") } }).then(function (r) {
      var o = q("#ixCrOut"); if (!o) return;
      if (r.ok === false) { note("err", r.error || "Refusé"); return; }
      o.innerHTML = Object.keys(r.messages || {}).map(function (k) { return "<h3>" + h(k) + '</h3><pre style="white-space:pre-wrap">' + h(r.messages[k]) + "</pre>"; }).join("") +
        "<h3>Liste de contrôle</h3><ul>" + (r.liste || []).map(function (x) { return "<li>" + h(x) + "</li>"; }).join("") + "</ul>";
    }).catch(fail);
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
