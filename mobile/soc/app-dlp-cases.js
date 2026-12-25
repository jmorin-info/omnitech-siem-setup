/* Qualification des signaux DLP : panneau de la fiche d'un signal (24/12/2026, demande jmorin).
   Le serveur ne renvoie « case » que si le site a activé DLP_CASES_ENABLED : sans lui ce fichier ne fait rien.
   Chaque action demande un motif (10 à 300 caractères) et s'écrit dans le journal chaîné ; elle n'agit ni sur la personne ni sur le système. */
(function () {
  "use strict";
  var API = "/m/api/dlp/case";
  function T(fr, en) { return document.documentElement.lang === "en" ? en : fr; }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function esc(s) { return String(s === null || s === undefined ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  var STATUS = {
    "new": ["Non traité", "Not handled", "ui-pill--idle"], in_progress: ["En cours", "In progress", "ui-pill--info"],
    closed: ["Clos", "Closed", "ui-pill--ok"], reopened: ["Rouvert : un signal plus fort est arrivé", "Reopened: a stronger signal arrived", "ui-pill--warn"]
  };
  var VERDICT = {
    legitimate: ["Justifié", "Justified", "Activité métier normale, aucun écart.", "Normal business activity, no deviation."],
    policy_breach: ["Écart sans fuite", "Policy breach, no leak", "Règle non respectée, sans sortie d'information confirmée.", "A rule was not followed, no confirmed data leaving."],
    confirmed_leak: ["Fuite confirmée", "Confirmed leak", "Information sortie du périmètre, confirmée.", "Information confirmed to have left the perimeter."],
    false_positive: ["Faux positif", "False positive", "Erreur de la détection : ce n'est pas ce que la règle croit.", "Detection error: this is not what the rule believes."],
    undetermined: ["À suivre", "To follow", "Pas encore tranché ; le dossier reste ouvert.", "Not decided yet; the case stays open."]
  };
  var ACTION = { take: ["Prise en charge", "Taken"], note: ["Commentaire", "Comment"], status: ["État", "State"], verdict: ["Qualification", "Qualification"], close: ["Clôture", "Closing"] };
  function post(body) {
    return fetch(API, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(body) })
      .then(function (r) {
        if (r.status === 401) { location.reload(); throw "auth"; }
        return r.json().catch(function () { return {}; }).then(function (d) { return { status: r.status, data: d || {} }; });
      });
  }
  /* 25/12/2026 : même forme d'heure que le reste de la console (jj/MM/aaaa hh:mm:ss, décision du 21/12) ; en anglais l'historique
     s'écrivait à l'américaine (mois avant le jour), seul endroit de la console dans ce cas. */
  function when(ts) {
    var t = new Date(ts);
    if (isNaN(t.getTime())) return String(ts || "");
    return typeof window.socTimeText === "function" ? window.socTimeText(t) : t.toLocaleString(document.documentElement.lang === "en" ? "en-GB" : "fr-FR");
  }
  function verdictOptions(selected, firmOnly) {
    return Object.keys(VERDICT).filter(function (k) { return !(firmOnly && k === "undetermined"); }).map(function (k) {
      return '<option value="' + esc(k) + '"' + (k === selected ? " selected" : "") + ">" + esc(T(VERDICT[k][0], VERDICT[k][1]) + " : " + T(VERDICT[k][2], VERDICT[k][3])) + "</option>";
    }).join("");
  }
  /* Une action = une boîte de confirmation commune avec le motif ; le formulaire reste ouvert après un refus du serveur. */
  function ask(state, spec) {
    if (typeof window.socAsk !== "function") return;
    var html = spec.verdict ? '<label class="adm-ask-field" for="dlpCaseVerdict"><span class="adm-ask-lab">' + esc(T("Verdict", "Verdict")) + '</span><select id="dlpCaseVerdict" class="ui-select">' +
      verdictOptions(state.c.verdict || "", spec.firmOnly) + "</select></label>" : "";
    window.socAsk({
      title: spec.title, level: null, lead: spec.lead, kv: [[T("Enchaînement", "Chain"), state.c.id]], effects: [spec.effect], html: html,
      motif: { id: "dlpCaseMotif", label: T("Motif (10 caractères minimum, journalisé)", "Reason (10 characters minimum, logged)"), required: true, min: 10 },
      okLabel: spec.ok, tone: "neutral",
      run: function (v) {
        var sel = document.getElementById("dlpCaseVerdict");
        var body = { action: spec.action, ids: [state.c.id], motif: String((v && v.motif) || "").trim(), value: spec.verdict ? (sel ? sel.value : "") : (spec.value || "") };
        return post(body).then(function (r) {
          if (r.status >= 400 || r.data.ok === false) return { ok: false, error: r.data.message || r.data.error || T("Refusé par le serveur.", "Refused by the server.") };
          state.c = Object.assign({ id: state.c.id, verdicts: state.c.verdicts, enabled: true }, r.data.case || {});
          state.redraw();
          try { document.dispatchEvent(new CustomEvent("dlp-case-changed", { detail: { id: state.c.id, status: state.c.status, verdict: state.c.verdict, assignee: state.c.assignee } })); } catch (e) { /* évènement facultatif */ }
          return { ok: true, message: T("Enregistré dans le journal.", "Recorded in the journal.") };
        }, function (e) { if (e === "auth") throw e; return { ok: false, error: T("Le serveur est injoignable. Réessayez.", "The server could not be reached. Try again.") }; });
      }
    });
  }
  function actions(state) {
    var c = state.c, bar = el("div", "dlp-case-actions ui-btn-row"), st = c.status;
    function btn(label, fn, strong) { var b = el("button", "ui-btn ui-btn--sm" + (strong ? " ui-btn--primary" : ""), label); b.type = "button"; b.addEventListener("click", fn); bar.appendChild(b); }
    if (st !== "closed") btn(T("Prendre en charge", "Take it"), function () {
      ask(state, { action: "take", title: T("Prendre ce signal en charge", "Take this signal"), lead: T("Vous devenez responsable du dossier ; il passe « en cours ».", "You become responsible for the case; it moves to “in progress”."),
        effect: T("Aucun effet sur la personne ni sur le système.", "No effect on the person or on the system."), ok: T("Prendre en charge", "Take it") });
    });
    btn(T("Commenter", "Comment"), function () {
      ask(state, { action: "note", title: T("Ajouter un commentaire", "Add a comment"), lead: T("Le motif saisi est le commentaire : il est gardé dans l'historique du dossier et dans le journal.", "The reason you type is the comment: kept in the case history and in the journal."),
        effect: T("L'état du dossier ne change pas.", "The case state does not change."), ok: T("Enregistrer", "Save") });
    });
    btn(T("Qualifier…", "Qualify…"), function () {
      ask(state, { action: "verdict", verdict: true, title: T("Qualifier ce signal", "Qualify this signal"),
        lead: T("Choisissez ce que vous constatez. « À suivre » garde le dossier ouvert.", "Choose what you found. “To follow” keeps the case open."),
        effect: T("Le verdict sert au rodage des règles (part de faux positifs) ; il n'agit pas sur la personne.", "The verdict feeds rule tuning (false-positive share); it does not act on the person."), ok: T("Qualifier", "Qualify") });
    }, st !== "closed");
    if (st !== "closed") btn(T("Clore…", "Close…"), function () {
      ask(state, { action: "close", verdict: true, firmOnly: true, title: T("Clore ce signal", "Close this signal"),
        lead: T("Clore exige un verdict tranché. Si un signal plus fort du même enchaînement arrive, le dossier se rouvre.", "Closing needs a firm verdict. If a stronger signal of the same chain arrives, the case reopens."),
        effect: T("Le dossier quitte la liste « à traiter ».", "The case leaves the “to handle” list."), ok: T("Clore", "Close") });
    });
    else btn(T("Rouvrir", "Reopen"), function () {
      ask(state, { action: "status", value: "in_progress", title: T("Rouvrir ce dossier", "Reopen this case"), lead: T("Le dossier repasse « en cours ».", "The case goes back to “in progress”."),
        effect: T("Le verdict précédent reste visible dans l'historique.", "The previous verdict stays visible in the history."), ok: T("Rouvrir", "Reopen") });
    });
    return bar;
  }
  function draw(box, state) {
    var c = state.c;
    box.textContent = "";
    var head = el("div", "dlp-summary"), s = STATUS[c.status] || STATUS["new"];
    head.appendChild(el("span", "ui-pill " + s[2], T(s[0], s[1])));
    if (c.verdict) head.appendChild(el("span", "ui-pill ui-pill--idle", T(VERDICT[c.verdict] ? VERDICT[c.verdict][0] : c.verdict, VERDICT[c.verdict] ? VERDICT[c.verdict][1] : c.verdict)));
    if (c.assignee) head.appendChild(el("span", "ui-muted dlp-small", T("Pris en charge par ", "Taken by ") + c.assignee));
    box.appendChild(head);
    if (c.register_reset) box.appendChild(el("p", "ui-muted dlp-small", T("Attention : le registre des qualifications était endommagé et a été mis de côté. Les signaux déjà jugés peuvent s'afficher « Non traité » : prévenez un administrateur avant de requalifier.", "Warning: the qualification register was damaged and set aside. Signals already judged may show as “Not handled”: tell an administrator before qualifying again.")));
    if (!c.id) { box.appendChild(el("p", "ui-muted dlp-small", T("Ce signal n'a pas d'identifiant d'enchaînement : il ne peut pas être qualifié.", "This signal has no chain identifier: it cannot be qualified."))); return; }
    box.appendChild(actions(state));
    var hist = c.history || [];
    if (!hist.length) box.appendChild(el("p", "ui-muted dlp-small", T("Aucune action enregistrée : ce signal n'a pas encore été regardé.", "No action recorded: nobody has looked at this signal yet.")));
    hist.slice().reverse().forEach(function (h) {
      var a = ACTION[h.action] || [h.action, h.action], v = h.value && VERDICT[h.value] ? " · " + T(VERDICT[h.value][0], VERDICT[h.value][1]) : "";
      box.appendChild(el("p", "ui-muted dlp-small", when(h.ts) + " · " + h.by + " · " + T(a[0], a[1]) + v + " : " + h.motif));
    });
    box.appendChild(el("p", "ui-muted dlp-small", T("La qualification ne bloque rien, n'envoie rien et ne met pas la personne en sourdine.", "Qualifying blocks nothing, sends nothing and does not mute the person.")));
  }
  /* container = corps de la fiche ; c = d.case de la réponse /signal */
  function mount(container, c) {
    if (!c || !c.enabled) return;
    var sec = el("section", "ui-drawer__section"), body = el("div", "dlp-case");
    sec.appendChild(el("h3", "", T("Qualification", "Qualification")));
    sec.appendChild(body);
    var state = { c: c, redraw: function () { draw(body, state); } };
    draw(body, state);
    container.appendChild(sec);
  }
  /* ---------- 24/12/2026 (vague 2) : état dans la liste des signaux, carte des réglages, export du registre ----------
     Rien de ce qui suit ne s'affiche tant que le serveur n'annonce pas la fonction : la liste porte « case_counts » et /status porte
     « cases_enabled » seulement quand le site a posé DLP_CASES_ENABLED. */
  var SHORT = { "new": ["Non traité", "Not handled"], in_progress: ["En cours", "In progress"], closed: ["Clos", "Closed"], reopened: ["Rouvert", "Reopened"] };
  function listOn(res) { return !!(res && res.case_counts && typeof res.case_counts === "object"); }
  function verdictText(v) { return v && VERDICT[v] ? T(VERDICT[v][0], VERDICT[v][1]) : ""; }
  /* cellule « Dossier » d'une ligne : l'état en pastille, le verdict à côté ; le détail (qui a pris en charge) est en info-bulle */
  function stateCell(r) {
    var k = STATUS[r.case_status] ? r.case_status : "new", box = el("span", "dlp-case-cell"), v = verdictText(r.case_verdict);
    var pill = el("span", "ui-pill " + STATUS[k][2], T(SHORT[k][0], SHORT[k][1]));
    pill.title = T(STATUS[k][0], STATUS[k][1]) + (v ? " · " + v : "") + (r.case_assignee ? " · " + T("pris en charge par ", "taken by ") + r.case_assignee : "");
    box.setAttribute("data-case-id", String(r.dlp_correlation_id || ""));
    box.appendChild(pill);
    if (v) box.appendChild(el("span", "ui-muted dlp-small", v));
    return box;
  }
  /* choix du filtre « Dossier » ; les nombres viennent du serveur (signaux de la période, hors filtre d'état) */
  function filterOptions(res) {
    var c = (res && res.case_counts) || {}, n = function (k) { return Number(c[k] || 0); };
    return [["", T("Tous", "All")], ["todo", T("À traiter", "To handle") + " (" + (n("new") + n("in_progress") + n("reopened")) + ")"],
      ["in_progress", T("En cours", "In progress") + " (" + n("in_progress") + ")"], ["closed", T("Clos", "Closed") + " (" + n("closed") + ")"]];
  }
  function listBanner(res) {
    if (!listOn(res) || !res.case_register_reset) return null;
    var p = el("p", "ui-note ui-note--warn dlp-note", T("Le registre des qualifications était endommagé et a été mis de côté : des signaux déjà jugés peuvent s'afficher « Non traité ». Prévenez un administrateur avant de requalifier.",
      "The qualification register was damaged and set aside: signals already judged may show as “Not handled”. Tell an administrator before qualifying again."));
    p.setAttribute("role", "status");
    return p;
  }
  /* 25/12/2026 : registre illisible (droits, disque). Le serveur sert alors la liste et la fiche sans aucun champ de dossier, avec
     « case_register_error » : sans ce message, la colonne, le filtre et la section « Qualification » disparaissaient sans explication et
     l'analyste pouvait croire la fonction coupée. Même avis pour la liste et pour la fiche ; rien ne s'affiche sans le champ du serveur. */
  function registerError(res) {
    if (!res || res.case_register_error !== true) return null;
    var p = el("p", "ui-note ui-note--warn dlp-note", T("Le registre des qualifications ne peut pas être lu pour le moment : l'état des dossiers, le filtre « Dossier » et la qualification ne sont pas affichés. Les signaux, eux, sont complets. Prévenez un administrateur.",
      "The qualification register cannot be read right now: case states, the “Case” filter and qualification are not shown. The signals themselves are complete. Tell an administrator."));
    p.setAttribute("role", "status");
    return p;
  }
  /* Après une action dans la fiche : la ligne déjà affichée est mise à jour sur place. La liste n'est pas redemandée au serveur, car une
     consultation nominative exige un nouveau motif ; les nombres du filtre sont ajustés, ils seront recalculés à la prochaine consultation. */
  function applyChange(res, d) {
    if (!listOn(res) || !d || !d.id) return false;
    var hit = false;
    (res.rows || []).forEach(function (r) {
      if (String(r.dlp_correlation_id || "") !== String(d.id)) return;
      var before = STATUS[r.case_status] ? r.case_status : "new", after = STATUS[d.status] ? d.status : before;
      if (before !== after) { res.case_counts[before] = Math.max(0, Number(res.case_counts[before] || 0) - 1); res.case_counts[after] = Number(res.case_counts[after] || 0) + 1; }
      r.case_status = after; r.case_verdict = d.verdict || "";
      if (d.assignee !== undefined) r.case_assignee = d.assignee || "";
      hit = true;
    });
    return hit;
  }
  function pct(v) { return v === null || v === undefined ? "–" : Math.round(v * 100) + " %"; }
  /* Export CSV du registre (administrateurs) : motif demandé par la boîte commune, envoyé en en-tête, export journalisé par le serveur */
  function exportRegister() {
    if (typeof window.socAsk !== "function" || typeof window.socDownload !== "function") return;
    window.socAsk({
      title: T("Exporter le registre des qualifications", "Export the qualification register"), level: null,
      lead: T("Une ligne par enchaînement : règle, état, verdict, dates, dernière action et son motif. Le registre ne contient ni nom de personne ni nom de fichier ; le motif est le texte saisi par l'analyste.",
        "One row per chain: rule, state, verdict, dates, last action and its reason. The register holds no person name and no file name; the reason is the analyst's own text."),
      effects: [T("L'export est écrit dans le journal des consultations. Aucun effet sur les dossiers.", "The export is written to the consultation journal. No effect on the cases.")],
      motif: { id: "dlpCaseExportMotif", label: T("Motif (10 caractères minimum, journalisé)", "Reason (10 characters minimum, logged)"), required: true, min: 10 },
      okLabel: T("Exporter (CSV)", "Export (CSV)"), tone: "neutral",
      run: function (v) {
        return window.socDownload(API + "s/export", { "X-DLP-Motif": encodeURIComponent(String((v && v.motif) || "").trim()) }, "dlp-qualifications.csv").then(function (r) {
          return r.ok ? { ok: true, message: T("Registre exporté : ", "Register exported: ") + r.name } : { ok: false, error: r.message || T("Refusé par le serveur.", "Refused by the server.") };
        }, function (e) { if (e === "auth") throw e; return { ok: false, error: T("Le serveur est injoignable. Réessayez.", "The server could not be reached. Try again.") }; });
      }
    });
  }
  /* Carte « Qualification » des réglages : dossiers par règle et par verdict, part de faux positifs, propositions d'exception (jamais créées).
     host = corps de la carte ; kit = { table, isAdmin } fournis par la page DLP. Aucun nom de personne ni de fichier. */
  function settings(host, kit) {
    kit = kit || {};
    var wait = el("p", "ui-muted dlp-small", T("Chargement des qualifications…", "Loading the qualifications…"));
    host.appendChild(wait);
    function fail(msg) { wait.textContent = msg || T("Les qualifications ne sont pas disponibles pour le moment.", "The qualifications are not available right now."); }
    return fetch(API + "s", { credentials: "same-origin", headers: { Accept: "application/json" } }).then(function (r) {
      if (r.status === 401) { location.reload(); throw "auth"; }
      return r.json().catch(function () { return {}; }).then(function (d) { return { status: r.status, data: d || {} }; });
    }).then(function (r) {
      var d = r.data;
      if (r.status >= 400 || d.available === false || !d.enabled) { fail(d.message); return; }
      host.removeChild(wait);
      var by = d.by_status || {};
      host.appendChild(el("p", "", T("Dossiers ouverts par une action d'analyste : ", "Cases opened by an analyst action: ") + Number(d.total || 0) + " (" +
        T("en cours ", "in progress ") + Number(by.in_progress || 0) + T(", clos ", ", closed ") + Number(by.closed || 0) + ")."));
      (d.proposals || []).forEach(function (p) {
        host.appendChild(el("p", "ui-note ui-note--info dlp-note", T("Proposition à étudier (rien n'est créé) : ", "Proposal to review (nothing is created): ") + (p.title || p.rule) + " (" + p.rule + ") — " +
          p.false_positive + T(" faux positifs sur ", " false positives out of ") + p.qualified + T(" dossiers qualifiés. Une exception se décide et s'écrit sur le serveur, avec motif, responsable et échéance.",
            " qualified cases. An exception is decided and written on the server, with reason, owner and expiry.")));
      });
      var head = [T("Règle", "Rule"), T("Dossiers", "Cases"), T("Clos", "Closed")].concat(Object.keys(VERDICT).map(verdictText)).concat([T("Part de faux positifs", "False-positive share")]);
      var rows = (d.rules || []).map(function (x) {
        var v = x.verdicts || {};
        return [(x.title || x.id) + " (" + x.id + ")", Number(x.cases || 0), Number(x.closed || 0)].concat(Object.keys(VERDICT).map(function (k) { return Number(v[k] || 0); })).concat([pct(x.false_positive_share)]);
      });
      if (typeof kit.table === "function") {
        host.appendChild(kit.table(head, rows, T("Aucun signal n'a encore été qualifié.", "No signal has been qualified yet."),
          { cls: ["ui-cell-wrap"].concat(head.slice(1).map(function () { return "ui-cell-num"; })) }));
      }
      var th = d.proposal_threshold || {};
      host.appendChild(el("p", "ui-muted dlp-small", T("Une proposition d'exception apparaît à partir de ", "An exception proposal appears from ") + Number(th.false_positive_min || 0) +
        T(" faux positifs et ", " false positives and ") + pct(th.share_min) + T(" des dossiers qualifiés d'une règle. La qualification n'agit ni sur la personne ni sur les règles.",
          " of a rule's qualified cases. Qualifying acts neither on the person nor on the rules.")));
      if (kit.isAdmin && typeof window.socDownload === "function") {
        var bar = el("div", "ui-btn-row"), b = el("button", "ui-btn ui-btn--sm", T("Exporter le registre (CSV)…", "Export the register (CSV)…"));
        b.type = "button"; b.addEventListener("click", exportRegister);
        bar.appendChild(b); host.appendChild(bar);
      }
    }).catch(function (e) { if (e === "auth") return; fail(); });
  }
  window.dlpCases = { mount: mount, listOn: listOn, stateCell: stateCell, filterOptions: filterOptions, listBanner: listBanner, registerError: registerError, applyChange: applyChange, settings: settings };
})();
