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
  function when(ts) { var t = new Date(ts); return isNaN(t.getTime()) ? String(ts || "") : t.toLocaleString(document.documentElement.lang === "en" ? "en" : "fr"); }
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
          try { document.dispatchEvent(new CustomEvent("dlp-case-changed", { detail: { id: state.c.id, status: state.c.status, verdict: state.c.verdict } })); } catch (e) { /* évènement facultatif */ }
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
  window.dlpCases = { mount: mount };
})();
