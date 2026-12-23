/* OMNI SOC : console épurée, lot E1 (22/12/2026).
 * - menu « compte » de la barre du haut : thème, langue, densité, cadence, « Affichage classique », notifications, aide, déconnexion ;
 * - états vides sobres : window.socEmpty(hôte, { title, text, action: { label, run } }) (un mot, une action, pas de bandeau) ;
 * - liens avec le réglage « Affichage classique » (window.socUi, défini dans app-theme.js).
 * Aucun style ni gestionnaire en ligne : classes CSS et addEventListener seulement. Valeurs affichées en textContent.
 */
(function () {
  "use strict";
  var doc = document, root = doc.documentElement;
  function en() { return root.lang === "en"; }
  function T(fr, english) { return en() ? english : fr; }
  function node(tag, className, value) {
    var el = doc.createElement(tag);
    if (className) el.className = className;
    if (value != null && value !== "") el.textContent = value;
    return el;
  }
  function icon(name) {
    var svg = doc.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "svi"); svg.setAttribute("aria-hidden", "true");
    var use = doc.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#i-" + name); svg.appendChild(use); return svg;
  }
  function lsGet(key) { try { return localStorage.getItem(key); } catch (e) { return null; } }
  function lsSet(key, value) { try { if (value == null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch (e) { /* stockage refusé */ } }
  /* Appel d'une fonction globale de la console, sans jamais casser le menu si elle est absente. */
  function call(name) {
    var fn = window[name];
    if (typeof fn !== "function") return undefined;
    try { return fn.apply(window, [].slice.call(arguments, 1)); } catch (e) { return undefined; }
  }
  function classic() { return !!(window.socUi && window.socUi.classic()); }

  /* ---------- tendances : seulement si la période précédente est couverte par des données (22/12/2026, intégration) ----------
   * covers(première date de données, durée comparée en jours) : vrai si les données commencent avant le début de la période précédente
   * (tolérance : un dixième de la période, un jour au moins quand la date n'a pas d'heure). Sans date connue : faux (rien n'est affiché). */
  var DAYMS = 86400000;
  window.socTrend = {
    covers: function (first, days) {
      if (first == null || first === "") return false;
      var dayOnly = !(first instanceof Date) && String(first).length === 10;
      var t = first instanceof Date ? first.getTime() : Date.parse(dayOnly ? first + "T00:00:00Z" : first);
      if (isNaN(t) || !(days > 0)) return false;
      return t <= Date.now() - 2 * days * DAYMS + Math.max(days * DAYMS * 0.1, dayOnly ? DAYMS : 0);
    },
    windowDays: function (label) {
      var m = /^\s*(\d+(?:[.,]\d+)?)\s*(h|j|d)/i.exec(String(label || ""));
      if (!m) return 0;
      var n = parseFloat(m[1].replace(",", "."));
      return /h/i.test(m[2]) ? n / 24 : n;
    },
    note: function () { return T("pas de période de comparaison", "no comparison period"); }
  };
  /* ---------- états vides : un mot et, au besoin, une action ---------- */
  window.socEmpty = function (host, o) {
    o = o || {};
    if (!host) return null;
    host.textContent = "";
    var box = node("div", "ui-state ui-state--quiet");
    box.appendChild(node("div", "ui-state__title", o.title || ""));
    if (o.text) box.appendChild(node("div", "ui-state__text", o.text));
    if (o.action && o.action.label && typeof o.action.run === "function") {
      var row = node("div", "ui-state__actions"), button = node("button", "ui-btn", o.action.label);
      button.type = "button"; button.addEventListener("click", o.action.run);
      row.appendChild(button); box.appendChild(row);
    }
    host.appendChild(box);
    return box;
  };

  /* ---------- vue d'ensemble : la posture Sentinel passe derrière « Plus de détails » (lot E2) ---------- */
  /* Rien n'est supprimé : la carte garde son identifiant et son contenu ; elle change seulement de place dans la page.
     En affichage classique elle revient à sa place d'origine (avant les deux blocs de la tête de page). */
  function placeSentinel() {
    var card = doc.getElementById("sentinelCard"), more = doc.getElementById("ovMore"), page = doc.getElementById("p-overview");
    if (!card || !more || !page) return;
    var after = doc.getElementById("kpisMore");
    if (!classic()) {
      if (card.parentNode !== more && after) more.insertBefore(card, after.nextSibling);
    } else if (card.parentNode === more) {
      var anchor = doc.getElementById("ovScope") || page.querySelector(".grid.cols");
      if (anchor && anchor.parentNode === page) page.insertBefore(card, anchor);
    }
  }
  placeSentinel();
  doc.addEventListener("soc:ui", placeSentinel);
  /* ---------- menu « compte » ---------- */
  var button = doc.getElementById("acctBtn");
  if (!button) return;
  var menu = node("div", "acct"), openState = false, lastKey = "";
  menu.id = "acctMenu"; menu.setAttribute("role", "dialog"); menu.hidden = true;
  doc.body.appendChild(menu);

  function themeNow() { var v = lsGet("soc_theme"); return v === "light" || v === "dark" ? v : "system"; }
  function setTheme(v) {
    if (v === "system") { lsSet("soc_theme", null); call("socTheme"); } else call("socTheme", v);
  }
  function densityNow() { return call("_densRead") === "compact" ? "compact" : "comfortable"; }
  function cadenceNow() { var v = call("getCadence"); return v == null ? "60000" : String(v); }

  function segRow(key, label, options, current, pick) {
    var row = node("div", "acct-row"), group = node("span", "ui-seg");
    group.setAttribute("role", "group"); group.setAttribute("aria-label", label);
    options.forEach(function (o) {
      var b = node("button", "", o[1]); b.type = "button";
      b.setAttribute("aria-pressed", o[0] === current ? "true" : "false");
      b.setAttribute("data-k", key + ":" + o[0]);
      b.addEventListener("click", function () { lastKey = key + ":" + o[0]; pick(o[0]); render(); });
      group.appendChild(b);
    });
    row.appendChild(node("span", "acct-lab", label)); row.appendChild(group);
    return row;
  }
  function actionRow(key, iconName, label, run, hint) {
    var b = node("button", "acct-act"); b.type = "button"; b.setAttribute("data-k", key);
    b.appendChild(icon(iconName));
    var text = node("span", "acct-act__text"); text.appendChild(node("span", "", label));
    if (hint) text.appendChild(node("small", "", hint));
    b.appendChild(text);
    b.addEventListener("click", function () { close(false); run(); });
    return b;
  }
  function render() {
    menu.textContent = "";
    var label = T("Compte et préférences", "Account and preferences");
    menu.setAttribute("aria-label", label);
    menu.appendChild(node("div", "acct-title", T("Préférences", "Preferences")));
    menu.appendChild(segRow("theme", T("Thème", "Theme"),
      [["system", T("Auto", "Auto")], ["light", T("Clair", "Light")], ["dark", T("Sombre", "Dark")]], themeNow(), setTheme));
    menu.appendChild(segRow("lang", T("Langue", "Language"), [["fr", "FR"], ["en", "EN"]], en() ? "en" : "fr",
      function (v) { call("setLang", v); }));
    menu.appendChild(segRow("dens", T("Densité", "Density"),
      [["comfortable", T("Confort", "Comfort")], ["compact", T("Compacte", "Compact")]], densityNow(),
      function (v) { call("applyDensity", v); }));
    menu.appendChild(segRow("cad", T("Actualisation", "Refresh"),
      [["30000", "30 s"], ["60000", "60 s"], ["0", T("Pause", "Pause")]], cadenceNow(), function (v) { call("setCadence", v); }));
    menu.appendChild(segRow("ui", T("Affichage classique", "Classic display"),
      [["0", T("Non", "Off")], ["1", T("Oui", "On")]], classic() ? "1" : "0",
      function (v) { if (window.socUi) window.socUi.set(v === "1"); }));
    menu.appendChild(node("div", "acct-sep"));
    menu.appendChild(actionRow("notif", "bell", T("Notifications et application", "Notifications and app"), function () { call("socSheet"); }));
    menu.appendChild(actionRow("help", "help", T("Aide et raccourcis", "Help and shortcuts"), function () { call("openHelp"); }));
    menu.appendChild(actionRow("out", "logout", T("Se déconnecter", "Sign out"), function () { call("logout"); }));
    var tip = T("Compte et préférences", "Account and preferences");
    button.setAttribute("aria-label", tip); button.title = tip;
    if (openState && lastKey) {
      var again = menu.querySelector('[data-k="' + lastKey + '"]');
      if (again) { try { again.focus(); } catch (e) { /* focus impossible */ } }
    }
  }
  function focusables() { return [].slice.call(menu.querySelectorAll("button:not([disabled])")); }
  function open() {
    if (openState) return;
    openState = true; lastKey = "";
    render();
    menu.hidden = false; button.setAttribute("aria-expanded", "true");
    var first = focusables()[0]; if (first) { try { first.focus(); } catch (e) { /* focus impossible */ } }
  }
  function close(returnFocus) {
    if (!openState) return;
    openState = false; menu.hidden = true; button.setAttribute("aria-expanded", "false");
    if (returnFocus) { try { button.focus(); } catch (e) { /* focus impossible */ } }
  }
  button.setAttribute("aria-haspopup", "dialog"); button.setAttribute("aria-expanded", "false"); button.setAttribute("aria-controls", "acctMenu");
  button.addEventListener("click", function () { if (openState) close(true); else open(); });
  /* Échap ferme le menu (et rien d'autre : la phase de capture passe avant les autres écouteurs de la console) */
  doc.addEventListener("keydown", function (event) {
    if (!openState) return;
    if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close(true); return; }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      var items = focusables(), at = items.indexOf(doc.activeElement);
      if (!items.length) return;
      event.preventDefault();
      items[(at + (event.key === "ArrowDown" ? 1 : items.length - 1)) % items.length].focus();
      return;
    }
    if (event.key === "Tab") {
      var tabbable = focusables().concat([button]), cur = tabbable.indexOf(doc.activeElement);
      if (cur < 0) { event.preventDefault(); tabbable[0].focus(); return; }
      /* le menu n'est pas modal : on en sort par Tab après le dernier réglage (Maj+Tab avant le premier) */
      var items2 = focusables();
      if (!event.shiftKey && doc.activeElement === items2[items2.length - 1]) { close(true); }
      else if (event.shiftKey && doc.activeElement === items2[0]) { event.preventDefault(); close(true); }
    }
  }, true);
  doc.addEventListener("click", function (event) {
    if (!openState) return;
    if (menu.contains(event.target) || button.contains(event.target)) return;
    close(false);
  }, true);
  /* un changement de langue ou d'affichage redessine le menu ouvert ; l'aide est reconstruite au prochain affichage */
  doc.addEventListener("soc:ui", function () {
    var help = doc.getElementById("helpBody");
    if (help) { help.dataset.built = ""; help.textContent = ""; }
    if (openState) render();
  });
  try {
    new MutationObserver(function () { render(); })
      .observe(root, { attributes: true, attributeFilter: ["lang"] });
  } catch (e) { /* observateur indisponible */ }
  render();
})();
