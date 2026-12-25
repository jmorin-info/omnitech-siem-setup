/* Capacités du site (GET /m/api/site) : la console ne montre que les pages des sources que le
 * site collecte et signale les fonctions non configurées (jamais un faux zéro).
 * Catalogue : integrations/sources.json ; configuration : clé « site » de /etc/omni-siem/integrations.json.
 * CSP stricte : aucun script en ligne, aucun gestionnaire on* (voir app-csp.js). */
(function () {
  "use strict";
  var applied = false, features = [];
  var en = function () { return document.documentElement.lang === "en"; };
  var text = function (fr, english) { return en() ? english : fr; };

  function navAnchor(page) { return document.querySelector('#nav a[data-p="' + page + '"]'); }

  /* 24/12/2026 : le paramètre s'appelait « text » et masquait la fonction de traduction du même nom : le bandeau levait une exception
     et le reste de la configuration du site n'était pas appliqué. */
  function notice(page, message) {
    var section = document.getElementById("p-" + page);
    if (!section || section.querySelector(".site-notice")) return;
    var box = document.createElement("div");
    box.className = "mbanner site-notice";
    box.setAttribute("role", "note");
    var body = document.createElement("div");
    var title = document.createElement("b");
    title.textContent = text("Non configuré sur ce site", "Not configured on this site");
    var sub = document.createElement("div");
    sub.className = "msub";
    sub.textContent = message;
    body.appendChild(title); body.appendChild(sub); box.appendChild(body);
    section.insertBefore(box, section.firstChild);
  }

  function rename(name) {
    // Libellés historiques de la console : nom du site (apparence) à la place.
    if (!name || typeof I18N === "undefined") return;
    Object.keys(I18N).forEach(function (lang) {
      var dict = I18N[lang];
      Object.keys(dict).forEach(function (key) {
        if (typeof dict[key] === "string" && dict[key].indexOf("OMNITECH") >= 0) {
          dict[key] = dict[key].replace(/OMNITECH SECURITY|OMNITECH/g, name);
        }
      });
    });
  }

  function apply(site) {
    if (!site || typeof site !== "object" || !site.pages) return;
    applied = true;
    /* 24/12/2026 : fonctions facultatives annoncées par le serveur (clé absente tant qu'aucune n'est activée sur le site) */
    features = Array.isArray(site.console_features) ? site.console_features.slice() : [];
    document.documentElement.setAttribute("data-site-legacy", site.legacy ? "1" : "0");
    Object.keys(site.pages).forEach(function (page) {
      var state = site.pages[page] || {};
      var anchor = navAnchor(page);
      if (state.visible === false) {
        if (anchor && anchor.classList.contains("on")) {
          var home = navAnchor("overview");
          if (home) home.click();
        }
        if (anchor && anchor.parentNode) anchor.parentNode.removeChild(anchor);
        if (typeof CMDPAGES !== "undefined") {
          var at = CMDPAGES.indexOf(page);
          if (at >= 0) CMDPAGES.splice(at, 1);
        }
      } else if (state.notice) {
        notice(page, state.notice);
      }
    });
    if (site.detections && site.detections.configured === false) {
      notice("overview", text("Aucune définition d'alerte n'est provisionnée : les compteurs d'alertes, d'incidents et de tri restent vides. Les détections calculées par les pipelines et toutes les données reçues restent visibles (Santé & Collecte).", "No alert definition is provisioned: the alert, incident and triage counters stay empty. Detections computed by the pipelines and all received data remain visible (Health & Collection)."));
    }
    if (!site.legacy) rename(window.SOC_APP_NAME && window.SOC_APP_NAME !== "OMNI SOC" ? window.SOC_APP_NAME : "");
    if (site.error && window.console) window.console.warn("Capacités du site :", site.error);
  }

  /* 25/12/2026 : une seule lecture à la fois. La fin du premier chargement (« soc:data-state ») peut arriver avant la réponse de la
     lecture lancée au démarrage : /m/api/site était alors demandé deux fois à l'ouverture de la console (mesuré au banc navigateur). */
  var pending = false;
  function load() {
    if (applied || pending) return;
    pending = true;
    fetch("/m/api/site", { credentials: "same-origin" }).then(function (r) {
      return r.ok ? r.json() : null;
    }).then(apply).catch(function () { /* hors ligne ou session absente : nouvel essai au prochain chargement */ })
      .then(function () { pending = false; });
  }

  window.socSiteApply = apply;   // tests de rendu
  window.socFeature = function (name) { return features.indexOf(name) >= 0; };
  document.addEventListener("soc:data-state", load);
  if (document.readyState !== "loading") load(); else document.addEventListener("DOMContentLoaded", load);
})();
