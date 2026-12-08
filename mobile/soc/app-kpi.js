/* Page « Indicateurs » de la console SOC : volume d'alertes, MTTD, MTTR, faux positifs, couverture ATT&CK.
 * Données : GET /m/api/soc-kpi?days=N (rôle analyste ou administrateur), calculées par tools/omni-soc-kpi.py.
 * CSP stricte : aucun gestionnaire en ligne ; rendu par création de noeuds DOM et textContent uniquement.
 */
(function () {
  "use strict";
  var API_KPI = "/m/api/soc-kpi";
  var state = { days: 30, loading: false };
  var KPI_TIMEOUT_MS = 20000;
  var last = null;
  function T(fr, en) { try { return LANG === "en" ? en : fr; } catch (e) { return fr; } }
  document.addEventListener("soc:lang", function () { var r = document.getElementById("kpiRoot"); if (r && last) render(r, last); });   // au-delà, message clair et « Réessayer » (jamais de chargement sans fin)

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function dur(s) {
    if (s === null || s === undefined) return T("n.d.", "n/a");
    s = Number(s);
    if (Math.abs(s) < 120) return Math.round(s) + " s";
    if (Math.abs(s) < 7200) return (s / 60).toFixed(1).replace(".", ",") + " min";
    if (Math.abs(s) < 172800) return (s / 3600).toFixed(1).replace(".", ",") + " h";
    return (s / 86400).toFixed(1).replace(".", ",") + T(" j", " d");
  }
  function pct(v) { return v === null || v === undefined ? T("n.d.", "n/a") : String(v).replace(".", ",") + " %"; }
  function num(v) { return v === null || v === undefined ? T("n.d.", "n/a") : Number(v).toLocaleString("fr"); }

  function tile(label, value, sub, accent) {
    var k = el("div", "kpi " + (accent || "cy"));
    k.appendChild(el("div", "lab", label));
    k.appendChild(el("div", "val mono", value));
    if (sub) k.appendChild(el("div", "sub", sub));
    return k;
  }
  function card(title, tag) {
    var c = el("div", "card kpi-card");
    var h = el("h3");
    h.appendChild(el("span", "", title));
    if (tag) h.appendChild(el("span", "tag", tag));
    c.appendChild(h);
    return c;
  }
  function table(head, rows, numericFrom) {
    var wrap = el("div", "kpi-tblwrap");
    var t = el("table", "kpi-tbl");
    var tr = el("tr");
    head.forEach(function (h, i) { var th = el("th", i >= numericFrom ? "num" : "", h); th.scope = "col"; tr.appendChild(th); });
    var thead = el("thead"); thead.appendChild(tr); t.appendChild(thead);
    var tb = el("tbody");
    if (!rows.length) {
      var r0 = el("tr"), td0 = el("td", "muted", T("Aucune donnée sur la période", "No data for the period"));
      td0.colSpan = head.length; r0.appendChild(td0); tb.appendChild(r0);
    }
    rows.forEach(function (r) {
      var row = el("tr");
      r.forEach(function (v, i) { row.appendChild(el("td", i >= numericFrom ? "num mono" : "", v)); });
      tb.appendChild(row);
    });
    t.appendChild(tb); wrap.appendChild(t);
    return wrap;
  }
  function statRow(label, st) {
    st = st || {};
    return [label, num(st.n), dur(st.mediane), dur(st.p90), dur(st.moyenne)];
  }
  function para(text, cls) { return el("p", cls || "muted kpi-note", text); }

  function render(root, d) {
    last = d;
    root.textContent = "";
    var a = d.alertes || {}, m = d.mttd || {}, mr = d.mttr || {}, cs = mr.dossiers || {}, so = mr.soar || {};
    var t = d.triage || {}, c = d.couverture || {}, p = d.periode || {};

    var bar = el("div", "kpi-bar");
    bar.appendChild(el("span", "muted", T("Période : ", "Period: ") + String(p.debut || "").slice(0, 16).replace("T", " ") +
      T(" au ", " to ") + String(p.fin || "").slice(0, 16).replace("T", " ") + " (UTC)"));
    var grp = el("div", "kpi-period"); grp.setAttribute("role", "group"); grp.setAttribute("aria-label", T("Période", "Period"));
    [7, 30, 90].forEach(function (n) {
      var b = el("button", "iconbtn" + (state.days === n ? " on" : ""), n + T(" jours", " days"));
      b.type = "button"; b.setAttribute("aria-pressed", state.days === n ? "true" : "false");
      b.addEventListener("click", function () { state.days = n; load(); });
      grp.appendChild(b);
    });
    bar.appendChild(grp);
    root.appendChild(bar);

    var tiles = el("div", "grid kpis");
    tiles.appendChild(tile(T("Alertes", "Alerts"), num(a.total), num(a.evenements_non_alertes) + T(" événements non alertes", " non-alert events"), "cy"));
    tiles.appendChild(tile(T("MTTD médian", "Median MTTD"), dur((m.global_borne_basse || {}).mediane) + T(" à ", " to ") + dur((m.global_borne_haute || {}).mediane),
      T("bornes basse et haute ; unitaires : ", "lower and upper bounds; single: ") + dur((m.unitaires || {}).mediane), "vio"));
    tiles.appendChild(tile(T("Prise en charge médiane", "Median time to take"), dur((cs.prise_en_charge || {}).mediane),
      num(cs.dossiers_periode) + T(" dossiers ; humaine : ", " cases; human: ") + dur((cs.prise_en_charge_humaine || {}).mediane), "amb"));
    tiles.appendChild(tile(T("Faux positifs (triage)", "False positives (triage)"), pct(t.part_faux_positifs),
      T("analystes : ", "analysts: ") + pct(cs.part_faux_positifs_analyste) + T(" des dossiers qualifiés", " of qualified cases"), "grn"));
    tiles.appendChild(tile(T("Techniques ATT&CK actives", "Active ATT&CK techniques"), c.disponible ? num(c.techniques_actives) : "n.d.",
      c.disponible ? (c.tactiques_couvertes + "/" + c.tactiques_total + T(" tactiques ; ", " tactics; ") + num(c.techniques_actives_avec_alerte) + T(" avec alerte", " with alerts")) : T("définitions non lues", "definitions not read"), "blu"));
    root.appendChild(tiles);

    var g1 = el("div", "grid cols kpi-grid");
    var c1 = card(T("Alertes par sévérité", "Alerts by severity"));
    c1.appendChild(table([T("Sévérité", "Severity"), T("Alertes", "Alerts"), T("Part", "Share")], (a.par_severite || []).map(function (x) { return [x.libelle, num(x.alertes), pct(x.part)]; }), 1));
    g1.appendChild(c1);
    var c2 = card(T("Alertes par source", "Alerts by source"), T("stream Graylog d'origine", "originating Graylog stream"));
    c2.appendChild(table(["Source", T("Alertes", "Alerts"), T("Part", "Share")], (a.par_source || []).slice(0, 12).map(function (x) { return [x.titre, num(x.alertes), pct(x.part)]; }), 1));
    g1.appendChild(c2);
    root.appendChild(g1);

    var c3 = card(T("Détections les plus fréquentes", "Most frequent detections"), T("15 premières", "top 15"));
    c3.appendChild(table([T("Détection", "Detection"), T("Alertes", "Alerts"), T("Part", "Share")], (a.par_detection || []).slice(0, 15).map(function (x) { return [x.titre, num(x.alertes), pct(x.part)]; }), 1));
    root.appendChild(c3);

    var c4 = card(T("MTTD : délai de détection", "MTTD: time to detect"), num(m.alertes_analysees) + T(" alertes analysées", " alerts analyzed"));
    c4.appendChild(para(m.methode || ""));
    c4.appendChild(table([T("Mesure", "Measure"), "n", T("Médiane", "Median"), "p90", T("Moyenne", "Mean")], [
      statRow(T("Détections unitaires (exact)", "Single detections (exact)"), m.unitaires),
      statRow(T("Agrégations, borne basse", "Aggregations, lower bound"), m.agregations_borne_basse),
      statRow(T("Agrégations, borne haute", "Aggregations, upper bound"), m.agregations_borne_haute),
      statRow(T("Global, borne basse", "Overall, lower bound"), m.global_borne_basse),
      statRow(T("Global, borne haute", "Overall, upper bound"), m.global_borne_haute)], 1));
    c4.appendChild(table([T("Sévérité", "Severity"), "n", T("Médiane basse", "Lower median"), T("Médiane haute", "Upper median"), T("p90 haute", "Upper p90")], (m.par_severite || []).map(function (x) {
      return [x.libelle, num((x.borne_basse || {}).n), dur((x.borne_basse || {}).mediane), dur((x.borne_haute || {}).mediane), dur((x.borne_haute || {}).p90)];
    }), 1));
    root.appendChild(c4);

    var c5 = card(T("MTTR : prise en charge, clôture, réponse", "MTTR: take, close, respond"), num(cs.incidents_xdr_periode) + T(" incidents oms-xdr", " oms-xdr incidents"));
    c5.appendChild(para(cs.methode || ""));
    c5.appendChild(table([T("Mesure", "Measure"), "n", T("Médiane", "Median"), "p90", T("Moyenne", "Mean")], [
      statRow(T("Prise en charge (toutes actions)", "Take (any action)"), cs.prise_en_charge),
      statRow(T("Prise en charge (humaine)", "Take (human)"), cs.prise_en_charge_humaine),
      statRow(T("Clôture", "Close"), cs.cloture),
      statRow(T("Alerte vers blocage SOAR", "Alert to SOAR block"), so.delai_alerte_blocage)], 1));
    var acts = so.actions || {};
    c5.appendChild(para(T("Actions SOAR : ", "SOAR actions: ") + (Object.keys(acts).map(function (k) { return k.replace(/_/g, " ") + " " + num(acts[k]); }).join(", ") || T("aucune", "none")) +
      T(". Dossiers qualifiés : ", ". Qualified cases: ") + pct(cs.part_incidents_qualifies) + T(" des incidents.", " of incidents.")));
    root.appendChild(c5);

    var g2 = el("div", "grid cols kpi-grid");
    var c6 = card(T("Triage des alertes", "Alert triage"), num(t.decisions_total) + T(" décisions", " decisions"));
    c6.appendChild(para(t.methode || ""));
    var dec = t.par_decision || {};
    c6.appendChild(table([T("Décision", "Decision"), T("Nombre", "Count")], Object.keys(dec).sort(function (x, y) { return dec[y] - dec[x]; }).map(function (k) { return [k, num(dec[k])]; }), 1));
    c6.appendChild(para(T("Faux positifs (règles FP) : ", "False positives (FP rules): ") + num(t.faux_positifs) + " (" + pct(t.part_faux_positifs) + T(") ; rejets du juge LLM : ", "); LLM judge rejections: ") +
      num(t.rejets_juge_llm) + T(" ; bruit écarté sous le seuil : ", "; noise dropped below threshold: ") + pct(t.part_bruit_sous_seuil) + "."));
    g2.appendChild(c6);
    var c7 = card(T("Couverture ATT&CK", "ATT&CK coverage"), c.disponible ? num(c.definitions_actives) + T(" définitions actives", " active definitions") : T("indisponible", "unavailable"));
    if (c.disponible) {
      c7.appendChild(para(c.methode || ""));
      c7.appendChild(table([T("Tactique", "Tactic"), "Techniques"], (c.par_tactique || []).map(function (x) { return [x.tactique, num(x.techniques)]; }), 1));
      c7.appendChild(para(num(c.definitions_actives_sans_alerte_periode) + T(" définition(s) active(s) sans alerte sur la période ; ", " active definition(s) without alerts in the period; ") +
        num((c.declarees_sans_definition_active || []).length) + T(" technique(s) du référentiel sans définition active.", " catalog technique(s) without an active definition.")));
    } else {
      c7.appendChild(para(c.raison || T("Couverture non calculée.", "Coverage not computed.")));
    }
    g2.appendChild(c7);
    root.appendChild(g2);

    var c8 = card(T("Lacunes de données", "Data gaps"), T("ce qui n'est pas mesurable aujourd'hui", "what cannot be measured today"));
    var ul = el("ul", "kpi-gaps");
    (d.lacunes || []).concat(d.avertissements || []).forEach(function (x) { ul.appendChild(el("li", "", x)); });
    if (!ul.childNodes.length) ul.appendChild(el("li", "", T("Aucune lacune signalée.", "No gap reported.")));
    c8.appendChild(ul);
    c8.appendChild(para(T("Calcul : ", "Computed: ") + String(d.genere_le || "") + T(" ; mis en cache 10 minutes côté serveur.", "; cached 10 minutes server-side.")));
    root.appendChild(c8);
  }

  function message(root, text) {
    root.textContent = "";
    var box = el("div", "card");
    box.appendChild(para(text, "muted"));
    var b = el("button", "iconbtn", T("Réessayer", "Retry")); b.type = "button";
    b.addEventListener("click", load);
    box.appendChild(b);
    root.appendChild(box);
  }

  function load() {
    var root = document.getElementById("kpiRoot");
    if (!root || state.loading) return;
    state.loading = true;
    root.setAttribute("aria-busy", "true");
    if (!root.firstChild) root.appendChild(para(T("Calcul des indicateurs en cours...", "Computing indicators...")));
    var ctl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = ctl ? setTimeout(function () { ctl.abort(); }, KPI_TIMEOUT_MS) : 0;
    fetch(API_KPI + "?days=" + state.days, { credentials: "same-origin", signal: ctl ? ctl.signal : undefined }).then(function (r) {
      if (r.status === 401) throw "auth";
      if (r.status === 403) throw "role";
      if (!r.ok) throw "http";
      return r.json();
    }).then(function (d) { render(root, d || {}); }).catch(function (e) {
      if (e === "auth") { location.reload(); return; }
      if (e && e.name === "AbortError") e = "timeout";
      message(root, e === "role" ? T("Les indicateurs sont réservés aux rôles analyste et administrateur.", "Indicators are reserved for the analyst and administrator roles.")
        : e === "timeout" ? T("Le calcul des indicateurs dépasse le délai maximal ; il se poursuit côté serveur. Réessayez dans une minute.", "Computing the indicators exceeds the time limit; it continues server-side. Retry in a minute.")
        : T("Indicateurs indisponibles : la recherche ou l'outil de calcul ne répond pas.", "Indicators unavailable: search or the computation tool does not respond."));
    }).then(function () { if (timer) clearTimeout(timer); state.loading = false; root.removeAttribute("aria-busy"); });
  }
  window.loadSocKpi = load;

  var link = document.querySelector('#nav a[data-p="kpi"]');
  if (link) link.addEventListener("click", function () {
    var t = document.getElementById("ptitle");
    if (t) t.textContent = T("Indicateurs SOC", "SOC indicators");
    load();
  });
})();
