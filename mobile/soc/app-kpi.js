/* Page « Indicateurs » de la console SOC : volume d'alertes, MTTD, MTTR, faux positifs, couverture ATT&CK.
 * Données : GET /m/api/soc-kpi?days=N (rôle analyste ou administrateur), calculées par tools/omni-soc-kpi.py.
 * CSP stricte : aucun gestionnaire en ligne ; rendu par création de noeuds DOM et textContent uniquement.
 * Refonte 21/12/2026 : composants communs .ui-* (app-tokens.css), chaque chiffre dit ce qu'il compte (libellé, période,
 * info-bulle), les bornes du MTTD sont deux valeurs étiquetées, les mesures impossibles sont regroupées sur une ligne,
 * les heures sont affichées en heure locale avec l'âge du calcul.
 */
(function () {
  "use strict";
  var API_KPI = "/m/api/soc-kpi";
  var state = { days: 30, loading: false };
  var KPI_TIMEOUT_MS = 20000;
  var last = null;
  function T(fr, en) { try { return LANG === "en" ? en : fr; } catch (e) { return fr; } }
  function locale() { return T("fr-FR", "en-GB"); }
  document.addEventListener("soc:ui", function () { var r = document.getElementById("kpiRoot"); if (r && last) render(r, last); });
  document.addEventListener("soc:lang", function () { var r = document.getElementById("kpiRoot"); if (r && last) render(r, last); });   // au-delà, message clair et « Réessayer » (jamais de chargement sans fin)

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function isNull(v) { return v === null || v === undefined; }
  /* 22/12/2026 (lot E5, console épurée) : en affichage épuré, les chiffres maîtres passent en tête avec leur tendance et les tableaux
   * de méthode sont repliés ; l'affichage classique garde la page de la production. */
  function epure() { return !!(window.socUi && !window.socUi.classic()); }
  /* un bloc de la page replié : le titre et l'étiquette restent visibles, le contenu s'ouvre à la demande */
  function fold(c) {
    if (!epure()) return c;
    var h = c.firstChild, d = el("details", "kpi-more"), s = el("summary");
    var t = h && h.querySelector("span");
    s.appendChild(el("span", "", t ? t.textContent : ""));
    var tag = h && h.querySelector(".tag");
    if (tag) s.appendChild(el("span", "kpi-more__tag", tag.textContent));
    var tp = h && h.querySelector(".ui-tip");
    if (tp) s.title = tp.getAttribute("data-tip") || "";
    d.appendChild(s);
    while (h && h.nextSibling) d.appendChild(h.nextSibling);
    return d;
  }
  /* tendance des alertes : la période précédente s'obtient en retranchant la période courante d'un calcul sur le double de durée (pas de paramètre de décalage côté API) */
  var prevCache = {};
  function trendFor(days, cur, holder) {
    if (days > 45 || isNull(cur)) return;
    var key = days + ":" + cur, done = function (prev) {
      if (!holder.isConnected) return;
      var old = holder.querySelector(".kpi-trendline"); if (old) old.parentNode.removeChild(old);
      if (prev === "none") { holder.appendChild(el("div", "kpi-trendline", window.socTrend ? window.socTrend.note() : "")); return; }
      if (isNull(prev) || prev < 0) return;
      var up = cur > prev, flat = cur === prev, pc = prev ? Math.round(Math.abs(cur - prev) / prev * 100) : null;
      var t = el("div", "kpi-trendline" + (up && !flat ? " kpi-trendline--bad" : ""),
        flat ? T("= stable", "= stable") : (up ? "▲ " : "▼ ") + (pc === null ? T("nouveau", "new") : pc + " %") + T(" par rapport aux ", " vs the previous ") + days + T(" j précédents", " d"));
      t.title = T("Alertes sur les " + days + " jours précédents : ", "Alerts over the previous " + days + " days: ") + num(prev);
      holder.appendChild(t);
    };
    if (key in prevCache) { done(prevCache[key]); return; }
    var ctl = typeof AbortController === "function" ? new AbortController() : null, timer = ctl ? setTimeout(function () { ctl.abort(); }, 30000) : 0;
    fetch(API_KPI + "?days=" + (days * 2), { credentials: "same-origin", signal: ctl ? ctl.signal : undefined })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j2) {
        var tot = j2 && j2.alertes ? j2.alertes.total : null, first = null;
        /* la période précédente doit être couverte : sur 30 j, l'historique conservé peut ne remonter qu'à quelques jours (22/12/2026) */
        ((j2 && j2.alertes && j2.alertes.par_jour) || []).some(function (x) { if (x && x.alertes > 0) { first = x.jour; return true; } return false; });
        prevCache[key] = isNull(tot) ? null : (window.socTrend && window.socTrend.covers(first, days) ? tot - cur : "none");
        done(prevCache[key]);
      }).catch(function () { /* sans tendance */ }).then(function () { if (timer) clearTimeout(timer); });
  }
  /* durée : [nombre, unité] ; l'unité est séparée pour être affichée en petit à côté du chiffre */
  function durParts(s) {
    if (isNull(s)) return null;
    s = Number(s);
    if (Math.abs(s) < 120) return [String(Math.round(s)), "s"];
    if (Math.abs(s) < 7200) return [(s / 60).toFixed(1).replace(".", ","), "min"];
    if (Math.abs(s) < 172800) return [(s / 3600).toFixed(1).replace(".", ","), "h"];
    return [(s / 86400).toFixed(1).replace(".", ","), T("j", "d")];
  }
  function dur(s) { var p = durParts(s); return p ? p[0] + " " + p[1] : T("n.d.", "n/a"); }
  function pct(v) { return isNull(v) ? T("n.d.", "n/a") : String(v).replace(".", ",") + " %"; }
  function num(v) { return isNull(v) ? T("n.d.", "n/a") : Number(v).toLocaleString(locale()); }
  /* horodatage du serveur (UTC, avec ou sans suffixe) vers l'heure locale du navigateur, avec secondes et année */
  function parseUtc(v) {
    if (!v) return null;
    var s = String(v).trim();
    if (!/[zZ]$|[+-]\d{2}:?\d{2}$/.test(s)) s = s.replace(" ", "T") + "Z";
    var d = new Date(s);
    return isNaN(d.getTime()) ? null : d;
  }
  function when(v, withSeconds) {
    var d = parseUtc(v);
    if (!d) return T("date inconnue", "unknown date");
    var o = { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" };
    if (withSeconds) o.second = "2-digit";
    return d.toLocaleString(locale(), o);
  }
  function ageText(v) {
    var d = parseUtc(v);
    if (!d) return "";
    var s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
    if (s < 60) return T("il y a moins d'une minute", "less than a minute ago");
    if (s < 3600) return T("il y a ", "") + Math.round(s / 60) + " min" + T("", " ago");
    return T("il y a ", "") + Math.round(s / 3600) + " h" + T("", " ago");
  }

  function tip(text) {
    var t = el("span", "ui-tip", "i");
    t.tabIndex = 0; t.setAttribute("role", "img"); t.setAttribute("aria-label", text); t.setAttribute("data-tip", text);
    return t;
  }
  /* carte de chiffre : libellé exact, info-bulle, valeur (+ unité), période, précision */
  function stat(o) {
    var s = el("div", "ui-stat" + (o.tone ? " ui-stat--" + o.tone : ""));
    var head = el("div", "ui-stat__head");
    head.appendChild(el("span", "ui-stat__label", o.label));
    if (o.tip) head.appendChild(tip(o.tip));
    s.appendChild(head);
    if (o.range) {
      var rg = el("div", "kpi-range");
      o.range.forEach(function (r) {
        var cell = el("div", "kpi-range__cell");
        var lab = el("span", "ui-stat__sub", r[0]);
        if (r[2]) lab.appendChild(tip(r[2]));
        cell.appendChild(lab);
        var v = el("b", "kpi-range__value", r[1][0]);
        if (r[1][1]) v.appendChild(el("span", "ui-stat__unit", r[1][1]));
        cell.appendChild(v);
        rg.appendChild(cell);
      });
      s.appendChild(rg);
    } else {
      var v2 = el("div", "ui-stat__value", o.value);
      if (o.unit) v2.appendChild(el("span", "ui-stat__unit", o.unit));
      s.appendChild(v2);
    }
    if (o.period) { var m = el("div", "ui-stat__meta"); m.appendChild(el("span", "ui-stat__period", o.period)); s.appendChild(m); }
    if (o.sub) s.appendChild(el("div", "ui-stat__sub", o.sub));
    return s;
  }
  function card(title, tag, tipText) {
    var c = el("section", "ui-card kpi-card");
    var h = el("h3", "ui-card__title");
    h.appendChild(el("span", "", title));
    if (tipText) h.appendChild(tip(tipText));
    if (tag) h.appendChild(el("span", "tag", tag));
    c.appendChild(h);
    return c;
  }
  /* tableau commun : en-têtes explicites, nombres à droite, légende « top N sur M » */
  function table(head, rows, numericFrom, caption) {
    var frag = el("div", "kpi-tblblock");
    if (caption) frag.appendChild(el("p", "ui-table-caption", caption));
    if (caption && epure()) frag.title = caption;   // épuré : la légende passe en info-bulle
    var wrap = el("div", "ui-tablewrap");
    var t = el("table", "ui-table ui-table--compact");
    var tr = el("tr");
    head.forEach(function (h, i) { var th = el("th", i >= numericFrom ? "ui-cell-num" : "", h); th.scope = "col"; tr.appendChild(th); });
    var thead = el("thead"); thead.appendChild(tr); t.appendChild(thead);
    var tb = el("tbody");
    if (!rows.length) {
      var r0 = el("tr"), td0 = el("td", "ui-muted", T("Aucune donnée sur la période.", "No data for the period."));
      td0.colSpan = head.length; r0.appendChild(td0); tb.appendChild(r0);
    }
    rows.forEach(function (r) {
      var row = el("tr");
      r.forEach(function (v, i) { var td = el("td", i >= numericFrom ? "ui-cell-num" : "ui-cell-wrap", v); td.setAttribute("data-label", head[i]); row.appendChild(td); });
      tb.appendChild(row);
    });
    t.appendChild(tb); wrap.appendChild(t); frag.appendChild(wrap);
    return frag;
  }
  var STAT_HEAD = function () { return [T("Mesure", "Measure"), T("Mesures (n)", "Samples (n)"), T("Médiane", "Median"), T("90 % des cas sous (p90)", "90% of cases under (p90)"), T("Moyenne", "Mean")]; };
  function statRow(label, st) {
    st = st || {};
    return [label, num(st.n), dur(st.mediane), dur(st.p90), dur(st.moyenne)];
  }
  function para(text, cls) { return el("p", cls || "ui-muted kpi-note", text); }

  function render(root, d) {
    last = d;
    root.textContent = "";
    var a = d.alertes || {}, m = d.mttd || {}, mr = d.mttr || {}, cs = mr.dossiers || {}, so = mr.soar || {};
    var t = d.triage || {}, c = d.couverture || {}, p = d.periode || {};
    var perLabel = state.days + T(" j", " d");

    /* barre : période (sélecteur), dates en heure locale, âge du calcul, actualisation */
    var bar = el("div", "kpi-bar");
    var grp = el("div", "ui-seg"); grp.setAttribute("role", "group"); grp.setAttribute("aria-label", T("Période", "Period"));
    [7, 30, 90].forEach(function (n) {
      var b = el("button", "", n + T(" jours", " days"));
      b.type = "button"; b.setAttribute("aria-pressed", state.days === n ? "true" : "false");
      b.addEventListener("click", function () { state.days = n; load(); });
      grp.appendChild(b);
    });
    bar.appendChild(grp);
    bar.appendChild(el("span", "ui-muted kpi-bar__range", T("Du ", "From ") + when(p.debut, false) + T(" au ", " to ") + when(p.fin, false) + T(" (heure locale)", " (local time)")));
    var fresh = el("span", "ui-muted kpi-bar__age", T("Calculé le ", "Computed on ") + when(d.genere_le, true) + (ageText(d.genere_le) ? " (" + ageText(d.genere_le) + ")" : ""));
    fresh.title = T("Les indicateurs sont mis en cache 10 minutes côté serveur.", "Indicators are cached for 10 minutes server-side.");
    bar.appendChild(fresh);
    var rf = el("button", "ui-btn ui-btn--sm kpi-bar__refresh", T("Actualiser", "Refresh")); rf.type = "button";
    rf.addEventListener("click", load);
    bar.appendChild(rf);
    root.appendChild(bar);

    /* cartes de chiffres : une mesure impossible n'a pas le poids d'une mesure valide, elle est listée à part */
    var tiles = el("div", epure() ? "ui-grid kpi-heads" : "ui-grid"), missing = [];
    tiles.appendChild(stat({ label: T("Alertes Graylog", "Graylog alerts"), value: num(a.total), tone: "accent", period: perLabel,
      tip: T("Événements de type alerte produits par Graylog sur la période choisie. Ce n'est pas le chiffre « Événements détectés » de l'accueil, qui compte les détections des dernières 24 heures.",
        "Alert-type events raised by Graylog over the chosen period. Not the home page \"Detected events\" figure, which counts detections over the last 24 hours."),
      sub: num(a.evenements_non_alertes) + T(" autres événements de détection, non comptés comme alertes", " other detection events, not counted as alerts") }));
    var lo = durParts((m.global_borne_basse || {}).mediane), hi = durParts((m.global_borne_haute || {}).mediane), un = (m.unitaires || {}).mediane;
    if (lo || hi) {
      tiles.appendChild(stat({ label: T("Délai de détection médian (MTTD)", "Median time to detect (MTTD)"), tone: "medium", period: perLabel,
        tip: T("MTTD : temps écoulé entre l'événement à l'origine et l'alerte. Les alertes regroupant plusieurs événements n'ont pas d'heure de départ unique : on donne une borne basse (premier événement du groupe) et une borne haute (dernier).",
          "MTTD: time between the originating event and the alert. Alerts grouping several events have no single start time: a lower bound (first event of the group) and an upper bound (last event) are given."),
        range: [[T("Borne basse", "Lower bound"), lo || [T("n.d.", "n/a"), ""], T("Médiane des délais si l'événement d'origine est le premier du groupe d'événements de l'alerte : le plus court possible.", "Median of the delays if the originating event is the first of the alert's event group: the shortest possible.")],
                [T("Borne haute", "Upper bound"), hi || [T("n.d.", "n/a"), ""], T("Médiane des délais si l'événement d'origine est le dernier du groupe d'événements de l'alerte : le plus long possible.", "Median of the delays if the originating event is the last of the alert's event group: the longest possible.")]],
        sub: T("Médianes : la vraie valeur est entre les deux bornes (un groupe d'événements n'a pas d'heure de départ unique). ", "Medians: the true value lies between the two bounds (an event group has no single start time). ") +
             (isNull(un) ? T("Aucune détection unitaire mesurée.", "No single detection measured.") : T("Détections unitaires (heure exacte) : ", "Single detections (exact time): ") + dur(un)) }));
    } else missing.push([T("Délai de détection (MTTD)", "Time to detect (MTTD)"), T("aucune alerte analysable sur la période", "no analyzable alert in the period")]);
    var tk = (cs.prise_en_charge || {}).mediane, tkp = durParts(tk);
    if (tkp) {
      tiles.appendChild(stat({ label: T("Prise en charge médiane", "Median time to take over"), value: tkp[0], unit: tkp[1], tone: "high", period: perLabel,
        tip: T("Temps entre la création du dossier et la première action sur celui-ci (statut, affectation, note). « Humaine » exclut les actions automatiques.",
          "Time between case creation and the first action on it (status, assignment, note). \"Human\" excludes automatic actions."),
        sub: num(cs.dossiers_periode) + T(" dossiers ; par un analyste : ", " cases; by an analyst: ") + dur((cs.prise_en_charge_humaine || {}).mediane) }));
    } else missing.push([T("Prise en charge médiane", "Median time to take over"), T("aucun dossier pris en charge sur la période", "no case taken over in the period")]);
    // 21/12/2026 : 0 décision de triage = non mesurable (n.d.), pas « 0 % » en vert
    if (!isNull(t.part_faux_positifs) && Number(t.decisions_total) > 0) {
      tiles.appendChild(stat({ label: T("Part de faux positifs (triage)", "False-positive share (triage)"), value: pct(t.part_faux_positifs), tone: "ok", period: perLabel,
        tip: T("Part des décisions de triage automatique qui ont écarté une alerte comme faux positif (règles FP).", "Share of automatic triage decisions that dismissed an alert as a false positive (FP rules)."),
        sub: T("sur ", "of ") + num(t.decisions_total) + T(" décisions de triage ; analystes : ", " triage decisions; analysts: ") + (isNull(cs.part_faux_positifs_analyste) ? T("aucun dossier qualifié", "no qualified case") : pct(cs.part_faux_positifs_analyste) + T(" des dossiers qualifiés", " of qualified cases")) }));
    } else missing.push([T("Part de faux positifs", "False-positive share"), T("aucune décision de triage sur la période", "no triage decision in the period")]);
    if (c.disponible && !epure()) {   // épuré : le détail de la couverture est dans le bloc replié « Couverture ATT&CK »
      tiles.appendChild(stat({ label: T("Techniques ATT&CK actives", "Active ATT&CK techniques"), value: num(c.techniques_actives), tone: "info", period: T("état actuel", "current state"),
        tip: T("Techniques du référentiel MITRE ATT&CK couvertes par au moins une règle de détection active.", "MITRE ATT&CK techniques covered by at least one active detection rule."),
        sub: c.tactiques_couvertes + "/" + c.tactiques_total + T(" tactiques ; ", " tactics; ") + num(c.techniques_actives_avec_alerte) + T(" avec alerte sur la période", " with alerts in the period") }));
    } else if (!c.disponible) missing.push([T("Techniques ATT&CK actives", "Active ATT&CK techniques"), T("définitions de détection non lues", "detection definitions not read")]);
    if (epure() && tiles.firstChild) trendFor(state.days, a.total, tiles.firstChild);
    root.appendChild(tiles);
    if (missing.length) {
      var nm = el("div", "ui-note ui-note--info kpi-missing");
      nm.appendChild(el("b", "", T("Non mesurable aujourd'hui : ", "Not measurable today: ")));
      nm.appendChild(document.createTextNode(missing.map(function (x) { return x[0] + " (" + x[1] + ")"; }).join(" ; ") + "."));
      root.appendChild(nm);
    }

    var g1 = el("div", "ui-grid ui-grid--wide");
    var c1 = card(T("Alertes par sévérité", "Alerts by severity"), perLabel);
    // 21/12/2026 : tous les niveaux d'alerte de Graylog (1 à 4) sont listés, avec 0 pour les absents
    var sevRows = [[4, T("critique", "critical")], [3, T("élevée", "high")], [2, T("moyenne", "medium")], [1, T("faible", "low")]].map(function (lv) {
      var f = (a.par_severite || []).filter(function (x) { return Number(x.priorite) === lv[0]; })[0];
      return [lv[1], num(f ? f.alertes : 0), f ? pct(f.part) : pct(0)];
    });
    c1.appendChild(table([T("Sévérité", "Severity"), T("Alertes", "Alerts"), T("Part", "Share")], sevRows, 1,
      T("Graylog classe les alertes sur quatre niveaux (il n'y a pas de niveau « info »).", "Graylog ranks alerts on four levels (there is no \"info\" level).")));
    g1.appendChild(c1);
    var rawId = function (s) { return /^[0-9a-f]{20,}$/i.test(String(s || "")); };
    // les flux dont le nom n'est pas résolu (identifiants bruts) sont regroupés en une seule ligne : leurs préfixes n'apprennent rien au lecteur
    var srcs = (a.par_source || []).filter(function (x) { return !rawId(x.titre); });
    var lost = (a.par_source || []).filter(function (x) { return rawId(x.titre); });
    var unresolved = lost.length > 0;
    /* 23/12/2026 : une alerte peut porter plusieurs flux ; la somme des lignes « flux » dépasse donc le total. La ligne « non identifiés »
     * affiche les alertes DISTINCTES (calculées par l'API) quand elle les fournit, jamais la somme des flux. */
    var fsn = a.flux_sans_nom && !isNull(a.flux_sans_nom.alertes_distinctes) ? a.flux_sans_nom : null;
    if (unresolved) {
      var lostN = fsn ? Number(fsn.alertes_distinctes) : lost.reduce(function (s, x) { return s + (Number(x.alertes) || 0); }, 0);
      srcs.push({ titre: T("Flux non identifiés (", "Unidentified streams (") + lost.length + (fsn ? T(" flux ; alertes distinctes)", " streams; distinct alerts)") : ")"),
        alertes: lostN, part: fsn ? fsn.part : null, lost: !fsn });
    }
    var c2 = card(T("Alertes par source", "Alerts by source"), perLabel, T("Flux Graylog d'origine de l'alerte. Une alerte peut porter plusieurs flux : elle est comptée dans chacun, la somme des lignes peut dépasser le total.", "Graylog stream the alert comes from. An alert can carry several streams and is counted in each, so the sum of the rows can exceed the total."));
    c2.appendChild(table([T("Source", "Source"), T("Alertes", "Alerts"), T("Part", "Share")], srcs.slice(0, 12).map(function (x) { return [x.titre, num(x.alertes), x.lost ? "–" : pct(x.part)]; }), 1,
      (srcs.length > 12 ? T("12 premières sources sur ", "Top 12 sources of ") + srcs.length : "")));
    if (unresolved) c2.appendChild(para(T("Les noms de " + lost.length + " flux n'ont pas pu être lus (l'API Graylog n'a pas répondu et aucun nom n'était en mémoire). Ils sont regroupés sur une ligne qui compte chaque alerte une seule fois" + (fsn ? "." : " ; la somme n'est pas disponible ici et peut dépasser le total."),
      "The names of " + lost.length + " streams could not be read (the Graylog API did not answer and no name was cached). They are grouped on one row that counts each alert once" + (fsn ? "." : "; no distinct count is available here and the sum can exceed the total."))));
    g1.appendChild(c2);
    root.appendChild(g1);

    var dets = a.par_detection || [];
    var c3 = card(T("Détections les plus fréquentes", "Most frequent detections"), perLabel);
    c3.appendChild(table([T("Détection", "Detection"), T("Alertes", "Alerts"), T("Part", "Share")], dets.slice(0, 15).map(function (x) { return [x.titre, num(x.alertes), pct(x.part)]; }), 1,
      dets.length > 15 ? T("15 premières détections sur ", "Top 15 detections of ") + dets.length : ""));
    root.appendChild(c3);

    var c4 = card(T("Délai de détection (MTTD)", "Time to detect (MTTD)"), num(m.alertes_analysees) + T(" alertes analysées", " alerts analyzed"),
      T("Mesure entre l'événement à l'origine et l'alerte. Voir la méthode ci-dessous.", "Measured between the originating event and the alert. See the method below."));
    c4.appendChild(para(m.methode || ""));
    c4.appendChild(table(STAT_HEAD(), [
      statRow(T("Détections unitaires (heure exacte)", "Single detections (exact time)"), m.unitaires),
      statRow(T("Agrégations, borne basse", "Aggregations, lower bound"), m.agregations_borne_basse),
      statRow(T("Agrégations, borne haute", "Aggregations, upper bound"), m.agregations_borne_haute),
      statRow(T("Ensemble, borne basse", "Overall, lower bound"), m.global_borne_basse),
      statRow(T("Ensemble, borne haute", "Overall, upper bound"), m.global_borne_haute)], 1));
    c4.appendChild(table([T("Sévérité", "Severity"), T("Mesures (n)", "Samples (n)"), T("Médiane, borne basse", "Median, lower bound"), T("Médiane, borne haute", "Median, upper bound"), T("p90, borne haute", "p90, upper bound")], (m.par_severite || []).map(function (x) {
      return [x.libelle, num((x.borne_basse || {}).n), dur((x.borne_basse || {}).mediane), dur((x.borne_haute || {}).mediane), dur((x.borne_haute || {}).p90)];
    }), 1));
    root.appendChild(fold(c4));

    var c5 = card(T("Délai de réponse (MTTR) : prise en charge, clôture, blocage", "Time to respond (MTTR): take over, close, block"), num(cs.incidents_xdr_periode) + T(" incidents de corrélation", " correlated incidents"),
      T("MTTR : temps pour prendre en charge, clore un dossier ou bloquer une adresse.", "MTTR: time to take over, close a case or block an address."));
    c5.appendChild(para(cs.methode || ""));
    c5.appendChild(table(STAT_HEAD(), [
      statRow(T("Prise en charge (toutes actions)", "Take over (any action)"), cs.prise_en_charge),
      statRow(T("Prise en charge (par un analyste)", "Take over (by an analyst)"), cs.prise_en_charge_humaine),
      statRow(T("Clôture", "Close"), cs.cloture),
      statRow(T("De l'alerte au blocage automatique", "From alert to automatic block"), so.delai_alerte_blocage)], 1));
    var acts = so.actions || {};
    c5.appendChild(para(T("Actions automatiques : ", "Automatic actions: ") + (Object.keys(acts).map(function (k) { return k.replace(/_/g, " ") + " " + num(acts[k]); }).join(", ") || T("aucune", "none")) +
      T(". Incidents qualifiés : ", ". Qualified incidents: ") + pct(cs.part_incidents_qualifies) + "."));
    root.appendChild(fold(c5));

    var g2 = epure() ? root : el("div", "ui-grid ui-grid--wide");
    var c6 = card(T("Triage des alertes", "Alert triage"), num(t.decisions_total) + T(" décisions", " decisions"));
    c6.appendChild(para(t.methode || ""));
    var dec = t.par_decision || {};
    c6.appendChild(table([T("Décision", "Decision"), T("Nombre", "Count")], Object.keys(dec).sort(function (x, y) { return dec[y] - dec[x]; }).map(function (k) { return [k, num(dec[k])]; }), 1));
    c6.appendChild(para(T("Faux positifs (règles FP) : ", "False positives (FP rules): ") + num(t.faux_positifs) + " (" + pct(t.part_faux_positifs) + T(" des ", " of ") + num(t.decisions_total) + T(" décisions) ; rejets du juge automatique : ", " decisions); automatic judge rejections: ") +
      num(t.rejets_juge_llm) + T(" ; bruit écarté sous le seuil : ", "; noise dropped below threshold: ") + pct(t.part_bruit_sous_seuil) + "."));
    g2.appendChild(fold(c6));
    var c7 = card(T("Couverture ATT&CK", "ATT&CK coverage"), c.disponible ? num(c.definitions_actives) + T(" définitions actives", " active definitions") : T("indisponible", "unavailable"));
    if (c.disponible) {
      c7.appendChild(para(c.methode || ""));
      c7.appendChild(table([T("Tactique", "Tactic"), T("Techniques", "Techniques")], (c.par_tactique || []).map(function (x) { return [x.tactique, num(x.techniques)]; }), 1));
      c7.appendChild(para(num(c.definitions_actives_sans_alerte_periode) + T(" définition(s) active(s) sans alerte sur la période ; ", " active definition(s) without alerts in the period; ") +
        num((c.declarees_sans_definition_active || []).length) + T(" technique(s) du référentiel sans définition active.", " catalog technique(s) without an active definition.")));
    } else {
      c7.appendChild(para(c.raison || T("Couverture non calculée.", "Coverage not computed.")));
    }
    g2.appendChild(fold(c7));
    if (g2 !== root) root.appendChild(g2);

    var c8 = card(T("Lacunes de données", "Data gaps"), T("ce qui n'est pas mesurable aujourd'hui", "what cannot be measured today"));
    var ul = el("ul", "kpi-gaps");
    (d.lacunes || []).concat(d.avertissements || []).forEach(function (x) { ul.appendChild(el("li", "", x)); });
    if (!ul.childNodes.length) ul.appendChild(el("li", "", T("Aucune lacune signalée.", "No gap reported.")));
    c8.appendChild(ul);
    root.appendChild(fold(c8));
  }

  /* gabarit commun : erreur lisible avec « Réessayer » (jamais de chargement sans fin) */
  function message(root, title, text) {
    root.textContent = "";
    var box = el("div", "ui-state ui-state--error"); box.setAttribute("role", "alert");
    box.appendChild(el("div", "ui-state__title", title));
    box.appendChild(el("div", "ui-state__text", text));
    var act = el("div", "ui-state__actions");
    var b = el("button", "ui-btn ui-btn--primary", T("Réessayer", "Retry")); b.type = "button";
    b.addEventListener("click", load);
    act.appendChild(b); box.appendChild(act);
    root.appendChild(box);
  }
  function loading(root) {
    var box = el("div", "ui-state ui-state--loading");
    box.appendChild(el("p", "ui-muted", T("Calcul des indicateurs en cours...", "Computing indicators...")));
    ["ui-skel ui-skel--row", "ui-skel ui-skel--row", "ui-skel ui-skel--block"].forEach(function (c) { box.appendChild(el("div", c)); });
    root.appendChild(box);
  }

  function load() {
    var root = document.getElementById("kpiRoot");
    if (!root || state.loading) return;
    state.loading = true;
    root.setAttribute("aria-busy", "true");
    if (!root.firstChild) loading(root);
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
      if (e === "role") message(root, T("Accès réservé", "Restricted access"), T("Les indicateurs sont réservés aux rôles analyste et administrateur.", "Indicators are reserved for the analyst and administrator roles."));
      else if (e === "timeout") message(root, T("Calcul trop long", "Computation too long"), T("Le calcul des indicateurs dépasse le délai maximal ; il se poursuit côté serveur. Réessayez dans une minute.", "Computing the indicators exceeds the time limit; it continues server-side. Retry in a minute."));
      else message(root, T("Indicateurs indisponibles", "Indicators unavailable"), T("La recherche ou l'outil de calcul ne répond pas. Les chiffres déjà affichés, s'il y en avait, ne sont plus à jour.", "Search or the computation tool does not respond. Figures previously displayed, if any, are no longer up to date."));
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
