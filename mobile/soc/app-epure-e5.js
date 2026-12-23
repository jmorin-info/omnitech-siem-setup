/* OMNI SOC : console épurée, lot E5 (22/12/2026) : ATT&CK (matrice, chemins), fuites, réponse (SOAR, playbooks, interactions),
 * rapport et administration.
 * Principe : les fonctions d'affichage existantes ne sont pas réécrites. Chacune est enveloppée : elle s'exécute comme avant, puis,
 * hors « Affichage classique », une couche légère ajoute la phrase d'état, les tendances et la mise en ligne des éléments.
 * Au passage en affichage classique (événement soc:ui), la fonction d'origine est rejouée avec ses dernières données et tout ce
 * que cette couche a ajouté est masqué : le rendu classique reste celui de la production.
 * Aucun style ni gestionnaire en ligne : classes CSS et addEventListener. Valeurs affichées en textContent.
 */
(function () {
  "use strict";
  var doc = document, root = doc.documentElement;
  function en() { return root.lang === "en"; }
  function T(fr, english) { return en() ? english : fr; }
  function classic() { return !!(window.socUi && window.socUi.classic()); }
  function loc() { return en() ? "en-GB" : "fr-FR"; }
  function num(v) { return Number(v || 0).toLocaleString(loc()); }
  function dec(v) { return String(Math.round(Number(v) * 10) / 10).replace(".", en() ? "." : ","); }
  function $(sel, scope) { return (scope || doc).querySelector(sel); }
  function node(tag, className, text) {
    var el = doc.createElement(tag);
    if (className) el.className = className;
    if (text != null && text !== "") el.textContent = text;
    return el;
  }
  /* éléments ajoutés par cette couche : masqués en affichage classique */
  var added = [];
  function keep(el) {
    if (added.length > 200) added = added.filter(function (n) { return n.isConnected; });
    if (added.indexOf(el) < 0) added.push(el);
    el.hidden = classic();
    return el;
  }
  /* ---------- tendance : « ▲ 12 % » ; coloré seulement quand le sens est défavorable ---------- */
  function trend(cur, prev, upIsBad, windowLabel) {
    if (prev == null || cur == null) return null;
    var t = node("span", "e5-trend");
    var vs = T("par rapport à la période précédente", "compared with the previous period") + (windowLabel ? " (" + windowLabel + ")" : "") + " : " + num(prev);
    t.title = vs;
    if (Number(cur) === Number(prev)) { t.textContent = T("= stable", "= stable"); return t; }
    if (!Number(prev)) { t.textContent = T("nouveau", "new"); if (upIsBad) t.className += " e5-trend--bad"; return t; }
    var up = Number(cur) > Number(prev), pct = Math.round(Math.abs(Number(cur) - Number(prev)) / Number(prev) * 100);
    t.textContent = (up ? "▲ " : "▼ ") + pct + " %";
    if (up === !!upIsBad) t.className += " e5-trend--bad";
    return t;
  }
  window.socTrendChip = trend;
  /* ---------- en-tête de page : une phrase d'état, au plus quatre chiffres maîtres ---------- */
  function head(host, id, o) {
    if (!host) return null;
    var el = doc.getElementById(id);
    if (!el) { el = node("div", "e5-head"); el.id = id; host.insertBefore(el, host.firstChild); }
    keep(el);
    el.textContent = "";
    el.appendChild(node("p", "e5-state" + (o.tone ? " e5-state--" + o.tone : ""), o.state));
    var figs = (o.figs || []).slice(0, 4);
    if (figs.length) {
      var row = node("div", "e5-figs");
      figs.forEach(function (f) {
        var cell = node("div", "e5-fig");
        cell.appendChild(node("span", "e5-fig__v" + (f.text ? " e5-fig__v--text" : ""), f.v));
        cell.appendChild(node("span", "e5-fig__l", f.l));
        if (f.trend) cell.appendChild(f.trend);
        if (f.tip) cell.title = f.tip;
        row.appendChild(cell);
      });
      el.appendChild(row);
    }
    return el;
  }
  /* texte d'explication permanent des cartes (étiquette « tag » statique) : passé en info-bulle du titre */
  function tipTags(scope) {
    if (!scope) return;
    [].forEach.call(scope.querySelectorAll("h3 .tag[data-i18n]"), function (tag) {
      var h3 = tag.parentNode;
      if (!h3.title) h3.title = tag.textContent;
      tag.classList.add("e5-tip");
    });
  }
  /* ligne tronquée : le texte complet reste en info-bulle */
  function titleOnce(el) { if (el && !el.title) el.title = el.textContent; }
  /* ---------- enveloppes des fonctions d'affichage ---------- */
  var ORIG = {}, LAST = {};
  function wrap(name, post) {
    var orig = window[name];
    if (typeof orig !== "function" || ORIG[name]) return;
    ORIG[name] = orig;
    window[name] = function () {
      LAST[name] = [].slice.call(arguments);
      var r = orig.apply(this, arguments);
      if (!classic()) { try { post.apply(null, arguments); } catch (e) { /* la couche est facultative */ } }
      return r;
    };
    window[name].__e5 = true;
  }
  function replay() {
    added.forEach(function (el) { el.hidden = classic(); });
    Object.keys(LAST).forEach(function (name) {
      try { window[name].apply(window, LAST[name]); } catch (e) { /* page non chargée */ }
    });
    pageObservers();
  }
  /* ================= ATT&CK : matrice ================= */
  var showIdle = null;
  function matrixPost(m) {
    var host = $("#atkMatrix"), page = $("#p-attack");
    if (!host || !page) return;
    m = m || [];
    var techs = 0, active = 0, events = 0, best = null;
    m.forEach(function (col) {
      var sum = 0;
      (col.techniques || []).forEach(function (t) { techs += 1; if (t.count > 0) { active += 1; sum += t.count; } });
      events += sum;
      if (sum > 0 && (!best || sum > best.sum)) best = { name: col.tactic, sum: sum };
    });
    var idle = techs - active;
    head(page, "e5AtkHead", {
      state: active
        ? T(num(active) + " techniques avec activité sur " + num(techs) + " couvertes (7 jours)", num(active) + " techniques with activity out of " + num(techs) + " covered (7 days)")
        : T("Aucune activité sur les " + num(techs) + " techniques couvertes (7 jours)", "No activity on the " + num(techs) + " covered techniques (7 days)"),
      figs: [
        { v: num(active), l: T("techniques actives", "active techniques") },
        { v: num(techs), l: T("techniques couvertes", "covered techniques") },
        { v: num(events), l: T("détections (7 j)", "detections (7 d)") },
        best ? { v: best.name, l: T("tactique la plus active", "most active tactic"), text: true } : null
      ].filter(Boolean)
    });
    if (showIdle === null) showIdle = !(window.matchMedia && window.matchMedia("(max-width: 640px)").matches);
    var bar = doc.getElementById("e5AtkBar");
    if (!bar) {
      bar = node("div", "e5-bar"); bar.id = "e5AtkBar";
      var btn = node("button", "ui-btn ui-btn--sm"); btn.type = "button"; btn.id = "e5AtkIdle";
      btn.addEventListener("click", function () { showIdle = !showIdle; applyIdle(); });
      bar.appendChild(btn);
      host.parentNode.insertBefore(bar, host);
    }
    keep(bar);
    bar.dataset.idle = String(idle);
    bar.hidden = classic() || !idle;
    applyIdle();
    [].forEach.call(host.querySelectorAll(".mcell"), function (c) { c.setAttribute("data-e5-idle", c.classList.contains("h0") ? "1" : "0"); });
    tipTags(page);
  }
  function applyIdle() {
    var host = $("#atkMatrix"), btn = doc.getElementById("e5AtkIdle"), bar = doc.getElementById("e5AtkBar");
    if (!host || !btn || !bar) return;
    host.classList.toggle("e5-hide-idle", !showIdle);
    btn.setAttribute("aria-pressed", String(!!showIdle));
    var n = bar.dataset.idle || "0";
    btn.textContent = (showIdle ? T("Masquer les ", "Hide ") : T("Afficher les ", "Show ")) + n + T(" techniques sans détection", " techniques without detection");
  }
  /* ================= ATT&CK : chemins d'attaque ================= */
  function twinPost(d) {
    var page = $("#p-twin");
    if (!page || !d || d.error) return;
    var s = d.stats || {}, reach = s.footholds_reaching_tier0, hops = s.min_hops;
    var bad = reach > 0 || (s.tier_violations || 0) > 0;
    var state = reach > 0
      ? T(num(reach) + " postes d'entrée sur " + num(s.footholds) + " peuvent atteindre un joyau de niveau 0" + (hops != null ? " en " + hops + " étapes au plus court" : ""),
          num(reach) + " entry hosts out of " + num(s.footholds) + " can reach a tier 0 asset" + (hops != null ? " in " + hops + " steps at the shortest" : ""))
      : T("Aucun poste d'entrée n'atteint de joyau de niveau 0", "No entry host reaches a tier 0 asset");
    if ((s.tier_violations || 0) > 0) state += T(" · " + num(s.tier_violations) + " violation(s) de cloisonnement", " · " + num(s.tier_violations) + " tiering violation(s)");
    head(page, "e5TwinHead", { state: state, tone: bad ? "bad" : "" });
    [].forEach.call(page.querySelectorAll(".card h3"), function (h) { var c = h.parentNode; if (c) c.classList.add("e5-card"); });
  }
  /* ================= Menaces externes : fuites ================= */
  function leaksPost(d) {
    var page = $("#p-leaks");
    if (!page) return;
    d = d || {};
    var items = d.items || [], cats = d.cats || {}, srcs = d.sources || [];
    var total = d.total != null ? d.total : items.length;
    var actv = srcs.map(function (s) { return String(s.k || "").toLowerCase(); });
    var inactive = ["ransomlook", "hibp", "dehashed"].filter(function (k) { return actv.indexOf(k) < 0; });
    var ext = cats.extortion || 0;
    var state, tone = "";
    if (!total) {
      state = inactive.length ? T("Non vérifié en totalité : aucune fuite vue par les sources actives (30 jours)", "Not fully checked: no leak seen by the active sources (30 days)")
                              : T("Aucune fuite détectée sur 30 jours", "No leak detected over 30 days");
      if (inactive.length) tone = "warn";
    } else {
      state = T(num(total) + " signaux de fuite sur 30 jours : " + num(ext) + " extorsion, " + num(cats.creds || 0) + " identifiants, " + num(cats.github || 0) + " GitHub",
                num(total) + " leak signals over 30 days: " + num(ext) + " extortion, " + num(cats.creds || 0) + " credentials, " + num(cats.github || 0) + " GitHub");
      tone = ext ? "bad" : "warn";
    }
    head(page, "e5LeakHead", { state: state, tone: tone });
    tipTags(page);
    var wrapEl = $("#leakCats");
    if (wrapEl && !total && typeof window.socEmpty === "function") {
      var text = inactive.length ? T("Sources inactives (clé ou accès manquant) : ", "Inactive sources (missing key or access): ") + inactive.map(function (k) { return k.toUpperCase(); }).join(", ")
                                 : T("Aucune extorsion, aucun identifiant exposé, aucune fuite GitHub.", "No extortion, no exposed credential, no GitHub leak.");
      window.socEmpty(wrapEl, { title: inactive.length ? T("Aucune fuite vue", "No leak seen") : T("Aucune fuite", "No leak"), text: text });
    }
    [].forEach.call(page.querySelectorAll(".inc .meta"), titleOnce);
    [].forEach.call(page.querySelectorAll("#leakCats .card"), function (c) { c.classList.add("e5-card"); });
  }
  /* ================= Réponse : blocages ================= */
  var SOARF = null;
  function hoursText(h) { return dec(h) + " h"; }
  function ageText(s) {
    if (s == null) return "?";
    if (s < 120) return s + " s";
    if (s < 7200) return Math.round(s / 60) + " min";
    return Math.round(s / 3600) + " h";
  }
  function parseT(v) {
    if (!v) return null;
    var s = String(v).trim();
    if (!/[zZ]$|[+-]\d{2}:?\d{2}$/.test(s)) s = s.replace(" ", "T") + "Z";
    var d = new Date(s);
    return isNaN(d.getTime()) ? null : d;
  }
  function soarPost(d) {
    var page = $("#p-soar");
    if (!page) return;
    d = d || {};
    var act = d.active || [], hist = d.history || [];
    var feedBad = !(d.feed_age_s != null && d.feed_age_s < 3900);
    var next = null;
    act.forEach(function (x) { var h = Number(x.remaining_h); if (!isNaN(h) && (next === null || h < next)) next = h; });
    var state;
    if (!act.length) state = T("Aucune IP bloquée actuellement", "No IP currently blocked");
    else state = T(num(act.length) + " IP bloquées au pare-feu" + (next != null ? " · prochaine levée dans " + hoursText(next) : ""),
                   num(act.length) + " IPs blocked at the firewall" + (next != null ? " · next release in " + hoursText(next) : ""));
    state += " · " + (feedBad ? T("liste non réécrite depuis ", "list not rewritten for ") : T("liste publiée il y a ", "list published ")) + ageText(d.feed_age_s) + (feedBad ? "" : T("", " ago"));
    head(page, "e5SoarHead", { state: state, tone: feedBad ? "warn" : "" });
    /* tendance des blocages : seulement si l'historique couvre les 48 dernières heures */
    var now = Date.now(), c1 = 0, c2 = 0, oldest = now;
    hist.forEach(function (e) {
      var t = parseT(e.t); if (!t) return;
      if (t.getTime() < oldest) oldest = t.getTime();
      if (!/bloqu/.test(String(e.action || ""))) return;
      var age = now - t.getTime();
      if (age <= 86400000) c1 += 1; else if (age <= 172800000) c2 += 1;
    });
    var firstTile = $("#skpis .kpi");
    var old = $("#skpis .e5-trend"); if (old && old.parentNode) old.parentNode.removeChild(old);
    if (firstTile && hist.length && now - oldest >= 172800000) {
      var tr = trend(c1, c2, true, T("24 h", "24 h"));
      if (tr) { tr.title = T("blocages des dernières 24 h : ", "blocks in the last 24 h: ") + num(c1) + " · " + T("24 h précédentes : ", "previous 24 h: ") + num(c2); keep(tr); firstTile.appendChild(tr); }
    }
    /* lignes de blocage : « expire dans », lien Graylog sorti de la ligne de motif */
    [].forEach.call(page.querySelectorAll("#sactive > .inc"), function (row, i) {
      var x = act[i], ts = $(".ts", row), meta = $(".meta", row);
      if (x && ts && x.remaining_h != null) { ts.title = ts.textContent; ts.textContent = T("expire dans ", "expires in ") + hoursText(x.remaining_h); }
      if (meta) {
        var a = $("a", meta);
        if (a) {
          var last = meta.lastChild;
          if (last && last.nodeType === 3) last.nodeValue = last.nodeValue.replace(/\s*·\s*$/, "");
          a.classList.add("e5-gl");
          a.title = a.textContent; a.setAttribute("aria-label", a.textContent); a.textContent = "↗";
          var sub = row.querySelector('[id^="sub"]');
          row.insertBefore(a, sub || null);
        }
        titleOnce(meta);
      }
    });
    [].forEach.call(page.querySelectorAll("#shist .meta, #sreq .meta"), titleOnce);
    /* historique et demandes : repliés derrière un bouton */
    var fold = $("#p-soar .grid.cols");
    if (fold) {
      fold.classList.add("e5-fold");
      var bar = doc.getElementById("e5SoarBar");
      if (!bar) {
        bar = node("div", "e5-bar"); bar.id = "e5SoarBar";
        var btn = node("button", "ui-btn ui-btn--sm"); btn.type = "button"; btn.id = "e5SoarMore";
        btn.addEventListener("click", function () { SOARF = !SOARF; foldSoar(); });
        bar.appendChild(btn);
        fold.parentNode.insertBefore(bar, fold);
        SOARF = false;
      }
      keep(bar); bar.hidden = classic();
      bar.dataset.n = String(hist.length + (d.requests || []).length);
      foldSoar();
    }
    tipTags(page);
  }
  function foldSoar() {
    var fold = $("#p-soar .grid.cols"), btn = doc.getElementById("e5SoarMore"), bar = doc.getElementById("e5SoarBar");
    if (!fold || !btn || !bar) return;
    fold.classList.toggle("e5-folded", !SOARF);
    btn.setAttribute("aria-expanded", String(!!SOARF));
    btn.textContent = (SOARF ? T("Replier", "Collapse") : T("Voir l'historique et les demandes", "Show history and requests")) + (SOARF ? "" : " (" + (bar.dataset.n || "0") + ")");
  }
  /* ================= Rapport ================= */
  var TRENDS = null, DATA_FROM = null, trendTok = 0;
  function reportPost(d) {
    var page = $("#p-report"), body = $("#reportBody");
    if (!page || !body) return;
    d = d || {};
    var k = d.kpis || {}, rob = d.robots || {}, sla = d.sla || {};
    var crit = Number(k.incidents_critiques_7j || 0);
    var parts = [crit ? T(num(crit) + " situations critiques sur 7 jours", num(crit) + " critical situations over 7 days") : T("Aucune situation critique sur 7 jours", "No critical situation over 7 days")];
    if (sla.sla_coverage_pct != null) parts.push(T("collecte à ", "collection at ") + sla.sla_coverage_pct + " %");
    if (rob.health_total != null) parts.push(T("robots ", "robots ") + (rob.health_ok || 0) + "/" + rob.health_total);
    head(page, "e5RepHead", { state: parts.join(" · "), tone: (rob.health_fail > 0 || crit > 0) ? "bad" : "" });
    var apply = function (t) {
      var cells = body.querySelectorAll(".rkpi > div");
      var map = [["incidents_critiques_7j", true], ["alertes_24h", false]];
      map.forEach(function (m, i) {
        var cell = cells[i], tr = t && t[m[0]];
        var old = cell ? $(".e5-trend", cell) : null;
        if (old) old.parentNode.removeChild(old);
        if (!cell || !tr) return;
        if (!window.socTrend || !window.socTrend.covers(DATA_FROM, window.socTrend.windowDays(tr.window))) return;   /* période précédente non couverte : pas de tendance */
        var chip = trend(tr.cur, tr.prev, m[1], tr.window);
        if (chip) { keep(chip); cell.appendChild(chip); }
      });
    };
    if (TRENDS) apply(TRENDS);
    else {
      var tok = ++trendTok;
      fetch("/m/api/kpi-trend", { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : {}; })
        .then(function (r) { if (tok !== trendTok) return; TRENDS = (r && r.trend) || {}; DATA_FROM = (r && r.data_from) || null; if (!classic()) apply(TRENDS); })
        .catch(function () { /* sans tendance */ });
    }
  }
  /* ================= Administration et interactions : en-tête d'état, lignes tronquées ================= */
  var obs = {};
  function admHead() {
    var rootEl = $("#admRoot");
    if (!rootEl || classic() || !$(".adm-tabs", rootEl)) return;
    var pend = $("#admTabB0 .adm-count", rootEl) || $(".adm-tab .adm-count", rootEl);
    var n = pend ? parseInt(pend.textContent, 10) || 0 : 0;
    var tab = $(".adm-tab[aria-selected='true']", rootEl);
    var state = n ? T(num(n) + " demande(s) en attente de décision", num(n) + " request(s) waiting for a decision") : T("Aucune demande en attente de décision", "No request waiting for a decision");
    if (tab) state += " · " + tab.firstChild.textContent.trim();
    var el = doc.getElementById("e5AdmHead");
    var tabsEl = $(".adm-tabs", rootEl);
    if (!el) { el = node("div", "e5-head"); el.id = "e5AdmHead"; }
    var same = el.parentNode === rootEl && el.nextSibling === tabsEl && el.firstChild && el.firstChild.textContent === state;
    if (same) { tipTags(rootEl); return; }
    keep(el);
    el.textContent = ""; el.appendChild(node("p", "e5-state" + (n ? " e5-state--warn" : ""), state));
    rootEl.insertBefore(el, tabsEl);
    [].forEach.call(rootEl.querySelectorAll(".adm-meta"), titleOnce);
    [].forEach.call(rootEl.querySelectorAll(".adm-card h3 .tag"), function (tag) { var h3 = tag.parentNode; if (!h3.title) h3.title = tag.textContent; tag.classList.add("e5-tip"); });
  }
  function ixHead() {
    var page = $("#p-interactions");
    if (!page || classic()) return;
    var wrapEl = $(".ix-wrap", page);
    if (!wrapEl) return;
    [].forEach.call(wrapEl.querySelectorAll(".adm-meta"), titleOnce);
  }
  function pageObservers() {
    [["admRoot", admHead], ["p-interactions", ixHead], ["p-playbooks", pbHead], ["p-kpi", kpiTips]].forEach(function (p) {
      var host = doc.getElementById(p[0]);
      if (!host || obs[p[0]]) { if (host && !classic()) p[1](); return; }
      var busy = false;
      obs[p[0]] = new MutationObserver(function () {
        if (busy) return; busy = true;
        Promise.resolve().then(function () { busy = false; try { p[1](); } catch (e) { /* facultatif */ } });
      });
      obs[p[0]].observe(host, { childList: true, subtree: true });
      if (!classic()) p[1]();
    });
  }
  /* ================= Playbooks ================= */
  function pbHead() {
    var page = $("#p-playbooks");
    if (!page || classic()) return;
    var cards = page.querySelectorAll(".pbcard").length, groups = page.querySelectorAll(".pbgrp").length;
    if (!cards) return;
    var q = $("#pbSearch");
    var state = (q && q.value) ? T(num(cards) + " fiche(s) pour cette recherche", num(cards) + " playbook(s) for this search")
      : T(num(cards) + " playbooks en " + num(groups) + " tactiques", num(cards) + " playbooks in " + num(groups) + " tactics");
    var el = doc.getElementById("e5PbHead");
    var same = el && el.parentNode === page && el.firstChild && el.firstChild.textContent === state;
    if (same) return;
    if (!el) el = node("div", "e5-head"), el.id = "e5PbHead";
    keep(el); el.textContent = ""; el.appendChild(node("p", "e5-state", state));
    page.insertBefore(el, page.firstChild);
    tipTags(page);
  }
  function kpiTips() { /* les tableaux de la page Indicateurs sont dessinés par app-kpi.js (repliés par ses soins) */ }
  /* ---------- branchements ---------- */
  function install() {
    wrap("renderMatrix", matrixPost);
    wrap("renderTwin", twinPost);
    wrap("renderLeaks", leaksPost);
    wrap("renderSoar", soarPost);
    wrap("renderReport", reportPost);
    pageObservers();
  }
  doc.addEventListener("soc:ui", replay);
  doc.addEventListener("soc:lang", function () { if (!classic()) replay(); });
  install();
  window.socE5 = { replay: replay, head: head, trend: trend };
})();
