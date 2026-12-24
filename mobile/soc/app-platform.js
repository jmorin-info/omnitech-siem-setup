/* OMNI SOC : console épurée, lot E4 « Plateforme » (22/12/2026).
 * Six onglets : Santé et collecte, Exploitation SIEM, Déploiement, Endpoint (EMS), Réseau et infra (Environnement : app-modules.js).
 * Principe : une phrase d'état (« Tout fonctionne » ou « N points à regarder ») avec seulement les écarts, cliquables ;
 * 3 à 4 chiffres maîtres sans cadre ; une ligne par composant (nom, état, dernière activité, valeur) ; seul l'écart est coloré,
 * ce qui va bien est en texte neutre, regroupé et repliable. Le détail est dans le tiroir commun (window.socDrawer).
 *
 * Mécanisme : chaque fonction de rendu existante (renderHealth, renderOps, renderEms, renderNetwork, renderDeploy) est enveloppée.
 * L'ancien rendu s'exécute toujours (l'affichage classique reste identique à la production) ; en affichage épuré, ce fichier
 * redessine ensuite le même conteneur à partir des mêmes données. Rien n'est retiré : tout champ de l'ancienne page est
 * dans une ligne ou dans le tiroir. Les graphiques ne sont pas dessinés ici (lot G) : voir « Types d'événements » (EMS) et
 * « Sous-systèmes » (Aruba), des listes à brancher sur le composant de barres du lot G.
 * CSP stricte : nœuds DOM, textContent, classes et addEventListener ; aucun style ni gestionnaire en ligne ; couleurs par jetons.
 */
(function () {
  "use strict";
  var doc = document, root = doc.documentElement;
  var LAST = {};

  /* ---------------------------------------------------------------- outils */
  function en() { try { return typeof LANG !== "undefined" ? LANG === "en" : root.lang === "en"; } catch (e) { return root.lang === "en"; } }
  function T(fr, e) { return en() ? e : fr; }
  function loc() { return en() ? "en-GB" : "fr-FR"; }
  function classic() { return !!(window.socUi && typeof window.socUi.classic === "function" && window.socUi.classic()); }
  function node(tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null && text !== "") n.textContent = String(text);
    return n;
  }
  function clear(n) { if (n) n.textContent = ""; return n; }
  function esc(s) { return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  function nbr(v) { return Number(v || 0).toLocaleString(loc()); }
  /* Grands nombres : « 32,4 M » au lieu de 32 432 722 (ne déborde plus sur mobile) ; le total exact reste en info-bulle et dans le détail. */
  function compact(v) {
    v = Number(v || 0);
    var a = Math.abs(v);
    function f(x, u) { return (Math.round(x * 10) / 10).toString().replace(".", en() ? "." : ",") + " " + u; }
    if (a >= 1e9) return f(v / 1e9, en() ? "B" : "Md");
    if (a >= 1e6) return f(v / 1e6, "M");
    return nbr(v);
  }
  function plural(n, fr1, frN, en1, enN) { return nbr(n) + " " + (Number(n) === 1 ? T(fr1, en1) : T(frN, enN)); }
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function clock(d) { return pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()); }
  function dayTime(d) { return pad(d.getDate()) + "/" + pad(d.getMonth() + 1) + "/" + d.getFullYear() + " " + pad(d.getHours()) + ":" + pad(d.getMinutes()) + ":" + pad(d.getSeconds()); }
  function parseTs(v) {
    if (v === null || v === undefined || v === "") return null;
    if (typeof v === "number") return new Date(v < 1e12 ? v * 1000 : v);
    var s = String(v).trim();
    if (!/^\d{4}-\d{2}-\d{2}/.test(s)) return null;           /* jamais un nombre nu lu comme une date (01/02/2001) */
    if (!/[zZ]$|[+-]\d{2}:?\d{2}$/.test(s)) s = s.replace(" ", "T") + "Z";
    var d = new Date(s);
    return isNaN(d.getTime()) ? null : d;
  }
  function stamp(d) { return d ? dayTime(d) : ""; }
  /* texte déjà daté par le serveur (heure locale du SIEM) : seule la forme change, aucune conversion de fuseau ; un texte sans date reste tel quel */
  function localStamp(s) {
    s = String(s == null ? "" : s);
    return s.replace(/(\d{4})-(\d{2})-(\d{2})[ T_](\d{2}:\d{2}(?::\d{2})?)/g, function (m, y, mo, d, tm) { return d + "/" + mo + "/" + y + " " + (tm.length === 5 ? tm + ":00" : tm); }).replace(/^(\d{4})-(\d{2})-(\d{2})$/, "$3/$2/$1");
  }
  function agoMin(min) {
    if (min === null || min === undefined) return T("jamais", "never");
    if (min <= 0) return T("à l'instant", "just now");
    if (min < 60) return T("il y a ", "") + min + " min" + T("", " ago");
    if (min < 2880) return T("il y a ", "") + Math.round(min / 60) + " h" + T("", " ago");
    return T("il y a ", "") + Math.round(min / 1440) + T(" j", " d") + T("", " ago");
  }
  function agoDate(d) { return d ? agoMin(Math.round((Date.now() - d.getTime()) / 60000)) : T("jamais", "never"); }
  function minText(m) { m = Number(m || 0); return m < 120 ? m + " min" : Math.round(m / 60) + " h"; }
  function hoursText(h) {
    h = Number(h || 0);
    if (h < 48) return (Math.round(h * 10) / 10).toString().replace(".", en() ? "." : ",") + " h";
    return Math.round(h / 24) + T(" jours", " days");
  }
  function nice(s) { try { return typeof window.nice === "function" ? window.nice(s) : String(s).replace(/_/g, " "); } catch (e) { return String(s); } }
  function reduced() { try { return window.matchMedia("(prefers-reduced-motion: reduce)").matches; } catch (e) { return false; } }
  var RANK = { crit: 3, warn: 2, info: 1, ok: 0 };

  /* ---------------------------------------------------------------- briques */
  /* Phrase d'état + écarts cliquables. issues : [{ tone, text, sub, id | open }] */
  function header(host, issues, meta, okText) {
    var box = node("div", "pf-head"), worst = "ok";
    issues.forEach(function (i) { if (RANK[i.tone || "warn"] > RANK[worst]) worst = i.tone || "warn"; });
    var s = node("p", "pf-sentence pf-sentence--" + worst);
    s.setAttribute("role", "status");
    s.textContent = issues.length ? (issues.length === 1 ? T("1 point à regarder", "1 item to check") : issues.length + T(" points à regarder", " items to check")) : (okText || T("Tout fonctionne", "Everything is running"));
    box.appendChild(s);
    if (issues.length) {
      var ul = node("ul", "pf-issues"), more = null;
      issues.forEach(function (i, k) {
        var li = node("li"), b = node("button", "pf-issue pf-issue--" + (i.tone || "warn")); b.type = "button";
        b.appendChild(node("span", "pf-dot"));
        b.appendChild(node("span", "pf-issue__t", i.text));
        if (i.sub) b.appendChild(node("span", "pf-issue__s", i.sub));
        b.addEventListener("click", function () { if (typeof i.open === "function") i.open(); else if (i.id) reveal(host, i.id); });
        li.appendChild(b);
        if (k >= 5) { if (!more) { more = node("details", "pf-ok pf-ok--issues"); more.appendChild(node("summary", "", T("Voir les ", "Show ") + (issues.length - 5) + T(" autres", " more"))); ul.appendChild(more); } more.appendChild(li); }
        else ul.appendChild(li);
      });
      box.appendChild(ul);
    }
    if (meta) box.appendChild(node("p", "pf-meta", meta));
    host.appendChild(box);
  }
  /* Chiffres maîtres, sans cadre. items : [{ label, value, sub, tone, title }] ; la valeur n'est colorée que si tone = warn | crit */
  function masters(host, items) {
    var box = node("div", "pf-masters");
    items.forEach(function (m) {
      var c = node("div", "pf-master" + (m.tone && m.tone !== "ok" ? " pf-master--" + m.tone : ""));
      c.appendChild(node("div", "pf-m-label", m.label));
      var v = node("div", "pf-m-value", m.value); if (m.title) v.title = m.title; c.appendChild(v);
      if (m.sub) c.appendChild(node("div", "pf-m-sub", m.sub));
      box.appendChild(c);
    });
    host.appendChild(box);
  }
  /* Une ligne de composant : nom (+ détail si écart), état, dernière activité, valeur. o.open → bouton qui ouvre le tiroir ; o.href → téléchargement. */
  function row(o) {
    var tag = o.href ? "a" : (o.open ? "button" : "div");
    var r = node(tag, "pf-row pf-row--" + (o.tone || "ok"));
    if (tag === "button") r.type = "button";
    if (o.href) { r.href = o.href; r.setAttribute("download", ""); }
    var name = node("span", "pf-name");
    name.appendChild(node("span", "pf-n", o.name));
    if (o.sub) name.appendChild(node("span", "pf-sub", o.sub));
    r.appendChild(name);
    r.appendChild(node("span", "pf-st", o.state));
    r.appendChild(node("span", "pf-when", o.when));
    var v = node("span", "pf-val" + (o.act ? " pf-act" : ""), o.value);
    if (o.valueTitle) v.title = o.valueTitle;
    r.appendChild(v);
    if (o.open) r.addEventListener("click", o.open);
    if (o.id) r.setAttribute("data-pf-id", o.id);
    return r;
  }
  function folded(summary, rows, id) {
    var d = node("details", "pf-ok");
    if (id) d.setAttribute("data-pf-id", id);
    d.appendChild(node("summary", "", summary));
    var l = node("div", "pf-list");
    rows.forEach(function (r) { l.appendChild(row(r)); });
    d.appendChild(l);
    return d;
  }
  /* Section : les écarts d'abord (colorés), le reste regroupé et replié sous une phrase. opts : okLabel(n), inlineMax. */
  function section(host, title, rows, opts) {
    opts = opts || {};
    var sec = node("section", "pf-sec");
    if (opts.id) sec.setAttribute("data-pf-id", opts.id);
    if (title) sec.appendChild(node("h3", "pf-h", title));
    var bad = rows.filter(function (r) { return r.tone && r.tone !== "ok"; });
    var good = rows.filter(function (r) { return !r.tone || r.tone === "ok"; });
    var list = node("div", "pf-list");
    bad.forEach(function (r) { list.appendChild(row(r)); });
    if (good.length && good.length <= (opts.inlineMax || 0)) good.forEach(function (r) { list.appendChild(row(r)); });
    if (list.childNodes.length) sec.appendChild(list);
    if (good.length > (opts.inlineMax || 0)) sec.appendChild(folded(opts.okLabel ? opts.okLabel(good.length) : plural(good.length, "composant à jour", "composants à jour", "component up to date", "components up to date"), good));
    host.appendChild(sec);
    return sec;
  }
  /* répartition en barres (module commun du lot G) ; repli sur la liste si le module est absent */
  function barList(pairs, title) {
    var box = node("div", "pf-bars");
    if (window.socChart && window.socChart.bars) {
      window.socChart.bars(box, { aria: title || "", items: pairs.map(function (p) { return { label: p[0], v: p[1] }; }) });
      return box;
    }
    return kv(pairs.map(function (p) { return [p[0], nbr(p[1])]; }));
  }
  function barsSection(host, title, pairs, id) {
    var sec = node("section", "pf-sec");
    if (id) sec.setAttribute("data-pf-id", id);
    sec.appendChild(node("h3", "pf-h", title));
    sec.appendChild(barList(pairs, title));
    host.appendChild(sec);
    return sec;
  }
  function empty(host, title, text) {
    var box = node("div", "pf-empty");
    host.appendChild(box);
    if (typeof window.socEmpty === "function") window.socEmpty(box, { title: title, text: text });
    else box.appendChild(node("p", "", title));
    return box;
  }
  function reveal(scope, id) {
    var el = (scope || doc).querySelector('[data-pf-id="' + id + '"]');
    if (!el) return;
    for (var p = el.parentNode; p && p !== doc.body; p = p.parentNode) if (p.tagName === "DETAILS") p.open = true;
    try { el.scrollIntoView({ block: "center", behavior: reduced() ? "auto" : "smooth" }); } catch (e) { /* ancien navigateur */ }
    if (!/^(A|BUTTON|SUMMARY)$/.test(el.tagName) && !el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");
    try { el.focus({ preventScroll: true }); } catch (e) { /* focus impossible */ }
    el.classList.add("pf-flash");
    setTimeout(function () { el.classList.remove("pf-flash"); }, 1600);
  }
  /* ---------------------------------------------------------------- tiroir de détail */
  function kv(pairs) {
    var dl = node("dl", "pf-kv");
    pairs.forEach(function (p) {
      if (p[1] === null || p[1] === undefined || p[1] === "") return;
      dl.appendChild(node("dt", "", p[0]));
      var dd = node("dd");
      if (p[1] && p[1].nodeType) dd.appendChild(p[1]); else dd.textContent = String(p[1]);
      dl.appendChild(dd);
    });
    return dl;
  }
  function chips(list) {
    var ul = node("ul", "pf-chips");
    list.forEach(function (t) { ul.appendChild(node("li", "", t)); });
    return ul;
  }
  function actionBtn(label, act, arg, primary) {
    var b = node("button", "ui-btn" + (primary ? " ui-btn--primary" : ""), label);
    b.type = "button"; b.setAttribute("data-pf-act", act); b.setAttribute("data-pf-arg", arg);
    return b;
  }
  function drawer(title, sub, body) {
    if (typeof window.socDrawer !== "function") return;
    var tmp = node("div");
    tmp.appendChild(body);
    window.socDrawer({ title: title, sub: sub ? esc(sub) : "", body: tmp.innerHTML });
  }
  doc.addEventListener("click", function (ev) {
    var b = ev.target && ev.target.closest ? ev.target.closest("[data-pf-act]") : null;
    if (!b) return;
    var act = b.getAttribute("data-pf-act"), arg = b.getAttribute("data-pf-arg") || "";
    if (act === "copy") {
      try {
        navigator.clipboard.writeText(arg).then(function () {
          var old = b.getAttribute("data-pf-l") || b.textContent; b.setAttribute("data-pf-l", old);
          b.textContent = T("Copié ✓", "Copied ✓");
          setTimeout(function () { b.textContent = old; }, 1400);
        });
      } catch (e) { /* presse-papiers refusé */ }
    } else if (act === "entity") {
      var fn = typeof window.openEntity === "function" ? window.openEntity : null;
      if (fn) fn(arg, arg);
    }
  });

  /* ================================================================ Santé et collecte */
  function drawHealth(d) {
    var host = doc.getElementById("hkpis");
    if (!host) return;
    d = d || {};
    var read = new Date(), rb = d.robots || {}, sl = d.sla || {}, mt = d.maintenance || {};
    var issues = [];
    clear(host); host.className = "pf-root"; host.removeAttribute("aria-busy");

    /* -- plateforme : cluster et robots */
    var cl = String(d.cluster || "?"), clTone = cl === "green" ? "ok" : cl === "yellow" ? "warn" : cl === "red" ? "crit" : "info";
    var clState = clTone === "ok" ? T("Opérationnel", "Operational") : cl === "yellow" ? T("Réplicas manquants", "Replicas missing") : cl === "red" ? T("Données indisponibles", "Data unavailable") : T("État inconnu", "Unknown state");
    var plat = [{
      id: "cluster", name: T("Cluster de recherche", "Search cluster"), tone: clTone, state: clState, when: "OpenSearch",
      value: (d.nodes != null ? d.nodes : "?") + T(" nœud(s) · ", " node(s) · ") + (d.shards != null ? nbr(d.shards) : "?") + " shards",
      open: function () {
        drawer(T("Cluster de recherche", "Search cluster"), "OpenSearch", kv([
          [T("État", "State"), cl], [T("Nœuds", "Nodes"), d.nodes], [T("Shards actifs", "Active shards"), d.shards != null ? nbr(d.shards) : ""],
          [T("Événements reçus (24 h)", "Events received (24 h)"), nbr(d.events_24h)],
          [T("Dont sans type de source", "Of which without a source type"), Number(d.events_untyped || 0) ? nbr(d.events_untyped) : ""],
          [T("Explication", "Meaning"), T("Vert : tout est répliqué. Jaune : réplicas manquants. Rouge : données indisponibles. Plus il y a de shards, plus chaque recherche est lente.", "Green: fully replicated. Yellow: missing replicas. Red: data unavailable. The more shards, the slower each search.")]
        ]));
      }
    }];
    if (clTone !== "ok") issues.push({ tone: clTone, text: T("Cluster de recherche : ", "Search cluster: ") + clState, id: "cluster" });
    var failed = Array.isArray(rb.failed) ? rb.failed : [];
    if (rb.health_total != null) {
      plat.push({
        id: "robots", name: T("Robots d'auto-surveillance", "Self-monitoring robots"), tone: rb.health_fail > 0 ? "crit" : "ok",
        state: rb.health_fail > 0 ? plural(rb.health_fail, "en panne", "en panne", "down", "down") : T("Tous actifs", "All running"), when: T("collecte, sauvegarde, mises à jour", "collection, backup, updates"),
        value: (rb.health_ok || 0) + "/" + rb.health_total
      });
      if (rb.health_fail > 0 && !failed.length) issues.push({ tone: "crit", text: plural(rb.health_fail, "robot en panne", "robots en panne", "robot down", "robots down"), id: "robots" });
      failed.forEach(function (x, k) {
        var job = String(x.job || "?");
        plat.push({ id: "robot-" + k, name: job, tone: "crit", state: T("En panne", "Down"), when: "", value: "" });
        issues.push({ tone: "crit", text: T("Robot en panne : ", "Robot down: ") + job, id: "robot-" + k });
      });
    }
    if (mt && (mt.message || mt.short_message || mt.health_reason)) {
      var mm = String(mt.message || mt.short_message || mt.health_reason);
      issues.push({ tone: "info", text: T("Maintenance : ", "Maintenance: ") + mm, open: function () { drawer(T("Maintenance", "Maintenance"), "", kv([[T("Message", "Message"), mm], [T("Raison", "Reason"), mt.health_reason && mt.health_reason !== mm ? mt.health_reason : ""]])); } });
    }

    /* -- intégrations attendues */
    var integ = (d.integrations || []).map(function (i) {
      var skew = i.age_min !== null && i.age_min !== undefined && i.age_min < -1;
      var tone = skew ? "warn" : i.status === "ok" ? "ok" : i.status === "stale" ? "warn" : i.status === "missing" ? "crit" : "info";
      var state = skew ? T("Horloge en avance", "Clock ahead") : i.status === "ok" ? T("À jour", "Up to date") : i.status === "stale" ? T("En retard", "Late") : i.status === "missing" ? T("Absente", "Missing") : String(i.status || "?");
      var id = "int-" + i.k;
      return {
        id: id, name: String(i.k), tone: tone, state: state, when: agoMin(i.age_min), value: T("seuil ", "limit ") + minText(i.threshold_min),
        open: function () {
          drawer(String(i.k), T("Intégration attendue", "Expected integration"), kv([
            [T("État", "State"), state], [T("Dernier message", "Last message"), agoMin(i.age_min)],
            [T("Seuil de fraîcheur", "Freshness threshold"), minText(i.threshold_min)],
            [T("À savoir", "Note"), skew ? T("Cette source semble émettre dans le futur : vérifier l'heure des machines émettrices.", "This source seems to emit in the future: check the clock of the sending machines.") : ""]
          ]));
        }
      };
    });
    integ.forEach(function (r) {
      if (r.tone === "ok") return;
      issues.push({ tone: r.tone, text: r.name + " : " + r.state.toLowerCase(), sub: r.when, id: r.id });
    });

    /* -- hôtes silencieux : nouveaux d'abord */
    var dk = (d.dark_hosts || []).slice();
    dk.forEach(function (x) { x._le = parseTs(x.last_event) || new Date(Date.now() - Number(x.hours || 0) * 3600000); });
    dk.sort(function (a, b) { return Number(a.hours || 0) - Number(b.hours || 0); });
    var fresh = dk.filter(function (x) { return Number(x.hours || 0) < 48; });
    var old = dk.filter(function (x) { return Number(x.hours || 0) >= 48; });
    function darkRow(x, isNew) {
      return {
        name: String(x.host), tone: isNew ? "warn" : "ok", state: T("Silencieux depuis ", "Silent for ") + hoursText(x.hours),
        when: T("dernier événement ", "last event ") + dayTime(x._le), value: isNew ? T("Vérifier", "Check") : T("Décider", "Decide"), act: true,
        open: function () {
          var body = node("div");
          body.appendChild(kv([[T("Hôte", "Host"), String(x.host)], [T("Silencieux depuis", "Silent for"), hoursText(x.hours)], [T("Dernier événement", "Last event"), dayTime(x._le)]]));
          body.appendChild(node("p", "pf-hint", isNew
            ? T("Cet hôte vient de se taire : une panne ou un arrêt récent. À vérifier en priorité : le poste est-il allumé et l'agent de collecte tourne-t-il ?", "This host just went quiet: a recent failure or shutdown. Check first: is the machine on and is the collection agent running?")
            : T("Silencieux depuis plus de deux jours : souvent un poste retiré du parc. À relancer, ou à sortir de la surveillance.", "Silent for over two days: often a machine retired from the fleet. Restart it, or remove it from monitoring.")));
          var act = node("div", "pf-actions");
          act.appendChild(actionBtn(T("Ouvrir le dossier de l'hôte", "Open the host dossier"), "entity", String(x.host), true));
          act.appendChild(actionBtn(T("Copier le nom", "Copy the name"), "copy", String(x.host), false));
          body.appendChild(act);
          drawer(String(x.host), isNew ? T("Hôte silencieux récent", "Recently silent host") : T("Hôte silencieux de longue date", "Long-silent host"), body);
        }
      };
    }
    if (fresh.length) issues.push({ tone: "warn", text: plural(fresh.length, "nouvel hôte silencieux (moins de 48 h)", "nouveaux hôtes silencieux (moins de 48 h)", "new silent host (under 48 h)", "new silent hosts (under 48 h)"), id: "dark" });
    if (old.length) issues.push({ tone: "info", text: plural(old.length, "hôte silencieux depuis plus de 48 h, à décider", "hôtes silencieux depuis plus de 48 h, à décider", "host silent for over 48 h, to decide", "hosts silent for over 48 h, to decide"), id: "dark-old" });

    /* -- collecte par entrée */
    var inputs = (d.inputs || []).slice().map(function (x) {
      var off = x.state === "stopped" || x.state === "deleted", failedIn = x.state === "failed", silent = !x.n_24h && !off && !failedIn;
      var tone = failedIn ? "crit" : silent ? "warn" : "ok";
      var state = failedIn ? T("En échec", "Failed") : silent ? T("Silencieuse", "Silent") : x.state === "deleted" ? T("Supprimée", "Deleted") : x.state === "stopped" ? T("Arrêtée", "Stopped") : T("En cours", "Running");
      var last = parseTs(x.last), id = "in-" + String(x.id || x.label);
      return {
        id: id, off: off, name: String(x.label || x.id), tone: tone, state: state, when: last ? agoDate(last) : T("jamais", "never"),
        value: compact(x.n_24h) + " / 24 h", valueTitle: nbr(x.n_24h) + " / 24 h · " + nbr(x.n_7d) + " / 7 " + T("j", "d"),
        open: function () {
          drawer(String(x.label || x.id), T("Collecte par entrée", "Collection by input"), kv([
            [T("État", "State"), state], [T("Événements (24 h)", "Events (24 h)"), nbr(x.n_24h)], [T("Événements (7 j)", "Events (7 d)"), nbr(x.n_7d)],
            [T("Dernier message", "Last message"), last ? dayTime(last) + " · " + agoDate(last) : T("jamais", "never")],
            [T("Messages bruts non normalisés (7 j)", "Raw unnormalized messages (7 d)"), x.unnormalized_7d ? nbr(x.unnormalized_7d) : ""],
            [T("Émetteurs", "Senders"), (x.sources || []).length ? chips((x.sources || []).map(function (s) { return s.k + (s.n ? " (" + compact(s.n) + ")" : ""); })) : "—"],
            [T("Types de journaux", "Log types"), (x.event_sources || []).length ? chips(x.event_sources.map(String)) : T("non normalisé", "not normalized")],
            [T("Champs", "Fields") + " (" + (x.fields_total || (x.fields || []).length) + ")", (x.fields || []).length ? chips((x.fields || []).map(String)) : "—"]
          ]));
        }
      };
    });
    inputs.sort(function (a, b) { return (a.off ? 1 : 0) - (b.off ? 1 : 0); });
    inputs.forEach(function (r) { if (r.tone !== "ok") issues.push({ tone: r.tone, text: T("Entrée ", "Input ") + r.name + " : " + r.state.toLowerCase(), id: r.id }); });

    /* -- types de journaux (sources 24 h), le plus ancien d'abord */
    var thr = {}; (d.integrations || []).forEach(function (i) { thr[i.k] = i.threshold_min; });
    var srcTotal = d.sources_total != null ? d.sources_total : (d.sources || []).length;
    var srcs = (d.sources || []).slice().map(function (x) { var t = parseTs(x.last); return { x: x, t: t, ms: t ? t.getTime() : 0 }; });
    srcs.sort(function (a, b) { return a.ms - b.ms || (b.x.n || 0) - (a.x.n || 0); });
    var lateN = 0;
    var srcRows = srcs.map(function (s, k) {
      var age = s.t ? Math.round((Date.now() - s.ms) / 60000) : null, late = s.t && thr[s.x.k] != null && age > thr[s.x.k];
      if (late) lateN++;
      return {
        id: "src-" + k, name: String(s.x.k), tone: late ? "warn" : "ok", state: !s.t ? T("Inconnu", "Unknown") : late ? T("En retard", "Late") : T("À jour", "Up to date"),
        when: s.t ? agoMin(age) : "", value: compact(s.x.n), valueTitle: nbr(s.x.n) + T(" événements (24 h)", " events (24 h)"),
        open: function () {
          drawer(String(s.x.k), T("Type de journaux", "Log type"), kv([
            [T("Événements (24 h)", "Events (24 h)"), nbr(s.x.n)], [T("Dernier événement", "Last event"), s.t ? dayTime(s.t) + " · " + agoMin(age) : T("inconnu", "unknown")],
            [T("Seuil de fraîcheur", "Freshness threshold"), thr[s.x.k] != null ? minText(thr[s.x.k]) : T("aucun seuil défini pour cette source", "no threshold set for this source")]
          ]));
        }
      };
    });
    if (lateN) issues.push({ tone: "warn", text: plural(lateN, "type de journaux en retard sur son seuil", "types de journaux en retard sur leur seuil", "log type later than its threshold", "log types later than their threshold"), id: "sources" });

    /* -- composition de la page */
    header(host, issues, T("Lu à ", "Read at ") + clock(read) + T(" · chiffres sur 24 h", " · figures over 24 h"));
    var pct = sl.sla_coverage_pct;
    var ms = [{ label: T("Événements reçus", "Events received"), value: compact(d.events_24h), title: nbr(d.events_24h) + " (24 h)", sub: Number(d.events_untyped || 0) > 0 ? T("dont ", "of which ") + nbr(d.events_untyped) + T(" non classés", " unclassified") : T("24 h, toutes sources", "24 h, all sources") }];
    if (pct != null) ms.push({ label: T("Couverture de collecte", "Collection coverage"), value: String(pct).replace(".", en() ? "." : ",") + " %", tone: pct < 80 ? "crit" : pct < 95 ? "warn" : "ok",
      sub: nbr(sl.sla_active_24h != null ? sl.sla_active_24h : (Number(sl.sla_expected || 0) - Number(sl.sla_go_dark || 0))) + T(" actifs sur ", " active out of ") + nbr(sl.sla_expected) + T(" attendus", " expected") });
    if (rb.health_total != null) ms.push({ label: T("Robots actifs", "Active robots"), value: (rb.health_ok || 0) + "/" + rb.health_total, tone: rb.health_fail > 0 ? "crit" : "ok", sub: (rb.health_fail || 0) ? plural(rb.health_fail, "en panne", "en panne", "down", "down") : T("auto-surveillance", "self-monitoring") });
    ms.push({ label: T("Types de journaux actifs", "Active log types"), value: nbr(srcTotal), sub: T("sur 24 h", "over 24 h") });
    masters(host, ms);

    section(host, T("Cluster et robots", "Cluster and robots"), plat, { inlineMax: 4, id: "platform" });
    section(host, T("Intégrations attendues", "Expected integrations"), integ, { okLabel: function (n) { return plural(n, "intégration à jour", "intégrations à jour", "integration up to date", "integrations up to date"); }, id: "integrations" });
    /* hôtes silencieux */
    var ds = node("section", "pf-sec"); ds.setAttribute("data-pf-id", "dark");
    ds.appendChild(node("h3", "pf-h", T("Hôtes silencieux", "Silent hosts")));
    if (!dk.length) empty(ds, T("Aucun hôte silencieux", "No silent host"));
    else {
      if (fresh.length) {
        var fl = node("div", "pf-list");
        fresh.slice(0, 8).forEach(function (x) { fl.appendChild(row(darkRow(x, true))); });
        ds.appendChild(fl);
        if (fresh.length > 8) ds.appendChild(folded(T("Voir les ", "Show ") + (fresh.length - 8) + T(" autres récents", " more recent"), fresh.slice(8).map(function (x) { return darkRow(x, true); })));
      }
      if (old.length) {
        var od = folded(plural(old.length, "hôte silencieux depuis plus de 48 h (à décider)", "hôtes silencieux depuis plus de 48 h (à décider)", "host silent for over 48 h (to decide)", "hosts silent for over 48 h (to decide)"), old.map(function (x) { return darkRow(x, false); }), "dark-old");
        ds.appendChild(od);
      }
      var seen = sl.sla_go_dark;
      if (seen != null && seen > dk.length) ds.appendChild(node("p", "pf-meta", T("Liste limitée aux hôtes repérés sur les dernières 26 h : ", "List limited to hosts flagged in the last 26 h: ") + dk.length + T(" sur ", " of ") + seen + "."));
    }
    host.appendChild(ds);
    var inOk = inputs.filter(function (r) { return r.tone === "ok"; }), offN = inputs.filter(function (r) { return r.off; }).length;
    section(host, T("Collecte par entrée", "Collection by input"), inputs, { okLabel: function (n) { return plural(n - offN, "entrée en cours", "entrées en cours", "input running", "inputs running") + (offN ? " · " + plural(offN, "arrêtée", "arrêtées", "stopped", "stopped") : ""); }, id: "inputs" });
    if (!inOk.length && !inputs.length) { /* rien : section vide déjà sans lignes */ }
    var sSec = section(host, T("Types de journaux (24 h)", "Log types (24 h)"), srcRows, { okLabel: function (n) { return plural(n, "type de journaux à jour", "types de journaux à jour", "log type up to date", "log types up to date") + (srcTotal > srcs.length ? T(" (top ", " (top ") + srcs.length + T(" sur ", " of ") + srcTotal + ")" : ""); }, id: "sources" });
    if (!srcRows.length) empty(sSec, T("Aucune source n'a envoyé d'événement sur 24 h", "No source sent any event over 24 h"));
  }

  /* ================================================================ Exploitation SIEM */
  var OPSL = { maj: "Automatic updates", reboot: "Reboot pending", snap: "Index snapshot (daily)", snaptest: "Restore test (weekly)", backup: "Configuration backup (daily)", failed: "Failed services", cert: "Console certificate" };
  function opsEn(v) {
    return String(v || "").replace(/pas encore exécutée/, "not run yet").replace(/^oui$/, "yes").replace(/^non$/, "no").replace(/^aucune?$/, "none").replace(/Go libres sur/g, "GB free of").replace(/(\d) Go\b/g, "$1 GB").replace(/(\d) Mo\b/g, "$1 MB").replace(/il y a (\d+) h/g, "$1 h ago").replace(/il y a (\d+) j/g, "$1 d ago").replace(/prochaine :/g, "next:").replace(/\(périodique\)/g, "(periodic)").replace(/^(\d+) j$/, "$1 d").replace(/RESULTAT :/, "RESULT:");
  }
  var MONTHS = { Jan: 1, Feb: 2, Mar: 3, Apr: 4, May: 5, Jun: 6, Jul: 7, Aug: 8, Sep: 9, Oct: 10, Nov: 11, Dec: 12 };
  function certDate(s) {
    var m = /^([A-Z][a-z]{2})\s+(\d{1,2})\s+[\d:]+\s+(\d{4})/.exec(String(s || "").trim());
    return m && MONTHS[m[1]] ? pad(Number(m[2])) + "/" + pad(MONTHS[m[1]]) + "/" + m[3] : "";
  }
  var DATE_KEYS = { maj: 1, snap: 1, snaptest: 1, backup: 1 };
  function opsRow(x) {
    var k = String(x.k || ""), st = x.status, tone = st === "ok" ? "ok" : st === "warn" ? "warn" : st === "crit" ? "crit" : "info";
    var label = en() ? (OPSL[k] || (k.indexOf("disk") === 0 ? "Disk " + k.slice(4) : x.label)) : String(x.label || k);
    var val = en() ? opsEn(x.value) : String(x.value == null ? "" : x.value), det = en() ? opsEn(x.detail) : String(x.detail == null ? "" : x.detail);
    var o = { id: "ops-" + k, name: label, tone: tone, state: tone === "ok" ? "OK" : tone === "warn" ? T("À surveiller", "To watch") : tone === "crit" ? T("Critique", "Critical") : "?", when: "", value: "", raw: { val: val, det: det } };
    if (DATE_KEYS[k]) { o.when = localStamp(val); o.value = det; }
    else if (k === "failed") {
      var n = parseInt(val, 10);
      o.value = isNaN(n) ? val : n === 0 ? T("aucun", "none") : n + " " + (n > 1 ? T("unités", "units") : T("unité", "unit"));
      if (tone !== "ok" && det) o.sub = det;
    } else if (k === "cert") { o.value = val; o.when = certDate(det) ? T("expire le ", "expires on ") + certDate(det) : ""; }
    else if (k.indexOf("disk") === 0) { o.value = val + (det ? " · " + det : ""); }
    else { o.value = val; if (tone !== "ok" && det) o.sub = det; }
    if (tone !== "ok" && !o.sub && DATE_KEYS[k] && det) o.sub = det;
    o.open = function () {
      drawer(label, T("Exploitation du SIEM", "SIEM operations"), kv([[T("État", "State"), o.state], [T("Valeur", "Value"), localStamp(val)], [T("Détail", "Detail"), localStamp(det)]]));
    };
    return o;
  }
  function drawOps(d) {
    var st = doc.getElementById("ostatus"), it = doc.getElementById("oitems");
    if (!st || !it) return;
    d = d || {};
    var items = d.items || [], rows = items.map(opsRow);
    clear(st); clear(it); it.classList.add("pf-root"); st.classList.add("pf-root");
    var issues = rows.filter(function (r) { return r.tone !== "ok"; }).map(function (r) {
      return { tone: r.tone, text: r.name + " : " + (r.value || r.state), sub: r.when && r.tone !== "ok" ? r.when : "", id: r.id };
    });
    header(st, issues, T("Noyau ", "Kernel ") + String(d.kernel || "") + " · " + T("calculé à ", "computed at ") + String(d.generated || "").slice(11, 16), T("Tout fonctionne", "Everything is running"));
    // la tête vit dans #ostatus : les écarts retrouvent leur ligne dans #oitems
    [].forEach.call(st.querySelectorAll(".pf-issue"), function (b, k) {
      b.addEventListener("click", function () { reveal(it, issues[k].id); });
    });
    var by = {}; items.forEach(function (x) { by[x.k] = x; });
    var ms = [], disks = items.filter(function (x) { return String(x.k).indexOf("disk") === 0; });
    if (disks.length) {
      var worst = disks.slice().sort(function (a, b) { return parseInt(b.value, 10) - parseInt(a.value, 10); })[0];
      ms.push({ label: T("Disque le plus rempli", "Fullest disk"), value: String(worst.value), sub: en() ? "Disk " + String(worst.k).slice(4) : String(worst.label), tone: worst.status === "ok" ? "ok" : worst.status === "crit" ? "crit" : "warn" });
    }
    function age(it2) { var s = en() ? opsEn(it2.detail) : String(it2.detail || ""); var p = s.split(" · "); return p[p.length - 1]; }
    if (by.snap) ms.push({ label: T("Dernier snapshot", "Last snapshot"), value: age(by.snap) || "—", sub: localStamp(by.snap.value), tone: by.snap.status === "ok" ? "ok" : by.snap.status === "crit" ? "crit" : "warn" });
    if (by.backup) ms.push({ label: T("Dernière sauvegarde", "Last backup"), value: age(by.backup) || "—", sub: localStamp(by.backup.value), tone: by.backup.status === "ok" ? "ok" : by.backup.status === "crit" ? "crit" : "warn" });
    if (by.cert) ms.push({ label: T("Certificat de la console", "Console certificate"), value: en() ? opsEn(by.cert.value) : String(by.cert.value), sub: certDate(by.cert.detail) ? T("expire le ", "expires on ") + certDate(by.cert.detail) : "", tone: by.cert.status === "ok" ? "ok" : by.cert.status === "crit" ? "crit" : "warn" });
    if (ms.length) masters(it, ms);
    section(it, T("Composants", "Components"), rows, { okLabel: function (n) { return plural(n, "composant à jour", "composants à jour", "component up to date", "components up to date"); }, id: "components" });
    var vers = (d.versions || []).map(function (v) { var p = String(v).split(" "); return { id: "ver-" + p[0], name: p[0], tone: "ok", state: "", when: "", value: p.slice(1).join(" ") }; });
    if (vers.length) {
      var vs = node("section", "pf-sec");
      vs.appendChild(folded(T("Versions du socle (", "Platform versions (") + vers.length + ")", vers));
      it.appendChild(vs);
    }
  }

  /* ================================================================ Endpoint (EMS) */
  function eventDrawer(e, withUser) {
    var t = parseTs(e.ts);
    drawer(String(e.host || e.subtype || T("Événement", "Event")), T("Événement FortiClient EMS", "FortiClient EMS event"), kv([
      [T("Date", "Date"), t ? dayTime(t) : ""], [T("Poste", "Host"), e.host], [T("Utilisateur", "User"), withUser ? e.user : ""], [T("Type", "Type"), e.subtype],
      [T("Niveau", "Level"), e.level != null ? String(e.level) : ""], [T("Détection", "Detection"), e.tag ? nice(e.tag) : ""], [T("Menace", "Threat"), e.threat], [T("Action", "Action"), e.action],
      [T("Message", "Message"), String(e.msg || "")]
    ]));
  }
  function drawEms(d) {
    var w = doc.getElementById("emsWrap");
    if (!w) return;
    d = d || {};
    clear(w); w.classList.add("pf-root");
    var issues = [];
    if (d.malware > 0) issues.push({ tone: "crit", text: plural(d.malware, "malware détecté", "malwares détectés", "malware detected", "malware detected"), id: "ems-events" });
    if (d.vuln > 0) issues.push({ tone: "warn", text: plural(d.vuln, "vulnérabilité critique", "vulnérabilités critiques", "critical vulnerability", "critical vulnerabilities"), id: "ems-events" });
    if (d.av_off > 0) issues.push({ tone: "warn", text: plural(d.av_off, "poste sans protection", "postes sans protection", "endpoint without protection", "endpoints without protection"), id: "ems-events" });
    var days = d.days || 7;
    if (!d.total) {
      header(w, [], T("Fenêtre de ", "Window of ") + days + T(" j · syslog TLS", " d · TLS syslog"), T("Aucun événement reçu", "No event received"));
      empty(w, T("Aucun événement FortiClient EMS pour l'instant", "No FortiClient EMS event yet"), T("Ils apparaissent au fur et à mesure (antivirus, vulnérabilités, statut). L'ingestion est active (TLS).", "They appear as endpoints report (AV, vulnerabilities, status). Ingestion is live (TLS)."));
      return;
    }
    header(w, issues, T("Fenêtre de ", "Window of ") + days + T(" j · syslog TLS", " d · TLS syslog"));
    masters(w, [
      { label: "Malware", value: nbr(d.malware), tone: d.malware ? "crit" : "ok" },
      { label: T("Vulnérabilités critiques", "Critical vulnerabilities"), value: nbr(d.vuln), tone: d.vuln ? "warn" : "ok" },
      { label: T("Protection désactivée", "Protection off"), value: nbr(d.av_off), tone: d.av_off ? "warn" : "ok" },
      { label: T("Événements", "Events"), value: compact(d.total), title: nbr(d.total), sub: days + T(" derniers jours", " days") }
    ]);
    var ev = d.events || [];
    var evRows = ev.map(function (e, k) {
      var t = parseTs(e.ts), tag = !!e.tag, crit = e.sev === "critique";
      return {
        id: "ev-" + k, name: String(e.host || e.subtype || "—"), tone: tag ? (crit ? "crit" : "warn") : "ok", state: tag ? nice(e.tag) : String(e.subtype || ""),
        when: t ? dayTime(t) : "", value: e.threat ? String(e.threat) : "", sub: tag ? String(e.msg || "").slice(0, 140) : "", open: function () { eventDrawer(e, true); }
      };
    });
    section(w, T("Événements récents", "Recent events"), evRows, { okLabel: function (n) { return plural(n, "événement courant sans alerte", "événements courants sans alerte", "routine event without alert", "routine events without alert"); }, id: "ems-events" });
    var hosts = (d.hosts || []).map(function (x) {
      return { name: String(x.host), tone: "ok", state: "", when: "", value: nbr(x.n), open: function () { var b = node("div"); b.appendChild(kv([[T("Poste", "Host"), String(x.host)], [T("Événements", "Events"), nbr(x.n)]])); var a = node("div", "pf-actions"); a.appendChild(actionBtn(T("Ouvrir le dossier", "Open the dossier"), "entity", String(x.host), true)); b.appendChild(a); drawer(String(x.host), T("Poste FortiClient", "FortiClient endpoint"), b); } };
    });
    if (hosts.length) section(w, T("Postes les plus bavards", "Busiest endpoints"), hosts, { inlineMax: 6, okLabel: function (n) { return plural(n, "poste", "postes", "endpoint", "endpoints"); } });
    var types = (d.subtypes || []).map(function (x) { return [String(x.k), Number(x.n) || 0]; });
    /* 22/12/2026 (intégration) : « Types d'événements » est une répartition : barres du module commun */
    if (types.length) barsSection(w, T("Types d'événements", "Event types"), types);
  }

  /* ================================================================ Réseau et infra */
  function drawNetwork(d) {
    var w = doc.getElementById("netWrap");
    if (!w) return;
    d = d || {};
    var A = d.aruba || {}, L = d.linux || {}, N = d.dns || {};
    clear(w); w.classList.add("pf-root");
    /* 21/12/2026 : un total de 10 000 sans « total_exact » est le plafond de la requête, pas un total */
    var capped = function (v) { return !d.total_exact && v === 10000; };
    var cnt = function (v) { return (capped(v) ? "≥ " : "") + nbr(v); };
    var sec = function (o) { return (o.tags || []).reduce(function (s, x) { return s + (x.n || 0); }, 0); };
    var totalSec = sec(A) + sec(L) + sec(N), days = d.days || 7;
    function srcRow(id, name, o, extra) {
      var n = sec(o), none = !o.total;
      return {
        id: id, name: name, tone: none ? "warn" : n ? "warn" : "ok",
        state: none ? T("Aucun événement", "No event") : n ? plural(n, "détection", "détections", "detection", "detections") : T("Aucune détection", "No detection"),
        when: o.hosts_total ? plural(o.hosts_total, "hôte", "hôtes", "host", "hosts") : "", value: cnt(o.total) + T(" év.", " ev."),
        valueTitle: capped(o.total) ? T("Plafond de la requête : le total réel est plus élevé", "Query ceiling: the real total is higher") : "",
        open: function () {
          var b = node("div");
          b.appendChild(kv([[T("Événements", "Events"), cnt(o.total)], [T("Fenêtre", "Window"), days + T(" j", " d")], [T("Hôtes", "Hosts"), o.hosts_total != null ? nbr(o.hosts_total) : ""]]));
          var tg = o.tags || [];
          b.appendChild(node("h4", "pf-h2", T("Détections", "Detections")));
          b.appendChild(tg.length ? kv(tg.map(function (x) { return [nice(x.k), nbr(x.n)]; })) : node("p", "pf-hint", T("Aucune détection.", "No detection.")));
          var hs = o.hosts || [];
          b.appendChild(node("h4", "pf-h2", T("Hôtes les plus actifs", "Top hosts") + (o.hosts_total > hs.length ? " (" + hs.length + T(" sur ", " of ") + nbr(o.hosts_total) + ")" : "")));
          b.appendChild(hs.length ? kv(hs.map(function (x) { return [String(x.k), nbr(x.n)]; })) : node("p", "pf-hint", "—"));
          if (extra) extra(b);
          drawer(name, T("Réseau et infrastructure", "Network and infrastructure"), b);
        }
      };
    }
    var issues = [];
    var rows = [
      srcRow("net-aruba", T("Switches Aruba", "Aruba switches"), A, function (b) {
        var subs = A.subsystems || [], cli = A.clients || [];
        if (subs.length) { b.appendChild(node("h4", "pf-h2", T("Sous-systèmes", "Subsystems"))); b.appendChild(barList(subs.map(function (x) { return [String(x.k), Number(x.n) || 0]; }), T("Sous-systèmes", "Subsystems"))); }
        if (cli.length) { b.appendChild(node("h4", "pf-h2", T("IP clientes (sessions et authentification)", "Client IPs (sessions and auth)"))); b.appendChild(barList(cli.map(function (x) { return [String(x.k), Number(x.n) || 0]; }), T("IP clientes", "Client IPs"))); }
      }),
      srcRow("net-linux", "Linux", L), srcRow("net-dns", "DNS (DC)", N)
    ];
    rows.forEach(function (r) { if (r.tone !== "ok") issues.push({ tone: r.tone, text: r.name + " : " + r.state.toLowerCase(), id: r.id }); });
    if (!A.total && !L.total && !N.total) {
      header(w, [], T("Fenêtre de ", "Window of ") + days + T(" j · Aruba / Linux / DNS", " d · Aruba / Linux / DNS"), T("Aucun événement reçu", "No event received"));
      empty(w, T("Aucun événement réseau ou infrastructure pour l'instant", "No network or infrastructure event yet"));
      return;
    }
    header(w, issues, T("Fenêtre de ", "Window of ") + days + T(" j · Aruba / Linux / DNS", " d · Aruba / Linux / DNS"));
    masters(w, [
      { label: T("Switches Aruba vus", "Aruba switches seen"), value: nbr(A.switches_seen) },
      { label: T("Événements", "Events"), value: compact((A.total || 0) + (L.total || 0) + (N.total || 0)), title: nbr((A.total || 0) + (L.total || 0) + (N.total || 0)), sub: days + T(" derniers jours", " days") },
      { label: T("Détections de sécurité", "Security detections"), value: nbr(totalSec), tone: totalSec ? "warn" : "ok" }
    ]);
    section(w, T("Sources", "Sources"), rows, { okLabel: function (n) { return plural(n, "source sans détection", "sources sans détection", "source without detection", "sources without detection"); }, id: "net-sources" });
    var ev = (A.events || []).map(function (e, k) {
      var t = parseTs(e.ts);
      return {
        id: "net-ev-" + k, name: String(e.sw || e.sub || "—"), tone: e.tag ? "warn" : "ok", state: e.tag ? nice(e.tag) : String(e.sub || ""), when: t ? dayTime(t) : "",
        value: e.client ? "← " + e.client : (e.port ? "port " + e.port : ""), sub: e.tag ? String(e.msg || "").slice(0, 150) : "",
        open: function () {
          drawer(String(e.sw || T("Switch", "Switch")), T("Activité Aruba", "Aruba activity"), kv([[T("Date", "Date"), t ? dayTime(t) : ""], [T("Switch", "Switch"), e.sw], [T("Sous-système", "Subsystem"), e.sub], [T("Détection", "Detection"), e.tag ? nice(e.tag) : ""], [T("Client", "Client"), e.client], [T("Port", "Port"), e.port], [T("Message", "Message"), String(e.msg || "")]]));
        }
      };
    });
    if (ev.length) section(w, T("Aruba : activité récente", "Aruba: recent activity"), ev, { okLabel: function (n) { return plural(n, "événement courant", "événements courants", "routine event", "routine events"); } });
  }

  /* ================================================================ Déploiement */
  function kb(n) { n = n || 0; return n >= 1048576 ? (n / 1048576).toFixed(1) + " " + T("Mo", "MB") : n >= 1024 ? Math.round(n / 1024) + " " + T("Ko", "KB") : n + " " + T("o", "B"); }
  function drawDeploy(d) {
    var w = doc.getElementById("depWrap");
    if (!w) return;
    d = d || {};
    var S = d.siem || {}, P = S.ports || {}, E = d.enrolled || {}, AR = d.artifacts || [];
    clear(w); w.classList.add("pf-root");
    var fq = String(S.fqdn || ""), ip = String(S.ip || "");
    var winCmd = "irm https://" + fq + "/kit/install.ps1 | iex";
    var linCmd = "curl -fsSL https://" + fq + "/kit/install.sh | sudo bash -s -- " + ip;
    var targets = [
      { id: "dep-win", name: "Windows (Winlogbeat + Sysmon + audit)", cmd: winCmd, files: ["install.ps1", "Install-OmniSiem-NinjaOne.ps1", "winlogbeat.yml", "sysmonconfig-omnitech.xml", "audit-baseline.csv", "omnitech-rootca.pem"], pre: "Admin, PowerShell 5.1+, 64-bit, TCP " + (P.windows || 5044) + "+" + (P.console || 443), hosts: E.windows, need: true },
      { id: "dep-deb", name: "Linux : Debian / Ubuntu", cmd: linCmd, files: ["install.sh", "omnitech-rootca.pem"], pre: "root/sudo, rsyslog, TCP " + (P.linux || 1519), hosts: E.linux, need: true },
      { id: "dep-rhel", name: "Linux : RHEL / Rocky / SUSE", cmd: linCmd, files: ["install.sh"], pre: "root/sudo, dnf/zypper, rsyslog, TCP " + (P.linux || 1519), hosts: E.linux, need: true },
      { id: "dep-aruba", name: "Switch Aruba (AOS-S)", cmd: "", files: [], pre: T("syslog → ", "syslog → ") + ip + " UDP/TCP " + (P.aruba || 1520) + " : logging " + ip, hosts: E.aruba, need: false }
    ];
    var rows = targets.map(function (t) {
      var hs = (t.hosts || []).slice(), n = hs.length;
      var latest = hs.reduce(function (m, x) { var q = parseTs(x.last); return q && (!m || q > m) ? q : m; }, null);
      return {
        id: t.id, name: t.name, tone: !n && t.need ? "warn" : "ok",
        state: n ? plural(n, "hôte enrôlé", "hôtes enrôlés", "host enrolled", "hosts enrolled") : (t.need ? T("Aucun hôte enrôlé", "No host enrolled") : T("Configuration de référence", "Reference configuration")),
        when: latest ? T("dernier signe ", "last seen ") + agoDate(latest) : "", value: n ? nbr(n) : "",
        open: function () {
          var b = node("div");
          if (t.cmd) {
            b.appendChild(node("h4", "pf-h2", T("Commande d'installation", "Install command")));
            b.appendChild(node("code", "pf-code", t.cmd));
            var a = node("div", "pf-actions"); a.appendChild(actionBtn(T("Copier la commande", "Copy the command"), "copy", t.cmd, true)); b.appendChild(a);
          }
          if (t.files.length) {
            b.appendChild(node("h4", "pf-h2", T("Fichiers à télécharger", "Files to download")));
            var ul = node("ul", "pf-chips");
            t.files.forEach(function (f) { var li = node("li"), l = node("a", "pf-link", f); l.href = "/kit/" + encodeURIComponent(f); l.setAttribute("download", ""); li.appendChild(l); ul.appendChild(li); });
            b.appendChild(ul);
          }
          b.appendChild(kv([[T("Prérequis", "Prerequisites"), t.pre]]));
          b.appendChild(node("h4", "pf-h2", T("Hôtes enrôlés", "Enrolled hosts") + " (" + n + ")"));
          if (n) {
            hs.sort(function (x, y) { var p = parseTs(x.last), q = parseTs(y.last); return (p ? p.getTime() : 0) - (q ? q.getTime() : 0); });
            b.appendChild(kv(hs.map(function (x) { var q = parseTs(x.last); return [String(x.host), (q ? agoDate(q) : T("jamais", "never")) + " · " + compact(x.n)]; })));
            b.appendChild(node("p", "pf-hint", T("Le plus ancien en premier ; le volume est celui de la fenêtre lue.", "Oldest first; the volume is that of the window read.")));
          } else b.appendChild(node("p", "pf-hint", T("Aucun hôte vu pour l'instant.", "No host seen yet.")));
          drawer(t.name, T("Centre d'enrôlement", "Enrollment center"), b);
        }
      };
    });
    var issues = [];
    if (!S.identity_configured && !(fq && ip)) issues.push({ tone: "warn", text: T("Identité du SIEM non configurée (nom ou adresse manquant)", "SIEM identity not configured (name or address missing)"), id: "dep-targets" });
    if (!AR.length) issues.push({ tone: "warn", text: T("Aucun artefact publié", "No artifact published"), id: "dep-art" });
    rows.forEach(function (r, k) { if (r.tone !== "ok") issues.push({ tone: r.tone, text: targets[k].name + " : " + r.state.toLowerCase(), id: r.id }); });
    header(w, issues, fq + (ip ? " · " + ip : ""), T("Prêt à enrôler", "Ready to enroll"));
    masters(w, [
      { label: T("Windows vus", "Windows seen"), value: nbr((E.windows || []).length) },
      { label: T("Linux vus", "Linux seen"), value: nbr((E.linux || []).length) },
      { label: T("Aruba vus", "Aruba seen"), value: nbr((E.aruba || []).length) },
      { label: T("Artefacts", "Artifacts"), value: nbr(AR.length) }
    ]);
    section(w, T("Cibles", "Targets"), rows, { inlineMax: 4, id: "dep-targets" });
    var artRows = AR.map(function (a) {
      return { name: String(a.name), tone: "ok", state: kb(a.size), when: "", value: String(a.sha256 || "").slice(0, 16) + "…", valueTitle: String(a.sha256 || ""), href: "/kit/" + encodeURIComponent(a.name) };
    });
    var as = node("section", "pf-sec"); as.setAttribute("data-pf-id", "dep-art");
    if (artRows.length) as.appendChild(folded(plural(artRows.length, "artefact et son empreinte SHA-256", "artefacts et leurs empreintes SHA-256", "artifact and its SHA-256 digest", "artifacts and their SHA-256 digests"), artRows));
    else empty(as, T("Aucun artefact publié", "No artifact published"));
    w.appendChild(as);
    var ports = node("section", "pf-sec");
    var pd = node("details", "pf-ok"); pd.appendChild(node("summary", "", T("Ports d'écoute du SIEM", "SIEM listening ports")));
    pd.appendChild(kv([["Windows", (P.windows || 5044) + " (Beats TLS)"], ["Linux", (P.linux || 1519) + " (syslog)"], ["Aruba", String(P.aruba || 1520)], [T("Console", "Console"), String(P.console || 443)]]));
    ports.appendChild(pd); w.appendChild(ports);
  }

  /* ================================================================ branchement sur les fonctions existantes */
  var HOOKS = { renderHealth: drawHealth, renderOps: drawOps, renderEms: drawEms, renderNetwork: drawNetwork, renderDeploy: drawDeploy };
  Object.keys(HOOKS).forEach(function (name) {
    var base = window[name], draw = HOOKS[name];
    if (typeof base !== "function") return;
    window[name] = function (d) {
      LAST[name] = d;
      var r = base.apply(this, arguments);
      if (!classic()) {
        try { draw(d); } catch (e) { if (window.console) console.error("platform " + name, e); }
      }
      return r;
    };
  });
  /* « Données indisponibles » : l'ancien rendu écrit dans #hkpis (que ce fichier réutilise), rien à ajouter. */
  function redraw() {
    Object.keys(LAST).forEach(function (name) {
      if (typeof window[name] === "function" && LAST[name] !== undefined) { try { window[name](LAST[name]); } catch (e) { /* page non chargée */ } }
    });
  }
  doc.addEventListener("soc:ui", redraw);
  doc.addEventListener("soc:lang", redraw);
})();

