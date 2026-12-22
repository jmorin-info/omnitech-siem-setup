/* OMNI SOC : graphiques épurés, lot G (22/12/2026).
 * Un seul module de rendu SVG, sans dépendance externe : courbe avec aire (socChart.area) et colonnes simples ou empilées
 * (socChart.columns). Utilisé par l'affichage épuré ; l'affichage classique garde Chart.js et les anciennes barres.
 * - traits fins, aire en dégradé léger, grille horizontale discrète, axes sans trait, nombres abrégés (1,2 k), heures locales ;
 * - étiquette directe du dernier point et du maximum, pas de légende pour une série unique ;
 * - infobulle au survol, au toucher et au clavier (flèches, Début, Fin, Échap) avec la valeur exacte ;
 * - état vide par window.socEmpty, texte alternatif (role="img", aria-label) qui résume la tendance ;
 * - aucune couleur en dur ni style en ligne : classes CSS (app-charts.css) et attributs de géométrie SVG seulement ;
 * - valeurs écrites en textContent ; mouvement coupé par prefers-reduced-motion (feuille de style).
 */
(function () {
  "use strict";
  var doc = document, root = doc.documentElement, NS = "http://www.w3.org/2000/svg", seq = 0;
  function en() { return root.lang === "en"; }
  function T(fr, english) { return en() ? english : fr; }
  function loc() { return en() ? "en-GB" : "fr-FR"; }
  function el(tag, cls, text) {
    var n = doc.createElement(tag);
    if (cls) n.className = cls;
    if (text != null && text !== "") n.textContent = String(text);
    return n;
  }
  function sv(tag, attrs, cls) {
    var n = doc.createElementNS(NS, tag);
    if (cls) n.setAttribute("class", cls);
    for (var k in attrs) { if (Object.prototype.hasOwnProperty.call(attrs, k)) n.setAttribute(k, String(attrs[k])); }
    return n;
  }
  function svText(x, y, cls, text, anchor) {
    var t = sv("text", { x: r1(x), y: r1(y) }, cls);
    if (anchor) t.setAttribute("text-anchor", anchor);
    t.textContent = String(text);
    return t;
  }
  function r1(x) { return Math.round(x * 10) / 10; }
  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }
  function clean(v) { v = Number(v); return isFinite(v) && v > 0 ? v : 0; }
  function exact(v) { try { return Number(v).toLocaleString(loc()); } catch (e) { return String(v); } }
  /* nombre abrégé pour les graduations et les étiquettes : 950, 1,2 k, 3 M (le décimal suit la langue) */
  function abbr(v) {
    v = Number(v);
    if (!isFinite(v)) return "0";
    var units = ["", "\u202fk", "\u202fM", "\u202fG", "\u202fT"], i = 0, x = Math.abs(v);
    while (x >= 999.95 && i < units.length - 1) { x /= 1000; i++; }
    var s;
    try { s = x.toLocaleString(loc(), { maximumFractionDigits: 1 }); } catch (e) { s = String(r1(x)); }
    return (v < 0 ? "-" : "") + s + units[i];
  }
  /* graduations lisibles : 0 et 3 ou 4 lignes ; pas entier pour des comptages */
  function niceTicks(max, integer) {
    max = Number(max);
    if (!isFinite(max) || max <= 0) return { top: 1, ticks: [0, 1] };
    var raw = max / 3, mag = Math.pow(10, Math.floor(Math.log10(raw))), norm = raw / mag;
    var step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10) * mag;
    if (integer !== false) step = Math.max(1, Math.ceil(step));
    var top = Math.ceil(max / step - 1e-9) * step, ticks = [];
    for (var t = 0; t <= top + step / 1000; t += step) ticks.push(Math.round(t * 100) / 100);
    return { top: top, ticks: ticks };
  }
  /* tendance en un mot : moyenne de la seconde moitié contre la première (écart de 15 % ou plus) */
  function trend(vals, dropLast) {
    var v = (vals || []).map(clean);
    if (dropLast && v.length > 2) v = v.slice(0, -1);
    if (v.length < 4) return "stable";
    var half = Math.floor(v.length / 2);
    function avg(a) { return a.length ? a.reduce(function (s, x) { return s + x; }, 0) / a.length : 0; }
    var a = avg(v.slice(0, half)), b = avg(v.slice(v.length - half));
    if (a === 0 && b === 0) return "stable";
    if (a === 0) return "up";
    var r = b / a;
    return r >= 1.15 ? "up" : r <= 0.85 ? "down" : "stable";
  }
  function trendText(k) { return k === "up" ? T("en hausse", "rising") : k === "down" ? T("en baisse", "falling") : T("stable", "steady"); }
  function fmtTime(ms) { try { return new Date(ms).toLocaleTimeString(loc(), { hour: "2-digit", minute: "2-digit" }); } catch (e) { return ""; } }
  function fmtDay(ms) { try { return new Date(ms).toLocaleDateString(loc(), { day: "2-digit", month: "2-digit" }); } catch (e) { return ""; } }
  function dayOf(ms) { var d = new Date(ms); return d.getFullYear() * 400 + d.getMonth() * 32 + d.getDate(); }
  /* courbe monotone (Fritsch-Carlson) : pas de dépassement entre deux points ; un segment « C » par intervalle */
  function segments(P) {
    var n = P.length, d = [], m = [], i, out = [];
    for (i = 0; i < n - 1; i++) { var dx = P[i + 1][0] - P[i][0] || 1; d[i] = (P[i + 1][1] - P[i][1]) / dx; }
    m[0] = d[0]; m[n - 1] = d[n - 2];
    for (i = 1; i < n - 1; i++) m[i] = d[i - 1] * d[i] <= 0 ? 0 : (d[i - 1] + d[i]) / 2;
    for (i = 0; i < n - 1; i++) {
      if (d[i] === 0) { m[i] = 0; m[i + 1] = 0; continue; }
      var a = m[i] / d[i], b = m[i + 1] / d[i], s = a * a + b * b;
      if (s > 9) { var t = 3 / Math.sqrt(s); m[i] = t * a * d[i]; m[i + 1] = t * b * d[i]; }
    }
    for (i = 0; i < n - 1; i++) {
      var h = (P[i + 1][0] - P[i][0]) / 3;
      out.push("C" + r1(P[i][0] + h) + " " + r1(P[i][1] + m[i] * h) + " " + r1(P[i + 1][0] - h) + " " + r1(P[i + 1][1] - m[i + 1] * h) + " " + r1(P[i + 1][0]) + " " + r1(P[i + 1][1]));
    }
    return out;
  }
  function gridAndAxis(svg, w, pad, ticks, top, ph) {
    var g = sv("g", {}, "sc-grid-g");
    ticks.forEach(function (t, i) {
      var y = r1(pad.t + ph - (t / top) * ph);
      g.appendChild(sv("line", { x1: pad.l, x2: w - pad.r, y1: y, y2: y }, i === 0 ? "sc-grid sc-base" : "sc-grid"));
      g.appendChild(svText(pad.l - 8, y + 4, "sc-tick", abbr(t), "end"));
    });
    svg.appendChild(g);
  }
  function emptyState(host, o) {
    var title = o.emptyTitle || T("Aucune donnée sur cette période", "No data over this period");
    if (typeof window.socEmpty === "function") window.socEmpty(host, { title: title, text: o.emptyText || "" });
    else { host.textContent = ""; host.appendChild(el("div", "sc-empty", title)); }
  }
  /* ---------- courbe avec aire ---------- */
  function drawArea(host, o, w, h, S) {
    var raw = o.points || [], pts = raw.map(function (p) { return { t: Number(p.t), v: clean(p.v) }; });
    var n = pts.length, partial = !!o.partialLast && n > 1;
    var pad = { l: 38, r: 40, t: 18, b: 26 }, pw = w - pad.l - pad.r, ph = h - pad.t - pad.b;
    var vals = pts.map(function (p) { return p.v; }), max = Math.max.apply(null, vals), total = vals.reduce(function (s, x) { return s + x; }, 0);
    var sc = niceTicks(max, o.integer), id = "sc-g" + (++seq);
    var t0 = pts[0].t, t1 = pts[n - 1].t, timed = isFinite(t0) && isFinite(t1) && t1 > t0;
    function X(i) { return n === 1 ? pad.l + pw / 2 : pad.l + (timed ? (pts[i].t - t0) / (t1 - t0) : i / (n - 1)) * pw; }
    function Y(v) { return pad.t + ph - (v / sc.top) * ph; }
    var mi = vals.indexOf(max), last = vals[n - 1];
    var kind = trend(vals, partial);
    var svg = sv("svg", { width: w, height: h, viewBox: "0 0 " + w + " " + h, role: "img", tabindex: "0", focusable: "true" }, "sc-svg");
    var label = (o.aria ? o.aria + ". " : "") + (max > 0
      ? T("Dernière valeur : ", "Latest value: ") + exact(last) + T(". Maximum : ", ". Maximum: ") + exact(max) + (isFinite(pts[mi].t) ? T(" à ", " at ") + fmtTime(pts[mi].t) : "") +
        T(". Total : ", ". Total: ") + exact(total) + T(". Tendance : ", ". Trend: ") + trendText(kind) + "."
      : T("Aucune valeur non nulle sur la période.", "No non-zero value over the period."));
    svg.setAttribute("aria-label", label + " " + T("Flèches gauche et droite : parcourir les valeurs.", "Left and right arrows: browse the values."));
    var defs = sv("defs", {}), grad = sv("linearGradient", { id: id, x1: 0, y1: 0, x2: 0, y2: 1 });
    grad.appendChild(sv("stop", { offset: "0" }, "sc-stop-top")); grad.appendChild(sv("stop", { offset: "1" }, "sc-stop-bot"));
    defs.appendChild(grad); svg.appendChild(defs);
    gridAndAxis(svg, w, pad, sc.ticks, sc.top, ph);
    var P = pts.map(function (p, i) { return [X(i), Y(p.v)]; });
    if (n > 1) {
      var seg = segments(P), base = r1(pad.t + ph), start = "M" + r1(P[0][0]) + " " + r1(P[0][1]);
      svg.appendChild(sv("path", { d: start + seg.join("") + "L" + r1(P[n - 1][0]) + " " + base + "L" + r1(P[0][0]) + " " + base + "Z", fill: "url(#" + id + ")" }, "sc-area"));
      var solid = partial ? seg.slice(0, n - 2) : seg;
      if (solid.length) svg.appendChild(sv("path", { d: start + solid.join("") }, "sc-line"));
      if (partial) svg.appendChild(sv("path", { d: "M" + r1(P[n - 2][0]) + " " + r1(P[n - 2][1]) + seg[n - 2] }, "sc-line sc-dash"));
    }
    /* repères de temps : 4 ou 6 graduations, la date seulement au premier repère et au changement de jour */
    var kx = Math.min(n, w < 460 ? 3 : 6), prevDay = null;
    for (var j = 0; j < kx; j++) {
      var i = kx === 1 ? 0 : Math.round(j * (n - 1) / (kx - 1));
      if (!isFinite(pts[i].t)) continue;
      var text = fmtTime(pts[i].t);
      if (prevDay === null || dayOf(pts[i].t) !== prevDay) text = fmtDay(pts[i].t) + " " + text;
      prevDay = dayOf(pts[i].t);
      svg.appendChild(svText(P[i][0], h - 6, "sc-tick", text, n === 1 ? "middle" : j === 0 ? "start" : j === kx - 1 ? "end" : "middle"));
    }
    /* étiquettes directes : maximum (s'il n'est pas déjà le dernier point) puis dernière valeur */
    if (max > 0 && mi !== n - 1 && n > 2 && vals.length > 2) svg.appendChild(svText(P[mi][0], Math.max(pad.t - 4, P[mi][1] - 8), "sc-lab", abbr(max), "middle"));
    svg.appendChild(sv("circle", { cx: r1(P[n - 1][0]), cy: r1(P[n - 1][1]), r: 3.5 }, "sc-dot"));
    svg.appendChild(svText(P[n - 1][0] + 8, P[n - 1][1] + 4, "sc-lab sc-lab--strong", abbr(last), "start"));
    var guide = sv("line", { x1: 0, x2: 0, y1: pad.t, y2: r1(pad.t + ph), visibility: "hidden" }, "sc-guide"), mark = sv("circle", { cx: 0, cy: 0, r: 4.5, visibility: "hidden" }, "sc-dot sc-dot--on");
    svg.appendChild(guide); svg.appendChild(mark);
    var slots = pts.map(function (p, i) {
      var title = isFinite(p.t) ? (o.fmtTitle ? o.fmtTitle(p, i) : fmtDay(p.t) + " " + fmtTime(p.t)) : String(i + 1);
      var line = exact(p.v) + (o.unit ? " " + o.unit : "") + (partial && i === n - 1 && o.partialNote ? " " + o.partialNote : "");
      return { x: P[i][0], y: P[i][1], title: title, lines: [line] };
    });
    return { svg: svg, slots: slots, show: function (i, on) {
      var s = slots[i], v = on ? "visible" : "hidden";
      guide.setAttribute("x1", r1(s.x)); guide.setAttribute("x2", r1(s.x)); guide.setAttribute("visibility", v);
      mark.setAttribute("cx", r1(s.x)); mark.setAttribute("cy", r1(s.y)); mark.setAttribute("visibility", v);
    } };
  }
  /* ---------- colonnes simples ou empilées ---------- */
  function drawColumns(host, o, w, h, S) {
    var cols = (o.cols || []).map(function (c) {
      var parts = (c.parts || [{ v: c.v }]).map(function (p) { return { v: clean(p.v), tone: p.tone || "", name: p.name || "" }; });
      return { label: c.label == null ? "" : String(c.label), title: c.title || c.label || "", parts: parts, total: parts.reduce(function (s, p) { return s + p.v; }, 0) };
    });
    var n = cols.length, legend = (o.legend || []).filter(function (x) { return x && x.name; });
    var pad = { l: 38, r: 10, t: legend.length ? 32 : 20, b: 26 }, pw = w - pad.l - pad.r, ph = h - pad.t - pad.b;
    var totals = cols.map(function (c) { return c.total; }), max = Math.max.apply(null, totals), sum = totals.reduce(function (s, x) { return s + x; }, 0);
    var sc = niceTicks(max, o.integer), slotW = pw / n, bw = clamp(slotW * 0.62, 2, 28);
    function Y(v) { return pad.t + ph - (v / sc.top) * ph; }
    var mi = totals.indexOf(max);
    var svg = sv("svg", { width: w, height: h, viewBox: "0 0 " + w + " " + h, role: "img", tabindex: "0", focusable: "true" }, "sc-svg");
    var label = (o.aria ? o.aria + ". " : "") + (max > 0
      ? T("Maximum : ", "Maximum: ") + exact(max) + (cols[mi].title ? " (" + cols[mi].title + ")" : "") + T(". Total : ", ". Total: ") + exact(sum) + T(". Tendance : ", ". Trend: ") + trendText(trend(totals, false)) + "."
      : T("Aucune valeur non nulle sur la période.", "No non-zero value over the period."));
    svg.setAttribute("aria-label", label + " " + T("Flèches gauche et droite : parcourir les valeurs.", "Left and right arrows: browse the values."));
    var lx = pad.l;
    legend.forEach(function (k) {
      svg.appendChild(sv("circle", { cx: lx + 4, cy: 12, r: 4 }, "sc-key sc-tone-" + (k.tone || "base")));
      svg.appendChild(svText(lx + 14, 16, "sc-tick sc-tick--leg", k.name, "start"));
      lx += 14 + k.name.length * 6.6 + 16;
    });
    gridAndAxis(svg, w, pad, sc.ticks, sc.top, ph);
    var band = sv("rect", { x: 0, y: pad.t, width: r1(slotW), height: r1(ph), visibility: "hidden" }, "sc-band");
    svg.appendChild(band);
    var valueEach = n <= 14 && slotW >= 28, step = Math.max(1, Math.ceil(n / Math.max(1, Math.floor(pw / 56))));
    if (n <= 14 && slotW >= 34) step = 1;
    cols.forEach(function (c, i) {
      var cx = pad.l + slotW * (i + 0.5), yb = pad.t + ph, acc = 0;
      c.parts.forEach(function (p, k) {
        if (p.v <= 0) return;
        var y1 = Y(acc + p.v), y0 = Y(acc), hh = Math.max(1, y0 - y1 - (c.parts.length > 1 ? 1 : 0));
        svg.appendChild(sv("rect", { x: r1(cx - bw / 2), y: r1(y1), width: r1(bw), height: r1(hh), rx: Math.min(2, bw / 2) }, "sc-bar sc-tone-" + (p.tone || "base")));
        acc += p.v;
      });
      if (c.total > 0 && (valueEach || i === mi)) svg.appendChild(svText(cx, Y(c.total) - 6, "sc-lab" + (i === mi ? " sc-lab--strong" : ""), abbr(c.total), "middle"));
      if (c.label && i % step === 0) svg.appendChild(svText(cx, h - 6, "sc-tick", c.label, "middle"));
    });
    var slots = cols.map(function (c, i) {
      var lines = c.parts.length > 1 || c.parts[0].name
        ? c.parts.map(function (p) { return (p.name ? p.name + " : " : "") + exact(p.v); })
        : [exact(c.total) + (o.unit ? " " + o.unit : "")];
      return { x: pad.l + slotW * (i + 0.5), y: Y(c.total), title: c.title, lines: lines };
    });
    return { svg: svg, slots: slots, show: function (i, on) {
      band.setAttribute("x", r1(pad.l + slotW * i)); band.setAttribute("visibility", on ? "visible" : "hidden");
    } };
  }
  /* ---------- barres classées (répartitions) : une ligne par valeur, piste fine, nombre abrégé ----------
   * La largeur est une géométrie SVG (attribut), jamais un style : le résultat survit à une sérialisation HTML (tiroir commun)
   * et respecte la CSP. items : [{ label, v, tone? }] ; tone : base (défaut), ok, bad, warn, crit, med, info. */
  function bars(host, o) {
    if (!host || !o) return null;
    var items = (o.items || []).map(function (x) { return { label: x && x.label != null ? String(x.label) : "", v: clean(x && x.v), tone: (x && x.tone) || "" }; });
    host.textContent = "";
    if (host.className.indexOf("sc-bars") < 0) host.className = (host.className ? host.className + " " : "") + "sc-bars";
    host.setAttribute("role", "list");
    if (o.aria) host.setAttribute("aria-label", o.aria);
    if (!items.length) { host.removeAttribute("role"); emptyState(host, o); return host; }
    var max = Math.max.apply(null, items.map(function (x) { return x.v; }));
    if (!(max > 0)) max = 1;
    items.forEach(function (x) {
      var full = x.label + " : " + exact(x.v) + (o.unit ? " " + o.unit : "");
      var row = el("div", "sc-brow"); row.setAttribute("role", "listitem"); row.title = full;
      row.appendChild(el("span", "sc-blab", x.label));
      var svg = sv("svg", { viewBox: "0 0 100 6", preserveAspectRatio: "none", focusable: "false", "aria-hidden": "true" }, "sc-btrack");
      svg.appendChild(sv("rect", { x: 0, y: 0, width: 100, height: 6, rx: 1.5, ry: 3 }, "sc-bbg"));
      if (x.v > 0) svg.appendChild(sv("rect", { x: 0, y: 0, width: r1(Math.max(2, 100 * x.v / max)), height: 6, rx: 1.5, ry: 3 }, "sc-bfill sc-tone-" + (x.tone || "base")));
      row.appendChild(svg);
      var num = el("span", "sc-bnum", abbr(x.v)); num.title = exact(x.v);
      row.appendChild(num);
      host.appendChild(row);
    });
    return host;
  }
  /* ---------- infobulle : souris, toucher, clavier ---------- */
  function wire(host, S, art) {
    var slots = art.slots, tip = el("div", "sc-tip"), live = el("span", "sc-sr");
    tip.hidden = true; live.setAttribute("role", "status"); live.setAttribute("aria-live", "polite");
    host.appendChild(tip); host.appendChild(live);
    function place(s) {
      var tw = tip.offsetWidth || 120, th = tip.offsetHeight || 40, hw = host.clientWidth || 300;
      var left = clamp(s.x - tw / 2, 0, Math.max(0, hw - tw)), top = s.y - th - 12;
      if (top < 0) top = s.y + 14;
      tip.style.left = Math.round(left) + "px"; tip.style.top = Math.round(top) + "px";
    }
    function show(i, announce) {
      if (i < 0 || i >= slots.length) return;
      S.idx = i;
      var s = slots[i];
      tip.textContent = "";
      tip.appendChild(el("b", "", s.title));
      s.lines.forEach(function (l) { tip.appendChild(el("span", "", l)); });
      tip.hidden = false; art.show(i, true); place(s);
      if (announce) live.textContent = s.title + ", " + s.lines.join(", ");
    }
    function hide() { tip.hidden = true; if (S.idx >= 0) art.show(S.idx, false); live.textContent = ""; }
    function nearest(ev) {
      var r = art.svg.getBoundingClientRect(), x = ev.clientX - r.left, best = 0, bd = Infinity;
      slots.forEach(function (s, i) { var d = Math.abs(s.x - x); if (d < bd) { bd = d; best = i; } });
      return best;
    }
    art.svg.addEventListener("pointermove", function (ev) { var i = nearest(ev); if (i !== S.idx || tip.hidden) { if (S.idx >= 0 && i !== S.idx) art.show(S.idx, false); show(i, false); } });
    art.svg.addEventListener("pointerdown", function (ev) { var i = nearest(ev); if (S.idx >= 0 && i !== S.idx) art.show(S.idx, false); show(i, false); });
    art.svg.addEventListener("pointerleave", function (ev) { if (ev.pointerType !== "touch" && doc.activeElement !== art.svg) hide(); });
    art.svg.addEventListener("focus", function () { show(S.idx >= 0 ? S.idx : slots.length - 1, true); });
    art.svg.addEventListener("blur", hide);
    art.svg.addEventListener("keydown", function (ev) {
      var k = ev.key, i = S.idx >= 0 ? S.idx : slots.length - 1, to = i;
      if (k === "ArrowRight" || k === "ArrowUp") to = Math.min(slots.length - 1, i + 1);
      else if (k === "ArrowLeft" || k === "ArrowDown") to = Math.max(0, i - 1);
      else if (k === "Home") to = 0;
      else if (k === "End") to = slots.length - 1;
      else if (k === "Escape") { hide(); return; }
      else return;
      ev.preventDefault();
      if (S.idx >= 0 && to !== S.idx) art.show(S.idx, false);
      show(to, true);
    });
    if (S.restore) { try { art.svg.focus(); } catch (e) { /* focus impossible */ } }
  }
  /* un appui ailleurs referme l'infobulle ouverte au toucher */
  var docBound = false, hosts = [];
  function bindDoc() {
    if (docBound) return;
    docBound = true;
    doc.addEventListener("pointerdown", function (ev) {
      hosts.forEach(function (h) {
        if (!h.isConnected || h.contains(ev.target)) return;
        var tip = h.querySelector(".sc-tip");
        if (tip && !tip.hidden && h.__sc && h.__sc.art && doc.activeElement !== h.__sc.art.svg) { tip.hidden = true; if (h.__sc.idx >= 0) h.__sc.art.show(h.__sc.idx, false); }
      });
    }, true);
  }
  function draw(host) {
    var S = host.__sc, o = S.o;
    S.restore = !!(S.art && doc.activeElement === S.art.svg);
    host.textContent = ""; S.art = null;
    var kind = S.kind, n = kind === "area" ? (o.points || []).length : (o.cols || []).length;
    if (!n) { S.idx = -1; emptyState(host, o); return; }
    var w = Math.max(120, Math.round(host.clientWidth || o.width || 560)), h = Math.max(90, Math.round(host.clientHeight || o.height || 200));
    S.lastW = w;
    var art = kind === "area" ? drawArea(host, o, w, h, S) : drawColumns(host, o, w, h, S);
    if (!S.drawn) { art.svg.setAttribute("class", "sc-svg sc-enter"); S.drawn = true; }
    host.appendChild(art.svg);
    if (o.legendHtml) host.appendChild(o.legendHtml);
    S.art = art;
    if (S.idx >= art.slots.length) S.idx = -1;
    wire(host, S, art);
  }
  function mount(host, kind, o) {
    if (!host || !o) return null;
    var S = host.__sc;
    if (!S) {
      S = host.__sc = { idx: -1, drawn: false };
      if (host.className.indexOf("sc-host") < 0) host.className = (host.className ? host.className + " " : "") + "sc-host";
      if (typeof ResizeObserver === "function") {
        try {
          var ro = new ResizeObserver(function () {
            var hw = Math.round(host.clientWidth || 0);
            if (host.isConnected && hw > 0 && hw !== host.__sc.lastW) draw(host);
          });
          ro.observe(host);
        } catch (e) { /* observateur indisponible */ }
      }
      hosts = hosts.filter(function (x) { return x.isConnected; });
      hosts.push(host); bindDoc();
    }
    if (S.kind !== kind) { S.drawn = false; S.idx = -1; }
    S.kind = kind; S.o = o;
    if (o.height) host.style.height = o.height + "px";
    host.__scLabel = o.aria || "";
    draw(host);
    return host;
  }
  window.socChart = {
    area: function (host, o) { return mount(host, "area", o); },
    columns: function (host, o) { return mount(host, "columns", o); },
    bars: bars,
    abbr: abbr, niceTicks: niceTicks, trend: trend,
    /* « épuré » = hors affichage classique (réglage socUi, app-theme.js) */
    enabled: function () { return !(window.socUi && window.socUi.classic && window.socUi.classic()); }
  };
})();

