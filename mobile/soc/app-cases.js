/* Console SOC — file d'incidents regroupée (GET /m/api/case-groups), actions rapides et groupées
 * (POST /m/api/case avec « ids »), tiroir de traitement, recherche globale enrichie, raccourcis
 * clavier et notifications dans la page. CSP stricte : aucun gestionnaire ni style en ligne ;
 * les actions passent par data-onclick vers des fonctions window.soc* (voir app-csp.js). */
(function () {
"use strict";
var EN = function () { try { return LANG === "en"; } catch (e) { return false; } };
var T = function (fr, en) { return EN() ? en : fr; };
var q1 = function (s) { return document.querySelector(s); };
var LS = { get: function (k, d) { try { var v = localStorage.getItem(k); return v == null ? d : v; } catch (e) { return d; } },
           set: function (k, v) { try { localStorage.setItem(k, v); } catch (e) { /* stockage indisponible */ } } };
var CG = null, GROUPS = [], VIEW = [], SEL = {}, OPEN_KEY = "", ME = "", SEEN = null, NOTIFY_KEY = "", BUSY = false, PAL_T = 0;
var FILTERS = ["todo", "hot", "new", "mine", "closed", "all"];
var F = LS.get("soc.inc.filter", "todo"); if (FILTERS.indexOf(F) < 0) F = "todo";
var SORT = LS.get("soc.inc.sort", "prio"); if (["prio", "recent", "volume"].indexOf(SORT) < 0) SORT = "prio";
var QUERY = LS.get("soc.inc.q", "");

function curPage() { var a = q1("#nav a.on"); return a ? a.getAttribute("data-p") : "overview"; }
function sev(g) { return sevClass(g.severity); }
function hot(g) { var s = sev(g); return s === "critical" || s === "high"; }
function sevLbl(c) { return (EN() ? { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW" } : { critical: "CRIT", high: "HAUT", medium: "MOY", low: "BAS" })[c] || c; }
function stLbl(s) { return (EN() ? { "new": "New", in_progress: "In progress", closed: "Closed" } : { "new": "Nouveau", in_progress: "En cours", closed: "Clos" })[s] || s; }
function stCls(s) { return s === "in_progress" ? "h" : s === "closed" ? "l" : "m"; }
function titleOf(g) { var t = g.title && g.title !== "None" ? g.title : ""; try { if (!t || EN()) t = window.socCaseTitle ? socCaseTitle(g) : t; } catch (e) { /* titre brut */ } return t || T("Incident corrélé", "Correlated incident"); }
function rank(c) { return { critical: 4, high: 3, medium: 2, low: 1 }[c] || 0; }
function allIds(g) { return (g.members || []).map(function (m) { return m.id; }); }
function targetIds(g) { return (g.open_ids && g.open_ids.length) ? g.open_ids : allIds(g); }

/* ---------- données : forme regroupée, ou ancienne liste (backend antérieur) ---------- */
function fromLegacy(list) {
  var groups = (list || []).map(function (x) {
    var open = x.status !== "closed" && x.status !== "resolved";
    return { key: String(x.id), id: x.id, title: x.title, rule: x.rule, severity: x.severity, entities: x.entities || [], mitre: x.mitre,
             narrative: x.narrative, remediation: x.remediation, last_ts: x.ts, first_ts: x.ts, count: 1, open: open ? 1 : 0,
             status: x.status || "new", assignee: x["assignée"] || "", disposition: x.disposition || "", dispositions: {},
             notes: x.notes || [], open_ids: open ? [x.id] : [], members: [{ id: x.id, ts: x.ts, status: x.status || "new", disposition: x.disposition || "" }] };
  });
  return { groups: groups, incidents: groups.length, window_days: 7, legacy: true,
           open_groups: groups.filter(function (g) { return g.open; }).length, open_incidents: groups.filter(function (g) { return g.open; }).length };
}
window.renderCases = function (payload) {
  CG = Array.isArray(payload) ? fromLegacy(payload) : (payload || { groups: [] });
  window.SOC_CG = CG;
  GROUPS = CG.groups || [];
  // compatibilité : liens #case=<id> et anciens appels (CASES = incidents à plat)
  var flat = [];
  GROUPS.forEach(function (g) { (g.members || []).forEach(function (m) { flat.push({ id: m.id, key: g.key, title: titleOf(g), severity: g.severity, status: m.status, entities: g.entities, mitre: g.mitre }); }); });
  try { CASES = flat; } catch (e) { /* app.js absent (tests) */ }
  var keep = {}; GROUPS.forEach(function (g) { if (SEL[g.key]) keep[g.key] = true; }); SEL = keep;
  render();
  notify();
  if (OPEN_KEY && q1("#emodal.on")) { var g = byKey(OPEN_KEY); if (g) drawer(g); }
  try { if (window.socCasesLoaded) socCasesLoaded(); } catch (e) { /* routage indisponible */ }
};
function byKey(k) { for (var i = 0; i < GROUPS.length; i++) if (GROUPS[i].key === k) return GROUPS[i]; return null; }
function reload() { return j("/case-groups").then(window.renderCases); }

/* ---------- filtres, tri, rendu ---------- */
function match(g) {
  if (F === "todo" && !g.open) return false;
  if (F === "hot" && !(g.open && hot(g))) return false;
  if (F === "new" && !(g.open && g.status === "new")) return false;
  if (F === "mine" && !(g.open && ME && String(g.assignee || "").toLowerCase() === ME.toLowerCase())) return false;
  if (F === "closed" && g.open) return false;
  var q = QUERY.trim().toLowerCase();
  if (q) {
    var hay = [titleOf(g), g.rule, (g.entities || []).join(" "), g.mitre, g.assignee, g.severity].join(" ").toLowerCase();
    if (hay.indexOf(q) < 0) return false;
  }
  return true;
}
function sorted(list) {
  var out = list.slice();
  if (SORT === "recent") out.sort(function (a, b) { return String(b.last_ts || "").localeCompare(String(a.last_ts || "")); });
  else if (SORT === "volume") out.sort(function (a, b) { return (b.open - a.open) || (b.count - a.count); });
  else out.sort(function (a, b) { return ((b.open ? 1 : 0) - (a.open ? 1 : 0)) || (rank(sev(b)) - rank(sev(a))) || String(b.last_ts || "").localeCompare(String(a.last_ts || "")); });
  return out;
}
function chipsHtml() {
  var L = { todo: T("À traiter", "To handle"), hot: T("Critiques + élevés", "Critical + high"), "new": T("Non qualifiés", "Untriaged"),
            mine: T("Mes dossiers", "Mine"), closed: T("Clos", "Closed"), all: T("Tous", "All") };
  return FILTERS.map(function (f) { return '<button type="button" class="fchip" aria-pressed="' + (f === F) + '" data-onclick="socIncFilter(\'' + f + '\')">' + esc(L[f]) + '</button>'; }).join("");
}
function rowHtml(g, i) {
  var c = sev(g), sel = !!SEL[g.key], tt = titleOf(g);
  var ents = (g.entities || []).slice(0, 4).map(function (e, k) { return '<button type="button" class="echip" data-onclick="socCaseEnt(event,' + i + ',' + k + ')" title="' + esc(T("Dossier 360°", "360° dossier")) + '">' + esc(e) + '</button>'; }).join("");
  if ((g.entities || []).length > 4) ents += '<span class="muted"> +' + (g.entities.length - 4) + '</span>';
  var disp = g.disposition === "false_positive" ? '<b class="dfp">' + T("FP", "FP") + '</b>' : g.disposition === "true_positive" ? '<b class="dvp">' + T("VP", "TP") + '</b>' :
             g.disposition === "mixed" ? '<span class="muted">' + T("qualifs mixtes", "mixed verdicts") + '</span>' : "";
  var acts = g.open ? '<button type="button" class="stb" data-onclick="socCaseQuick(event,' + i + ',\'take\')" title="' + esc(T("M'assigner et passer en cours (t)", "Assign to me and start (t)")) + '">' + esc(T("Prendre en charge", "Take")) + '</button>' +
             '<button type="button" class="stb sfp" data-onclick="socCaseQuick(event,' + i + ',\'fp\')" title="' + esc(T("Qualifier faux positif et clore les incidents ouverts du groupe", "Mark false positive and close the open incidents of the group")) + '">' + esc(T("Clore : faux positif", "Close: false positive")) + '</button>' : "";
  return '<div class="inc grp sev-' + c + (sel ? " sel" : "") + (g.open ? "" : " done") + '" data-onclick="socCaseOpen(' + i + ')" data-i="' + i + '">' +
    '<div class="top"><input type="checkbox" class="gsel" aria-label="' + esc(T("Sélectionner", "Select")) + " : " + esc(tt) + '" data-onclick="socCaseSel(event,' + i + ')"' + (sel ? " checked" : "") + '>' +
    '<span class="sevtag sevtag-' + c + '">' + sevLbl(c) + '</span><span class="ttl">' + esc(tt) + '</span>' +
    (g.count > 1 ? '<span class="gcount" title="' + esc(g.count + T(" incidents identiques (même règle, mêmes entités)", " identical incidents (same rule, same entities)")) + '">×' + g.count + '</span>' : "") +
    '<span class="cstat ' + stCls(g.status) + '">' + esc(stLbl(g.status)) + (g.open && g.open < g.count ? " " + g.open + "/" + g.count : "") + '</span>' +
    '<span class="ts" title="' + esc(String(g.last_ts || "")) + '">' + esc(ago(g.last_ts)) + '</span></div>' +
    '<div class="meta">' + ents + (g.mitre ? '<span class="gmitre">' + esc(g.mitre) + '</span>' : "") + (g.assignee ? '<span class="gwho">' + esc(g.assignee) + '</span>' : "") + disp + '</div>' +
    '<div class="gacts">' + acts + '<a class="gl" href="' + glSearch(caseQuery(g)) + '" target="_blank" rel="noopener" data-onclick="event.stopPropagation()" title="' + esc(T("Recherche Graylog sur 7 jours", "Graylog search over 7 days")) + '">Graylog ↗</a></div></div>';
}
function bulkHtml() {
  var keys = Object.keys(SEL); if (!keys.length) return "";
  var n = 0; keys.forEach(function (k) { var g = byKey(k); if (g) n += targetIds(g).length; });
  return '<b>' + keys.length + T(" groupe(s) · ", " group(s) · ") + n + T(" incident(s)", " incident(s)") + '</b>' +
    '<input id="incBulkNote" class="motif" maxlength="300" placeholder="' + esc(T("Motif (facultatif, ajouté aux dossiers)", "Reason (optional, added to the cases)")) + '" aria-label="' + esc(T("Motif", "Reason")) + '">' +
    '<button type="button" class="stb" data-onclick="socCaseBulk(\'take\')">' + esc(T("Prendre en charge", "Take")) + '</button>' +
    '<button type="button" class="stb sfp" data-onclick="socCaseBulk(\'fp\')">' + esc(T("Clore : faux positif", "Close: false positive")) + '</button>' +
    '<button type="button" class="stb svp" data-onclick="socCaseBulk(\'tp\')">' + esc(T("Clore : vrai positif", "Close: true positive")) + '</button>' +
    '<button type="button" class="stb" data-onclick="socCaseSelNone()">' + esc(T("Désélectionner", "Clear")) + '</button>';
}
function render() {
  var feed = q1("#incFeed"); if (!feed) return;
  var chips = q1("#incChips"); if (chips) chips.innerHTML = chipsHtml();
  var so = q1("#incSort");
  if (so) { so.innerHTML = [["prio", T("Tri : priorité", "Sort: priority")], ["recent", T("Tri : plus récents", "Sort: most recent")], ["volume", T("Tri : volume", "Sort: volume")]]
      .map(function (o) { return '<option value="' + o[0] + '"' + (o[0] === SORT ? " selected" : "") + '>' + esc(o[1]) + '</option>'; }).join(""); }
  var qi = q1("#incQ"); if (qi) { if (document.activeElement !== qi && qi.value !== QUERY) qi.value = QUERY; qi.placeholder = T("Filtrer : titre, entité, technique, assigné…", "Filter: title, entity, technique, assignee…"); qi.setAttribute("aria-label", qi.placeholder); }
  if (!CG) return;   // avant la première lecture : squelette de chargement (jamais « aucun incident »)
  VIEW = sorted(GROUPS.filter(match));
  var sum = q1("#incSum");
  if (sum && CG) {
    var txt = (CG.incidents || 0) + T(" incident(s) sur ", " incident(s) over ") + (CG.window_days || 7) + T(" j · ", " d · ") + GROUPS.length + T(" groupe(s) · ", " group(s) · ") +
      (CG.open_groups || 0) + T(" à traiter (", " to handle (") + (CG.open_incidents || 0) + T(" incidents)", " incidents)") + " · " + T("affichés : ", "shown: ") + VIEW.length;
    sum.textContent = txt;
    if (CG.truncated) { var w = document.createElement("div"); w.className = "incwarn"; w.textContent = T("Fenêtre limitée aux " + CG.limit + " incidents les plus récents : les plus anciens ne sont pas affichés.", "Window limited to the " + CG.limit + " most recent incidents: older ones are not shown."); sum.appendChild(w); }
    if (CG.legacy) { var l = document.createElement("div"); l.className = "incwarn"; l.textContent = T("Backend antérieur : 50 incidents au plus, sans regroupement.", "Older backend: at most 50 incidents, not grouped."); sum.appendChild(l); }
  }
  var tag = q1("#incWin"); if (tag && CG) tag.textContent = (CG.window_days || 7) + T(" j · regroupés par règle et entités", " d · grouped by rule and entities");
  var bulk = q1("#incBulk"); if (bulk) { var bh = bulkHtml(); bulk.hidden = !bh; if (bh) { var note = q1("#incBulkNote"); var keepNote = note ? note.value : ""; bulk.innerHTML = bh; if (keepNote) q1("#incBulkNote").value = keepNote; } }
  if (!GROUPS.length) { feed.innerHTML = '<div class="empty">' + esc(T("Aucun incident corrélé sur la période.", "No correlated incident over the period.")) + '</div>'; badges(); return; }
  feed.innerHTML = VIEW.length ? VIEW.map(rowHtml).join("") :
    '<div class="empty">' + esc(T("Aucun groupe pour ce filtre.", "No group for this filter.")) + ' <button type="button" class="shbtn" data-onclick="socIncFilter(\'all\',true)">' + esc(T("Tout afficher", "Show all")) + '</button></div>';
  badges();
}
function badges() {
  var n = GROUPS.filter(function (g) { return g.open && hot(g); }).length;
  var b = q1("#bbInc");
  if (b) { b.hidden = !n; b.textContent = n > 99 ? "99+" : String(n); b.setAttribute("aria-label", n + T(" groupe(s) critique(s) ou élevé(s) à traiter", " critical or high group(s) to handle")); }
  var a = q1('#nav a[data-p="incidents"]');
  if (a) { var s = a.querySelector(".navbadge"); if (n) { if (!s) { s = document.createElement("span"); s.className = "navbadge"; a.appendChild(s); } s.textContent = n > 99 ? "99+" : String(n); s.title = T("groupes critiques ou élevés à traiter", "critical or high groups to handle"); } else if (s) s.remove(); }
  try { if (navigator.setAppBadge) { if (n) navigator.setAppBadge(n); else navigator.clearAppBadge(); } } catch (e) { /* non pris en charge */ }
  window.SOC_HOT_GROUPS = n;
  var t = document.title.replace(/^\(\d+\+?\) /, "");
  document.title = (n ? "(" + (n > 99 ? "99+" : n) + ") " : "") + t;
}
window.socTitlePrefix = function () { var n = window.SOC_HOT_GROUPS || 0; return n ? "(" + (n > 99 ? "99+" : n) + ") " : ""; };

/* ---------- notification dans la page : nouveaux groupes critiques ou élevés ---------- */
function notify() {
  var now = {};
  GROUPS.forEach(function (g) { if (g.open && hot(g)) now[g.key] = g.open; });
  if (SEEN) {
    var fresh = Object.keys(now).filter(function (k) { return !(k in SEEN) || now[k] > SEEN[k]; });
    if (fresh.length) {
      var g = byKey(fresh[0]); NOTIFY_KEY = fresh[0];
      var msg = fresh.length > 1 ? fresh.length + T(" groupes d'incidents nouveaux ou en hausse", " new or growing incident groups") : titleOf(g) + ((g.entities || []).length ? " · " + g.entities.slice(0, 2).join(", ") : "");
      try {
        var el = toastWarn(msg, { title: T("Nouvel incident à traiter", "New incident to handle"), ttl: 15000 });
        var tb = el && el.querySelector(".tb");
        if (tb) { var bt = document.createElement("button"); bt.type = "button"; bt.className = "shbtn tview"; bt.textContent = T("Ouvrir", "Open"); bt.setAttribute("data-onclick", "socCaseOpenNotified()"); tb.appendChild(bt); }
      } catch (e) { /* toasts indisponibles */ }
    }
  }
  SEEN = now;
}
window.socCaseOpenNotified = function () { var g = byKey(NOTIFY_KEY); if (!g) return; if (curPage() !== "incidents") goNav("incidents"); drawer(g); };

/* ---------- interactions de la liste ---------- */
window.socIncFilter = function (f, clear) { if (FILTERS.indexOf(f) < 0) return; F = f; LS.set("soc.inc.filter", f); if (clear) { QUERY = ""; LS.set("soc.inc.q", ""); var qi = q1("#incQ"); if (qi) qi.value = ""; } render(); };
window.socIncSort = function (s) { SORT = s; LS.set("soc.inc.sort", s); render(); };
window.socIncQuery = function (v) { QUERY = String(v || ""); LS.set("soc.inc.q", QUERY); render(); };
window.socCaseSel = function (ev, i) { if (ev) ev.stopPropagation(); var g = VIEW[i]; if (!g) return; if (SEL[g.key]) delete SEL[g.key]; else SEL[g.key] = true; render(); focusRow(i); };
window.socCaseSelNone = function () { SEL = {}; render(); };
window.socCaseEnt = function (ev, i, k) { if (ev) ev.stopPropagation(); var g = VIEW[i]; var e = g && (g.entities || [])[k]; if (e) openEntity(e, String(e).split("\\").pop()); };
window.socCaseOpen = function (i) { var g = VIEW[i]; if (g) drawer(g); };
window.socCaseQuick = function (ev, i, what) {
  if (ev) ev.stopPropagation(); var g = VIEW[i]; if (!g) return;
  if (what === "take") { act(targetIds(g), "take", "", "", T("Pris en charge.", "Taken.")); return; }
  var btn = ev && ev.target && ev.target.closest ? ev.target.closest("button") : null;
  if (btn && !btn.getAttribute("data-armed")) {   // deux clics : évite une clôture involontaire
    btn.setAttribute("data-armed", "1"); var old = btn.textContent;
    btn.textContent = T("Confirmer la clôture de ", "Confirm closing ") + targetIds(g).length + T(" incident(s)", " incident(s)");
    setTimeout(function () { if (btn.isConnected) { btn.removeAttribute("data-armed"); btn.textContent = old; } }, 4000);
    return;
  }
  act(targetIds(g), "disposition", "false_positive", "", T("Qualifié faux positif et clos.", "Marked false positive and closed."));
};
window.socCaseBulk = function (what) {
  var keys = Object.keys(SEL), ids = [];
  keys.forEach(function (k) { var g = byKey(k); if (g) ids = ids.concat(targetIds(g)); });
  if (!ids.length) return;
  var note = ((q1("#incBulkNote") || {}).value || "").trim();
  if (what === "take") { act(ids, "take", "", note, T("Pris en charge : ", "Taken: ") + ids.length).then(function (ok) { if (ok) { SEL = {}; render(); } }); return; }
  var v = what === "tp" ? "true_positive" : "false_positive";
  if (!window.confirm(T("Qualifier ", "Mark ") + ids.length + T(" incident(s) ", " incident(s) ") + (v === "false_positive" ? T("faux positif", "false positive") : T("vrai positif", "true positive")) + T(" et les clore ?", " and close them?"))) return;
  act(ids, "disposition", v, note, T("Qualifiés et clos : ", "Qualified and closed: ") + ids.length).then(function (ok) { if (ok) { SEL = {}; render(); } });
};
function act(ids, action, value, note, okMsg) {
  if (BUSY || !ids.length) return Promise.resolve(false);
  BUSY = true;
  return fetch(API + "/case", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ids: ids.slice(0, 500), action: action, value: value, note: note || "" }) })
    .then(function (r) { if (r.status === 401) throw "auth"; if (!r.ok) throw "http"; return r.json(); })
    .then(function (r) { if (!r || r.ok === false) throw "refus"; toastOk(okMsg || T("Dossier mis à jour.", "Case updated.")); return reload().then(function () { return true; }, function () { return true; }); })
    .catch(function (e) {
      if (e === "auth") { toastWarn(T("Session expirée — reconnexion…", "Session expired — signing in again…"), { title: "Session" }); setTimeout(function () { location.reload(); }, 1100); }
      else toastErr(T("Échec de la mise à jour. Réessayez.", "Update failed. Please retry."));
      return false;
    })
    .finally(function () { BUSY = false; });
}

/* ---------- tiroir de traitement d'un groupe ---------- */
window.socCaseAct = function (what) {
  var g = byKey(OPEN_KEY); if (!g) return;
  var note = ((q1("#cgNote") || {}).value || "").trim();
  if (what === "take") return act(targetIds(g), "take", "", note, T("Pris en charge.", "Taken."));
  if (what === "fp" || what === "tp") return act(targetIds(g), "disposition", what === "fp" ? "false_positive" : "true_positive", note,
    what === "fp" ? T("Qualifié faux positif et clos.", "Marked false positive and closed.") : T("Qualifié vrai positif et clos.", "Marked true positive and closed."));
  if (what === "note") { if (!note) { toastInfo(T("Saisissez une note.", "Type a note.")); return; } return act([g.id], "note", note, "", T("Note ajoutée.", "Note added.")); }
  if (what === "assign") { var who = ((q1("#cgAsg") || {}).value || "").trim(); return act(targetIds(g), "assign", who, note, T("Assignation enregistrée.", "Assignment saved.")); }
  if (what === "new" || what === "in_progress") return act(allIds(g), "status", what, note, T("Statut mis à jour.", "Status updated."));
};
window.socCaseCopyLink = function (btn) { var g = byKey(OPEN_KEY); if (!g) return; var u = location.origin + "/soc/#p=incidents&case=" + encodeURIComponent(g.id); try { copyTxt(btn, u); } catch (e) { /* presse-papiers indisponible */ } };
window.socCaseEntD = function (k) { var g = byKey(OPEN_KEY); var e = g && (g.entities || [])[k]; if (e) openEntity(e, String(e).split("\\").pop()); };
window.socCaseStep = function (d) { if (!VIEW.length) return; var i = VIEW.findIndex(function (g) { return g.key === OPEN_KEY; }); var n = VIEW[Math.max(0, Math.min(VIEW.length - 1, i + d))]; if (n) drawer(n); };
function drawer(g) {
  OPEN_KEY = g.key;
  var c = sev(g), tt = titleOf(g), me = ME ? esc(ME) : "";
  var ents = (g.entities || []).map(function (e, k) { return '<span class="cgent"><button type="button" class="echip" data-onclick="socCaseEntD(' + k + ')">' + esc(e) + '</button><a class="gl" href="' + glSearch('"' + String(e).replace(/"/g, "") + '"') + '" target="_blank" rel="noopener">Graylog ↗</a></span>'; }).join("") || '<span class="muted">—</span>';
  var d = g.dispositions || {}, dl = [];
  if (d.false_positive) dl.push(d.false_positive + " FP"); if (d.true_positive) dl.push(d.true_positive + (EN() ? " TP" : " VP"));
  var notes = (g.notes || []).slice().reverse().map(function (n) { return '<div class="erow"><span class="ts">' + esc(String(n.ts || "").slice(0, 16).replace("T", " ")) + " · " + esc(n.by || "") + '</span><div>' + esc(n.text) + '</div></div>'; }).join("") || '<div class="muted">' + esc(T("Aucune note", "No note")) + '</div>';
  var mem = (g.members || []).slice(0, 60).map(function (m) { return '<div class="cgm"><span class="mono">' + esc(String(m.ts || "").slice(0, 16)) + '</span><span class="cstat ' + stCls(m.status) + '">' + esc(stLbl(m.status)) + '</span>' + (m.disposition ? '<span class="muted">' + esc(m.disposition === "false_positive" ? "FP" : (EN() ? "TP" : "VP")) + '</span>' : "") + '</div>'; }).join("");
  var pos = VIEW.findIndex(function (x) { return x.key === g.key; });
  var html = '<div class="grip"></div>' +
    '<div class="cghd"><span class="sevtag sevtag-' + c + '">' + sevLbl(c) + '</span><h2>' + esc(tt) + '</h2></div>' +
    '<div class="muted cgsub">' + esc(g.rule || "") + (g.mitre ? " · " + esc(g.mitre) : "") + " · " + g.count + T(" incident(s), ", " incident(s), ") + g.open + T(" ouvert(s)", " open") +
    " · " + esc(T("premier ", "first ")) + esc(ago(g.first_ts)) + " · " + esc(T("dernier ", "last ")) + esc(ago(g.last_ts)) + (dl.length ? " · " + esc(dl.join(", ")) : "") + '</div>' +
    '<div class="cgnav">' + (pos > 0 ? '<button type="button" class="stb" data-onclick="socCaseStep(-1)" title="k">' + esc(T("← Précédent", "← Previous")) + '</button>' : "") +
    (pos >= 0 && pos < VIEW.length - 1 ? '<button type="button" class="stb" data-onclick="socCaseStep(1)" title="j">' + esc(T("Suivant →", "Next →")) + '</button>' : "") +
    '<button type="button" class="stb" data-onclick="socCaseCopyLink(this)">' + esc(T("Copier le lien", "Copy link")) + '</button>' +
    '<a class="stb" href="' + glSearch(caseQuery(g)) + '" target="_blank" rel="noopener">' + esc(T("Graylog (7 j) ↗", "Graylog (7 d) ↗")) + '</a></div>' +
    '<div class="blk"><div class="lbl">' + esc(T("Entités", "Entities")) + '</div><div class="cgents">' + ents + '</div></div>' +
    '<div class="blk"><div class="lbl">' + esc(T("Décision", "Decision")) + ' <span class="muted cgst">' + esc(stLbl(g.status)) + (g.assignee ? " · " + esc(g.assignee) : "") + '</span></div>' +
    '<textarea id="cgNote" rows="2" maxlength="1000" placeholder="' + esc(T("Motif ou note d'investigation (facultatif, joint à l'action)", "Reason or investigation note (optional, attached to the action)")) + '" aria-label="' + esc(T("Motif ou note", "Reason or note")) + '"></textarea>' +
    '<div class="stbtns cgacts">' +
    (g.open ? '<button type="button" class="stb" id="cgTake" data-onclick="socCaseAct(\'take\')" title="t">' + esc(T("Prendre en charge", "Take")) + (me ? " (" + me + ")" : "") + '</button>' : "") +
    '<button type="button" class="stb sfp" id="cgFp" data-onclick="socCaseAct(\'fp\')" title="f">' + esc(T("Clore : faux positif", "Close: false positive")) + '</button>' +
    '<button type="button" class="stb svp" id="cgTp" data-onclick="socCaseAct(\'tp\')" title="v">' + esc(T("Clore : vrai positif (traité)", "Close: true positive (handled)")) + '</button>' +
    '<button type="button" class="stb" data-onclick="socCaseAct(\'note\')" title="n">' + esc(T("Ajouter la note", "Add note")) + '</button></div>' +
    '<div class="stbtns cgacts2"><input id="cgAsg" value="' + esc(g.assignee || "") + '" placeholder="' + esc(T("compte à assigner", "account to assign")) + '" aria-label="' + esc(T("Assigner à", "Assign to")) + '">' +
    '<button type="button" class="stb" data-onclick="socCaseAct(\'assign\')">' + esc(T("Assigner", "Assign")) + '</button>' +
    (g.open ? "" : '<button type="button" class="stb" data-onclick="socCaseAct(\'in_progress\')">' + esc(T("Rouvrir", "Reopen")) + '</button>') + '</div>' +
    '<div class="muted cghint">' + esc(T("Clore applique la qualification aux incidents ouverts du groupe et alimente le modèle de réduction des faux positifs. Raccourcis : t, f, v, n, j/k.", "Closing applies the verdict to the open incidents of the group and feeds the false-positive reduction model. Shortcuts: t, f, v, n, j/k.")) + '</div></div>' +
    (g.narrative ? '<div class="blk"><div class="lbl">' + esc(T("Analyse", "Analysis")) + '</div><div class="emsg cgnar">' + esc(g.narrative) + '</div></div>' : "") +
    (g.remediation ? '<div class="blk rem"><div class="lbl">' + esc(T("Remédiation", "Remediation")) + '</div><div class="emsg">' + esc(g.remediation) + '</div></div>' : "") +
    (typeof guidanceForMitre === "function" ? guidanceForMitre(g.mitre) : "") +
    '<div class="blk"><div class="lbl">' + esc(T("Notes", "Notes")) + '</div>' + notes + '</div>' +
    '<details class="blk cgmem"><summary>' + esc(T("Occurrences", "Occurrences")) + " (" + g.count + ')</summary>' + mem + (g.count > 60 ? '<div class="muted">… ' + (g.count - 60) + '</div>' : "") + '</details>';
  var emc = q1("#emc"); if (!emc) return;
  emc.innerHTML = html;
  q1("#emodal").classList.add("on");
}
// le tiroir sert aussi aux dossiers d'entité : on oublie le groupe ouvert quand il se ferme
(function () { var m = q1("#emodal"); if (!m || !window.MutationObserver) return;
  new MutationObserver(function () { if (!m.classList.contains("on")) OPEN_KEY = ""; }).observe(m, { attributes: true, attributeFilter: ["class"] }); })();
// ouverture par identifiant d'incident (lien #p=incidents&case=<id>, notification push)
window.socOpenCase = function (id) {
  for (var i = 0; i < GROUPS.length; i++) {
    var g = GROUPS[i];
    if (String(g.id) === String(id) || (g.members || []).some(function (m) { return String(m.id) === String(id); })) { drawer(g); return true; }
  }
  return false;
};
window.openCase = function (i) { var x = (typeof CASES !== "undefined" && CASES) ? CASES[i] : null; if (x) { var g = byKey(x.key); if (g) drawer(g); } };

/* ---------- clavier ---------- */
function rows() { return [].slice.call(document.querySelectorAll("#incFeed .grp")); }
function focusRow(i) { var r = rows(); if (!r.length) return; var k = Math.max(0, Math.min(r.length - 1, i)); try { r[k].focus(); r[k].scrollIntoView({ block: "nearest" }); } catch (e) { /* focus impossible */ } }
function rowIndex() { var a = document.activeElement; var r = a && a.closest ? a.closest("#incFeed .grp") : null; return r ? +r.getAttribute("data-i") : -1; }
document.addEventListener("keydown", function (e) {
  if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
  var t = e.target, tn = (t && t.tagName) || "";
  if (/^(INPUT|TEXTAREA|SELECT)$/.test(tn) || (t && t.isContentEditable)) return;
  if (q1("#pal.on") || q1("#help.on") || q1("#sheet.on")) return;
  var k = e.key;
  if (q1("#emodal.on") && OPEN_KEY) {
    var map = { t: "#cgTake", f: "#cgFp", v: "#cgTp" };
    if (map[k]) { var b = q1(map[k]); if (b) { e.preventDefault(); b.focus(); } return; }   // Entrée confirme : jamais d'action sur une seule touche
    if (k === "n") { var n = q1("#cgNote"); if (n) { e.preventDefault(); n.focus(); } return; }
    if (k === "j" || k === "k") { e.preventDefault(); socCaseStep(k === "j" ? 1 : -1); }
    return;
  }
  if (k === "r") { e.preventDefault(); try { refreshNow(); } catch (x) { /* indisponible */ } return; }
  if (k === "/") { e.preventDefault(); if (curPage() === "incidents" && q1("#incQ")) q1("#incQ").focus(); else openPal(); return; }
  if (curPage() !== "incidents") return;
  var i = rowIndex();
  if (k === "j" || k === "ArrowDown") { e.preventDefault(); focusRow(i + 1); }
  else if (k === "k" || k === "ArrowUp") { e.preventDefault(); focusRow(i < 0 ? 0 : i - 1); }
  else if (k === "x" && i >= 0) { e.preventDefault(); socCaseSel(null, i); }
  else if (k === "t" && i >= 0) { e.preventDefault(); var g = VIEW[i]; if (g && g.open) act(targetIds(g), "take", "", "", T("Pris en charge.", "Taken.")); }
});

/* ---------- recherche globale : incidents + entités (temporisée) + navigation clavier ---------- */
window.renderPal = function (q) {
  q = (q || "").trim(); var ql = q.toLowerCase(), list = q1("#palList"); if (!list) return;
  var cmds = CMDLIST().filter(function (c) { return c.k.toLowerCase().indexOf(ql) >= 0; });
  var html = cmds.map(function (c) { return '<div class="pi" role="option" data-onclick="goNav(\'' + c.p + '\');closePal()">▸ ' + esc(c.k) + '</div>'; }).join("");
  if (q.length >= 2) {
    var hits = GROUPS.filter(function (g) { return [titleOf(g), g.rule, (g.entities || []).join(" "), g.mitre].join(" ").toLowerCase().indexOf(ql) >= 0; }).slice(0, 5);
    if (hits.length) html += '<div class="palsec">' + esc(T("INCIDENTS", "INCIDENTS")) + '</div>' + hits.map(function (g) { return '<div class="pi" role="option" data-onclick="closePal();socOpenCaseKey(\'' + GROUPS.indexOf(g) + '\')">' + ic("alert") + " " + esc(titleOf(g)) + ' <span class="muted">' + esc((g.entities || []).slice(0, 2).join(", ")) + (g.count > 1 ? " · ×" + g.count : "") + '</span></div>'; }).join("");
    html += '<div class="pi" role="option" data-onclick="palSearchLogs(' + JSON.stringify(q).replace(/"/g, "&quot;") + ')">' + ic("search") + " " + esc(T("Rechercher « ", "Search “")) + esc(q) + esc(T(" » dans les journaux (2 j)", "” in the logs (2 d)")) + '</div>';
  }
  list.innerHTML = html || '<div class="muted palhint">' + esc(T("Tapez au moins 2 caractères…", "Type at least 2 characters…")) + '</div>';
  selPal(0);
  clearTimeout(PAL_T);
  if (q.length < 2) return;
  var tok = ++PALTOK;
  PAL_T = setTimeout(function () {
    j("/entity-search?q=" + encodeURIComponent(q)).then(function (r) {
      if (tok !== PALTOK || !q1("#pal.on")) return;
      PALENT = (r && r.results) || [];
      if (!PALENT.length) return;
      var ents = PALENT.map(function (e, i) { return '<div class="pi" role="option" data-onclick="openPalEnt(' + i + ')">' + (e.kind === "host" ? ic("cpu") : e.kind === "ip" ? ic("globe") : ic("key")) + " " + esc(e.entity) + ' <span class="muted">· ' + (e.n || 0).toLocaleString(EN() ? "en" : "fr") + " " + esc(t("pal_evts")) + '</span></div>'; }).join("");
      var cur = list.querySelector(".pi.sel"), idx = [].indexOf.call(list.querySelectorAll(".pi"), cur);
      list.insertAdjacentHTML("beforeend", '<div class="palsec">' + esc(T("ENTITÉS", "ENTITIES")) + '</div>' + ents);
      selPal(Math.max(0, idx));
    }).catch(function () {
      if (tok !== PALTOK) return;
      list.insertAdjacentHTML("beforeend", '<div class="muted palhint">' + esc(T("Recherche d'entités indisponible.", "Entity search unavailable.")) + '</div>');
    });
  }, 220);
};
window.socOpenCaseKey = function (i) { var g = GROUPS[+i]; if (!g) return; if (curPage() !== "incidents") goNav("incidents"); drawer(g); };
function selPal(i) {
  var items = [].slice.call(document.querySelectorAll("#palList .pi")); if (!items.length) return;
  var k = (i + items.length) % items.length;
  items.forEach(function (el, n) { el.classList.toggle("sel", n === k); el.setAttribute("aria-selected", n === k ? "true" : "false"); if (!el.id) el.id = "palopt" + n; });
  var inp = q1("#palIn"); if (inp) { inp.setAttribute("aria-activedescendant", items[k].id); inp.setAttribute("aria-controls", "palList"); }
  try { items[k].scrollIntoView({ block: "nearest" }); } catch (e) { /* défilement impossible */ }
}
document.addEventListener("keydown", function (e) {
  if (!q1("#pal.on") || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
  var items = [].slice.call(document.querySelectorAll("#palList .pi")), cur = items.indexOf(q1("#palList .pi.sel"));
  e.preventDefault(); selPal(cur + (e.key === "ArrowDown" ? 1 : -1));
}, true);
(function () { var l = q1("#palList"); if (l) l.setAttribute("role", "listbox"); })();

/* ---------- démarrage ---------- */
function loadMe() { j("/me").then(function (d) { ME = (d && d.user) || ""; render(); }).catch(function () { /* hors session */ }); }
document.addEventListener("soc:data-state", function once() { document.removeEventListener("soc:data-state", once); loadMe(); });
if (typeof setLang === "function") { var _sl = setLang; window.setLang = function () { var r = _sl.apply(this, arguments); render(); try { document.dispatchEvent(new Event("soc:lang")); } catch (e) { } return r; }; }
render();
})();
