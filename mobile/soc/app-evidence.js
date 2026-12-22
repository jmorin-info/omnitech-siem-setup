/* Read-only evidence detail, shown as a layer of the common drawer (app-admin.js: window.socDrawer).
   All server values enter the DOM as text; the layer body is the serialised form of nodes built with textContent. */
(function () {
  "use strict";
  var seq = 0, slots = {};
  var text = function (fr, en) { return document.documentElement.lang === "en" ? en : fr; };
  function node(tag, cls, value) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (value !== undefined && value !== null) el.textContent = String(value);
    return el;
  }
  function esc(value) { var el = document.createElement("div"); el.textContent = String(value); return el.innerHTML; }
  function empty(v) { return v === null || v === undefined || v === ""; }
  function parse(v) {
    if (empty(v)) return null;
    var s = String(v), d = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(s) ? s : s.replace(" ", "T") + "Z");
    return Number.isFinite(d.getTime()) ? d : null;
  }
  function pad(n) { return String(n).padStart(2, "0"); }
  function utcText(d) {
    return d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " + pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds()) + " UTC";
  }
  // Local time through the console formatter (dd/MM/yyyy HH:mm:ss), UTC as a discreet complement.
  function localText(d, v) {
    var f = window.socTimeText;
    return typeof f === "function" ? f(d) : String(v);
  }
  function plain(v) { return typeof v === "object" ? JSON.stringify(v, null, 2) : String(v); }
  function humanId(s) {
    return /^[a-z0-9_.-]+$/.test(s) ? s.replace(/_/g, " ").replace(/\b\w/g, function (c) { return c.toUpperCase(); }) : s;
  }
  function sevOf(s) {
    s = String(s || "").toLowerCase();
    if (!s) return null;
    if (s.indexOf("crit") >= 0) return "critical";
    if (s.indexOf("high") >= 0 || s.indexOf("elev") >= 0 || s.indexOf("élev") >= 0 || s.indexOf("haut") >= 0) return "high";
    if (s.indexOf("med") >= 0 || s.indexOf("moy") >= 0) return "medium";
    if (s.indexOf("low") >= 0 || s.indexOf("bas") >= 0 || s.indexOf("faible") >= 0) return "low";
    if (s.indexOf("info") >= 0) return "info";
    return null;
  }
  function sevPill(raw) {
    var c = sevOf(raw), en = document.documentElement.lang === "en";
    if (!c) return node("span", "", empty(raw) ? "—" : raw);
    var short = { critical: "CRIT", high: en ? "HIGH" : "HAUT", medium: en ? "MED" : "MOY", low: en ? "LOW" : "BAS", info: "INFO" };
    return node("span", "ui-sev" + (c === "critical" ? "" : " ui-sev--" + c), short[c]);
  }
  function kindLabel(k) {
    var m = { message: text("Message source", "Source message"), detection: text("Détection", "Detection"), alert: text("Alerte Graylog", "Graylog alert"),
      graylog_event: text("Alerte Graylog", "Graylog alert"), incident: text("Incident corrélé", "Correlated incident"), case: text("Incident corrélé", "Correlated incident"),
      attack_group: text("Regroupement ATT&CK", "ATT&CK grouping") };
    return m[k] || (empty(k) ? "—" : k);
  }
  function modeLabel(k) {
    var m = { shared_entity: text("Entité commune", "Shared entity"), user_host_observation: text("Observation utilisateur et poste", "User and host observation"),
      global_window: text("Fenêtre globale", "Global window"), unknown: text("Non précisé", "Not specified") };
    return m[k] || (empty(k) ? text("Non précisé", "Not specified") : k);
  }
  var REDUNDANT_ROLE = /^(account|compte|user|utilisateur|host|hostname|poste|machine|ip|address|adresse)$/i;
  function entityKind(k) {
    var m = { user: text("Utilisateur", "User"), host: text("Poste", "Host"), ip: text("Adresse IP", "IP address") };
    return m[k] || k;
  }
  function section(parent, title) {
    var s = node("section", "ui-drawer__section"); s.appendChild(node("h3", "", title)); parent.appendChild(s); return s;
  }
  function kv() { return node("dl", "ui-kv"); }
  function row(dl, label, content, mono) {
    dl.appendChild(node("dt", "", label));
    var dd = node("dd", mono ? "ui-mono" : "");
    if (content && content.nodeType) dd.appendChild(content);
    else dd.textContent = empty(content) ? "—" : plain(content);
    dl.appendChild(dd);
  }
  function timeCell(v) {
    var d = parse(v);
    if (!d) return empty(v) ? "—" : String(v);
    var box = node("span", "");
    var t = node("time", "", localText(d, v)); t.setAttribute("datetime", d.toISOString()); box.appendChild(t);
    box.appendChild(node("span", "evidence-utc", utcText(d)));
    return box;
  }
  function render(d, o) {
    var out = node("div", ""), en = document.documentElement.lang === "en", prov = d.provenance || {}, corr = d.correlation || {}, win = prov.window || null;
    // 1. Provenance and rule
    var s1 = section(out, text("Provenance et règle", "Provenance and rule")), a = kv();
    row(a, text("Type", "Type"), kindLabel(d.kind));
    row(a, text("Gravité", "Severity"), sevPill(d.severity));
    row(a, text("Source", "Source"), prov.source, true);
    row(a, text("Règle", "Rule"), prov.rule_id || d.__rule, true);
    if (Array.isArray(prov.signals) && prov.signals.length) row(a, text("Signaux", "Signals"), prov.signals.map(plain).join(", "), true);
    s1.appendChild(a);
    // 2. Observation window
    var s2 = section(out, text("Fenêtre d'observation", "Observation window")), b = kv();
    row(b, text("Événement", "Event"), timeCell(d.ts));
    row(b, text("Début", "From"), timeCell(win && win.from));
    row(b, text("Fin", "To"), timeCell(win && win.to));
    s2.appendChild(b);
    if (!win || (empty(win.from) && empty(win.to))) s2.appendChild(node("p", "ui-muted", text("Aucune fenêtre d'observation n'est enregistrée pour cet élément.", "No observation window is recorded for this record.")));
    else if (empty(win.from) || empty(win.to)) s2.appendChild(node("p", "ui-muted", text("Une borne de la fenêtre n'est pas enregistrée.", "One bound of the window is not recorded.")));
    s2.appendChild(node("p", "ui-muted", text("Ces dates décrivent l'observation fournie ; elles n'établissent pas un enchaînement causal.", "These dates describe the supplied observation; they do not establish a causal sequence.")));
    // 3. Message and context, only when the host view does not already show them
    if (!o.hideMessage) {
      var s3 = section(out, text("Message", "Message"));
      s3.appendChild(node("pre", "evidence-pre", d.message || text("Message non fourni.", "Message not provided.")));
    }
    if (!o.hideContext) {
      var s4 = section(out, text("Champs de contexte", "Context fields")), ctx = d.context || {}, c = kv();
      Object.keys(ctx).forEach(function (k) { row(c, k, ctx[k], true); });
      if (c.children.length) s4.appendChild(c); else s4.appendChild(node("p", "ui-muted", text("Aucun champ fourni.", "No fields provided.")));
    }
    // 4. Correlation and limits
    var s5 = section(out, text("Corrélation et limites", "Correlation and limitations")), e = kv();
    row(e, text("Mode", "Mode"), modeLabel(corr.mode));
    row(e, text("Éléments de corrélation fournis", "Correlation evidence supplied"), corr.proof_available === true ? text("Oui", "Yes") : text("Non", "No"));
    s5.appendChild(e);
    var limits = Array.isArray(corr.limitations) ? corr.limitations.slice() : [];
    if (corr.proof_available !== true) limits.push(text("La preuve historique de corrélation n'est pas disponible dans cet élément.", "Historical correlation proof is not available in this record."));
    limits.push(text("Un regroupement par entité ou technique ATT&CK ne prouve pas à lui seul une attaque ni un lien causal.", "Grouping by entity or ATT&CK technique alone does not prove an attack or causation."));
    var ul = node("ul", "evidence-limits");
    limits.forEach(function (l) { ul.appendChild(node("li", "", plain(l))); });
    s5.appendChild(ul);
    if (corr.details && Object.keys(corr.details).length) {
      var det = node("details", "evidence-raw"); det.appendChild(node("summary", "", text("Données de corrélation (brutes)", "Correlation data (raw)")));
      det.appendChild(node("pre", "evidence-pre", JSON.stringify(corr.details, null, 2))); s5.appendChild(det);
    }
    // 5. Entities
    var s6 = section(out, text("Entités liées", "Related entities")), box = node("div", "evidence-pivots"), n = 0;
    (Array.isArray(d.entities) ? d.entities : []).forEach(function (en2) {
      if (["user", "host", "ip"].indexOf(en2.kind) < 0 || typeof en2.value !== "string" || !en2.value) return;
      // 22/12/2026 : le type est dit une seule fois, par un mot lisible ; le rôle n'est ajouté que s'il apprend quelque chose
      var b2 = node("button", "ui-btn ui-btn--sm evidence-pivot"); b2.type = "button";
      b2.appendChild(node("span", "evidence-pivot__kind", entityKind(en2.kind)));
      b2.appendChild(node("span", "evidence-pivot__value", en2.value));
      if (en2.role && !REDUNDANT_ROLE.test(String(en2.role))) b2.appendChild(node("span", "evidence-pivot__role", en2.role));
      b2.setAttribute("data-evi-kind", en2.kind); b2.setAttribute("data-evi-value", en2.value); box.appendChild(b2); n++;
    });
    if (n) s6.appendChild(box); else s6.appendChild(node("p", "ui-muted", text("Aucune entité typée fournie.", "No typed entity supplied.")));
    // 6. Graylog
    var gl = d.graylog || {}, from = parse(gl.from), to = parse(gl.to), s7 = section(out, text("Vérifier dans Graylog", "Verify in Graylog")), links = node("div", "evidence-links"), shown = false;
    if (typeof gl.message_path === "string" && /^\/messages\/[^/?#]+\/[^/?#]+$/.test(gl.message_path)) {
      var m = node("a", "ui-btn", text("Ouvrir le message source ↗", "Open source message ↗"));
      m.href = gl.message_path; m.target = "_blank"; m.rel = "noopener noreferrer"; links.appendChild(m); shown = true;
    }
    if (typeof gl.query === "string" && gl.query && from && to && from <= to) {
      var q = node("a", "ui-btn", text("Ouvrir la recherche sur la fenêtre exacte ↗", "Open search in the exact time window ↗"));
      q.href = "/search?" + new URLSearchParams({ q: gl.query, rangetype: "absolute", from: from.toISOString(), to: to.toISOString() }).toString();
      q.target = "_blank"; q.rel = "noopener noreferrer"; links.appendChild(q); shown = true;
    }
    if (shown) s7.appendChild(links);
    if (typeof gl.query === "string" && gl.query) { var g = kv(); row(g, text("Requête", "Query"), gl.query, true); s7.appendChild(g); }
    if (!(typeof gl.query === "string" && gl.query && from && to && from <= to))
      s7.appendChild(node("p", "ui-muted", text("Fenêtre exacte indisponible : aucun lien de recherche reconstitué.", "Exact window unavailable: no reconstructed search link.")));
    return out.innerHTML;
  }
  function stateHtml(kind, title, message, retry) {
    var s = node("div", "ui-state ui-state--" + kind);
    if (kind === "loading") s.setAttribute("aria-busy", "true");
    if (title) s.appendChild(node("p", "ui-state__title", title));
    s.appendChild(node("p", "ui-state__text", message));
    if (retry) { var act = node("div", "ui-state__actions"), b = node("button", "ui-btn", text("Réessayer", "Retry")); b.type = "button"; b.setAttribute("data-evi-retry", ""); act.appendChild(b); s.appendChild(act); }
    return s.outerHTML;
  }
  function slotEl(id) { return document.querySelector('[data-evi-slot="' + id + '"]'); }
  function paint(id, html) {
    var slot = slots[id]; if (!slot) return;
    slot.layer.body = '<div data-evi-slot="' + id + '">' + html + "</div>";   // kept for the next redraw of the drawer
    var el = slotEl(id); if (el) el.innerHTML = html;
  }
  function paintTitle(id, title, sub) {
    var slot = slots[id]; if (!slot) return;
    slot.layer.title = title; slot.layer.sub = sub || "";
    var el = slotEl(id), head = el && el.closest(".ui-drawer") && el.closest(".ui-drawer").querySelector(".ui-drawer__title");
    if (head) head.innerHTML = esc(title) + (sub ? '<div class="ui-drawer__subtitle">' + sub + "</div>" : "");
  }
  async function load(id) {
    var slot = slots[id]; if (!slot) return;
    paint(id, stateHtml("loading", "", text("Chargement…", "Loading…")));
    if (typeof slot.ref !== "string" || !slot.ref) {
      paint(id, stateHtml("error", text("Détail indisponible", "Detail unavailable"), text("Détail indisponible pour cette ancienne ligne. Rechargez la liste pour obtenir une référence récente.", "Detail unavailable for this older row. Reload the list to obtain a recent reference."))); return;
    }
    if (slot.request) slot.request.abort();
    var request = slot.request = new AbortController();
    try {
      var response = await fetch("/m/api/evidence?ref=" + encodeURIComponent(slot.ref), { credentials: "same-origin", cache: "no-store", signal: request.signal });
      if (!slotEl(id)) { delete slots[id]; return; }   // the layer was closed meanwhile
      if (!response.ok) {
        var errors = { 400: text("Référence invalide ou expirée. Rechargez la liste puis ouvrez à nouveau le détail.", "Invalid or expired reference. Reload the list and open the detail again."), 401: text("Session expirée. Reconnectez-vous pour consulter cet élément.", "Session expired. Sign in again to view this record."), 403: text("Votre rôle ne permet pas de consulter cet élément.", "Your role does not allow access to this record."), 404: text("L'élément n'est plus disponible dans la source.", "This record is no longer available in its source.") };
        throw new Error(errors[response.status] || text("Source momentanément indisponible. Réessayez.", "Source temporarily unavailable. Please retry."));
      }
      var data = await response.json();
      if (!slotEl(id)) { delete slots[id]; return; }
      if (!data || data.schema_version !== 1) throw new Error(text("Format du détail non pris en charge.", "Unsupported detail format."));
      var rule = data.provenance && data.provenance.rule_id, raw = typeof data.title === "string" ? data.title : "";
      var title = slot.opts.label || humanId(raw) || text("Détail de l'événement", "Event detail");
      var idLike = /^[a-z0-9_.-]+$/.test(raw), ident = idLike ? raw : (rule || "");
      data.__rule = rule || (idLike ? raw : "");
      paintTitle(id, title, ident && ident !== title ? esc(ident) : "");
      paint(id, render(data, slot.opts));
    } catch (error) {
      if (error.name === "AbortError" || !slotEl(id)) return;
      paint(id, stateHtml("error", text("Détail indisponible", "Detail unavailable"), error instanceof TypeError ? text("Détail inaccessible hors ligne. Réessayez après reconnexion.", "Detail unavailable offline. Retry after reconnecting.") : error.message, true));
    }
  }
  window.openSocEvidence = function (ref, opts) {
    opts = opts || {};
    if (typeof window.socDrawer !== "function") return;
    var id = ++seq;
    var layer = { title: opts.label || text("Détails et provenance", "Details and provenance"), sub: "", body: '<div data-evi-slot="' + id + '">' + stateHtml("loading", "", text("Chargement…", "Loading…")) + "</div>", foot: "" };
    slots[id] = { ref: ref, opts: opts, layer: layer };
    window.socDrawer(layer);
    load(id);
  };
  // Delegated handlers (no inline script): retry and entity pivots.
  document.addEventListener("click", function (event) {
    var t = event.target && event.target.closest ? event.target.closest("[data-evi-retry],[data-evi-kind]") : null;
    if (!t) return;
    var host = t.closest("[data-evi-slot]");
    if (t.hasAttribute("data-evi-retry")) { if (host) load(Number(host.getAttribute("data-evi-slot"))); return; }
    var value = t.getAttribute("data-evi-value"), kind = t.getAttribute("data-evi-kind");
    if (typeof window.admDrawerClose === "function") window.admDrawerClose();
    if (value && window.openEntity) window.openEntity(value, value, 20, kind);
  });
  window.bindSocEvidenceRows = function (root, rows, selector) {
    if (!root) return;
    root.querySelectorAll(selector).forEach(function (row, i) {
      var record = rows[i]; if (!record) return;
      var b = node("button", "stb evidence-open", text("Détails et provenance", "Details and provenance")); b.type = "button";
      b.addEventListener("click", function (event) { event.stopPropagation(); window.openSocEvidence(record.ref || record.evidence_ref); }); row.appendChild(b);
    });
  };
}());
