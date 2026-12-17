/* Console SOC : page « DLP » (observation seule : détecte les mouvements de données sensibles, ne bloque et n'exécute rien).
 * Données : GET /m/api/dlp/* (lecture seule, index dlp_ distinct). Vues agrégées sans nom ; vue « Enquête » nominative :
 * rôle analyste, motif obligatoire (en-tête, jamais dans l'URL) et consultation journalisée par le serveur.
 * Aucun bouton d'action : ni blocage, ni isolation, ni suppression, ni lien vers la réponse automatique.
 * CSP stricte : aucun script en ligne ; rendu par noeuds DOM et textContent. Module autonome (section et lien créés ici).
 */
(function () {
  "use strict";
  var API = "/m/api/dlp";
  var TIMEOUT_MS = 25000;
  var VIEWS = [["overview", "Vue d'ensemble", "Overview"], ["ai", "Intelligence artificielle", "Artificial intelligence"],
    ["storage", "Stockage et partages", "Storage and sharing"], ["investigate", "Enquête", "Investigation"], ["admin", "Réglages", "Settings"]];
  var S = { view: "overview", days: 30, status: null, redraw: null, inv: { kind: "account", subject: "", motif: "", tab: "all", result: null } };
  function T(fr, en) { return document.documentElement.lang === "en" ? en : fr; }
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function q(sel) { return document.querySelector(sel); }
  function num(v) { return v === null || v === undefined ? "–" : Number(v).toLocaleString("fr"); }
  /* ---------------------------------------------------------------- vocabulaire (libellés courts, sans jargon) */
  var EVIDENCE = { n1_connection: ["Connexion vue", "Connection seen", "Un poste ou un compte a contacté le service.", "A device or account contacted the service."],
    n2_transfer: ["Envoi mesuré", "Transfer measured", "Un volume émis a été observé.", "An outgoing volume was observed."],
    n3_file_associated: ["Fichier identifié", "File identified", "Un fichier précis est lié à l'action.", "A specific file is tied to the action."],
    n4_content_observed: ["Contenu vu", "Content seen", "Jamais utilisé : le contenu des fichiers n'est jamais lu.", "Never used: file content is never read."] };
  var OBS = { observed: ["Vu directement", "Seen directly"], correlated: ["Recoupé de façon certaine", "Matched with certainty"],
    probable: ["Probable (rapprochement par l'heure et le compte)", "Probable (matched by time and account)"], hypothesis: ["Hypothèse (une étape manque)", "Hypothesis (a step is missing)"] };
  var CAT = { usb: ["Support amovible", "Removable media"], file_access: ["Lecture de fichiers", "File reads"], archive: ["Archive créée", "Archive created"],
    download: ["Téléchargement", "Download"], sync: ["Synchronisation", "Sync"], share: ["Partage", "Sharing"], cloud_upload: ["Envoi vers le cloud", "Cloud upload"],
    ai_usage: ["Usage d'une IA", "AI usage"], ai_transfer: ["Envoi vers une IA", "Transfer to an AI"], tamper: ["Altération", "Tampering"],
    unknown_destination: ["Destination inconnue", "Unknown destination"], delete: ["Suppression", "Deletion"], permission_change: ["Changement de droits", "Rights change"] };
  var STATUS = { authorized: ["autorisé", "authorized"], conditional: ["sous conditions", "conditional"], personal: ["usage personnel", "personal use"],
    unauthorized: ["non autorisé", "unauthorized"], unknown: ["à décider", "to decide"] };
  var SRC = { endpoint: ["Postes", "Workstations"], file_server: ["Serveurs de fichiers", "File servers"], sharepoint: ["SharePoint", "SharePoint"],
    onedrive: ["OneDrive", "OneDrive"], nextcloud: ["Nextcloud", "Nextcloud"], network: ["Réseau", "Network"], directory: ["Annuaire", "Directory"] };
  var SRCSTATE = { not_ready: ["Non prête", "Not ready"], preparing: ["En préparation", "Preparing"], receiving: ["Reçoit des données", "Receiving data"], silent: ["Silencieuse", "Silent"] };
  var AVAIL = { now: ["Disponible", "Available"], "after-collection-change": ["Après changement de collecte", "After a collection change"],
    "needs-extension": ["Besoin d'une extension", "Needs an extension"], "not-feasible-v1": ["Hors V1", "Out of V1"] };
  var STATE = { burn_in: ["En observation", "Burn-in"], active: ["Actif", "Active"], disabled: ["Désactivé", "Disabled"] };
  var TARGET = { member: ["membre", "member"], guest: ["invité externe", "external guest"], group: ["groupe", "group"],
    anyone_link: ["lien ouvert à tous", "link open to anyone"], org_link: ["lien organisation", "organization link"] };
  var CHECKS = { catalogue_missing: ["Le catalogue des règles est introuvable sur le serveur.", "The rule catalogue was not found on the server."],
    site_file_invalid: ["Un fichier de site n'est pas un JSON valide.", "A site file is not valid JSON."],
    site_files_absent: ["Aucun fichier de site : les valeurs par défaut du catalogue s'appliquent.", "No site file: catalogue defaults apply."],
    exception_expired: ["Une exception a expiré : à renouveler ou à retirer.", "An exception has expired: renew or remove it."],
    active_rule_source_disabled: ["Une règle active dépend d'une source désactivée.", "An active rule depends on a disabled source."] };
  function L(map, key) {
    var v = map[key];
    if (!v) return String(key === undefined || key === null || key === "" ? "–" : key);
    return T(v[0], v[1]);
  }
  function ev(key) { var v = EVIDENCE[key]; return v ? T(v[0], v[1]) : String(key || "–"); }
  function evHelp(key) { var v = EVIDENCE[key]; return v ? T(v[2], v[3]) : ""; }
  function when(ms) { try { return new Date(ms).toLocaleString("fr", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }); } catch (e) { return ""; } }
  function ago(min) {
    if (min === null || min === undefined) return "–";
    if (min < 90) return min + " min";
    if (min < 2880) return Math.round(min / 60) + " h";
    return Math.round(min / 1440) + T(" j", " d");
  }
  /* ---------------------------------------------------------------- briques d'affichage */
  function card(title, tag) {
    var c = el("div", "card dlp-card"), h = el("h3");
    h.appendChild(el("span", "", title));
    if (tag) h.appendChild(el("span", "tag", tag));
    c.appendChild(h);
    return c;
  }
  function note(text) { return el("p", "muted dlp-note", text); }
  function tile(label, value, sub, accent) {
    var k = el("div", "kpi " + (accent || "cy"));
    k.appendChild(el("div", "lab", label));
    k.appendChild(el("div", "val mono", value));
    if (sub) k.appendChild(el("div", "sub", sub));
    return k;
  }
  function table(head, rows, empty) {
    var wrap = el("div", "dlp-tblwrap"), t = el("table", "dlp-tbl"), thead = el("thead"), tr = el("tr");
    head.forEach(function (h) { var th = el("th", "", h); th.scope = "col"; tr.appendChild(th); });
    thead.appendChild(tr); t.appendChild(thead);
    var tb = el("tbody");
    if (!rows.length) {
      var r0 = el("tr"), td = el("td", "muted", empty || T("Rien à afficher sur la période.", "Nothing to show for the period."));
      td.colSpan = head.length; r0.appendChild(td); tb.appendChild(r0);
    }
    rows.forEach(function (r) {
      var row = el("tr");
      r.forEach(function (v) {
        var td = el("td");
        if (v && v.nodeType) td.appendChild(v); else td.textContent = v === null || v === undefined ? "–" : String(v);
        row.appendChild(td);
      });
      tb.appendChild(row);
    });
    t.appendChild(tb); wrap.appendChild(t);
    return wrap;
  }
  function bars(items, label) {
    var box = el("div", "dlp-bars"), max = 1;
    items.forEach(function (i) { if (i.n > max) max = i.n; });
    items.forEach(function (i) {
      var row = el("div", "dlp-barrow"), track = el("span", "dlp-track"), fill = el("span", "dlp-fill");
      row.appendChild(el("span", "dlp-barlab", label(i)));
      fill.style.width = Math.max(2, Math.round(100 * i.n / max)) + "%";
      track.appendChild(fill); row.appendChild(track);
      row.appendChild(el("span", "dlp-barnum mono", num(i.n)));
      box.appendChild(row);
    });
    if (!items.length) box.appendChild(note(T("Rien à afficher sur la période.", "Nothing to show for the period.")));
    return box;
  }
  function pill(text, cls) { return el("span", "dlp-pill" + (cls ? " " + cls : ""), text); }
  function msgCard(text, retry) {
    var c = el("div", "card dlp-card");
    c.appendChild(el("p", "", text));
    if (retry) { var b = el("button", "iconbtn", T("Réessayer", "Retry")); b.type = "button"; b.addEventListener("click", retry); c.appendChild(b); }
    return c;
  }
  /* ---------------------------------------------------------------- accès réseau */
  function api(path, headers) {
    var ctl = typeof AbortController === "function" ? new AbortController() : null;
    var timer = ctl ? setTimeout(function () { ctl.abort(); }, TIMEOUT_MS) : 0;
    return fetch(API + path, { credentials: "same-origin", headers: Object.assign({ Accept: "application/json" }, headers || {}), signal: ctl ? ctl.signal : undefined })
      .then(function (r) {
        if (r.status === 401) { location.reload(); throw "auth"; }
        return r.json().catch(function () { return {}; }).then(function (d) { return { status: r.status, data: d || {} }; });
      }).then(function (x) { if (timer) clearTimeout(timer); return x; }, function (e) { if (timer) clearTimeout(timer); throw e; });
  }
  function unavailable(retry) {
    return msgCard(T("Indisponible : la source ne répond pas. Ce n'est pas un zéro.", "Unavailable: the source does not respond. This is not a zero."), retry);
  }
  function emptyCard(state) {
    var c = card(T("Collecte DLP non activée", "DLP collection not enabled"));
    c.appendChild(el("p", "", state === "absent"
      ? T("Aucune donnée DLP pour l'instant : la collecte n'est pas encore activée.", "No DLP data yet: collection is not enabled.")
      : T("Aucun événement DLP enregistré pour l'instant.", "No DLP event recorded yet.")));
    c.appendChild(note(T("Cette page se remplit quand la collecte DLP sera activée. Cela ne signifie pas qu'aucun incident n'existe.", "This page fills up once DLP collection is enabled. It does not mean that no incident exists.")));
    return c;
  }
  /* ---------------------------------------------------------------- structure de la page */
  function body() { return document.getElementById("dlpBody"); }
  function shell() {
    var root = document.getElementById("dlpRoot");
    if (!root) return;
    root.textContent = "";
    var ban = el("div", "card dlp-banner"); ban.setAttribute("role", "note");
    ban.appendChild(el("b", "", T("Observation seule", "Observation only")));
    ban.appendChild(document.createTextNode(" — " + T("cette page ne bloque rien et ne déclenche aucune action.", "this page blocks nothing and triggers no action.")));
    root.appendChild(ban);
    root.appendChild(note(T("Les données Microsoft 365 peuvent arriver avec jusqu'à 5 heures de retard : un enchaînement peut paraître incomplet un moment. Un niveau « Élevé » n'est jamais une preuve de fuite : c'est un enchaînement qui mérite un regard humain.",
      "Microsoft 365 data can arrive up to 5 hours late: a sequence may look incomplete for a while. A \"High\" level is never proof of a leak: it is a sequence worth a human look.")));
    var tabs = el("div", "dlp-tabs"); tabs.setAttribute("role", "tablist");
    VIEWS.forEach(function (v) {
      var b = el("button", "fchip", T(v[1], v[2])); b.type = "button"; b.setAttribute("role", "tab");
      b.setAttribute("aria-pressed", v[0] === S.view ? "true" : "false");
      b.addEventListener("click", function () { S.view = v[0]; load(); });
      tabs.appendChild(b);
    });
    root.appendChild(tabs);
    if (S.view !== "investigate" && S.view !== "admin") {
      var per = el("label", "dlp-period", T("Période : ", "Period: ")), sel = el("select");
      [7, 30, 90].forEach(function (d) { var o = el("option", "", d + T(" jours", " days")); o.value = d; if (d === S.days) o.selected = true; sel.appendChild(o); });
      sel.addEventListener("change", function () { S.days = parseInt(sel.value, 10) || 30; load(); });
      per.appendChild(sel); root.appendChild(per);
    }
    var b = el("div", "dlp-body"); b.id = "dlpBody"; b.setAttribute("aria-live", "polite"); root.appendChild(b);
  }
  function loading() {
    var b = body();
    if (!b) return;
    b.textContent = "";
    b.appendChild(el("p", "muted", T("Chargement des données DLP…", "Loading DLP data…")));
  }
  function load() {
    shell(); loading();
    var view = S.view;
    api("/status").then(function (st) {
      if (st.status === 403) { body().textContent = ""; body().appendChild(msgCard(T("Vous n'avez pas accès à cette page. Contactez le responsable.", "You do not have access to this page. Contact the administrator."))); return; }
      if (st.status >= 400 || st.data.available === false) { body().textContent = ""; body().appendChild(unavailable(load)); return; }
      S.status = st.data;
      if (view === "overview") return fetchView("/overview?days=" + S.days, renderOverview);
      if (view === "ai") return fetchView("/ai?days=" + S.days, renderAi);
      if (view === "storage") return fetchView("/storage?days=" + S.days, renderStorage);
      if (view === "admin") return fetchView("/admin", renderAdmin);
      S.redraw = renderInvestigate; renderInvestigate();
    }).catch(function (e) { if (e === "auth") return; var b = body(); if (b) { b.textContent = ""; b.appendChild(unavailable(load)); } });
  }
  function fetchView(path, fn) {
    return api(path).then(function (r) {
      var b = body();
      if (!b) return;
      b.textContent = "";
      if (r.status === 403) { b.appendChild(msgCard(r.data.message || T("Accès refusé.", "Access denied."))); return; }
      if (r.status >= 400 || r.data.available === false) { b.appendChild(unavailable(load)); return; }
      S.redraw = function () { var bb = body(); if (!bb) return; bb.textContent = ""; fn(bb, r.data); };
      S.redraw();
    });
  }
  /* ---------------------------------------------------------------- vue d'ensemble */
  function readiness(b) {
    var st = S.status || {}, c = card(T("Où en est-on ?", "Where do we stand?"));
    c.appendChild(el("p", "", T(st.rules_total + " règles dans le catalogue, " + st.rules_in_burn_in + " en observation, " + (st.rules_active || 0) + " active(s).",
      st.rules_total + " rules in the catalogue, " + st.rules_in_burn_in + " in burn-in, " + (st.rules_active || 0) + " active.")));
    c.appendChild(table([T("Source", "Source"), T("État", "State"), T("Dernière arrivée", "Last arrival")], (st.sources || []).map(function (s) {
      return [L(SRC, s.type), pill(L(SRCSTATE, s.status), "st-" + s.status), s.last_minutes === null ? "–" : T("il y a ", "") + ago(s.last_minutes) + T("", " ago")];
    })));
    var feeds = st.feeds;
    if (feeds && Object.keys(feeds).length) {
      c.appendChild(note(T("Sources déjà collectées par le SIEM (dernier message) : ", "Sources already collected by the SIEM (last message): ") +
        Object.keys(feeds).map(function (k) { return k + " " + ago(feeds[k]); }).join(", ") + "."));
    }
    var ok = (st.site_files || []).filter(function (f) { return f.present; }).length;
    c.appendChild(note(T("Fichiers de site présents : ", "Site files present: ") + ok + " / " + (st.site_files || []).length + "."));
    b.appendChild(c);
  }
  function renderOverview(b, d) {
    readiness(b);
    if (d.state !== "ready") { b.appendChild(emptyCard(d.state)); return; }
    var hi = 0;
    (d.by_severity || []).forEach(function (x) { if (x.k === "ELEVE") hi = x.n; });
    var g = el("div", "grid kpis");
    g.appendChild(tile(T("Événements", "Events"), num(d.total), d.days + T(" jours", " days"), "cy"));
    g.appendChild(tile(T("Enchaînements", "Sequences"), num(d.chains), T("suites d'événements liées", "linked event sequences"), "vio"));
    g.appendChild(tile(T("À regarder", "Worth a look"), num(hi), T("niveau Élevé", "High level"), hi ? "amb" : "grn"));
    b.appendChild(g);
    var c1 = card(T("Événements par jour", "Events per day"));
    c1.appendChild(bars((d.per_day || []).map(function (x) { return { n: x.info + x.high, day: x.day, high: x.high }; }),
      function (i) { return i.day + (i.high ? " (" + i.high + T(" élevé(s))", " high)") : ""); }));
    b.appendChild(c1);
    var c2 = card(T("Règles les plus déclenchées", "Most triggered rules"), T("10 premières", "top 10"));
    c2.appendChild(table([T("Règle", "Rule"), T("Événements", "Events")], (d.by_rule || []).map(function (r) { return [r.id + " " + r.title, num(r.n)]; })));
    b.appendChild(c2);
    var c3 = card(T("Niveau de preuve", "Evidence level"));
    c3.appendChild(note(T("Le niveau de preuve dit ce que la source permet d'affirmer, du simple contact au fichier précis.", "The evidence level says what the source lets us state, from a mere contact to a specific file.")));
    c3.appendChild(table([T("Niveau", "Level"), T("Ce que cela veut dire", "What it means"), T("Événements", "Events")], (d.by_evidence || []).map(function (x) { return [ev(x.k), evHelp(x.k), num(x.n)]; })));
    b.appendChild(c3);
    var c4 = card(T("Type d'observation", "Observation type"));
    c4.appendChild(note(T("La confiance (0 à 100) mesure la solidité de l'enchaînement ; ce n'est ni une gravité ni une preuve de fuite.", "Confidence (0 to 100) measures how solid the sequence is; it is neither a severity nor proof of a leak.")));
    c4.appendChild(table([T("Type", "Type"), T("Événements", "Events")], (d.by_observation || []).map(function (x) { return [L(OBS, x.k), num(x.n)]; })));
    b.appendChild(c4);
  }
  /* ---------------------------------------------------------------- intelligence artificielle */
  function renderAi(b, d) {
    if (d.state !== "ready") { b.appendChild(emptyCard(d.state)); return; }
    var c = card(T("Services d'IA contactés", "AI services contacted"));
    c.appendChild(table([T("Service", "Service"), T("Statut au catalogue", "Catalogue status"), T("Comptes distincts", "Distinct accounts"), T("Contacts", "Contacts"), T("Volume émis", "Volume sent")],
      (d.services || []).map(function (s) { return [s.service || "–", L(STATUS, s.status), num(s.accounts), num(s.contacts), s.measured ? num(s.bytes) + " o" : T("connexion seulement", "connection only")]; })));
    c.appendChild(note(T("On voit qu'un poste a contacté un service d'IA. On ne voit jamais ce qui lui a été envoyé : ni texte, ni fichier, ni adresse complète.", "We can see that a device contacted an AI service. We never see what was sent: no text, no file, no full address.")));
    c.appendChild(note(T("Un même site peut servir un compte personnel et un compte professionnel. Sur un portable à distance (VPN partagé), seule la connexion est visible, sans volume.", "The same site may serve a personal and a work account. On a remote laptop (shared VPN) only the connection is visible, without volume.")));
    b.appendChild(c);
    var c2 = card(T("Statuts du catalogue", "Catalogue statuses"));
    c2.appendChild(bars((d.statuses || []).map(function (x) { return { n: x.n, k: x.k }; }), function (i) { return L(STATUS, i.k); }));
    b.appendChild(c2);
    var c3 = card(T("Interface ou programme", "Interface or program"));
    c3.appendChild(note(T("Plus de 90 % du trafic vers les IA passe par des programmes (API) et non par des personnes devant une page web.", "Over 90 % of AI traffic comes from programs (API), not from people on a web page.")));
    c3.appendChild(bars((d.channels || []).map(function (x) { return { n: x.n, k: x.k }; }), function (i) {
      return i.k === "api" ? T("Programme (API)", "Program (API)") : i.k === "web_ui" ? T("Page web", "Web page") : i.k === "app" ? T("Application", "Application") : String(i.k);
    }));
    b.appendChild(c3);
    var c4 = card(T("Services « à décider »", "Services \"to decide\""));
    c4.appendChild(table([T("Destination", "Destination"), T("Contacts", "Contacts")], (d.unknown || []).map(function (x) { return [x.k, num(x.n)]; }), T("Aucun service inconnu sur la période.", "No unknown service in the period.")));
    c4.appendChild(note(T("Décision à prendre dans le catalogue des destinations (voir Réglages) : cette page ne change rien.", "To be decided in the destination catalogue (see Settings): this page changes nothing.")));
    b.appendChild(c4);
    var c5 = card(T("Enchaînements vers une IA", "Sequences toward an AI"));
    c5.appendChild(table([T("Règle", "Rule"), T("Enchaînements", "Sequences"), T("Niveaux de preuve", "Evidence levels")],
      (d.chains || []).map(function (x) { return [x.id + " " + x.title, num(x.chains), (x.evidence || []).map(function (e) { return ev(e.k) + " " + e.n; }).join(", ")]; })));
    b.appendChild(c5);
  }
  /* ---------------------------------------------------------------- stockage et partages */
  function renderStorage(b, d) {
    if (d.state !== "ready") { b.appendChild(emptyCard(d.state)); return; }
    var c = card(T("Trois plateformes", "Platforms"), T("7 derniers jours comparés à la normale du site", "last 7 days against the site normal"));
    c.appendChild(table([T("Plateforme", "Platform"), T("Événements sur 7 jours", "Events over 7 days"), T("Par jour (récent)", "Per day (recent)"), T("Par jour (normal)", "Per day (normal)"), T("Dernière arrivée", "Last arrival")],
      (d.platforms || []).map(function (p) { return [L(SRC, p.platform), num(p.recent_7d), p.daily_recent, p.daily_normal, p.last ? when(p.last) : "–"]; })));
    c.appendChild(note(T("Sur les serveurs de fichiers, seuls les dossiers audités sont visibles, et « téléchargement » veut dire « fichiers lus » : le volume n'est pas connu.", "On file servers only audited folders are visible, and \"download\" means \"files read\": the volume is unknown.")));
    b.appendChild(c);
    var g = el("div", "grid kpis");
    g.appendChild(tile(T("Partages externes", "External shares"), num(d.external_total), T("invités et liens ouverts à tous", "guests and links open to anyone"), d.external_total ? "amb" : "grn"));
    g.appendChild(tile(T("Liens organisation", "Organization links"), num(d.org_links), "", "cy"));
    g.appendChild(tile(T("Changements de groupes", "Group changes"), num(d.group_total), T("groupes donnant accès à des partages classés", "groups giving access to classified shares"), "vio"));
    b.appendChild(g);
    var c2 = card(T("Téléchargements, partages, suppressions, droits", "Downloads, shares, deletions, rights"));
    var cats = ["download", "file_access", "share", "delete", "permission_change"];
    c2.appendChild(table([T("Jour", "Day")].concat(cats.map(function (k) { return L(CAT, k); })),
      (d.per_day || []).map(function (r) { return [r.day].concat(cats.map(function (k) { return num(r[k] || 0); })); })));
    c2.appendChild(note(T("Un événement « corbeille » est une étape de suppression, pas une suppression en plus. Les suppressions de boîte aux lettres ne sont pas des fichiers. Les changements de droits sur les serveurs de fichiers ne sont pas visibles : seules les entrées dans des groupes le sont.",
      "A \"recycle bin\" event is a step of a deletion, not an extra deletion. Mailbox deletions are not files. Rights changes on file servers are not visible: only group membership changes are.")));
    b.appendChild(c2);
    var c3 = card(T("Partages externes par jour", "External shares per day"));
    c3.appendChild(bars((d.external_shares || []).map(function (x) { return { n: x.n, day: x.day }; }), function (i) { return i.day; }));
    b.appendChild(c3);
  }
  /* ---------------------------------------------------------------- enquête (nominative : motif + journal) */
  function evRow(r) {
    var chain = "–";
    if (r.dlp_correlation_id) {
      chain = el("button", "iconbtn", T("Voir l'enchaînement", "View sequence")); chain.type = "button";
      chain.addEventListener("click", function () { run("incident", r.dlp_correlation_id); });
    }
    return [r.timestamp ? String(r.timestamp).replace("T", " ").slice(0, 19) : "–", (r.dlp_rule_id || "–") + (r.replaced ? " (" + T("remplacé", "replaced") + ")" : ""),
      L(CAT, r.dlp_category), r.user || "–", r.file_path || r.file_name || "–",
      r.dlp_target_account ? r.dlp_target_account + (r.dlp_target_type ? " (" + L(TARGET, r.dlp_target_type) + ")" : "") : (r.dlp_destination || "–"),
      ev(r.dlp_evidence_level), L(OBS, r.dlp_observation), r.dlp_confidence === undefined ? "–" : r.dlp_confidence + " / 100", chain];
  }
  function evHead() {
    return [T("Date", "Date"), T("Règle", "Rule"), T("Action", "Action"), T("Compte", "Account"), T("Fichier", "File"), T("Destinataire ou destination", "Recipient or destination"),
      T("Niveau de preuve", "Evidence"), T("Observation", "Observation"), T("Confiance", "Confidence"), ""];
  }
  function renderInvestigate() {
    var b = body();
    if (!b) return;
    b.textContent = "";
    var st = S.status || {};
    if (!st.can_investigate) { b.appendChild(msgCard(T("Vous n'avez pas accès aux consultations nominatives. Contactez le responsable.", "You do not have access to named lookups. Contact the administrator."))); return; }
    var c = card(T("Consulter les activités d'une personne ou d'un fichier", "Look up the activity of a person or a file"));
    c.appendChild(el("p", "", T("Cette consultation est enregistrée : qui, quand, quelle recherche, combien de lignes, pourquoi. Indiquez le motif et, si possible, la référence du dossier.", "This lookup is recorded: who, when, which search, how many rows, why. State the reason and, if possible, the case reference.")));
    var form = el("div", "dlp-form");
    var kind = el("select"); kind.id = "dlpKind"; kind.setAttribute("aria-label", T("Type de recherche", "Search type"));
    [["account", T("Par compte", "By account")], ["file", T("Par fichier (chemin ou empreinte)", "By file (path or hash)")], ["incident", T("Enchaînement (identifiant)", "Sequence (identifier)")]].forEach(function (k) {
      var o = el("option", "", k[1]); o.value = k[0]; if (k[0] === S.inv.kind) o.selected = true; kind.appendChild(o);
    });
    var subj = el("input"); subj.type = "text"; subj.id = "dlpSubject"; subj.value = S.inv.subject; subj.maxLength = 260;
    subj.setAttribute("aria-label", T("Sujet recherché", "Subject")); subj.placeholder = T("Sujet recherché", "Subject");
    var motif = el("textarea"); motif.id = "dlpMotif"; motif.rows = 2; motif.maxLength = 300; motif.value = S.inv.motif;
    motif.setAttribute("aria-label", T("Motif", "Reason")); motif.placeholder = T("Motif de la consultation (10 caractères minimum)", "Reason for the lookup (10 characters minimum)");
    var go = el("button", "iconbtn", T("Consulter", "Look up")); go.type = "button";
    go.addEventListener("click", function () { S.inv.kind = kind.value; S.inv.tab = "all"; run(kind.value, subj.value.trim()); });
    [kind, subj, motif, go].forEach(function (x) { form.appendChild(x); });
    c.appendChild(form);
    c.appendChild(note(T("Cette vue montre des faits enregistrés par les sources. Elle ne mesure pas la productivité et ne sert pas, à elle seule, à une décision disciplinaire. Un fichier renommé ou déplacé est un nouveau fichier. Un même compte peut apparaître sous plusieurs identifiants : certains événements peuvent manquer.",
      "This view shows facts recorded by the sources. It does not measure productivity and is not, by itself, a basis for disciplinary decisions. A renamed or moved file is a new file. One account may appear under several identifiers: some events may be missing.")));
    b.appendChild(c);
    var out = el("div"); out.id = "dlpResult"; b.appendChild(out);
    if (S.inv.result) showResult(out, S.inv.result);
  }
  function run(kind, subject, tab) {
    var m = document.getElementById("dlpMotif");
    if (m) S.inv.motif = m.value.trim();
    S.inv.kind = kind; S.inv.subject = subject; S.inv.tab = tab || (kind === "account" ? S.inv.tab : "all");
    var out = document.getElementById("dlpResult");
    if (!out) { S.view = "investigate"; shell(); renderInvestigate(); out = document.getElementById("dlpResult"); }
    var k = document.getElementById("dlpKind"), s = document.getElementById("dlpSubject");
    if (k) k.value = kind;
    if (s) s.value = subject;
    out.textContent = "";
    if (!subject) { out.appendChild(msgCard(T("Indiquez le sujet recherché.", "Enter the subject."))); return; }
    if (S.inv.motif.length < 10) { out.appendChild(msgCard(T("Le motif est obligatoire (10 caractères minimum).", "A reason is required (10 characters minimum)."))); return; }
    out.appendChild(el("p", "muted", T("Chargement de la consultation…", "Loading the lookup…")));
    api("/investigate?kind=" + encodeURIComponent(kind) + "&tab=" + encodeURIComponent(S.inv.tab || "all") + "&days=90&limit=100",
      { "X-DLP-Subject": encodeURIComponent(subject), "X-DLP-Motif": encodeURIComponent(S.inv.motif) }).then(function (r) {
      out.textContent = "";
      if (r.status >= 400 || r.data.available === false) {
        var msg = r.data.message || T("Consultation impossible.", "Lookup impossible.");
        out.appendChild(msgCard(r.status >= 500 ? msg + " " + T("Aucune donnée n'est affichée.", "No data is shown.") : msg, r.status >= 500 ? function () { run(kind, subject, tab); } : null));
        return;
      }
      S.inv.result = r.data; showResult(out, r.data);
    }).catch(function (e) { if (e === "auth") return; out.textContent = ""; out.appendChild(unavailable(function () { run(kind, subject, tab); })); });
  }
  function partsText(p) {
    if (p && typeof p === "object") return Object.keys(p).map(function (k) { return k + " : " + p[k]; }).join(", ");
    return String(p);
  }
  function showResult(out, d) {
    out.textContent = "";
    if (d.state && d.state !== "ready") { out.appendChild(emptyCard(d.state)); return; }
    var c = card(T("Résultat", "Result"), d.returned + " / " + d.total);
    if (d.kind === "account") {
      var tabs = el("div", "dlp-tabs");
      [["all", T("Tout", "All")], ["read", T("Fichiers lus ou téléchargés", "Files read or downloaded")], ["deleted", T("Fichiers supprimés", "Files deleted")],
        ["shared", T("Partages accordés", "Shares granted")], ["received", T("Partages reçus", "Shares received")], ["links", T("Liens utilisés", "Links used")],
        ["rights", T("Droits et groupes", "Rights and groups")]].forEach(function (n) {
        var bt = el("button", "fchip", n[1] + (n[0] === "all" ? "" : " (" + num((d.tabs || {})[n[0]]) + ")")); bt.type = "button";
        bt.setAttribute("aria-pressed", n[0] === d.tab ? "true" : "false");
        bt.addEventListener("click", function () { run("account", S.inv.subject, n[0]); });
        tabs.appendChild(bt);
      });
      c.appendChild(tabs);
    }
    if (d.kind === "file") {
      c.appendChild(note(T("Qui a lu, partagé ou supprimé ce fichier : ", "Who read, shared or deleted this file: ") + ((d.users || []).map(function (x) { return x.k + " (" + x.n + ")"; }).join(", ") || "–") + ". " +
        T("Destinataires : ", "Recipients: ") + ((d.recipients || []).map(function (x) { return x.k + " (" + x.n + ")"; }).join(", ") || "–") + "."));
    }
    if (d.kind === "incident") {
      c.appendChild(el("p", "", T("Confiance actuelle : ", "Current confidence: ") + (d.score === null || d.score === undefined ? "–" : d.score + " / 100") + ". " +
        T("Les versions remplacées par une corrélation plus récente restent visibles, marquées « remplacé ».", "Versions replaced by a later correlation stay visible, marked \"replaced\".")));
      (d.rows || []).forEach(function (r) {
        if (!r.score_parts) return;
        var det = el("details"), ul = el("ul");
        det.appendChild(el("summary", "", (r.dlp_rule_id || "") + " : " + T("détail du score", "score breakdown")));
        (Array.isArray(r.score_parts) ? r.score_parts : Object.keys(r.score_parts).map(function (k) { return { raison: k, points: r.score_parts[k] }; })).forEach(function (p) { ul.appendChild(el("li", "", partsText(p))); });
        det.appendChild(ul); c.appendChild(det);
      });
    }
    c.appendChild(table(evHead(), (d.rows || []).map(evRow), T("Aucun événement pour ce sujet sur la période.", "No event for this subject in the period.")));
    if (d.total > d.returned) c.appendChild(note(T("Résultat limité aux lignes les plus récentes.", "Result limited to the most recent rows.")));
    out.appendChild(c);
  }
  /* ---------------------------------------------------------------- réglages (lecture seule) */
  function yn(v) { return v ? T("oui", "yes") : T("non", "no"); }
  function renderAdmin(b, d) {
    var st = S.status || {};
    var c0 = card(T("Contrôles", "Checks"));
    if (!(d.checks || []).length) c0.appendChild(el("p", "", T("Aucune anomalie relevée.", "No issue found.")));
    (d.checks || []).forEach(function (k) { var v = CHECKS[k.code]; c0.appendChild(el("p", "", v ? T(v[0], v[1]) : k.code)); });
    var j = d.journal || {};
    c0.appendChild(el("p", "", T("Journal des consultations : ", "Consultation journal: ") + (j.chain_ok ? T("intègre", "intact") : T("chaîne rompue à la ligne ", "chain broken at line ") + j.broken_at_line) + " (" + num(j.entries) + T(" entrées)", " entries)")));
    b.appendChild(c0);
    var c1 = card(T("Fichiers de site", "Site files"));
    c1.appendChild(table([T("Fichier", "File"), T("Présent", "Present"), T("Valide", "Valid"), T("Modifié", "Modified")],
      (d.site_files || []).map(function (f) { return [f.name, yn(f.present), f.valid === null ? "–" : yn(f.valid), f.modified || "–"]; })));
    c1.appendChild(note(T("Lecture seule : la modification se fait sur le serveur, avec sauvegarde datée (voir la documentation d'administration).", "Read only: changes are made on the server with a dated backup (see the administration guide).")));
    b.appendChild(c1);
    var c2 = card(T("Règles", "Rules"), String((d.rules || []).length));
    c2.appendChild(table([T("Règle", "Rule"), T("Catégorie", "Category"), T("Disponibilité", "Availability"), T("État", "State"), T("Source activée", "Source enabled")],
      (d.rules || []).map(function (r) { return [r.id + " " + r.title, L(CAT, r.category), L(AVAIL, r.availability), L(STATE, r.state), yn(r.source_enabled)]; })));
    b.appendChild(c2);
    var dest = d.destinations || {}, c3 = card(T("Destinations", "Destinations"), num(dest.total));
    c3.appendChild(bars(Object.keys(dest.by_status || {}).map(function (k) { return { n: dest.by_status[k], k: k }; }), function (i) { return L(STATUS, i.k); }));
    c3.appendChild(table([T("Service à décider", "Service to decide"), T("Type", "Type")], (dest.unknown || []).map(function (x) { return [x.id, x.type]; }), T("Aucun service à décider.", "No service to decide.")));
    b.appendChild(c3);
    var cl = d.classification || {}, c4 = card(T("Classification", "Classification"), cl.default_level || "");
    c4.appendChild(table([T("Niveau", "Level"), T("Justification", "Justification"), T("Responsable", "Owner")],
      (cl.rules || []).map(function (r) { return [r.level, r.justification, r.owner || "–"]; }), T("Aucune règle de classification.", "No classification rule.")));
    b.appendChild(c4);
    var c5 = card(T("Exceptions", "Exceptions"));
    c5.appendChild(table([T("Expire le", "Expires"), T("Jours restants", "Days left"), T("Raison", "Reason"), T("Responsable", "Owner")],
      (d.exceptions || []).map(function (e) { return [e.expires, e.days_left === null ? "–" : e.days_left, e.reason, e.owner || "–"]; }), T("Aucune exception.", "No exception.")));
    b.appendChild(c5);
    if (st.is_admin) {
      var c6 = card(T("Journal des consultations nominatives", "Named lookup journal"));
      b.appendChild(c6);
      api("/consultations?limit=100").then(function (r) {
        if (r.status >= 400) { c6.appendChild(unavailable(null)); return; }
        c6.appendChild(table([T("Date", "Date"), T("Compte", "Account"), T("Consultation", "Lookup"), T("Motif", "Reason"), T("Résultat", "Result")],
          (r.data.entries || []).map(function (e) { return [e.ts, e.actor, e.action + " " + e.target, e.motif, e.result]; }), T("Aucune consultation enregistrée.", "No lookup recorded.")));
      }).catch(function () { c6.appendChild(unavailable(null)); });
    }
  }
  /* ---------------------------------------------------------------- navigation */
  function ensurePage() {
    if (!q("#p-dlp")) {
      var main = q("main") || document.body, sec = el("section", "page"), root = el("div");
      sec.id = "p-dlp"; sec.setAttribute("aria-label", "DLP"); root.id = "dlpRoot"; sec.appendChild(root); main.appendChild(sec);
    }
    if (q("#nav a[data-p='dlp']")) return;
    var a = document.createElement("a");
    a.setAttribute("data-p", "dlp"); a.setAttribute("href", "#p=dlp"); a.setAttribute("role", "button");
    a.innerHTML = '<span class="ic"><svg class="svi"><use href="#i-shield"></use></svg></span><span>DLP</span>';
    var after = q("#nav a[data-p='entities']");
    if (after && after.parentNode) after.parentNode.insertBefore(a, after.nextSibling); else (q("#nav") || document.body).appendChild(a);
    a.addEventListener("click", function (ev) {
      ev.preventDefault();
      document.querySelectorAll("#nav a").forEach(function (x) { x.classList.toggle("on", x === a); });
      document.querySelectorAll(".page").forEach(function (s) { s.classList.toggle("on", s.id === "p-dlp"); });
      var tt = q("#ptitle"); if (tt) tt.textContent = "DLP";
      var pd = q("#pdesc");
      if (pd) pd.textContent = T("Observation seule des mouvements de données sensibles : cette page ne bloque rien et ne déclenche aucune action.", "Observation-only view of sensitive data movements: this page blocks nothing and triggers no action.");
      load();
    });
    if ((location.hash || "").indexOf("p=dlp") >= 0) setTimeout(function () { a.click(); }, 60);
  }
  try { if (typeof CMDPAGES !== "undefined" && CMDPAGES.indexOf("dlp") < 0) CMDPAGES.push("dlp"); } catch (e) { /* palette absente */ }
  try { if (typeof titles !== "undefined") { if (titles.fr) titles.fr.dlp = "DLP"; if (titles.en) titles.en.dlp = "DLP"; } } catch (e) { /* titres absents */ }
  document.addEventListener("soc:lang", function () {
    if (!q("#p-dlp.on")) return;
    shell();
    if (S.view === "investigate") renderInvestigate();
    else if (S.redraw) { var b = body(); if (b) { b.textContent = ""; S.redraw(); } }
  });
  ensurePage();
})();
