/* Site-owned pages and bounded widgets. Configuration lives in the backend state directory. */
(function () {
  "use strict";
  var state = { pages: [], selected: "", me: null, config: null, catalog: null, draft: null, serial: 0, preview: null, integrations: [], moduleStatus: {} };
  var root = document.getElementById("modulesRoot");
  /* 23/12/2026 : libellés FR / EN de la page ; 24/12/2026 : l'éditeur d'administration suit aussi la langue */
  function T(fr, en) { return document.documentElement.lang === "en" ? en : fr; }
  if (!root) return;
  function node(tag, cls, value) {
    var n = document.createElement(tag); if (cls) n.className = cls;
    if (value !== undefined) n.textContent = String(value); return n;
  }
  function button(label, fn, cls) {
    var b = node("button", cls || "iconbtn", label); b.type = "button"; b.addEventListener("click", fn); return b;
  }
  function copy(value) { return JSON.parse(JSON.stringify(value)); }
  /* 22/12/2026 (lot E4) : l'affichage épuré ajoute une phrase d'état et replie le catalogue ; l'affichage classique reste celui de la production */
  function classic() { return !!(window.socUi && typeof window.socUi.classic === "function" && window.socUi.classic()); }
  function stateLine(target, bad, total) {
    var box = node("div", "pf-head pf-epure-only"), s = node("p", "modules-state" + (bad.length ? " modules-state--warn" : ""));
    s.setAttribute("role", "status");
    s.textContent = bad.length ? (bad.length === 1 ? T("1 point à regarder", "1 item to check") : bad.length + T(" points à regarder", " items to check")) : (total ? T("Tout fonctionne", "Everything is working") : T("Aucun widget", "No widget"));
    box.appendChild(s);
    if (bad.length) {
      var ul = node("ul", "pf-issues");
      bad.forEach(function (b) {
        var li = node("li"), btn = node("button", "pf-issue pf-issue--warn"); btn.type = "button";
        btn.appendChild(node("span", "pf-dot")); btn.appendChild(node("span", "pf-issue__t", b.w.title + T(" : indisponible", " : unavailable")));
        btn.addEventListener("click", function () { try { b.card.scrollIntoView({ block: "center" }); } catch (e) { /* ancien navigateur */ } });
        li.appendChild(btn); ul.appendChild(li);
      });
      box.appendChild(ul);
    }
    target.insertBefore(box, target.firstChild);
  }
  function message(target, text, error) {
    var p = node("p", error ? "modules-error" : "muted", text); p.setAttribute("role", error ? "alert" : "status"); target.appendChild(p); return p;
  }
  function api(path, body) {
    var options = { credentials: "same-origin", headers: { Accept: "application/json" } };
    if (body) { options.method = "POST"; options.headers["Content-Type"] = "application/json";
      options.headers["X-SOC-CSRF"] = state.me && state.me.csrf || ""; options.body = JSON.stringify(body); }
    return fetch("/m/api" + path, options).then(function (r) {
      if (r.status === 401) { location.reload(); throw new Error(T("Session expirée", "Session expired")); }
      return r.json().then(function (d) { if (!r.ok || d.ok === false) throw new Error(d.error || "Source indisponible (HTTP " + r.status + ")"); return d; });
    });
  }
  function csv(value) { return String(value || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean); }
  function graylogLink(id, title) {
    var a = node("a", "pro-action", title || T("Ouvrir le dashboard Graylog", "Open the Graylog dashboard"));
    a.href = "/dashboards/" + encodeURIComponent(id); a.target = "_blank"; a.rel = "noopener noreferrer"; return a;
  }
  function table(target, columns, rows) {
    var wrap = node("div", "modules-table-wrap"), t = node("table", "modules-table"), head = node("thead"), tr = node("tr");
    columns.forEach(function (v) { tr.appendChild(node("th", "", v)); }); head.appendChild(tr); t.appendChild(head);
    var body = node("tbody"); rows.forEach(function (values) {
      var row = node("tr"); values.forEach(function (v) { var cell=node("td");if(v instanceof Node)cell.appendChild(v);else cell.textContent=v==null?"—":String(v);row.appendChild(cell); }); body.appendChild(row);
    }); t.appendChild(body); wrap.appendChild(t); target.appendChild(wrap);
  }
  function drawWidget(widget) {
    var card = node("article", "card modules-widget" + (widget.type === "count" ? " modules-widget--count" : "")); card.appendChild(node("h3", "", widget.title));
    if (widget.status !== "ok") { message(card, widget.error || widget.message || T("Données indisponibles. Ce résultat ne vaut pas zéro.", "Data unavailable. This is not a zero result."), true); return card; }
    var data = widget.data || {};
    if (widget.type === "count") card.appendChild(node("div", "modules-value", Number(data.value).toLocaleString(T("fr", "en-GB"))));
    else if (widget.type === "messages") {
      var logs = data.messages || [];
      if (!logs.length) message(card, T("Aucun journal dans le périmètre et la période choisis.", "No log in the chosen scope and period."));
      else {
        var columns=data.columns||["timestamp","source","message"];
        table(card,columns.concat(["Investigation"]),logs.map(function(m){
          var values=columns.map(function(c){return m.fields&&m.fields[c]!==undefined?m.fields[c]:m[c];});
          var detail=button(T("Détails et provenance", "Details and provenance"),function(){if(window.openSocEvidence)window.openSocEvidence(m.evidence_ref);});
          detail.disabled=!m.evidence_ref;values.push(detail);return values;
        }));
      }
    } else {
      var buckets = data.buckets || [], max = Math.max.apply(null, [1].concat(buckets.map(function (b) { return b.count; })));
      if(data.availability==="field_absent")message(card,T("Le champ du widget est absent des messages sélectionnés.", "The widget field is absent from the selected messages."),true);
      else if (!buckets.length) message(card, T("Aucune donnée pour ce widget.", "No data for this widget."));
      /* 22/12/2026 (intégration) : affichage épuré = courbe (évolution) ou barres (répartition) du module commun ; le classique garde les jauges */
      var drawn = false;
      if (buckets.length && data.availability !== "field_absent" && window.socChart && window.socChart.enabled()) {
        if (widget.type === "timeseries") {
          var pts = buckets.map(function (b) { return { t: new Date(b.key).getTime(), v: b.count }; }).filter(function (p) { return isFinite(p.t); });
          if (pts.length === buckets.length) {
            var ch = node("div", "modules-chart"); card.appendChild(ch);
            window.socChart.area(ch, { points: pts, height: 170, aria: widget.title, unit: "" });
            drawn = true;
          }
        } else {
          var bx = node("div", "modules-bars"); card.appendChild(bx);
          window.socChart.bars(bx, { aria: widget.title, items: buckets.map(function (b) { return { label: String(b.key), v: b.count }; }) });
          drawn = true;
        }
      }
      if (!drawn) buckets.forEach(function (b) {
        var row = node("div", "modules-bucket"), label = String(b.key);
        if (widget.type === "timeseries") { var date = new Date(b.key); if (!isNaN(date.getTime())) label = date.toLocaleString(T("fr", "en-GB")); }
        row.appendChild(node("span", "modules-bucket-label", label));
        var meter = node("meter"); meter.min = 0; meter.max = max; meter.value = b.count;
        meter.setAttribute("aria-label", label + " : " + b.count); row.appendChild(meter);
        row.appendChild(node("span", "mono", Number(b.count).toLocaleString(T("fr", "en-GB")))); card.appendChild(row);
      });
    }
    return card;
  }
  function loadPage(id, target) {
    var request = ++state.serial; state.selected = id; target.replaceChildren();
    message(target, T("Lecture du périmètre configuré…", "Reading the configured scope…"));
    api("/modules/page?id=" + encodeURIComponent(id)).then(function (result) {
      if (request !== state.serial) return;
      target.replaceChildren(); var p = result.page || {};
      target.appendChild(node("h2", "", p.title || "Module"));
      if (p.description) message(target, p.description);
      message(target, T("Période : " + p.days + (p.days > 1 ? " jours" : " jour") + ". Streams configurés : ", "Period: " + p.days + (p.days === 1 ? " day" : " days") + ". Configured streams: ") + (p.stream_ids || []).length + ".");
      (p.graylog_dashboard_ids || (p.graylog_dashboard_id ? [p.graylog_dashboard_id] : [])).forEach(function (id) {
        var dashboard = ((state.catalog && state.catalog.dashboards) || []).find(function (item) { return item.id === id; });
        target.appendChild(graylogLink(id, dashboard ? "Ouvrir " + dashboard.title + " dans Graylog" : T("Ouvrir le dashboard Graylog", "Open the Graylog dashboard")));
      });
      var grid = node("div", "modules-widgets"), bad = [];
      (result.widgets || []).forEach(function (w) { var c = drawWidget(w); grid.appendChild(c); if (w.status !== "ok") bad.push({ w: w, card: c }); });
      target.appendChild(grid); if (result.generated) message(target, T("Lecture : ", "Read at: ") + (window.socTimeText ? window.socTimeText(result.generated) : result.generated));   // 23/12/2026 : heure locale comme ailleurs
      stateLine(target, bad, (result.widgets || []).length);
    }).catch(function (e) { if (request === state.serial) { target.replaceChildren(); message(target, e.message, true); } });
  }
  function renderPages() {
    root.replaceChildren(); var toolbar = node("div", "modules-toolbar");
    var label = node("label", "", T("Page de l'environnement ", "Environment page ")), select = node("select"); select.id = "modulesPage";
    state.pages.forEach(function (p) { var o = node("option", "", p.title); o.value = p.id; select.appendChild(o); });
    label.appendChild(select); toolbar.appendChild(label);
    toolbar.appendChild(button(T("Actualiser", "Refresh"), load));
    if (state.me && state.me.is_admin) toolbar.appendChild(button(T("Configurer les pages et widgets", "Configure pages and widgets"), openEditor));
    root.appendChild(toolbar); if(state.me&&state.me.is_admin)renderIntegrations(); var content = node("div"); content.id = "modulesContent"; root.appendChild(content);
    if (!state.pages.length) {
      /* 22/12/2026 (lot E4) : état vide commun en affichage épuré, message d'origine en affichage classique */
      if (!classic() && typeof window.socEmpty === "function") {
        window.socEmpty(content, { title: T("Aucune page publiée", "No published page"), text: T("Un administrateur peut choisir les streams de cet environnement et créer ses widgets.", "An administrator can choose this environment's streams and create its widgets."),
          action: state.me && state.me.is_admin ? { label: T("Configurer les pages et widgets", "Configure pages and widgets"), run: openEditor } : null });
      } else message(content, T("Aucune page publiée pour votre rôle. Un administrateur peut choisir les streams de cet environnement et créer ses widgets.", "No page is published for your role. An administrator can choose this environment's streams and create its widgets."));
      return;
    }
    if (!state.pages.some(function (p) { return p.id === state.selected; })) state.selected = state.pages[0].id;
    select.value = state.selected; select.addEventListener("change", function () { loadPage(select.value, content); });
    loadPage(state.selected, content);
  }
  function load() {
    root.setAttribute("aria-busy", "true");
    return Promise.all([api("/modules"), api("/admin/me")]).then(function (values) {
      state.pages = values[0].pages || []; state.integrations=values[0].integrations||[]; state.me = values[1]; renderPages();
    }).catch(function (e) { root.replaceChildren(); message(root, e.message, true); root.appendChild(button(T("Réessayer", "Retry"), load)); })
      .then(function () { root.removeAttribute("aria-busy"); });
  }
  function input(target, title, value, changed, type) {
    var label = node("label", "modules-field"), caption = node("span", "", title), n = node("input");
    n.type = type || "text"; n.value = value == null ? "" : value; label.appendChild(caption); label.appendChild(n); target.appendChild(label);
    n.addEventListener("input", function () { changed(n.value); state.preview = null; }); return n;
  }
  function choice(target, title, value, options, changed) {
    var label = node("label", "modules-field"), select = node("select"); label.appendChild(node("span", "", title));
    options.forEach(function (v) { var option = node("option", "", v[1]); option.value = v[0]; select.appendChild(option); });
    select.value = value; label.appendChild(select); target.appendChild(label);
    select.addEventListener("change", function () { changed(select.value); state.preview = null; }); return select;
  }
  function widget(type, title, field) {
    return {id: "w" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7), title: title || "Nouveau widget", type: type || "count", field: field || "", size: 10};
  }
  function newPage(preset) {
    if (state.draft.pages.length >= 20) { window.alert(T("Vingt pages maximum.", "Twenty pages at most.")); return; }
    var template = (state.catalog.integrations || []).filter(function (t) { return t.id === preset; })[0];
    var name = template ? template.name : preset === "vuln" ? "Vulnérabilités du développement" : "Nouvelle page";
    var known = state.moduleStatus[preset] && state.moduleStatus[preset].resources || {};
    var suggested = (state.catalog.streams || []).filter(function (s) {
      var title = s.title.toLowerCase(); return preset === "vuln" ? title.indexOf("vuln") >= 0 : title.indexOf(preset) >= 0;
    });
    var id = preset + "-" + Date.now().toString(36);
    var widgets = template ? copy(template.preset.widgets) : [widget("count","Événements"),widget("timeseries","Activité"),widget("terms","Sources","source"),widget("messages","Derniers journaux")];
    var p = {id:id,title:name,description:template ? template.preset.description : "",enabled:true,min_role:"administrateur",
      stream_ids:known.stream ? [known.stream] : suggested.length === 1 ? [suggested[0].id] : [],
      event_sources:[],integration_ids:template ? [preset] : [],query:"",days:1,graylog_dashboard_id:known.dashboard || "",graylog_dashboard_ids:[],widgets:widgets};
    var dashboards = (state.catalog.dashboards || []).filter(function (d) { return d.title.toLowerCase().indexOf(preset === "vuln" ? "vuln" : preset) >= 0; });
    p.graylog_dashboard_ids = dashboards.map(function (dashboard) { return dashboard.id; });
    if (dashboards.length === 1) p.graylog_dashboard_id = dashboards[0].id;
    if (template) { p.template_id = template.id; p.template_revision = template.template_revision; state.draft.schema_version = 2; }
    state.draft.pages.push(p); state.preview = null; renderEditor(p.id);
  }
  function renderEditor(id) {
    root.replaceChildren(); var toolbar = node("div", "modules-toolbar");
    toolbar.appendChild(button(T("Retour aux pages publiées", "Back to published pages"), load));
    [["custom",T("Créer une page", "Create a page")]].concat((state.catalog.integrations||[]).map(function(t){return [t.id,T("Préréglage ", "Preset ")+t.name];})).concat([["vuln",T("Vulnérabilités", "Vulnerabilities")]]).forEach(function (p) {
      toolbar.appendChild(button(p[1], function () { newPage(p[0]); }));
    }); root.appendChild(toolbar);
    root.appendChild(node("h2", "", T("Pages et widgets de cet environnement", "Pages and widgets of this environment")));
    message(root, T("Les réglages restent sur ce serveur. Ils ne modifient pas les dashboards Graylog. Chaque page doit sélectionner au moins un stream et le rôle autorisé à consulter ses données.", "Settings stay on this server. They do not change the Graylog dashboards. Each page must select at least one stream and the role allowed to read its data."));
    (state.catalog.errors || []).forEach(function (e) { message(root, typeof e === "string" ? e : e.error || T("Catalogue partiellement indisponible", "Catalogue partly unavailable"), true); });
    var layout = node("div", "modules-editor"), list = node("div", "modules-page-list"), form = node("div");
    state.draft.pages.forEach(function (p) { list.appendChild(button(p.title, function () { renderEditor(p.id); }, p.id === id ? "pro-action pro-action-primary" : "pro-action")); });
    layout.appendChild(list); layout.appendChild(form); root.appendChild(layout);
    var p = state.draft.pages.filter(function (v) { return v.id === id; })[0] || state.draft.pages[0];
    if (p) {
      var fields = node("div", "modules-fields");
      input(fields,T("Titre", "Title"),p.title,function (v) { p.title = v; });
      input(fields,"Description",p.description,function (v) { p.description = v; });
      choice(fields,"Publication",String(p.enabled),[["true",T("Publiée", "Published")],["false",T("Masquée", "Hidden")]],function (v) { p.enabled = v === "true"; });
      choice(fields,T("Rôle minimum", "Minimum role"),p.min_role,[["administrateur",T("Administrateur SOC", "SOC administrator")],["analyste",T("Analyste", "Analyst")],["lecteur",T("Lecteur", "Reader")]],function (v) { p.min_role = v; });
      input(fields,T("Période en jours (1 à 30)", "Period in days (1 to 30)"),p.days,function (v) { p.days = Number(v); },"number");
      input(fields,T("Sources normalisées, séparées par des virgules", "Normalized sources, comma-separated"),p.event_sources.join(", "),function (v) { p.event_sources = csv(v); });
      input(fields,T("Identifiants d'intégration", "Integration identifiers"),p.integration_ids.join(", "),function (v) { p.integration_ids = csv(v); });
      input(fields,T("Filtre Graylog/Lucene supplémentaire", "Additional Graylog/Lucene filter"),p.query,function (v) { p.query = v; });
      var dashboardField = node("fieldset", "modules-streams"); dashboardField.appendChild(node("legend", "", T("Dashboards Graylog natifs associés", "Associated native Graylog dashboards")));
      var dashboardIds = p.graylog_dashboard_ids || (p.graylog_dashboard_id ? [p.graylog_dashboard_id] : []);
      (state.catalog.dashboards || []).forEach(function (d) {
        var label = node("label"), check = node("input"); check.type = "checkbox"; check.checked = dashboardIds.indexOf(d.id) >= 0;
        check.addEventListener("change", function () {
          p.graylog_dashboard_ids = (p.graylog_dashboard_ids || (p.graylog_dashboard_id ? [p.graylog_dashboard_id] : [])).filter(function (id) { return id !== d.id; });
          if (check.checked) p.graylog_dashboard_ids.push(d.id);
          p.graylog_dashboard_id = p.graylog_dashboard_ids[0] || ""; state.preview = null;
        });
        label.appendChild(check); label.appendChild(document.createTextNode(" " + d.title + " (" + d.widgets + " widgets)")); dashboardField.appendChild(label);
      });
      fields.appendChild(dashboardField);
      form.appendChild(fields); var streams = node("fieldset", "modules-streams"); streams.appendChild(node("legend","",T("Streams inclus dans la page", "Streams included in the page")));
      (state.catalog.streams || []).forEach(function (s) {
        var label = node("label"), check = node("input"); check.type = "checkbox"; check.checked = p.stream_ids.indexOf(s.id) >= 0;
        check.addEventListener("change",function () { p.stream_ids = p.stream_ids.filter(function (v) { return v !== s.id; }); if(check.checked)p.stream_ids.push(s.id); state.preview=null; });
        label.appendChild(check); label.appendChild(document.createTextNode(" "+s.title)); streams.appendChild(label);
      }); form.appendChild(streams);
      var datalist = node("datalist"); datalist.id = "modulesFields";
      (state.catalog.fields || []).filter(function (f) { return typeof f === "string" || f.aggregatable; }).forEach(function (f) { var o = node("option"); o.value = typeof f === "string" ? f : f.name; datalist.appendChild(o); }); form.appendChild(datalist);
      form.appendChild(node("h3","","Widgets"));
      p.widgets.forEach(function (w,index) {
        var extended=function(){state.draft.schema_version=2;state.preview=null;};

        var box = node("fieldset","modules-widget-editor"); box.appendChild(node("legend","","Widget "+(index+1)));
        input(box,T("Titre", "Title"),w.title,function(v){w.title=v;});
        choice(box,T("Affichage", "Display"),w.type,[["count",T("Compteur", "Counter")],["timeseries",T("Évolution temporelle", "Time series")],["terms",T("Répartition par champ", "Breakdown by field")],["messages",T("Journaux", "Logs")]],function(v){w.type=v;renderEditor(p.id);});
        if(w.type==="terms") {var field=input(box,T("Champ agrégable", "Aggregable field"),w.field,function(v){w.field=v;});field.setAttribute("list","modulesFields");}
        if(w.type==="terms"||w.type==="messages")input(box,T("Nombre de lignes", "Number of rows"),w.size,function(v){w.size=Number(v);},"number");
        var filters=node("div","modules-widget-filters");
        (w.filter||[]).forEach(function(clause,number){
          input(filters,T("Champ du filtre", "Filter field"),clause.field,function(v){clause.field=v;extended();});
          input(filters,T("Valeurs exactes, séparées par des virgules", "Exact values, comma-separated"),clause.values.join(", "),function(v){clause.values=csv(v);extended();});
          filters.appendChild(button(T("Retirer ce filtre", "Remove this filter"),function(){w.filter.splice(number,1);extended();renderEditor(p.id);}));
        });
        filters.appendChild(button(T("Ajouter un filtre de widget", "Add a widget filter"),function(){if((w.filter||[]).length<8){w.filter=w.filter||[];w.filter.push({field:"event_action",values:[]});extended();renderEditor(p.id);}}));box.appendChild(filters);
        if(w.type==="messages")input(box,T("Colonnes (noms de champs séparés par des virgules)", "Columns (field names, comma-separated)"),(w.columns||["timestamp","source","message"]).join(", "),function(v){w.columns=csv(v);extended();});
        box.appendChild(button(T("Monter", "Move up"),function(){if(index){p.widgets.splice(index,1);p.widgets.splice(index-1,0,w);state.preview=null;renderEditor(p.id);}}));
        box.appendChild(button(T("Retirer ce widget", "Remove this widget"),function(){p.widgets.splice(index,1);state.preview=null;renderEditor(p.id);}));form.appendChild(box);
      });
      form.appendChild(button(T("Ajouter un widget", "Add a widget"),function(){if(p.widgets.length<12){p.widgets.push(widget());state.preview=null;renderEditor(p.id);}}));
      form.appendChild(button(T("Supprimer cette page", "Delete this page"),function(){var drop=function(){state.draft.pages=state.draft.pages.filter(function(x){return x.id!==p.id;});state.preview=null;renderEditor();};
        /* 21/12/2026 : confirmation commune (socAsk) ; confirm() natif seulement si elle est absente */
        if(typeof window.socAsk==="function"){window.socAsk({title:T("Supprimer la page « ", "Delete the page “")+p.title+T(" » ?", "”?"),lead:T("La page est retirée du brouillon de configuration ; rien n'est publié avant l'enregistrement.", "The page is removed from the configuration draft; nothing is published until you save."),effects:[T("La page disparaît du menu une fois la configuration enregistrée.", "The page leaves the menu once the configuration is saved.")],okLabel:T("Supprimer la page", "Delete the page"),tone:"danger",run:function(){return Promise.resolve({ok:true});}}).then(function(yes){if(yes)drop();});return;}
        if(window.confirm(T("Retirer la page « ", "Remove the page “")+p.title+T(" » de la configuration ?", "” from the configuration?")))drop();}));
    } else message(form,T("Créer une page ou choisir un préréglage pour commencer.", "Create a page or choose a preset to start."));
    var save = node("section","card modules-save"); var motif=input(save,T("Motif du changement", "Reason for the change"),"",function(){state.preview=null;});
    var feedback=node("div"); var publishButton=button(T("Publier ces réglages", "Publish these settings"),function(){submit(false);});publishButton.disabled=true;
    function submit(simulate) {
      feedback.replaceChildren(); publishButton.disabled=true;
      if(!simulate&&state.preview!==JSON.stringify(state.draft)){message(feedback,T("Relancer la simulation après modification.", "Run the simulation again after any change."),true);return;}
      api("/admin/modules",{params:state.draft,simulate:simulate,motif:motif.value}).then(function(result){
        if(simulate){state.preview=JSON.stringify(state.draft);message(feedback,T("Simulation terminée. Vérifier les pages, leurs streams et leurs rôles avant de publier.", "Simulation done. Check the pages, their streams and their roles before publishing."));
          if(result.preview&&result.preview.schema_migration)message(feedback,T("Migration explicite du format des pages vers le schéma 2 ; une sauvegarde du schéma 1 sera conservée avant publication.", "Explicit migration of the page format to schema 2; a backup of schema 1 is kept before publication."));
          var pre=node("pre","modules-preview",JSON.stringify(result.preview,null,2));feedback.appendChild(pre);publishButton.disabled=!state.me.writes_allowed;
        } else {
          message(feedback,result.simulation ? T("Mode simulation : aucun réglage n'a été modifié.", "Simulation mode: no setting was changed.") : result.pending ? T("Demande transmise pour validation dans Administration.", "Request sent for approval in Administration.") : T("Réglages enregistrés.", "Settings saved."));
          if(Number.isInteger(result.revision))state.draft.revision=result.revision;
          state.preview=null;state.config=null;
        }
      }).catch(function(e){message(feedback,e.message,true);});
    }
    save.appendChild(button(T("Simuler le changement", "Simulate the change"),function(){submit(true);}));save.appendChild(publishButton);save.appendChild(feedback);root.appendChild(save);
    if(!state.me.writes_allowed)message(save,T("Votre réseau n'autorise pas les écritures d'administration.", "Your network is not allowed to write administration settings."),true);
    if(state.me.dry_run)message(save,T("Le mode simulation global est actif : une publication ne modifiera pas les réglages.", "Global simulation mode is on: a publication will not change the settings."));
  }
  function openEditor(preset) {
    root.replaceChildren();message(root,T("Lecture des streams, dashboards et champs disponibles…", "Reading the available streams, dashboards and fields…"));
    api("/admin/modules").then(function(result){state.config=result.config;state.catalog=result.catalog||{};state.draft=copy(state.config);state.preview=null;if(typeof preset==="string")newPage(preset);else renderEditor();})
      .catch(function(e){root.replaceChildren();message(root,e.message,true);root.appendChild(button(T("Retour", "Back"),load));});
  }
  function renderIntegrations() {
    var epure=!classic(),area=node(epure?"details":"section","modules-integration-catalog");
    if(epure)area.appendChild(node("summary","",T("Intégrations et qualité de collecte", "Integrations and collection quality")));else area.appendChild(node("h2","",T("Intégrations et qualité de collecte", "Integrations and collection quality")));
    message(area,T("Le diagnostic est indépendant de la mise à jour du code. Chaque modèle crée un brouillon propre au site ; il n'installe pas la collecte et n'active pas de détection.","The diagnosis is independent of the code update. Each template creates a site-specific draft; it neither installs the collection nor enables a detection."));
    if(!state.integrations.length)message(area,T("Catalogue d'intégrations indisponible : vérifier les fichiers installés et les permissions.", "Integration catalogue unavailable: check the installed files and permissions."),true);
    state.integrations.forEach(function(module){
      var card=node("article","card modules-integration");card.appendChild(node("h3","",module.name));message(card,module.format||"Contrat de format non fourni.");
      (module.limitations||[]).forEach(function(value){message(card,value);});
      var output=node("div");card.appendChild(button(T("Diagnostiquer ","Diagnose ")+module.name,function(){
        output.replaceChildren();message(output,T("Lecture des composants et des messages accessibles…", "Reading the components and accessible messages…"));
        api("/modules/status?id="+encodeURIComponent(module.id)).then(function(status){
          state.moduleStatus[module.id]=status;output.replaceChildren();
          table(output,[T("Composant", "Component"),T("État", "State"),T("Détail", "Detail")],Object.keys(status.components||{}).map(function(k){var v=status.components[k];return [k,v.status,v.message];}));
          var observation=status.observation||{};
          if(observation.count!==undefined){
            table(output,[T("Collecte observée", "Observed collection"),T("Valeur", "Value")],[[T("Messages sur 24 h", "Messages over 24 h"),observation.count],[T("Parsés", "Parsed"),observation.parsed],[T("Formats non reconnus", "Unrecognised formats"),observation.unparsed],[T("Parsing indéterminé", "Parsing undetermined"),observation.parse_unknown],[T("Dernière réception UTC", "Last received (UTC)"),observation.last_seen||T("jamais observée", "never seen")],[T("Fraîcheur", "Freshness"),observation.freshness&&observation.freshness.status]]);
            table(output,[T("Champ attendu", "Expected field"),T("État", "State"),T("Messages renseignés", "Messages with the field")],(observation.fields||[]).map(function(f){return [f.name,f.status,f.count];}));
          }else message(output,observation.message||T("Observation indisponible : aucune absence ne peut être conclue.", "Observation unavailable: no absence can be concluded."),true);
          (status.collection_plan||[]).forEach(function(line){message(output,line);});
        }).catch(function(e){output.replaceChildren();message(output,e.message,true);});
      }));
      card.appendChild(button(T("Créer un brouillon ","Create a draft ")+module.name,function(){openEditor(module.id);}));card.appendChild(output);area.appendChild(card);
    });root.appendChild(area);
  }
  window.loadSocModules=load;
  document.addEventListener("soc:ui",function(){if(document.getElementById("modulesPage"))load();});
  var link=document.querySelector('#nav a[data-p="modules"]');if(link)link.addEventListener("click",load);
})();
