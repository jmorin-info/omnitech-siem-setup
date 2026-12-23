/* Progressive presentation and accessibility; no authentication, API or data changes.
   Refonte lot 6 (21/12/2026): one page registry (groups, order, labels) read by the menu, the palette, the help, the
   title and the routing; compact page header (title, clickable breadcrumb, freshness, optional description); one search
   entry only (the top bar button); menu order recomputed after every script has added its page. */
(function () {
  "use strict";
  var q = function (selector) { return document.querySelector(selector); };
  /* Style sheet of this lot: loaded here until index.html links it statically (the static link, once added, takes over). */
  if (!document.querySelector('link[href^="/soc/app-shell.css"]')) {
    var shellCss = document.createElement("link"); shellCss.rel = "stylesheet"; shellCss.href = "/soc/app-shell.css?v=2026122101";
    document.head.appendChild(shellCss);
  }
  var main = q("#app > main"), nav = q("#nav"), header = q("#app > header");
  if (!main || !nav || !header) return;
  var en = function () { return document.documentElement.lang === "en"; };
  var text = function (fr, english) { return en() ? english : fr; };
  var dataState = null;
  var apiStates = Object.create(null);
  var pageEndpoints = {
    overview:["/overview-stats","/kpis","/timeseries","/by-tactic","/top-detections","/top-sources","/case-groups","/risk"],
    incidents:["/case-groups"],detections:["/detections"],entities:["/entities","/watchlist","/entity-search"],
    attack:["/attack-matrix"],graph:["/graph"],twin:["/attack-graph"],ems:["/fortiems"],
    modules:["/modules","/modules/page"],network:["/network"],deploy:["/deploy"],globe:["/geo-flows"],leaks:["/leaks2"],
    health:["/health"],soar:["/soar"],kpi:["/soc-kpi"],ops:["/siem-ops"],admin:["/admin/me"],report:["/report"],playbooks:["/guidance"]
  };
  function node(tag, className, value) {
    var el = document.createElement(tag);
    if (className) el.className = className;
    if (value) el.textContent = value;
    return el;
  }
  function icon(name) {
    var svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("class", "svi"); svg.setAttribute("aria-hidden", "true");
    var use = document.createElementNS("http://www.w3.org/2000/svg", "use");
    use.setAttribute("href", "#i-" + name); svg.appendChild(use); return svg;
  }
  function lsGet(key) { try { return localStorage.getItem(key); } catch (e) { return null; } }
  function lsSet(key, value) { try { if (value == null) localStorage.removeItem(key); else localStorage.setItem(key, value); } catch (e) { /* stockage refusé */ } }

  /* ---------- registre des pages : groupes par tâche (N12), un seul ordre pour le menu, les chiffres 1 à 9 et l'aide ---------- */
  var groups = [
    {id:"now", fr:"Maintenant", en:"Now", pages:["overview", "incidents", "detections"]},
    {id:"dlp", fr:"DLP", en:"DLP", pages:["dlp"]},
    {id:"entities", fr:"Entités", en:"Entities", pages:["entities"]},
    {id:"threats", fr:"Couverture et menaces", en:"Coverage and threats", pages:["attack", "graph", "twin", "leaks", "globe"]},
    {id:"sources", fr:"Sources et santé", en:"Sources and health", pages:["health", "modules", "ems", "network", "deploy"]},
    {id:"response", fr:"Réponse", en:"Response", pages:["soar", "playbooks", "interactions"]},
    {id:"reports", fr:"Rapports", en:"Reports", pages:["kpi", "report"], collapsible:true},
    {id:"admin", fr:"Administration", en:"Administration", pages:["ops", "admin"], collapsible:true}
  ];
  /* 21/12/2026 : les groupes les moins utilisés (Rapports, Administration) sont repliés par défaut pour que le menu tienne dans l'écran ;
     un groupe qui contient la page ouverte reste déplié ; le choix est mémorisé. */
  var collapsed = (function () { try { return JSON.parse(lsGet("soc.navc") || "null") || {reports:1, admin:1}; } catch (e) { return {reports:1, admin:1}; } })();
  var labels = [];
  groups.forEach(function (group) {
    var label = node("div", "pro-nav-label"); label.setAttribute("role", "presentation");
    labels.push({el:label, group:group}); nav.appendChild(label);
  });
  function groupOf(page) { return groups.filter(function (item) { return item.pages.indexOf(page) >= 0; })[0] || groups[groups.length - 1]; }
  function pageLinks() { return [].slice.call(nav.querySelectorAll("a[data-p]")); }
  /* ---------- 22/12/2026 (console épurée, lot E1) : menu fusionné ----------
     Les pages, leurs sections, leurs routes (#p=…) et leurs liens de menu ne changent pas. Dans l'affichage épuré, une entrée
     fusionnée (« tête », a.ep-head) remplace les liens de ses pages (a.ep-sub, masqués par la feuille épurée) et la page affiche
     ses onglets. Dans l'« Affichage classique » (html[data-ui=classic]) l'ancien menu est rétabli tel quel. */
  var ui = function () { return window.socUi || null; };
  function epure() { var u = ui(); return !(u && u.classic()); }
  var tabGroups = [
    {id:"attack", fr:"ATT&CK", en:"ATT&CK", icon:"matrix", tabs:[["attack", "Matrice", "Matrix"], ["graph", "Graphe", "Graph"], ["twin", "Chemins d'attaque", "Attack paths"]]},
    {id:"threats", fr:"Menaces externes", en:"External threats", icon:"globe", tabs:[["leaks", "Fuites et Dark Web", "Leaks and Dark Web"], ["globe", "Carte mondiale", "World map"]]},
    {id:"response", fr:"Réponse", en:"Response", icon:"unlock", tabs:[["soar", "Blocages (SOAR)", "Blocks (SOAR)"], ["playbooks", "Playbooks", "Playbooks"], ["interactions", "Interactions", "Interactions"]]},
    {id:"indicators", fr:"Indicateurs", en:"Indicators", icon:"pulse", tabs:[["kpi", "Indicateurs", "Indicators"], ["report", "Rapport", "Report"]]},
    {id:"platform", fr:"Plateforme", en:"Platform", icon:"cpu", tabs:[["health", "Santé et collecte", "Health and collection"], ["ops", "Exploitation SIEM", "SIEM operations"], ["modules", "Environnement", "Environment"], ["deploy", "Déploiement", "Deployment"], ["ems", "Endpoint (EMS)", "Endpoint (EMS)"], ["network", "Réseau et infra", "Network and infra"]]}
  ];
  /* « @x » = entrée fusionnée x ; sinon la page elle-même. Onze entrées au plus (la DLP et les Interactions dépendent des droits). */
  var epGroups = [
    {id:"now", fr:"Maintenant", en:"Now", items:["overview", "incidents", "detections"]},
    {id:"investigate", fr:"Investigation", en:"Investigation", items:["entities", "dlp", "@attack", "@threats"]},
    {id:"manage", fr:"Pilotage", en:"Operations", items:["@response", "@indicators", "@platform", "admin"]}
  ];
  var epLabels = [], heads = {}, lastTab = {};
  epGroups.forEach(function (group) {
    var label = node("div", "pro-nav-label"); label.setAttribute("role", "presentation");
    epLabels.push({el:label, group:group}); nav.appendChild(label);
  });
  function tabGroupById(id) { return tabGroups.filter(function (g) { return g.id === id; })[0]; }
  function tabGroupOf(page) { return tabGroups.filter(function (g) { return g.tabs.some(function (t) { return t[0] === page; }); })[0] || null; }
  function linkShown(link) { return !!link && !link.hidden && link.style.display !== "none"; }
  function availableTabs(tg) { return tg.tabs.filter(function (t) { return linkShown(nav.querySelector("a[data-p='" + t[0] + "']")); }); }
  function makeHead(tg) {
    var a = node("a", "ep-head"); a.setAttribute("data-ep-group", tg.id); a.setAttribute("role", "button"); a.tabIndex = 0; a.hidden = true;
    var ic = node("span", "ic"); ic.appendChild(icon(tg.icon)); a.appendChild(ic); a.appendChild(node("span", "ep-head-lab"));
    a.addEventListener("click", function (event) {
      event.preventDefault();
      if (tabGroupOf(currentPage()) === tg) { if (typeof goNav === "function") goNav(currentPage()); return; }   // déjà dans l'entrée : on garde l'onglet et on actualise la page, comme l'ancien menu
      var tabs = availableTabs(tg), want = lastTab[tg.id];
      var go = tabs.filter(function (t) { return t[0] === want; })[0] || tabs[0];
      if (go && typeof goNav === "function") goNav(go[0]);
    });
    return a;
  }
  tabGroups.forEach(function (tg) { heads[tg.id] = makeHead(tg); nav.appendChild(heads[tg.id]); });
  /* Entrées qui comptent pour les raccourcis 1 à 9, les repères et la palette : celles que l'on voit dans le menu du mode courant. */
  function entryLinks() {
    var ep = epure();
    return [].slice.call(nav.children).filter(function (el) {
      if (el.tagName !== "A") return false;
      if (el.classList.contains("ep-head")) return ep && !el.hidden;
      if (!linkShown(el)) return false;
      return !(ep && el.classList.contains("ep-sub"));
    });
  }
  function shownLinks() { return entryLinks(); }
  var laying = false;
  function layoutNav() {
    if (laying) return; laying = true;
    try {
      var ep = epure(), links = {}, placed = {}, wanted = [];
      pageLinks().forEach(function (link) { links[link.getAttribute("data-p")] = link; });
      if (ep) {
        epLabels.forEach(function (item) {
          wanted.push(item.el);
          item.group.items.forEach(function (it) {
            if (it.charAt(0) === "@") {
              var tg = tabGroupById(it.slice(1)); wanted.push(heads[tg.id]);
              tg.tabs.forEach(function (t) { if (links[t[0]]) { wanted.push(links[t[0]]); placed[t[0]] = 1; } });
            } else if (links[it]) { wanted.push(links[it]); placed[it] = 1; }
          });
        });
      } else {
        labels.forEach(function (item) {
          wanted.push(item.el);
          item.group.pages.forEach(function (page) { if (links[page]) { wanted.push(links[page]); placed[page] = 1; } });
        });
      }
      Object.keys(links).forEach(function (page) { if (!placed[page]) wanted.push(links[page]); });   // page inconnue : fin du dernier groupe
      (ep ? labels : epLabels).forEach(function (item) { wanted.push(item.el); });                       // étiquettes de l'autre affichage (masquées)
      if (!ep) tabGroups.forEach(function (tg) { wanted.push(heads[tg.id]); });
      var current = [].slice.call(nav.children);
      var same = current.length === wanted.length && wanted.every(function (el, i) { return current[i] === el; });
      if (!same) wanted.forEach(function (el) { nav.appendChild(el); });
      pageLinks().forEach(function (link) {
        var page = link.getAttribute("data-p");
        if (link.getAttribute("href") !== "#p=" + page) link.setAttribute("href", "#p=" + page);
        link.setAttribute("role", "button");
        if (!link.__socNavBound) { link.__socNavBound = true; link.addEventListener("click", function (event) { event.preventDefault(); }); }
      });
      tabGroups.forEach(function (tg) {
        tg.tabs.forEach(function (t) { var l = links[t[0]]; if (l && !l.classList.contains("ep-sub")) l.classList.add("ep-sub"); });
        var tabs = availableTabs(tg), head = heads[tg.id], hide = !ep || !tabs.length;
        if (head.hidden !== hide) head.hidden = hide;
        var first = tabs.length ? tabs[0][0] : "";
        if (first && head.getAttribute("data-ep-first") !== first) { head.setAttribute("data-ep-first", first); head.setAttribute("href", "#p=" + first); }
      });
      numberLinks();
      labels.forEach(function (item) {
        var visible = !ep && item.group.pages.some(function (page) { return linkShown(links[page]); });
        if (item.el.hidden !== !visible) item.el.hidden = !visible;
      });
      epLabels.forEach(function (item) {
        var visible = ep && item.group.items.some(function (it) { return it.charAt(0) === "@" ? !heads[it.slice(1)].hidden : linkShown(links[it]); });
        if (item.el.hidden !== !visible) item.el.hidden = !visible;
      });
      applyCollapse();
    } finally { laying = false; }
  }
  function applyCollapse() {
    if (epure()) { pageLinks().forEach(function (l) { if (l.classList.contains("pro-grp-hid")) l.classList.remove("pro-grp-hid"); }); return; }   // épuré : rien n'est replié
    var cur = currentPage();
    labels.forEach(function (item) {
      var g = item.group; if (!g.collapsible) return;
      var shut = !!collapsed[g.id] && g.pages.indexOf(cur) < 0;
      item.el.classList.add("pro-nav-fold");
      item.el.classList.toggle("pro-collapsed", shut);
      if (item.el.getAttribute("role") !== "button") { item.el.setAttribute("role", "button"); item.el.tabIndex = 0; }
      var expanded = shut ? "false" : "true";
      if (item.el.getAttribute("aria-expanded") !== expanded) item.el.setAttribute("aria-expanded", expanded);
      if (!item.el.__fold) {
        item.el.__fold = true;
        var flip = function () { collapsed[g.id] = collapsed[g.id] ? 0 : 1; lsSet("soc.navc", JSON.stringify(collapsed)); applyCollapse(); navMore(); };
        item.el.addEventListener("click", flip);
        item.el.addEventListener("keydown", function (event) { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); flip(); } });
      }
      g.pages.forEach(function (p) { var l = nav.querySelector("a[data-p='" + p + "']"); if (l) l.classList.toggle("pro-grp-hid", shut); });
    });
  }
  /* Indicateur de défilement : un dégradé en bas du menu tant qu'il reste des entrées sous le bord visible. */
  function navMore() { nav.classList.toggle("pro-nav-more", nav.scrollTop + nav.clientHeight < nav.scrollHeight - 4); }
  nav.addEventListener("scroll", navMore, {passive:true});
  window.addEventListener("resize", navMore);
  /* Les chiffres 1 à 9 ouvrent la Nième page affichée du menu (ordre final) ; l'infobulle et le repère visible disent la même chose. */
  function numberLinks() {
    var entries = entryLinks();
    [].slice.call(nav.querySelectorAll("a")).forEach(function (link) {
      var index = entries.indexOf(link), key = link.querySelector(".pro-nav-key");
      if (index >= 0 && index < 9) {
        if (!key) { key = node("kbd", "pro-nav-key"); key.setAttribute("aria-hidden", "true"); link.appendChild(key); }
        if (key.textContent !== String(index + 1)) key.textContent = String(index + 1);
        var tip = text("Raccourci clavier : touche ", "Keyboard shortcut: key ") + (index + 1);
        if (link.title !== tip) link.title = tip;
      } else {
        if (key) key.remove();
        if (link.hasAttribute("title")) link.removeAttribute("title");
      }
    });
  }
  layoutNav();
  nav.setAttribute("aria-label", "Navigation principale");
  var logo = q(".brand .logo");
  if (logo) {logo.textContent = ""; logo.appendChild(icon("shield")); logo.setAttribute("aria-hidden", "true");}
  var skip = node("a", "pro-skip"); skip.href = "#pro-page-title";
  skip.addEventListener("click", function (event) {event.preventDefault(); title.focus();});
  document.body.insertBefore(skip, document.body.firstChild);

  /* ---------- en-tête de page compact : titre, fil d'Ariane, fraîcheur ; description à la demande ---------- */
  var heading = node("div", "pro-heading"), titleBlock = node("div", "pro-titleblock");
  var title = node("h1", "pro-page-title"); title.id = "pro-page-title"; title.tabIndex = -1;
  var crumbs = node("nav", "pro-crumbs"); crumbs.setAttribute("aria-label", "Fil d'Ariane");
  titleBlock.appendChild(title); titleBlock.appendChild(crumbs);
  var description = q("#pdesc");
  var context = node("div", "pro-context"), status = node("span", "pro-context-item pro-fresh"), statusText = node("span");
  var statusIcon = icon("refresh");statusIcon.classList.add("pro-status-icon");status.appendChild(statusIcon);status.appendChild(statusText);
  status.setAttribute("role", "status");status.setAttribute("aria-live", "polite");
  var filter = node("span", "pro-context-item pro-filter-state");
  var about = node("button", "pro-about"); about.type = "button"; about.setAttribute("aria-controls", "pdesc");
  var aboutLabel = node("span"); about.appendChild(icon("help")); about.appendChild(aboutLabel);
  context.appendChild(status); context.appendChild(filter);
  heading.appendChild(titleBlock); heading.appendChild(context); heading.appendChild(about);
  main.insertBefore(heading, main.firstChild);
  if (description) {
    description.classList.add("pro-description");
    description.id = "pdesc";
    main.insertBefore(description, heading.nextSibling);
  }
  /* onglets de l'entrée fusionnée ouverte (affichage épuré) : un bouton par page, la page reste une section de la console */
  var tabBar = node("div", "ep-tabs"); tabBar.setAttribute("role", "tablist"); tabBar.hidden = true;
  main.insertBefore(tabBar, (description || heading).nextSibling);
  function renderTabs(page, tg) {
    var list = tg && epure() ? availableTabs(tg) : [];
    var sig = list.length > 1 ? tg.id + "|" + list.map(function (t) { return t[0]; }).join(",") + "|" + page + "|" + (en() ? "en" : "fr") : "";
    if (tabBar.__sig === sig) return;
    tabBar.__sig = sig;
    var hadFocus = tabBar.contains(document.activeElement);
    tabBar.textContent = "";
    if (!sig) { tabBar.hidden = true; return; }
    tabBar.setAttribute("aria-label", en() ? tg.en : tg.fr);
    list.forEach(function (t) {
      var b = node("button", "ep-tab", en() ? t[2] : t[1]), selected = t[0] === page;
      b.type = "button"; b.setAttribute("role", "tab"); b.setAttribute("data-ep-tab", t[0]);
      b.setAttribute("aria-selected", selected ? "true" : "false"); b.tabIndex = selected ? 0 : -1;
      b.addEventListener("click", function () { if (typeof goNav === "function") goNav(t[0]); });   // un nouveau clic sur l'onglet ouvert actualise la page, comme l'ancien menu
      tabBar.appendChild(b);
      if (selected && hadFocus) b.focus();
    });
    tabBar.hidden = false;
  }
  tabBar.addEventListener("keydown", function (event) {
    var step = {ArrowRight:1, ArrowLeft:-1, Home:"first", End:"last"}[event.key];
    if (!step) return;
    var buttons = [].slice.call(tabBar.querySelectorAll("[role=tab]")), at = buttons.indexOf(document.activeElement);
    if (at < 0) return;
    var to = step === "first" ? 0 : step === "last" ? buttons.length - 1 : (at + step + buttons.length) % buttons.length;
    event.preventDefault(); buttons[to].click();
    var again = tabBar.querySelector("[aria-selected=true]"); if (again) again.focus();
  });
  var descOpen = lsGet("soc.pdesc") === "1";
  function applyDesc() {
    var has = !!description && !!description.textContent.trim();
    if (description && description.hidden !== (!descOpen || !has)) description.hidden = !descOpen || !has;
    var expanded = descOpen ? "true" : "false";
    if (about.getAttribute("aria-expanded") !== expanded) about.setAttribute("aria-expanded", expanded);
    if (about.hidden !== !has) about.hidden = !has;
  }
  about.addEventListener("click", function () { descOpen = !descOpen; lsSet("soc.pdesc", descOpen ? "1" : "0"); applyDesc(); });
  var headerSearch = header.querySelector("[data-onclick='openPal()']");
  var headerSearchLabel, key;
  if (headerSearch) {
    headerSearch.classList.add("pro-header-search");headerSearch.removeAttribute("data-i18n-t");headerSearch.removeAttribute("data-i18n-al");
    headerSearch.textContent="";headerSearch.appendChild(icon("search"));headerSearchLabel=node("span");headerSearch.appendChild(headerSearchLabel);
    key=node("kbd", "", "Ctrl K");headerSearch.appendChild(key);
  }
  var filterInputs = ["incQ", "detSearch", "fTactic", "fSource", "entSearch", "gSearch", "pbSearch"];
  filterInputs.forEach(function (id) {
    var el=document.getElementById(id);if(!el)return;
    if(!el.getAttribute("aria-label")) el.setAttribute("aria-label", el.placeholder || id);
    el.addEventListener("input", update);el.addEventListener("change", update);
  });
  function currentPage() {var active=nav.querySelector("a.on");return active?active.getAttribute("data-p"):"overview";}
  var extraCrumb = "", lastNavPage = "";
  /* Troisième niveau du fil d'Ariane : élément ouvert dans un tiroir (détection, dossier, incident) ; vide à la fermeture. */
  window.socCrumb = function (label) { extraCrumb = String(label || "").slice(0, 80); schedule(); };
  /* Affichage épuré : « entrée › onglet › élément ouvert ». Visible seulement sur les pages profondes (onglet autre que le premier,
     tiroir ouvert) ; le reste du temps il n'est lu que par les lecteurs d'écran (classe ep-deep absente). */
  function renderCrumbsEpure(page, pageTitle) {
    var tg = tabGroupOf(page), trail = [], tabs = tg ? availableTabs(tg) : [], tab = null;
    if (tg) {
      tg.tabs.forEach(function (t) { if (t[0] === page) tab = t; });
      trail.push({label: en() ? tg.en : tg.fr, page: tabs.length ? tabs[0][0] : page});
      trail.push({label: tab ? (en() ? tab[2] : tab[1]) : pageTitle, page: page});
    } else trail.push({label: pageTitle, page: page});
    if (extraCrumb) trail.push({label: extraCrumb, page: ""});
    crumbs.textContent = "";
    trail.forEach(function (part, i) {
      if (i) { var sep = node("span", "pro-crumb-sep", "›"); sep.setAttribute("aria-hidden", "true"); crumbs.appendChild(sep); }
      var el;
      if (i === trail.length - 1) { el = node("span", "pro-crumb pro-crumb-here", part.label); el.setAttribute("aria-current", "page"); }
      else {
        el = node("a", "pro-crumb", part.label); el.href = "#p=" + part.page;
        el.addEventListener("click", function (event) { event.preventDefault(); if (typeof window.socDrawerCloseAll === "function") window.socDrawerCloseAll(); if (part.page !== currentPage() && typeof goNav === "function") goNav(part.page); });
      }
      crumbs.appendChild(el);
    });
    crumbs.classList.toggle("ep-deep", !!extraCrumb || !!(tg && tabs.length > 1 && tabs[0][0] !== page));
    crumbs.hidden = trail.length < 2;
  }
  function renderCrumbs(page, current, pageTitle) {
    if (epure()) { renderCrumbsEpure(page, pageTitle); return; }
    crumbs.classList.toggle("ep-deep", false);
    var group = groupOf(page), parts = [];
    crumbs.textContent = "";
    var first = group.pages.filter(function (p) { return nav.querySelector("a[data-p='" + p + "']"); })[0] || page;
    var link = node("a", "pro-crumb", en() ? group.en : group.fr); link.href = "#p=" + first;
    link.addEventListener("click", function (event) { event.preventDefault(); if (typeof window.socDrawerCloseAll === "function") window.socDrawerCloseAll(); if (typeof goNav === "function") goNav(first); });
    if (group.pages.length > 1) parts.push(link);   // groupe d'une seule page : « DLP › DLP » n'apporte rien
    var self = node("a", "pro-crumb", pageTitle); self.href = "#p=" + page;
    if (extraCrumb) {
      self.addEventListener("click", function (event) { event.preventDefault(); if (typeof window.socDrawerCloseAll === "function") window.socDrawerCloseAll(); });
      parts.push(self);
      var here = node("span", "pro-crumb pro-crumb-here", extraCrumb); here.setAttribute("aria-current", "page"); parts.push(here);
    } else { self.removeAttribute("href"); self.className = "pro-crumb pro-crumb-here"; self.setAttribute("aria-current", "page"); parts.push(self); }
    parts.forEach(function (part, i) {
      if (i) { var sep = node("span", "pro-crumb-sep", "›"); sep.setAttribute("aria-hidden", "true"); crumbs.appendChild(sep); }
      crumbs.appendChild(part);
    });
    crumbs.hidden = parts.length < 2;   // un seul niveau : le titre de la page suffit
  }
  function update() {
    skip.hidden=q("#app").style.display!=="grid";
    layoutNav();
    var page=currentPage(),current=nav.querySelector("a.on"),pageSection=document.getElementById("p-"+page);
    var nextTitle=q("#ptitle")?q("#ptitle").textContent:"OMNI SOC";
    var tgPage=epure()?tabGroupOf(page):null;
    if(tgPage){nextTitle=en()?tgPage.en:tgPage.fr;lastTab[tgPage.id]=page;}   // épuré : le titre est celui de l'entrée, l'onglet dit la page
    if(title.textContent!==nextTitle)title.textContent=nextTitle;
    var crumbKey=page+"|"+nextTitle+"|"+extraCrumb+"|"+(en()?"en":"fr")+"|"+(epure()?"e":"c");
    if(!crumbs.__page||crumbs.__page!==crumbKey){crumbs.__page=crumbKey;renderCrumbs(page,current,nextTitle);}
    renderTabs(page,tgPage);
    labels.concat(epLabels).forEach(function (item) {var lab=en()?item.group.en:item.group.fr;if(item.el.textContent!==lab)item.el.textContent=lab;});
    tabGroups.forEach(function (tg) {
      var head=heads[tg.id],lab=en()?tg.en:tg.fr,span=head.querySelector(".ep-head-lab"),on=tgPage===tg;
      if(span.textContent!==lab)span.textContent=lab;
      head.classList.toggle("ep-on",on);
      if(on){if(head.getAttribute("aria-current")!=="page")head.setAttribute("aria-current","page");}
      else if(head.hasAttribute("aria-current"))head.removeAttribute("aria-current");
    });
    if(lastNavPage!==page){lastNavPage=page;var onLink=nav.querySelector("a.on");if(onLink&&onLink.scrollIntoView)onLink.scrollIntoView({block:"center"});}
    navMore();
    nav.setAttribute("aria-label", text("Navigation principale", "Main navigation"));
    nav.querySelectorAll("a[data-p]").forEach(function (link) {if(link===current)link.setAttribute("aria-current","page");else link.removeAttribute("aria-current");});
    if(pageSection) {pageSection.setAttribute("aria-labelledby",title.id);var busy=q("#refBtn");pageSection.setAttribute("aria-busy",busy&&busy.getAttribute("aria-busy")==="true"?"true":"false");}
    skip.textContent=text("Aller au contenu", "Skip to content");
    aboutLabel.textContent=text("À propos de cette page", "About this page");
    about.setAttribute("aria-label", aboutLabel.textContent);   /* 22/12/2026 : icône seule sur mobile en affichage épuré, le nom reste accessible */
    if (epure()) about.title = aboutLabel.textContent; else about.removeAttribute("title");
    applyDesc();
    if(headerSearchLabel)headerSearchLabel.textContent=text("Recherche globale", "Global search");
    if(headerSearch)headerSearch.setAttribute("aria-label",text("Ouvrir la recherche globale", "Open global search"));
    var refreshing=q("#refBtn")&&q("#refBtn").getAttribute("aria-busy")==="true";
    context.classList.toggle("pro-refreshing",!!refreshing);
    var fresh=q("#updPill .updtxt");
    var viewStates=(pageEndpoints[page]||[]).map(function(path){return apiStates[path];}).filter(Boolean);
    var viewFailed=viewStates.some(function(state){return state.ok===false;});
    var viewCachedTimes=viewStates.filter(function(state){return state.cachedAt;}).map(function(state){return state.cachedAt;});
    var viewCachedAt=viewCachedTimes.length?Math.min.apply(null,viewCachedTimes):0;
    var cachedAt=dataState&&dataState.cachedAt;
    var coreFailed=dataState&&dataState.ok===false&&!cachedAt;
    cachedAt=cachedAt&&viewCachedAt?Math.min(cachedAt,viewCachedAt):cachedAt||viewCachedAt;
    var cachedDate=cachedAt?new Date(cachedAt).toLocaleString(en()?"en-GB":"fr-FR"):"";
    statusText.textContent=refreshing?text("Actualisation des données…", "Refreshing data…"):
      coreFailed?text("Actualisation échouée · données indisponibles ou anciennes", "Refresh failed · data unavailable or stale"):
      viewFailed?text("Données indisponibles pour cette vue · les valeurs affichées peuvent être anciennes", "Data unavailable for this view · displayed values may be stale"):
      cachedAt?text("Données en cache du ", "Cached data from ")+cachedDate:
      dataState&&dataState.ok===false?text("Actualisation échouée · données indisponibles ou anciennes", "Refresh failed · data unavailable or stale"):
      document.body.classList.contains("offline")?text("Hors ligne · données éventuellement mises en cache", "Offline · cached data may be displayed"):
      fresh?fresh.textContent:text("État des données non disponible", "Data status unavailable");
    context.classList.toggle("pro-stale",!!(cachedAt||viewFailed||(dataState&&dataState.ok===false)));
    if(pageSection)pageSection.classList.toggle("view-stale",!!(viewFailed||viewCachedAt));
    var values=[];
    if(pageSection)pageSection.querySelectorAll("input.search, .dfilter select").forEach(function (el) {if(el.value.trim())values.push(el.tagName==="SELECT"?el.options[el.selectedIndex].text:el.value.trim());});
    var chosen=pageSection&&pageSection.querySelector(".fchip[aria-pressed=true]");
    if(chosen)values.push(chosen.textContent.trim());
    var filterText=values.length?text("Filtres : ", "Filters: ")+values.join(" · "):"";
    if(filter.textContent!==filterText)filter.textContent=filterText;
    if(filter.hidden!==!values.length)filter.hidden=!values.length;
    document.querySelectorAll(".inc[data-onclick],.pi[data-onclick]").forEach(function (row) {
      if(!row.hasAttribute("tabindex")) {row.tabIndex=0;row.setAttribute("role","button");}
    });
  }
  var queued=false;
  function schedule() {if(queued)return;queued=true;requestAnimationFrame(function () {queued=false;update();});}
  document.addEventListener("soc:data-state",function (event) {dataState=event.detail;schedule();});
  document.addEventListener("soc:api-state",function (event) {
    var state=event.detail;if(!state||typeof state.path!=="string")return;
    apiStates[state.path]={ok:state.ok,cachedAt:state.cachedAt||0};schedule();
  });
  var observer=new MutationObserver(function (changes) {
    if(changes.some(function (change) {return !change.target.closest || !change.target.closest(".pro-heading,.pro-nav-label");}))schedule();
  });
  [nav,q("#ptitle"),q("#updPill"),q("#refBtn"),q("#incFeed"),q("#detFeed"),q("#palList"),description].forEach(function (el) {
    if(el)observer.observe(el,{childList:true,subtree:true,characterData:true,attributes:true,attributeFilter:["class","aria-busy","aria-pressed","hidden"]});
  });
  observer.observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});
  observer.observe(document.body,{attributes:true,attributeFilter:["class"]});
  document.addEventListener("click",function(event){if(event.target.closest("#nav,.fchip,#bnav"))schedule();});
  window.addEventListener("load",function(){layoutNav();schedule();});     /* les scripts chargés après celui-ci ont ajouté leur page */
  /* Registre exposé : même ordre et mêmes libellés pour la palette, l'aide, le menu mobile et le routage. */
  window.socPages = {
    groups: groups,
    groupOf: groupOf,
    ordered: function () { return shownLinks().map(function (link) { return link.getAttribute("data-p") || link.getAttribute("data-ep-first"); }); },
    label: function (page) {
      var link = nav.querySelector("a[data-p='" + page + "']");
      var span = link && link.querySelector("span:not(.ic):not(.navbadge):not(.pro-nav-key)");
      return span ? span.textContent.trim() : page;
    },
    has: function (page) { return !!nav.querySelector("a[data-p='" + page + "']"); },
    tabGroupOf: tabGroupOf,
    epure: epure
  };
  /* « Affichage classique » activé ou retiré : le menu, le fil d'Ariane et les onglets se recalculent sans rechargement. */
  document.addEventListener("soc:ui", function () { crumbs.__page = ""; tabBar.__sig = null; layoutNav(); schedule(); });
  update();
})();
