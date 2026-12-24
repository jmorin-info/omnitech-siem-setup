const API="/m/api", $=s=>document.querySelector(s);
function ic(n){return '<svg class="svi" aria-hidden="true" focusable="false"><use href="#i-'+n+'"></use></svg>';}
// Délai maximal de chaque lecture : un indicateur de chargement ne tourne jamais indéfiniment.
const SOC_FETCH_TIMEOUT_MS=25000;
const j=(u,o)=>{
  const opt=Object.assign({credentials:"same-origin"},o||{});
  const ms=opt.timeoutMs||SOC_FETCH_TIMEOUT_MS;delete opt.timeoutMs;
  const ctl=(!opt.signal&&typeof AbortController==="function")?new AbortController():null;
  if(ctl)opt.signal=ctl.signal;
  const timer=ctl?setTimeout(()=>ctl.abort(),ms):0;
  return fetch(API+u,opt).then(r=>{
    if(r.status===401)throw"auth";
    if(!r.ok){const e=new Error("SIEM request failed");e.status=r.status;throw e;}
    return r.json().then(data=>{
      const cached=Number(r.headers.get("X-SOC-Cache"))||0;
      if(cached&&data&&typeof data==="object")Object.defineProperty(data,"_socCachedAt",{value:cached});
      return data;
    });
  }).catch(e=>{
    if(e&&e.name==="AbortError"){const t=new Error("SIEM request timed out");t.status=0;t.timeout=true;throw t;}
    throw e;
  }).finally(()=>{if(timer)clearTimeout(timer);});
};
const esc=s=>(s==null?"":""+s).replace(/[<>&"']/g,c=>({"<":"&lt;",">":"&gt;","&":"&amp;","\"":"&quot;","'":"&#39;"}[c]));
const nice=s=>esc((s||"").toString().replace(/_/g," ").replace(/\b\w/g,c=>c.toUpperCase()));
const ago=t=>{if(!t)return"";let d=(Date.now()-new Date((""+t).replace(" ","T").replace(/(Z|[+-]\d\d:?\d\d)?$/,"Z")).getTime())/1000;
  return d<60?(LANG==="en"?"just now":"à l'instant"):d<3600?(d/60|0)+" min":d<86400?(d/3600|0)+" h":(d/86400|0)+(LANG==="en"?" d":" j")};
/* 21/12/2026 : une seule forme d'heure pour toute la console : jj/MM/aaaa hh:mm:ss, heure locale du navigateur.
   Les horodatages sans fuseau venant de l'API sont en UTC (comme pour ago()). Date, nombre (secondes) ou texte. */
const socTime=t=>{if(t==null||t==="")return"";let d;
  if(t instanceof Date)d=t;else if(typeof t==="number")d=new Date(t<1e12?t*1000:t);
  else d=new Date((""+t).replace(" ","T").replace(/(Z|[+-]\d\d:?\d\d)?$/,"Z"));
  if(isNaN(d.getTime()))return ""+t;
  try{return d.toLocaleString(LANG==="en"?"en-GB":"fr-FR",{day:"2-digit",month:"2-digit",year:"numeric",hour:"2-digit",minute:"2-digit",second:"2-digit"});}catch(e){return ""+t;}};
window.socTimeText=socTime;   /* texte brut ; window.socTime (app-admin.js) rend une balise <time> */
/* Texte serveur déjà mis en forme (page Exploitation) : les dates « aaaa-MM-jj hh:mm:ss » passent en « jj/MM/aaaa hh:mm:ss », sans changer de fuseau. */
window.socDateText=s=>(""+(s==null?"":s)).replace(/(\d{4})-(\d{2})-(\d{2})[ T](\d{2}:\d{2}(?::\d{2})?)/g,(m,y,mo,d,tm)=>d+"/"+mo+"/"+y+" "+(tm.length===5?tm+":00":tm));
/* Entités à risque : une identité écrite avec et sans domaine (SECURITY\adm-x, adm-x) ou en casse différente ne compte qu'une fois. */
function socMergeEnts(list){const m=new Map();
  (list||[]).forEach(e=>{const key=((e.k||"")+"").split("\\").pop().toLowerCase();const c=m.get(key);
    if(!c){m.set(key,Object.assign({},e));return;}
    c.n=(c.n||0)+(e.n||0);c.tech=Math.max(c.tech||0,e.tech||0);c.watched=c.watched||e.watched;
    if(e.risk&&(!c.risk||(e.risk.score||0)>(c.risk.score||0)))c.risk=e.risk;});
  return Array.from(m.values()).sort((a,b)=>((b.risk&&b.risk.score)||0)-((a.risk&&a.risk.score)||0)||(b.n||0)-(a.n||0));}
const PAL=["#22d3ee","#a78bfa","#fb3b53","#f5a623","#34d399","#3b82f6","#e879f9","#2dd4bf"];
const TACCOL={"Initial Access":"#fb3b53","Execution":"#f97316","Persistence":"#f5a623","Privilege Escalation":"#eab308","Defense Evasion":"#a78bfa","Credential Access":"#ec4899","Discovery":"#22d3ee","Lateral Movement":"#3b82f6","Collection":"#14b8a6","Command and Control":"#8b5cf6","Exfiltration":"#f43f5e","Impact":"#ef4444"};

// --- i18n (FR/EN) ---------------------------------------------------------
function socLsGet(k){try{return localStorage.getItem(k);}catch(e){return null;}}
function socLsSet(k,v){try{localStorage.setItem(k,v);}catch(e){}}
let LANG=socLsGet("soc_lang")||"fr";
const I18N={
 fr:{
  al_graph:"Graphe des relations entre entités et techniques ATT&CK",al_globe:"Carte mondiale des flux d'attaque",globe_day:"☀ Jour",globe_night:"☾ Nuit",t_helpclose:"Fermer (Échap)",al_helpclose:"Fermer l'aide",help_dens:"Densité :",
  soar_t1:"IP bloquées au pare-feu",soar_g1:"liste lue par les FortiGate toutes les 2 min · levée automatique à 24 h",soar_t2:"Demandes depuis la console",soar_g2:"journalisées · traitées en moins d'une minute",soar_t3:"Dernières décisions du SOAR",soar_g3:"blocages, déblocages, exclusions",ops_t1:"Versions du socle",ops_g1:"mises à jour automatiques le dimanche 04:30 · séries épinglées",h_inp:"Collecte par entrée",h_inp_g:"toutes les données reçues · volume · dernier message · champs",adm_only:"Espace réservé aux administrateurs SOC.",nav_kpi:"Indicateurs",nav_modules:"Environnement",nav_soar:"SOAR — blocages",nav_ops:"Exploitation SIEM",cad_pause:"⏸ En pause",nav_overview:"Vue d'ensemble",nav_incidents:"Incidents",nav_detections:"Détections",nav_attack:"ATT&CK",nav_graph:"Graphe ATT&CK",nav_twin:"Chemins d'attaque",twin_loading:"Chargement des chemins d'attaque…",nav_ems:"Endpoint (EMS)",ems_loading:"Chargement de la télémétrie endpoint…",nav_network:"Réseau & Infra",net_loading:"Chargement de l'activité réseau & infra…",nav_deploy:"Déploiement",dep_loading:"Chargement du centre de déploiement…",nav_globe:"Carte mondiale",globe_threat:"menace",globe_traffic:"trafic",globe_topc:"Top pays · menace",globe_period:"Période d’analyse",globe_live:"Flux en direct",nav_leaks:"Fuites & Dark Web",nav_health:"Santé & Collecte",nav_report:"Rapport",nav_playbooks:"Playbooks",pb_title:"Playbooks de réponse",pb_sub:"guide d'action par détection, regroupé par tactique ATT&CK",pb_search:"Rechercher une détection, technique, mot-clé…",pb_none:"Aucune détection ne correspond.",nav_entities:"Entités",ent_pgt:"Recherche d'entités",ent_pgs:"comptes & machines — dossier 360° unifié",ent_ph:"Compte AD, e-mail, ou nom de machine…",ent_topu:"Comptes les plus actifs",ent_topm:"Machines les plus actives",ent_res:"Résultats",ent_nores:"Aucune entité trouvée.",tl_title:"Chronologie unifiée",tl_sub:"— détections + échecs d'authentification, par date",tl_ok:"réussi",tl_fail:"échoué",maint_title:"Maintenance requise",watch_on:"Surveillée",watch_off:"Surveiller",watch_hint:"Ajouter/retirer de la liste de surveillance",watch_added:"Ajoutée à la surveillance",watch_removed:"Retirée de la surveillance",watch_section:"Sous surveillance",
  cluster_ok:"Console connectée",dens_comfort:"Confort",dens_compact:"Compact",
  al_search:"Recherche et navigation (Ctrl ou Cmd + K)",al_later:"Plus tard",t_acct:"Compte et préférences",al_cv_tac:"Répartition des détections par tactique",al_cv_det:"Détections les plus fréquentes",al_cv_src:"Répartition des détections par source",al_tactic:"Tactique",t_csv:"Exporter en CSV",t_thr_only:"Menaces seules",t_recenter:"Recentrer / tout afficher",al_p_modules:"Pages de votre environnement",al_p_kpi:"Indicateurs SOC",al_p_admin:"Administration SOC",al_bnav:"Accès rapide (mobile)",al_detail:"Fiche détaillée",al_pal_dialog:"Recherche et navigation",al_pal_input:"Rechercher une page ou une entité",al_main_nav:"Navigation principale",al_refresh:"Rafraîchir les données",al_density:"Basculer la densité d'affichage",t_fresh:"Fraîcheur des données",t_cad:"Cadence du rafraîchissement automatique",al_cad:"Cadence de rafraîchissement",t_app:"Application, notifications et réglages",al_app:"Application, notifications et réglages",al_menuclose:"Fermer le menu",al_incq:"Filtrer les incidents",al_incsort:"Trier les incidents",al_bulk:"Actions groupées",al_cts:"Courbe des détections sur 24 heures",ml_none:"Aucune activité",ml_low:"Faible",ml_mid:"Modérée",ml_high:"Forte",ml_note:"— cellule = technique couverte · couleur = volume d'événements (7 j)",al_help:"Ouvrir l'aide et les raccourcis clavier",al_logout:"Se déconnecter",al_lang:"Changer la langue (FR/EN)",
  t_search:"Recherche (Ctrl/Cmd+K)",t_refresh:"Rafraîchir maintenant",t_help:"Aide et raccourcis (touche ?)",t_logout:"Se déconnecter",t_lang:"Langue : Français — cliquer pour English",
  login_intro:"Centre des opérations de sécurité",login_account:"Compte Graylog",login_password:"Mot de passe",login_signin:"Se connecter",
  card_sentinel:"OMNI Sentinel — Posture proactive",tag_sentinel:"jumeau d'attaque · cliquer",
  card_det24:"Détections (24 h)",tag_perhour:"par heure",card_tactics:"Tactiques ATT&CK",tag_7d:"7 j",card_topdet:"Top détections",card_sources:"Sources",
  card_mlanom:"Anomalies ML",tag_mlanom:"détection d'anomalies · cliquer pour la fiche",card_uebarisk:"Risque UEBA",tag_uebarisk:"score comportemental · 24 h",
  ov_more:"Plus de détails",card_topent:"Top entités à risque",tag_topent:"7 j · risque fusionné · cliquer",card_live:"Flux temps réel",card_geo:"Origines géographiques des sources externes",tag_geo:"7 j · FortiGate GeoIP",
  card_incidents:"Incidents corrélés",card_matrix:"Matrice MITRE ATT&CK",tag_matrix:"couverture × activité (7 j)",card_graph:"Graphe ATT&CK",tag_graph:"entités ↔ techniques ATT&CK (7 j)",
  card_leaksrc:"Sources de fuite surveillées",tag_leaksrc:"30 j · RansomLook / HIBP / Dehashed / GitHub",card_collect:"Sources de collecte (24 h)",tag_collect:"volume · dernier événement",card_dark:"Hôtes silencieux (go‑dark)",tag_dark:"muets > 26 h · à vérifier",card_posture:"Rapport de posture",
  ph_detsearch:"🔎 Rechercher (tag, entité, technique, message…)",btn_reset:"Réinitialiser",btn_csv:"⤓ CSV",ph_gsearch:"🔎 Centrer une entité…",btn_print:"Imprimer / PDF",ph_palette:"Rechercher / naviguer…  (pages, entités)",
  help_title:"Aide & raccourcis",help_sub:"Console SOC — OMNITECH SECURITY",
  empty_waiting:"En attente d'événements…",live_retry:"Flux interrompu, nouvelle tentative…",age_old:"indicateurs vieux de {n} min",empty_ml:"Aucune anomalie ML récente",empty_ueba:"Aucun score UEBA récent",empty_geo:"Aucune donnée géo",empty_event:"Aucun événement",
  ent_tactics:"Tactiques",ent_techniques:"Techniques ATT&CK",ent_events:"Événements récents",ent_detn:"détections (7 j)",load_more:"Charger plus",events_shown:"événements affichés",id_unified:"Identité unifiée — {n} comptes liés (vue agrégée) :",
  inv_title:"Investigation — provenance & cartographie",inv_authmap:"Cartographie des sources d'authentification",inv_timeline:"Chronologie — réussis / échecs",inv_ips:"IP sources",inv_ips_hint:"— une réussite depuis l'étranger = à investiguer",inv_codes:"Codes de statut",inv_prov:"Provenance des détections",inv_presence:"Présence par source",inv_analyzing:"Analyse en cours…",inv_none:"Aucune donnée d'investigation pour cette entité",inv_winauth:"Authentification Windows (logons 4624/4625)",inv_logontypes:"Types de logon",inv_failreasons:"Motifs d'échec",k_logons:"logons",pal_evts:"évts",
  rep_title:"OMNITECH SECURITY — Rapport de posture SOC",rep_gen:"Généré le",rep_plat:"plateforme SIEM/XDR (Graylog + oms-xdr)",rep_k_inc:"Incidents critiques (7 j)",rep_k_det:"Détections (24 h)",rep_k_tech:"Techniques ATT&CK",rep_k_evt:"Événements (24 h)",rep_cov:"Couverture MITRE ATT&CK",rep_cov1:"techniques sur",rep_cov2:"tactiques couvertes. État du cluster de collecte :",rep_posture:"Posture opérationnelle",rep_robots:"Auto-supervision des robots d'analyse :",rep_oper:"opérationnels",rep_down:"en panne",rep_collect:"Couverture de collecte :",rep_sil1:"hôte(s) silencieux sur",rep_sil2:"attendus",rep_silh:"Hôtes muets :",rep_risk:"Entités à risque — scoring ML & UEBA",rep_mlanom:"Anomalies ML (IsolationForest)",rep_uebar:"Risque comportemental UEBA",rep_h_ent:"Entité",rep_h_score:"Score",rep_h_reason:"Motif principal",rep_h_factor:"Facteur",rep_topdet:"Top détections (7 jours)",rep_h_det:"Détection",rep_h_vol:"Volume",rep_recinc:"Incidents corrélés récents",rep_h_sev:"Sévérité",rep_h_title:"Titre",rep_noinc:"Aucun incident corrélé",rep_collsrc:"Sources de collecte (24 h)",rep_h_src:"Source",rep_foot:"Document généré automatiquement — démarche d'amélioration continue (ISO/IEC 27001:2022, clause 10). Preuve datée et reproductible.",leak_none:"Aucune source active (RansomLook tourne ; HIBP/Dehashed en attente de clés)",esc_ml:"Score ML",esc_ueba:"Score UEBA",risk_fused:"Risque fusionné · ML + UEBA + détections",risk_det:"Détections",risk_corrob:"signaux corroborés",risk_critical:"Critique",risk_high:"Élevé",risk_moderate:"Modéré",risk_low:"Faible",risk_minimal:"Minimal",g_title:"Guide d'action",g_what:"Ce que c'est",g_check:"À vérifier",g_remed:"Remédiation",g_correct:"Correction durable",g_none:"Pas de guide pour cette détection.",g_hint:"cliquer pour le guide d'action",g_show:"Guide d'action ▸",empty_det:"Aucune détection",
  k_attempts:"tentatives",k_success:"réussies",k_fail:"échecs",k_countries:"pays",k_ips:"IP sources",ch_ok:"Réussis",ch_ko:"Échecs",succ_suffix:"réussis",none_suffix:"0 réussi",
  case_status:"Statut du cas mis à jour.",case_disp:"Disposition enregistrée — le modèle de réduction des faux positifs s'ajustera.",case_assign:"Cas assigné.",case_note:"Note d'investigation ajoutée.",case_def:"Cas mis à jour.",opt_alltac:"Toutes tactiques",opt_allsrc:"Toutes sources",g_minvol:"Volume min.",g_leg_e:"Entité (utilisateur)",g_leg_t:"Technique ATT&CK",g_leg_w:"— épaisseur = volume"
 },
 en:{
  al_graph:"Graph of the relations between entities and ATT&CK techniques",al_globe:"World map of attack flows",globe_day:"☀ Day",globe_night:"☾ Night",t_helpclose:"Close (Esc)",al_helpclose:"Close the help",help_dens:"Density:",
  soar_t1:"IPs blocked at the firewall",soar_g1:"list read by the firewalls every 2 min · automatic release after 24 h",soar_t2:"Requests from the console",soar_g2:"logged · processed in under a minute",soar_t3:"Latest SOAR decisions",soar_g3:"blocks, unblocks, exclusions",ops_t1:"Platform versions",ops_g1:"automatic updates on Sunday 04:30 · pinned series",h_inp:"Collection per input",h_inp_g:"all data received · volume · last message · fields",adm_only:"Reserved for SOC administrators.",nav_kpi:"Indicators",nav_modules:"Environment",nav_soar:"SOAR — blocks",nav_ops:"SIEM operations",cad_pause:"⏸ Paused",nav_overview:"Overview",nav_incidents:"Incidents",nav_detections:"Detections",nav_attack:"ATT&CK",nav_graph:"ATT&CK graph",nav_twin:"Attack paths",twin_loading:"Loading attack paths…",nav_ems:"Endpoint (EMS)",ems_loading:"Loading endpoint telemetry…",nav_network:"Network & Infra",net_loading:"Loading network & infra activity…",nav_deploy:"Deployment",dep_loading:"Loading the deployment center…",nav_globe:"World map",globe_threat:"threat",globe_traffic:"traffic",globe_topc:"Top countries · threats",globe_period:"Analysis period",globe_live:"Live flows",nav_leaks:"Leaks & Dark Web",nav_health:"Health & Collection",nav_report:"Report",nav_playbooks:"Playbooks",pb_title:"Response playbooks",pb_sub:"action guide per detection, grouped by ATT&CK tactic",pb_search:"Search a detection, technique, keyword…",pb_none:"No matching detection.",nav_entities:"Entities",ent_pgt:"Entity search",ent_pgs:"accounts & machines — unified 360° dossier",ent_ph:"AD account, email, or machine name…",ent_topu:"Most active accounts",ent_topm:"Most active machines",ent_res:"Results",ent_nores:"No entity found.",tl_title:"Unified timeline",tl_sub:"— detections + auth failures, by date",tl_ok:"success",tl_fail:"failed",maint_title:"Maintenance required",watch_on:"Watched",watch_off:"Watch",watch_hint:"Add/remove from watchlist",watch_added:"Added to watchlist",watch_removed:"Removed from watchlist",watch_section:"Watchlist",
  cluster_ok:"Console connected",dens_comfort:"Comfort",dens_compact:"Compact",
  al_search:"Search and navigation (Ctrl or Cmd + K)",al_later:"Later",t_acct:"Account and preferences",al_cv_tac:"Detections by tactic",al_cv_det:"Most frequent detections",al_cv_src:"Detections by source",al_tactic:"Tactic",t_csv:"Export as CSV",t_thr_only:"Threats only",t_recenter:"Recenter / show all",al_p_modules:"Pages of your environment",al_p_kpi:"SOC indicators",al_p_admin:"SOC administration",al_bnav:"Quick access (mobile)",al_detail:"Detail sheet",al_pal_dialog:"Search and navigation",al_pal_input:"Search for a page or an entity",al_main_nav:"Main navigation",al_refresh:"Refresh data",al_density:"Toggle display density",t_fresh:"Data freshness",t_cad:"Automatic refresh rate",al_cad:"Refresh rate",t_app:"App, notifications and settings",al_app:"App, notifications and settings",al_menuclose:"Close the menu",al_incq:"Filter incidents",al_incsort:"Sort incidents",al_bulk:"Bulk actions",al_cts:"Detections curve over 24 hours",ml_none:"No activity",ml_low:"Low",ml_mid:"Moderate",ml_high:"High",ml_note:"— cell = covered technique · colour = event volume (7d)",al_help:"Open help and keyboard shortcuts",al_logout:"Sign out",al_lang:"Change language (FR/EN)",
  t_search:"Search (Ctrl/Cmd+K)",t_refresh:"Refresh now",t_help:"Help and shortcuts (press ?)",t_logout:"Sign out",t_lang:"Language: English — click for Français",
  login_intro:"Security operations center",login_account:"Graylog account",login_password:"Password",login_signin:"Sign in",
  card_sentinel:"OMNI Sentinel — Proactive posture",tag_sentinel:"attack twin · click",
  card_det24:"Detections (24h)",tag_perhour:"per hour",card_tactics:"ATT&CK tactics",tag_7d:"7d",card_topdet:"Top detections",card_sources:"Sources",
  card_mlanom:"ML anomalies",tag_mlanom:"anomaly detection · click for details",card_uebarisk:"UEBA risk",tag_uebarisk:"behavioral score · 24h",
  ov_more:"More details",card_topent:"Top risk entities",tag_topent:"7d · fused risk · click",card_live:"Live feed",card_geo:"External source geography",tag_geo:"7d · FortiGate GeoIP",
  card_incidents:"Correlated incidents",card_matrix:"MITRE ATT&CK matrix",tag_matrix:"coverage × activity (7d)",card_graph:"ATT&CK graph",tag_graph:"entities ↔ ATT&CK techniques (7d)",
  card_leaksrc:"Monitored leak sources",tag_leaksrc:"30d · RansomLook / HIBP / Dehashed / GitHub",card_collect:"Collection sources (24h)",tag_collect:"volume · last event",card_dark:"Silent hosts (go‑dark)",tag_dark:"silent > 26h · to check",card_posture:"Posture report",
  ph_detsearch:"🔎 Search (tag, entity, technique, message…)",btn_reset:"Reset",btn_csv:"⤓ CSV",ph_gsearch:"🔎 Focus an entity…",btn_print:"Print / PDF",ph_palette:"Search / navigate…  (pages, entities)",
  help_title:"Help & shortcuts",help_sub:"SOC console — OMNITECH SECURITY",
  empty_waiting:"Waiting for events…",live_retry:"Live feed interrupted, retrying…",age_old:"indicators {n} min old",empty_ml:"No recent ML anomaly",empty_ueba:"No recent UEBA score",empty_geo:"No geo data",empty_event:"No event",
  ent_tactics:"Tactics",ent_techniques:"ATT&CK techniques",ent_events:"Recent events",ent_detn:"detections (7d)",load_more:"Load more",events_shown:"events shown",id_unified:"Unified identity — {n} linked accounts (aggregated view):",
  inv_title:"Investigation — provenance & map",inv_authmap:"Authentication source map",inv_timeline:"Timeline — success / failure",inv_ips:"Source IPs",inv_ips_hint:"— a success from abroad = investigate",inv_codes:"Status codes",inv_prov:"Detection provenance",inv_presence:"Presence by source",inv_analyzing:"Analyzing…",inv_none:"No investigation data for this entity",inv_winauth:"Windows authentication (4624/4625 logons)",inv_logontypes:"Logon types",inv_failreasons:"Failure reasons",k_logons:"logons",pal_evts:"events",
  rep_title:"OMNITECH SECURITY — SOC Posture Report",rep_gen:"Generated on",rep_plat:"SIEM/XDR platform (Graylog + oms-xdr)",rep_k_inc:"Critical incidents (7d)",rep_k_det:"Detections (24h)",rep_k_tech:"ATT&CK techniques",rep_k_evt:"Events (24h)",rep_cov:"MITRE ATT&CK coverage",rep_cov1:"techniques across",rep_cov2:"tactics covered. Collection cluster state:",rep_posture:"Operational posture",rep_robots:"Analysis-robot self-monitoring:",rep_oper:"operational",rep_down:"down",rep_collect:"Collection coverage:",rep_sil1:"silent host(s) of",rep_sil2:"expected",rep_silh:"Silent hosts:",rep_risk:"At-risk entities — ML & UEBA scoring",rep_mlanom:"ML anomalies (IsolationForest)",rep_uebar:"UEBA behavioral risk",rep_h_ent:"Entity",rep_h_score:"Score",rep_h_reason:"Main reason",rep_h_factor:"Factor",rep_topdet:"Top detections (7 days)",rep_h_det:"Detection",rep_h_vol:"Volume",rep_recinc:"Recent correlated incidents",rep_h_sev:"Severity",rep_h_title:"Title",rep_noinc:"No correlated incidents",rep_collsrc:"Collection sources (24h)",rep_h_src:"Source",rep_foot:"Automatically generated document — continual improvement (ISO/IEC 27001:2022, clause 10). Dated, reproducible evidence.",leak_none:"No active source (RansomLook running; HIBP/Dehashed awaiting keys)",esc_ml:"ML score",esc_ueba:"UEBA score",risk_fused:"Fused risk · ML + UEBA + detections",risk_det:"Detections",risk_corrob:"corroborated signals",risk_critical:"Critical",risk_high:"High",risk_moderate:"Moderate",risk_low:"Low",risk_minimal:"Minimal",g_title:"Action guide",g_what:"What it is",g_check:"To check",g_remed:"Remediation",g_correct:"Lasting fix",g_none:"No guidance for this detection.",g_hint:"click for the action guide",g_show:"Action guide ▸",empty_det:"No detection",
  k_attempts:"attempts",k_success:"successful",k_fail:"failures",k_countries:"countries",k_ips:"source IPs",ch_ok:"Successful",ch_ko:"Failures",succ_suffix:"successful",none_suffix:"0 successful",
  case_status:"Case status updated.",case_disp:"Disposition saved — the false-positive reduction model will adjust.",case_assign:"Case assigned.",case_note:"Investigation note added.",case_def:"Case updated.",opt_alltac:"All tactics",opt_allsrc:"All sources",g_minvol:"Min. volume",g_leg_e:"Entity (user)",g_leg_t:"ATT&CK technique",g_leg_w:"— width = volume"
 }
};
function t(k){const v=(I18N[LANG]||{})[k];return v!==undefined?v:((I18N.fr||{})[k]!==undefined?I18N.fr[k]:k);}
function applyI18n(){
  document.querySelectorAll("[data-i18n]").forEach(e=>e.textContent=t(e.getAttribute("data-i18n")));
  document.querySelectorAll("[data-i18n-ph]").forEach(e=>e.setAttribute("placeholder",t(e.getAttribute("data-i18n-ph"))));
  document.querySelectorAll("[data-i18n-al]").forEach(e=>e.setAttribute("aria-label",t(e.getAttribute("data-i18n-al"))));
  document.querySelectorAll("[data-i18n-t]").forEach(e=>e.setAttribute("title",t(e.getAttribute("data-i18n-t"))));
}
function updateLangBtn(){const b=$("#langLab");if(b)b.textContent=(LANG==="fr"?"EN":"FR");const g=$("#langBtn");if(g)g.setAttribute("title",t("t_lang"));}
function setLang(l){LANG=l;socLsSet("soc_lang",l);document.documentElement.lang=l;applyI18n();
  const cur=((document.querySelector("#nav a.on")||{}).dataset||{}).p||"overview";
  const tt=$("#ptitle");if(tt)tt.textContent=(titles[LANG]||titles.fr)[cur];setDesc(cur);
  const hb=$("#helpBody");if(hb){hb.dataset.built="";hb.innerHTML="";if(typeof buildHelp==="function"&&$("#help")&&$("#help").classList.contains("on"))buildHelp();}
  if(typeof loadAll==="function")loadAll();updateLangBtn();}

// auth
function login(e){e.preventDefault();if(login.busy)return;login.busy=1;const EN=LANG==="en",er=$("#lerr"),fb=e.target&&e.target.querySelector?e.target.querySelector("button"):null;if(fb)fb.disabled=true;if(er)er.textContent="";
  fetch(API+"/login",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({username:u.value,password:p.value})})
   .then(r=>{if(r.ok)return start();
    er.textContent=r.status===429?(EN?"Too many attempts. Wait a few minutes before trying again.":"Trop de tentatives. Attendez quelques minutes avant de réessayer."):r.status>=500?(EN?"The service is unavailable. Try again shortly.":"Service momentanément indisponible. Réessayez dans un instant."):(EN?"Invalid credentials":"Identifiants invalides");})
   .catch(()=>{er.textContent=EN?"Network error":"Erreur réseau";}).finally(()=>{login.busy=0;if(fb)fb.disabled=false;});}
function logout(){fetch(API+"/logout",{method:"POST",credentials:"same-origin"}).then(()=>location.reload(),()=>{
  toastWarn(LANG==="en"?"Sign-out could not be confirmed: the session may still be open. On a shared computer, close the browser.":"Déconnexion non confirmée : la session peut rester ouverte. Sur un poste partagé, fermez le navigateur.",{ttl:6000});setTimeout(()=>location.reload(),6000);});}
function start(){$("#login").style.display="none";$("#app").style.display="grid";
  document.documentElement.lang=LANG;applyI18n();updateLangBtn();
  const tt=$("#ptitle");if(tt)tt.textContent=(titles[LANG]||titles.fr).overview;setDesc("overview");
  document.body.classList.add("firstload");loadAll().then(()=>{try{deepLink();}catch(e){}});startLive();startRefresh();
  j("/guidance").then(r=>{GUIDANCE=r.guidance||{};}).catch(()=>{});}

// nav
const titles={
  fr:{modules:"Modules de votre environnement",kpi:"Indicateurs SOC",admin:"Administration SOC",soar:"SOAR — Blocages pare-feu",ops:"Exploitation du SIEM",overview:"Vue d'ensemble",incidents:"Incidents",detections:"Détections",entities:"Recherche d'entités",attack:"MITRE ATT&CK",graph:"Graphe ATT&CK",twin:"Chemins d'attaque — exposition",ems:"Endpoint — FortiClient EMS",network:"Réseau & Infra — Aruba / Linux / DNS",deploy:"Déploiement / Agents",globe:"Carte mondiale — Flux temps réel",leaks:"Fuites & Dark Web",health:"Santé & Collecte",report:"Rapport",playbooks:"Playbooks de réponse",interactions:"Réponse et interactions",dlp:"Fuites de données (DLP)"},
  en:{modules:"Environment modules",kpi:"SOC indicators",admin:"SOC administration",soar:"SOAR — Firewall blocks",ops:"SIEM operations",overview:"Overview",incidents:"Incidents",detections:"Detections",entities:"Entity search",attack:"MITRE ATT&CK",graph:"ATT&CK graph",twin:"Attack paths — exposure",ems:"Endpoint — FortiClient EMS",network:"Network & Infra — Aruba / Linux / DNS",deploy:"Deployment / Agents",globe:"World map — Live flows",leaks:"Leaks & Dark Web",health:"Health & Collection",report:"Report",playbooks:"Response playbooks",interactions:"Response and interactions",dlp:"Data leakage (DLP)"}};
const PDESC={
 fr:{
  modules:"<b>Votre environnement</b> — les modules (sources de journaux, intégrations) adaptés à votre installation, avec leur état.",
  kpi:"<b>Indicateurs du SOC</b> — délais de prise en charge et de clôture, volumes et tendances, pour suivre l'efficacité de la surveillance.",
  overview:"<b>Posture en un coup d'œil</b> — indicateurs clés, activité des dernières 24 h, tactiques ATT&CK et flux d'événements en temps réel. Chaque indicateur est cliquable.",
  incidents:"<b>File des incidents corrélés</b> — chaque incident regroupe plusieurs détections en kill-chain. Cliquez pour le traiter : statut, assignation, notes d'investigation.",
  detections:"<b>Toutes les détections taguées (24 h)</b> — filtrez par tactique ATT&CK ou par source ; cliquez une ligne pour la fiche complète de l'entité concernée.",
  attack:"<b>Matrice MITRE ATT&CK</b> — chaque cellule est une technique que vous détectez, colorée selon le volume d'activité réel. Le rouge signale une forte activité à investiguer.",
  graph:"<b>Graphe ATT&CK</b> — relie les utilisateurs aux techniques qu'ils ont déclenchées. Taille du nœud = volume, couleur = tactique. Cliquez un nœud bleu pour la fiche entité.",
  twin:"<b>Chemins d'attaque (oms-graph)</b> — reconstruit passivement, depuis les ouvertures de session, comment un poste compromis mène aux joyaux (DC, PKI, Veeam, ESET…). La <b>carte</b> suit chaque route ; les <b>violations de tiering</b> donnent la cause racine (comptes d'administration Tier 0 utilisés sur des postes) ; les <b>chokepoints</b> disent où corriger en premier. Défensif, lecture passive.",
  ems:"<b>Endpoint — FortiClient EMS</b> — télémétrie des postes via FortiClient EMS (syslog TLS) : <b>malware</b> détecté par l'AV, <b>vulnérabilités</b> critiques, <b>protection désactivée</b>, et l'activité par type/poste. Les événements apparaissent au fur et à mesure que les postes remontent.",
  network:"<b>Réseau & Infra</b> — sources on-prem ajoutées au SIEM : <b>switches Aruba</b> (échecs d'auth admin, changements de config, port-security, sessions — avec l'IP cliente), <b>serveurs Linux</b> (SSH/sudo/compte/fichiers sensibles) et <b>DNS</b> (modifs manuelles d'enregistrement sur le DC). L'activité bénigne (ports up/down, STP) est affichée pour le contexte ; les détections de sécurité ressortent.",
  deploy:"<b>Déploiement / Agents</b> — enrôlez n'importe quel hôte en une commande : un <b>one-liner</b> à copier (Windows <code>irm … | iex</code>, Linux <code>curl … | sudo bash</code>) qui vérifie les prérequis et converge (idempotent), ou le <b>téléchargement direct</b> des fichiers. Chaque bloc indique les prérequis et si le SIEM voit déjà l'hôte. Intégrité par CA TOFU + SHA256.",
  globe:"<b>Carte mondiale</b> — globe 3D des flux géolocalisés <b>monde → OMNITECH</b> (3, 12, 24, 48 ou 72 h) : chaque arc est un flux réel, <b style=\"color:#e5484d\">rouge = menace</b> (échec d'auth, blocage WAF, deny FortiGate…), <b style=\"color:#4cc2cf\">cyan = trafic</b>. Survolez un arc pour le détail ; le panneau liste les pays attaquants et les flux en direct. Données GeoIP réelles sur les IP publiques.",
  leaks:"<b>Fuites & Dark Web</b> — surveille les sites d'extorsion ransomware (RansomLook), les comptes exposés (HIBP/Dehashed) et le code public (GitHub).",
  health:"<b>Santé de la collecte</b> — volume et fraîcheur de chaque source. Une source qui décroche = angle mort, alerté automatiquement (preuve ISO A.8.15).",
  report:"<b>Rapport de posture</b> — synthèse exécutive imprimable (PDF) pour la direction et l'audit ISO. Bouton « Imprimer / PDF » en haut à droite.",
  playbooks:"<b>Playbooks de réponse</b> — pour chaque détection : ce que c'est, comment trier (vrai/faux positif), comment remédier et corriger durablement. Cherchez, ou parcourez par tactique ATT&CK.",
  entities:"<b>Recherche d'entités</b> — cherchez n'importe quel compte ou machine et ouvrez son <b>dossier 360°</b> : identité unifiée (comptes liés), authentifications, logons, détections, chronologie et guides d'action. Ou parcourez les plus actifs."
 },
 en:{
  modules:"<b>Your environment</b> — the modules (log sources, integrations) matching your installation, with their status.",
  kpi:"<b>SOC indicators</b> — handling and closing times, volumes and trends, to follow how well monitoring performs.",
  overview:"<b>Posture at a glance</b> — key indicators, last-24h activity, ATT&CK tactics and a real-time event feed. Every indicator is clickable.",
  incidents:"<b>Correlated incident queue</b> — each incident groups several detections into a kill-chain. Click to handle it: status, assignment, investigation notes.",
  detections:"<b>All tagged detections (24h)</b> — filter by ATT&CK tactic or by source; click a row for the full entity profile.",
  attack:"<b>MITRE ATT&CK matrix</b> — each cell is a technique you detect, colored by real activity volume. Red flags high activity to investigate.",
  graph:"<b>ATT&CK graph</b> — links users to the techniques they triggered. Node size = volume, color = tactic. Click a blue node for the entity profile.",
  twin:"<b>Attack paths (oms-graph)</b> — passively rebuilt from logon telemetry: how a compromised workstation leads to the crown jewels (DC, PKI, Veeam, ESET…). The <b>map</b> follows each route; <b>tiering violations</b> give the root cause (Tier 0 admin accounts used on workstations); <b>chokepoints</b> say what to fix first. Defensive, passive read.",
  ems:"<b>Endpoint — FortiClient EMS</b> — endpoint telemetry via FortiClient EMS (syslog TLS): <b>malware</b> caught by the AV, critical <b>vulnerabilities</b>, <b>protection disabled</b>, and activity by type/host. Events appear as endpoints report in.",
  network:"<b>Network & Infra</b> — on-prem sources added to the SIEM: <b>Aruba switches</b> (admin auth failures, config changes, port-security, sessions — with the client IP), <b>Linux servers</b> (SSH/sudo/account/file tampering) and <b>DNS</b> (manual record changes on the DC). Benign activity (port up/down, STP) is shown for context; security detections stand out.",
  globe:"<b>World map</b> — 3D globe of geolocated flows <b>world → OMNITECH</b> (3, 12, 24, 48 or 72 h): each arc is a real flow, <b style=\"color:#e5484d\">red = threat</b> (auth failure, WAF block, FortiGate deny…), <b style=\"color:#4cc2cf\">cyan = traffic</b>. Hover an arc for detail; the panel lists attacking countries and live flows. Real GeoIP data on public IPs.",
  deploy:"<b>Deployment / Agents</b> — enroll any host with one command: a copy-paste <b>one-liner</b> (Windows <code>irm … | iex</code>, Linux <code>curl … | sudo bash</code>) that checks prerequisites and converges (idempotent), or <b>direct download</b> of the files. Each block lists prerequisites and whether the SIEM already sees the host. Integrity via CA TOFU + SHA256.",
  leaks:"<b>Leaks & Dark Web</b> — monitors ransomware extortion sites (RansomLook), exposed accounts (HIBP/Dehashed) and public code (GitHub).",
  health:"<b>Collection health</b> — volume and freshness of each source. A source going dark = blind spot, alerted automatically (ISO A.8.15 evidence).",
  report:"<b>Posture report</b> — printable executive summary (PDF) for management and ISO audit. “Print / PDF” button at top right.",
  playbooks:"<b>Response playbooks</b> — for each detection: what it is, how to triage (true/false positive), how to remediate and harden. Search, or browse by ATT&CK tactic.",
  entities:"<b>Entity search</b> — search any account or machine and open its <b>360° dossier</b>: unified identity (linked accounts), authentications, logons, detections, timeline and action guides. Or browse the most active."
 }
};
function pageFail(sel,page){return e=>{if(e==="auth"){location.reload();return;}
  const w=$(sel);if(!w||typeof window.socErrBox!=="function")return;
  w.innerHTML='<div class="card">'+window.socErrBox(LANG==="en"?"Data unavailable":"Données indisponibles","goNav('"+page+"')")+'</div>';};}
function loadFail(what){return e=>{if(e==="auth"){location.reload();return;}
  toastErr((LANG==="en"?"Could not load the ":"Impossible de charger le ")+what+(LANG==="en"?". Open the page again to retry.":". Rouvrez la page pour réessayer."));};}
// Texte lisible pour une erreur de l'API (statut HTTP + code renvoyé) ; le détail technique reste dans le journal serveur
function socErrText(status,code){const EN=LANG==="en";const c=String(code||"");
  if(status===401)return EN?"session expired":"session expirée";
  if(status===403||c==="forbidden")return EN?"your role does not allow this action":"votre rôle ne permet pas cette action";
  if(status===429||c==="rate_limited")return EN?"too many requests, wait a moment":"trop de demandes, patientez un instant";
  if(status===404||c==="not found")return EN?"item not found":"élément introuvable";
  if(c==="search_unavailable"||c==="kpi_unavailable")return EN?"data source unavailable":"source de données indisponible";
  if(status>=500)return EN?"server error, try again later":"erreur du serveur, réessayez plus tard";
  if(status===400)return EN?"invalid request":"requête invalide";
  return EN?"unexpected error":"erreur inattendue";}
window.socErrText=socErrText;
function setDesc(pg){if($("#pdesc"))$("#pdesc").innerHTML=(PDESC[LANG]||PDESC.fr)[pg]||"";}
document.querySelectorAll("#nav a").forEach(a=>a.onclick=()=>{
  document.querySelectorAll("#nav a").forEach(x=>x.classList.toggle("on",x===a));
  const pg=a.dataset.p; document.querySelectorAll(".page").forEach(s=>s.classList.toggle("on",s.id==="p-"+pg));globeRun();
  $("#ptitle").textContent=(titles[LANG]||titles.fr)[pg];setDesc(pg);
  if(pg==="graph"){loadScript("/soc/cytoscape.min.js").then(()=>j("/graph")).then(g=>{renderGraph(g);gPopulate();setTimeout(applyGraphFilter,80);}).catch(loadFail(LANG==="en"?"ATT&CK graph":"graphe ATT&CK"));}
  if(pg==="report"){j("/report").then(r=>renderReport(r)).catch(loadFail(LANG==="en"?"report":"rapport"));}
  if(pg==="playbooks"){var s=$("#pbSearch");renderPlaybooks(s?s.value:"");}
  if(pg==="entities"){loadEntities();}
  if(pg==="twin"){j("/attack-graph").then(d=>renderTwin(d)).catch(pageFail("#twinWrap","twin"));}
  if(pg==="ems"){j("/fortiems").then(d=>renderEms(d)).catch(pageFail("#emsWrap","ems"));}
  if(pg==="network"){j("/network").then(d=>renderNetwork(d)).catch(pageFail("#netWrap","network"));}
  if(pg==="deploy"){j("/deploy").then(d=>renderDeploy(d)).catch(pageFail("#depWrap","deploy"));}
  if(pg==="soar"&&window.loadSoar){loadSoar();}
  if(pg==="ops"&&window.loadOps){loadOps();}
  socPageRefresh(pg);
  if(pg==="globe"){const gw=$("#globeCanvas");if(gw&&!window.Globe)gw.innerHTML='<div class="muted" style="position:absolute;inset:0;display:grid;place-items:center">'+(LANG==="en"?"Loading the 3D map…":"Chargement de la carte 3D…")+'</div>';
    loadGlobe();}});
document.querySelectorAll("#nav a").forEach((a,i)=>{if(i<9)a.title=(LANG==="en"?"Shortcut ":"Raccourci ")+(i+1);});
function renderEms(d){const w=$("#emsWrap");if(!w)return;d=d||{};const EN=LANG==="en";
  const sc=s=>s==="critique"?"var(--sev-critical)":s==="eleve"?"var(--sev-high)":"var(--sev-medium)";
  const K=(v,l,col)=>'<div class="kpi '+(col||'cy')+'"><div class="lab">'+l+'</div><div class="val mono">'+(v||0).toLocaleString("fr")+'</div></div>';
  let H='<div class="card"><h3><svg class="svi"><use href="#i-cpu"></use></svg> '+(EN?"Endpoint telemetry (FortiClient EMS)":"Télémétrie endpoint (FortiClient EMS)")+'<span class="tag">'+(d.days||7)+'j · syslog TLS</span></h3>'
    +'<div class="grid kpis">'+K(d.malware,(EN?"malware":"malware"),(d.malware?'red':'cy'))+K(d.vuln,(EN?"critical vuln":"vuln. critiques"),(d.vuln?'amb':'cy'))+K(d.av_off,(EN?"protection off":"protection off"),(d.av_off?'red':'cy'))+K(d.total,(EN?"events":"événements"),'cy')+'</div></div>';
  if(!d.total){H+='<div class="card"><p class="muted">'+(EN?"No FortiClient EMS event yet — events appear as endpoints report (AV, vulnerabilities, status). Ingestion is live (TLS).":"Aucun événement FortiClient EMS pour l'instant — ils apparaissent au fur et à mesure (AV, vulnérabilités, statut). L'ingestion est active (TLS).")+'</p></div>';w.innerHTML=H;return;}
  // top sous-types + top postes (2 colonnes)
  H+='<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">';
  const st=d.subtypes||[];const sm=st.length?st[0].n:1;
  H+='<div class="card"><h3>'+(EN?"Event types":"Types d'événements")+'</h3><div class="feed">'+st.map(x=>'<div class="frow" style="display:flex;align-items:center;gap:8px"><span class="mono" style="min-width:36px;text-align:right;color:var(--cy)">'+x.n+'</span><span class="bar" style="height:7px;border-radius:4px;background:var(--chart-1);width:'+Math.max(8,Math.round(100*x.n/sm))+'%;display:inline-block"></span> '+esc(x.k)+'</div>').join('')+'</div></div>';
  const ht=d.hosts||[];
  H+='<div class="card"><h3>'+(EN?"Top endpoints":"Top postes")+'</h3><div class="feed">'+ht.map(x=>'<div class="frow" data-onclick="openEntity(\''+_jsq(x.host)+'\',\''+_jsq(x.host)+'\')" title="'+(EN?"Open dossier":"Dossier")+'" style="cursor:pointer;display:flex;gap:8px"><span class="mono" style="min-width:36px;text-align:right;color:var(--cy)">'+x.n+'</span> '+esc(x.host)+'</div>').join('')+'</div></div>';
  H+='</div>';
  // événements récents
  const ev=d.events||[];
  H+='<div class="card"><h3>'+(EN?"Recent events":"Événements récents")+'</h3><div class="feed">'+ev.map(e=>'<div class="frow" style="border-left:3px solid '+(e.tag?sc(e.sev):"var(--border)")+';padding-left:8px">'
    +'<div style="display:flex;align-items:center;gap:8px"><span class="ts" style="color:var(--dim);font-size:11px">'+(e.ts?esc(socTime(e.ts)):'')+'</span>'+(e.tag?'<span class="chip">'+nice(e.tag)+'</span>':'<span class="muted" style="font-size:11px">'+esc(e.subtype||'')+'</span>')+(e.host?' <b style="font-size:12px">'+esc(e.host)+'</b>':'')+(e.threat?' <span style="color:var(--sev-critical);font-size:12px">'+esc(e.threat)+'</span>':'')+'</div>'
    +'<div class="muted" style="font-size:12px;margin-top:2px">'+esc((e.msg||'').slice(0,140))+'</div></div>').join('')+'</div></div>';
  w.innerHTML=H;}
function renderNetwork(d){const w=$("#netWrap");if(!w)return;d=d||{};const EN=LANG==="en";
  const A=d.aruba||{},L=d.linux||{},N=d.dns||{};
  /* 21/12/2026 : un total de 10 000 sans « total_exact » est le plafond de la requête, pas un total : affiché « ≥ 10 000 » */
  const capped=v=>!d.total_exact&&v===10000;
  const K=(v,l,col)=>'<div class="kpi '+(col||'cy')+'"><div class="lab">'+l+'</div><div class="val mono"'+(capped(v)?' title="'+(EN?"Query ceiling: the real total is higher":"Plafond de la requête : le total réel est plus élevé")+'"':'')+'>'+(capped(v)?"≥ ":"")+(v||0).toLocaleString("fr")+'</div></div>';
  const secCount=o=>(o.tags||[]).reduce((s,x)=>s+x.n,0);
  const totalSec=secCount(A)+secCount(L)+secCount(N);
  let H='<div class="card"><h3><svg class="svi"><use href="#i-network"></use></svg> '+(EN?"Network & infrastructure":"Réseau & infrastructure")+'<span class="tag">'+(d.days||7)+(EN?'d · Aruba / Linux / DNS':'j · Aruba / Linux / DNS')+'</span></h3>'
    +'<div class="grid kpis">'
    +K(A.switches_seen,(EN?"Aruba switches":"switches Aruba"),'cy')
    +K(A.total,(EN?"switch events":"events switch"),'cy')
    +K(L.total,(EN?"Linux events":"events Linux"),'cy')
    +K(N.total,(EN?"DNS events":"events DNS"),'cy')
    +K(totalSec,(EN?"security detections":"détections sécurité"),(totalSec?'amb':'cy'))
    +'</div></div>';
  const tagFeed=(tags)=>tags&&tags.length? tags.map(x=>'<div class="frow" style="display:flex;gap:8px;align-items:center"><span class="chip">'+nice(x.k)+'</span><span class="mono" style="color:var(--cy)">'+(x.n||0).toLocaleString("fr")+'</span></div>').join('') : '<div class="muted" style="font-size:12px">'+(EN?"no security detection":"aucune détection")+'</div>';
  const hostFeed=(hosts)=>hosts&&hosts.length? hosts.map(x=>'<div class="frow" style="display:flex;gap:8px"><span class="mono" style="min-width:30px;text-align:right;color:var(--cy)">'+(x.n||0).toLocaleString("fr")+'</span> '+esc(x.k)+'</div>').join('') : '<div class="muted" style="font-size:12px">—</div>';
  const srcCard=(title,o)=>'<div class="card"><h3>'+title+'<span class="tag">'+(capped(o.total)?"≥ ":"")+(o.total||0).toLocaleString("fr")+(EN?' ev':' év')+'</span></h3>'
    +'<div class="muted" style="font-size:11px;margin-bottom:6px;text-transform:uppercase;letter-spacing:.5px">'+(EN?"Detections":"Détections")+'</div>'+tagFeed(o.tags)
    +'<div class="muted" style="font-size:11px;margin:10px 0 6px;text-transform:uppercase;letter-spacing:.5px">'+(EN?"Top hosts":"Top hôtes")+((o.hosts_total>(o.hosts||[]).length)?' ('+(o.hosts||[]).length+(EN?' of ':' sur ')+o.hosts_total.toLocaleString("fr")+')':'')+'</div>'+hostFeed(o.hosts)+'</div>';
  H+='<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(260px,1fr))">'
    +srcCard((EN?"Aruba switches":"Switches Aruba"),A)+srcCard("Linux",L)+srcCard("DNS (DC)",N)+'</div>';
  const subs=A.subsystems||[],sm=subs.length?subs[0].n:1,cli=A.clients||[];
  if(subs.length||cli.length){
    H+='<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">';
    if(subs.length)H+='<div class="card"><h3>'+(EN?"Aruba — subsystems":"Aruba — sous-systèmes")+'</h3><div class="feed">'+subs.map(x=>'<div class="frow" style="display:flex;align-items:center;gap:8px"><span class="mono" style="min-width:36px;text-align:right;color:var(--cy)">'+x.n+'</span><span class="bar" style="height:7px;border-radius:4px;background:var(--chart-1);width:'+Math.max(8,Math.round(100*x.n/sm))+'%;display:inline-block"></span> '+esc(x.k)+'</div>').join('')+'</div></div>';
    if(cli.length)H+='<div class="card"><h3>'+(EN?"Aruba — client IPs (sessions/auth)":"Aruba — IP clientes (sessions/auth)")+'</h3><div class="feed">'+cli.map(x=>'<div class="frow" style="display:flex;gap:8px"><span class="mono" style="min-width:36px;text-align:right;color:var(--cy)">'+x.n+'</span> '+esc(x.k)+'</div>').join('')+'</div></div>';
    H+='</div>';
  }
  const ev=A.events||[];
  if(ev.length){
    H+='<div class="card"><h3>'+(EN?"Aruba — recent activity":"Aruba — activité récente")+'</h3><div class="feed">'+ev.map(e=>'<div class="frow" style="border-left:3px solid '+(e.tag?"var(--sev-high)":"var(--border)")+';padding-left:8px">'
      +'<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"><span class="ts" style="color:var(--dim);font-size:11px">'+(e.ts?esc(socTime(e.ts)):'')+'</span>'
      +(e.tag?'<span class="chip">'+nice(e.tag)+'</span>':(e.sub?'<span class="muted" style="font-size:11px">'+esc(e.sub)+'</span>':''))
      +(e.sw?' <b style="font-size:12px">'+esc(e.sw)+'</b>':'')
      +(e.client?' <span style="color:var(--accent);font-size:12px">← '+esc(e.client)+'</span>':'')
      +(e.port?' <span class="muted" style="font-size:11px">port '+esc(e.port)+'</span>':'')+'</div>'
      +'<div class="muted" style="font-size:12px;margin-top:2px">'+esc((e.msg||'').slice(0,150))+'</div></div>').join('')+'</div></div>';
  }
  if(!A.total&&!L.total&&!N.total)H='<div class="card"><p class="muted">'+(EN?"No network/infra event yet.":"Aucun événement réseau/infra pour l'instant.")+'</p></div>';
  w.innerHTML=H;}
function copyTxt(btn,txt){try{navigator.clipboard.writeText(txt).then(function(){var o=btn.getAttribute("data-l")||btn.textContent;btn.setAttribute("data-l",o);btn.textContent=(LANG==="en"?"Copied ✓":"Copié ✓");setTimeout(function(){btn.textContent=o;},1400);});}catch(e){}}
function _kb(n){n=n||0;return n>=1048576?(n/1048576).toFixed(1)+" Mo":n>=1024?(n/1024).toFixed(0)+" Ko":n+" o";}
function renderDeploy(d){const w=$("#depWrap");if(!w)return;d=d||{};const EN=LANG==="en";
  const S=d.siem||{},P=(S.ports||{}),E=d.enrolled||{},AR=d.artifacts||[];
  const BTN='display:inline-block;padding:4px 9px;margin:2px 4px 2px 0;border:1px solid var(--bd);border-radius:6px;background:var(--card);color:var(--cy);font-size:12px;cursor:pointer;text-decoration:none';
  const K=(v,l)=>'<div class="kpi cy"><div class="lab">'+l+'</div><div class="val mono">'+(typeof v==="number"?v.toLocaleString("fr"):esc(v))+'</div></div>';
  const winN=(E.windows||[]).length,linN=(E.linux||[]).length,aruN=(E.aruba||[]).length;
  let H='<div class="card"><h3><svg class="svi"><use href="#i-doc"></use></svg> '+(EN?"Host enrollment center":"Centre d'enrôlement des hôtes")+'<span class="tag">'+esc(S.fqdn||"")+'</span></h3>'
    +'<div class="grid kpis">'+K(AR.length,(EN?"artifacts":"artefacts"))+K(winN,(EN?"Windows seen":"Windows vus"))+K(linN,(EN?"Linux seen":"Linux vus"))+K(aruN,(EN?"Aruba seen":"Aruba vus"))+'</div>'
    +'<div class="muted" style="font-size:12px;margin-top:8px">SIEM '+esc(S.ip||"")+' · Windows '+(P.windows||5044)+' (Beats TLS) · Linux '+(P.linux||1519)+' (syslog) · Aruba '+(P.aruba||1520)+' · console '+(P.console||443)+'</div></div>';
  const block=(title,icon,oneliner,files,prereq,hosts,note)=>{
    const dls=(files||[]).map(f=>'<a style="'+BTN+'" href="/kit/'+encodeURIComponent(f)+'" download>'+esc(f)+'</a>').join('');
    const seen=(hosts||[]).length;
    const seenTag=note?('<span class="tag">'+esc(note)+'</span>')
      :('<span class="tag" style="border-color:'+(seen?'var(--ok)':'var(--border-strong)')+';color:'+(seen?'var(--ok)':'var(--text-2)')+'">'+(seen?seen+(EN?' enrolled':' enrôlés'):(EN?'none yet':'aucun'))+'</span>');
    let h='<div class="card"><h3>'+(icon?'<svg class="svi"><use href="#'+icon+'"></use></svg> ':'')+esc(title)+seenTag+'</h3>';
    if(oneliner)h+='<div style="display:flex;gap:8px;align-items:center;background:var(--surface-sunken);border:1px solid var(--bd);padding:8px;border-radius:6px;margin:4px 0"><code style="flex:1;overflow:auto;white-space:nowrap;color:var(--text);font-size:12px">'+esc(oneliner)+'</code><button style="'+BTN+'" data-onclick="copyTxt(this,'+JSON.stringify(oneliner).replace(/"/g,'&quot;')+')">'+(EN?"Copy":"Copier")+'</button></div>';
    if(dls)h+='<div style="margin:8px 0 4px">'+dls+'</div>';
    if(prereq)h+='<div class="muted" style="font-size:12px">'+(EN?"Prerequisites":"Prérequis")+' : '+esc(prereq)+'</div>';
    if(seen){const last=hosts[0].last?(' · '+(EN?"last":"dern.")+' '+esc(socTime(hosts[0].last))):'';
      h+='<div class="muted" style="font-size:11px;margin-top:4px">'+esc(hosts.slice(0,6).map(x=>x.host).join(', '))+(hosts.length>6?'…':'')+last+'</div>';}
    return h+'</div>';};
  const win='irm https://'+(S.fqdn||"")+'/kit/install.ps1 | iex';
  const lin='curl -fsSL https://'+(S.fqdn||"")+'/kit/install.sh | sudo bash -s -- '+(S.ip||"");
  H+='<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(330px,1fr))">';
  H+=block("Windows (Winlogbeat + Sysmon + audit)","i-cpu",win,
        ["install.ps1","Install-OmniSiem-NinjaOne.ps1","winlogbeat.yml","sysmonconfig-omnitech.xml","audit-baseline.csv","omnitech-rootca.pem"],
        "Admin, PowerShell 5.1+, 64-bit, TCP 5044+443",E.windows);
  H+=block("Linux — Debian / Ubuntu","i-network",lin,["install.sh","omnitech-rootca.pem"],
        "root/sudo, rsyslog, TCP 1519",E.linux);
  H+=block("Linux — RHEL / Rocky / SUSE","i-network",lin,["install.sh"],
        "root/sudo, dnf/zypper, rsyslog, TCP 1519",E.linux);
  H+=block("Switch Aruba (AOS-S)","i-network",null,null,
        "syslog → "+(S.ip||"")+" UDP/TCP 1520 : logging "+(S.ip||""),E.aruba,(EN?"reference":"référence"));
  H+='</div>';
  if(AR.length){
    H+='<div class="card"><h3>'+(EN?"Artifacts & integrity (SHA-256)":"Artefacts & intégrité (SHA-256)")+'<span class="tag">/kit/SHA256SUMS</span></h3><div class="feed">'
      +AR.map(a=>'<div class="frow" style="display:flex;gap:10px;align-items:center;font-size:12px"><a style="'+BTN+'" href="/kit/'+encodeURIComponent(a.name)+'" download>'+esc(a.name)+'</a><span class="muted mono">'+_kb(a.size)+'</span><span class="mono" style="color:var(--dim);overflow:hidden;text-overflow:ellipsis;flex:1" title="'+esc(a.sha256)+'">'+esc((a.sha256||'').slice(0,24))+'…</span></div>').join('')
      +'</div></div>';
  }
  w.innerHTML=H;}
let GLOBE=null,_GD=null,GLOBE_MEN=false,GLOBE_CC="";
let GLOBE_HOURS=3,GLOBE_REQUEST=0;
try{const saved=Number(localStorage.getItem("soc.globe.hours"));if([3,12,24,48,72].includes(saved))GLOBE_HOURS=saved;}catch(_){}
function setGlobeHours(hours){
  if(![3,12,24,48,72].includes(hours))return;
  GLOBE_HOURS=hours;try{localStorage.setItem("soc.globe.hours",String(hours));}catch(_){}
  loadGlobe();
}
async function loadGlobe(){
  const request=++GLOBE_REQUEST,hours=GLOBE_HOURS,status=$("#globeStatus"),stage=$("#p-globe");
  document.querySelectorAll("[data-globe-hours]").forEach(button=>button.setAttribute("aria-pressed",String(Number(button.dataset.globeHours)===hours)));
  if(stage)stage.setAttribute("aria-busy","true");
  if(status)status.textContent=LANG==="en"?"Loading selected period…":"Chargement de la période choisie…";
  try{
    await loadScript("/soc/globe.gl.min.js");
    const data=await j("/geo-flows?hours="+hours);
    if(request!==GLOBE_REQUEST)return true;
    if(data.hours!==hours)throw new Error("Unexpected map time window");
    renderGlobe(data);return true;
  }catch(_){
    if(request!==GLOBE_REQUEST)return true;
    _GD=null;if(GLOBE)GLOBE.arcsData([]).pointsData([]);
    ["#globeKpis","#globeTop","#globeFeed"].forEach(id=>{const el=$(id);if(el)el.textContent="—";});
    const tag=$("#globeWindow");if(tag)tag.textContent=hours+" h";
    if(status)status.textContent=LANG==="en"?"Map unavailable. Refresh to retry.":"Carte indisponible. Actualisez pour réessayer.";
    return false;
  }finally{if(request===GLOBE_REQUEST&&stage)stage.setAttribute("aria-busy","false");}
}
const NO_FLAG_EMOJI=/Windows/i.test(navigator.userAgent||"");
function _ccflag(cc){if(NO_FLAG_EMOJI||!cc||cc.length!==2)return"";try{return String.fromCodePoint.apply(null,[...cc.toUpperCase()].map(c=>0x1F1E6+c.charCodeAt(0)-65));}catch(e){return"";}}
function _globeArcs(){const d=_GD||{};const OMS=d.oms||{lat:45.585,lng:5.274};
  let A=(d.arcs||[]);if(GLOBE_MEN)A=A.filter(a=>a.kind==="menace");
  return A.map(a=>{const dim=GLOBE_CC&&a.cc!==GLOBE_CC;const men=a.kind==="menace";
    return {startLat:a.lat,startLng:a.lng,endLat:OMS.lat,endLng:OMS.lng,_k:a.kind,_n:a.n,_t:a.threat,_cc:a.cc,_src:a.src,_dim:dim,
      color:dim?['rgba(120,140,165,0)','rgba(120,140,165,.10)']:(men?['rgba(229,72,77,0)','rgba(229,72,77,.95)']:['rgba(76,194,207,0)','rgba(76,194,207,.5)'])};});}
function _globePts(){const d=_GD||{};const OMS=d.oms||{lat:45.585,lng:5.274};
  let A=(d.arcs||[]);if(GLOBE_MEN)A=A.filter(a=>a.kind==="menace");
  const pts=A.map(a=>({lat:a.lat,lng:a.lng,_n:a.n,_cc:a.cc,color:(GLOBE_CC&&a.cc!==GLOBE_CC)?'#3a4658':(a.kind==="menace"?'#e5484d':'#4cc2cf'),size:Math.min(.85,Math.log10((a.n||1)+1)*.16)}));
  pts.push({lat:OMS.lat,lng:OMS.lng,color:'#22d3ee',size:1.0,_oms:1,_cc:'OMS'});return pts;}
function globeApply(){if(GLOBE)GLOBE.arcsData(_globeArcs()).pointsData(_globePts());}
function renderGlobe(d){d=d||{};const el=$("#globeCanvas");if(!el||!window.Globe)return;const EN=LANG==="en";_GD=d;
  const OMS=d.oms||{lat:45.585,lng:5.274,label:"OMNITECH"};
  if(!GLOBE){
    GLOBE=Globe()(el)
      .backgroundColor('rgba(0,0,0,0)')
      .globeImageUrl('/soc/earth-night.jpg').bumpImageUrl('/soc/earth-topology.png')
      .showAtmosphere(true).atmosphereColor('#3a6f93').atmosphereAltitude(.2)
      .arcColor('color').arcDashLength(.45).arcDashGap(.6).arcDashInitialGap(()=>Math.random())
      .arcDashAnimateTime(1400).arcStroke(a=>a._dim?0.18:(a._k==="menace"?0.55:0.28)).arcAltitudeAutoScale(.45)
      .pointColor('color').pointAltitude(p=>p._oms?0.04:0.008).pointRadius('size').pointResolution(6)
      .ringColor(()=>t=>'rgba(34,211,238,'+(1-t)+')').ringMaxRadius(5).ringPropagationSpeed(2.2).ringRepeatPeriod(1100)
      .onArcHover(a=>globeHover(a,EN))
      .onArcClick(a=>{if(!a)return;GLOBE_CC=(GLOBE_CC===a._cc)?"":a._cc;GLOBE.pointOfView({lat:a.startLat,lng:a.startLng,altitude:1.6},900);globeApply();globeRail(_GD,EN);})
      .onPointClick(p=>{if(p&&GLOBE)GLOBE.pointOfView({lat:p.lat,lng:p.lng,altitude:p._oms?2.2:1.4},900);});
    const _fit=()=>{const s=el.parentElement;if(s&&GLOBE){GLOBE.width(s.clientWidth).height(s.clientHeight);}};
    _fit();setTimeout(_fit,200);setTimeout(_fit,700);
    GLOBE.pointOfView({lat:OMS.lat,lng:OMS.lng,altitude:2.4},0);
    if(GLOBE.controls){const c=GLOBE.controls();c.autoRotate=!(window.matchMedia&&matchMedia("(prefers-reduced-motion: reduce)").matches);c.autoRotateSpeed=.36;c.enableDamping=true;c.minDistance=200;c.maxDistance=600;}
    window.addEventListener("resize",_fit);
  }
  GLOBE._oms=OMS;
  GLOBE.ringsData([]);
  globeApply();globeRail(d,EN);globeRun();}
// Le rendu 3D ne tourne que si la page Carte est affichée et l'onglet visible (batterie, GPU)
function globeRun(){try{if(!GLOBE||!GLOBE.pauseAnimation)return;const a=document.querySelector("#nav a.on");
  if(!document.hidden&&a&&a.dataset.p==="globe"){const s=$("#globeCanvas");const p=s&&s.parentElement;if(p&&p.clientWidth)GLOBE.width(p.clientWidth).height(p.clientHeight);GLOBE.resumeAnimation();}
  else GLOBE.pauseAnimation();}catch(e){}}
document.addEventListener("visibilitychange",globeRun);
let GLOBE_DAY=false;
function globeToggleDay(){if(!GLOBE)return;GLOBE_DAY=!GLOBE_DAY;
  GLOBE.globeImageUrl(GLOBE_DAY?'/soc/earth-blue-marble.jpg':'/soc/earth-night.jpg');
  const b=document.getElementById('globeDayBtn');if(b){const k=GLOBE_DAY?"globe_night":"globe_day";b.setAttribute("data-i18n",k);b.textContent=t(k);}}
function globeMenace(){GLOBE_MEN=!GLOBE_MEN;const b=document.getElementById('globeMenBtn');if(b)b.classList.toggle('on',GLOBE_MEN);globeApply();}
function globeReset(){GLOBE_CC="";globeApply();if(GLOBE&&GLOBE._oms)GLOBE.pointOfView({lat:GLOBE._oms.lat,lng:GLOBE._oms.lng,altitude:2.4},900);if(_GD)globeRail(_GD,LANG==="en");}
function globeHover(a,EN){const h=$("#globeHover");if(!h)return;if(!a){h.style.display="none";return;}
  h.style.display="block";
  h.innerHTML='<b>'+_ccflag(a._cc)+' '+esc(a._cc||'?')+'</b> &rarr; OMNITECH<br><span class="mono">'+(a._n||0).toLocaleString("fr")+'</span> '+(EN?"flows":"flux")
    +' · <span style="color:#e5484d" class="mono">'+(a._t||0).toLocaleString("fr")+'</span> '+(EN?"threats":"menaces")+(a._src?' · '+esc(a._src):'');}
function globeRail(d,EN){const T=d.totals||{};
  const hours=d.hours||3,tag=$("#globeWindow"),status=$("#globeStatus");
  if(tag)tag.textContent=hours+" h";
  if(status)status.textContent=(EN?"Geolocated events over ":"Événements géolocalisés sur ")+hours+(EN?" h. Up to 150 locations, 12 countries and 16 latest threats. KPIs cover all matching events.":" h. Jusqu’à 150 positions, 12 pays et les 16 dernières menaces. Les compteurs couvrent tous les événements correspondants.");
  const K=(v,l,col)=>'<div class="kpi '+(col||'cy')+'" style="padding:13px 15px"><div class="lab">'+l+'</div><div class="val mono" style="font-size:25px">'+(v||0).toLocaleString("fr")+'</div></div>';
  if($("#globeKpis"))$("#globeKpis").innerHTML=K(T.menace,(EN?"threats · ":"menaces · ")+hours+" h",(T.menace?'red':'cy'))+K(T.flux,(EN?"flows · ":"flux · ")+hours+" h",'cy');
  const top=d.top_countries||[],mx=top.length?top[0].n:1;
  if($("#globeTop"))$("#globeTop").innerHTML=top.map(c=>{const on=GLOBE_CC===c.cc;
    return '<div data-onclick="globeFocusCC(\''+_jsq(c.cc)+'\')" title="Focus" style="display:flex;align-items:center;gap:8px;margin:5px 0;cursor:pointer;padding:2px 5px;border-radius:6px;'+(on?'background:rgba(229,72,77,.12)':'')+'">'
    +'<span class="gflag" style="width:20px">'+_ccflag(c.cc)+'</span><span style="width:26px" class="mono">'+esc(c.cc)+'</span>'
    +'<span style="flex:1;height:7px;border-radius:4px;background:linear-gradient(90deg,#e5484d,#7a1f27);width:'+Math.max(6,Math.round(100*c.n/mx))+'%;opacity:'+(on?1:.82)+'"></span>'
    +'<span class="mono" style="color:var(--cy);min-width:54px;text-align:right">'+c.n.toLocaleString("fr")+'</span></div>';}).join('')||'<div class="muted">—</div>';
  let rec=d.recent||[];if(GLOBE_CC)rec=rec.filter(e=>e.cc===GLOBE_CC);
  const foc=GLOBE_CC?'<div style="display:flex;align-items:center;gap:6px;margin-bottom:7px"><span class="chip" style="background:rgba(229,72,77,.16);color:#e5484d;border-color:rgba(229,72,77,.32)">'+_ccflag(GLOBE_CC)+' '+esc(GLOBE_CC)+' · focus</span><button class="gctrl-btn" style="padding:1px 8px" data-onclick="globeReset()">✕</button></div>':'';
  if($("#globeFeed"))$("#globeFeed").innerHTML=foc+(rec.map(e=>'<div style="border-left:2px solid #e5484d;padding-left:8px;margin:7px 0">'
    +'<div style="display:flex;gap:7px;align-items:center"><span class="gflag">'+_ccflag(e.cc)+'</span><b style="font-size:12px">'+nice(e.what||'')+'</b><span style="margin-left:auto;color:var(--dim);font-size:11px" class="mono">'+esc(e.ts?e.ts.slice(0,19).replace('T',' ')+' UTC':'')+'</span></div>'
    +'<div class="muted mono" style="font-size:11px;margin-top:2px">'+esc(e.ip||'')+(e.city&&e.city!=="N/A"?' · '+esc(e.city):'')+' · '+esc(e.src||'')+'</div></div>').join('')||'<div class="muted">'+(EN?"no flow for this country":"aucun flux pour ce pays")+'</div>');}
function globeFocusCC(cc){GLOBE_CC=(GLOBE_CC===cc)?"":cc;
  if(GLOBE_CC&&_GD){const a=(_GD.arcs||[]).find(x=>x.cc===cc);if(a&&GLOBE)GLOBE.pointOfView({lat:a.lat,lng:a.lng,altitude:1.6},900);}
  globeApply();if(_GD)globeRail(_GD,LANG==="en");}
function renderPlaybooks(q){const body=$("#pbBody");if(!body)return;
  if(!Object.keys(GUIDANCE).length){j("/guidance").then(r=>{GUIDANCE=r.guidance||{};renderPlaybooks(q);}).catch(()=>{});return;}
  q=(q||"").trim().toLowerCase();
  const groups={};
  Object.keys(GUIDANCE).forEach(tag=>{const g=GUIDANCE[tag];
    const hay=(tag+" "+(g.name||"")+" "+(g.technique||"")+" "+(g.tactic||"")+" "+(g.ce_que_cest||"")+" "+(g.remediation||"")).toLowerCase();
    if(q&&hay.indexOf(q)<0)return;
    const tac=g.tactic||"Autre";(groups[tac]=groups[tac]||[]).push(tag);});
  const tacs=Object.keys(groups).sort((a,b)=>((a==="Autre")-(b==="Autre"))||a.localeCompare(b));
  if(!tacs.length){body.innerHTML='<div class="muted gpad">'+t("pb_none")+'</div>';return;}
  /* 21/12/2026 : groupes et fiches repliés (un seul groupe ouvert au départ, tous ouverts pendant une recherche) ; une phrase de résumé par fiche */
  const nTot=tacs.reduce((s,k)=>s+groups[k].length,0);
  body.innerHTML=tacs.map((tac,gi)=>{
    const items=groups[tac].sort().map(tag=>{const g=GUIDANCE[tag];const one=(g.ce_que_cest||"").replace(/\s+/g," ").trim();
      return '<details class="pbcard"'+(q&&nTot<=3?' open':'')+'><summary class="pbhd"><b>'+nice(tag)+'</b>'+(g.technique?'<span class="srcb">'+esc(g.technique)+'</span>':'')+(g.severity?'<span class="pbsev '+esc(g.severity)+'">'+esc(g.severity)+'</span>':'')+(one?'<span class="pbsum">'+esc(one.length>120?one.slice(0,120)+"…":one)+'</span>':'')+'</summary>'+guidanceBlock(tag)+'</details>';}).join("");
    const lab=tac==="Autre"?socT("Hors ATT&CK (exploitation du SIEM et de l'infrastructure)","Outside ATT&CK (SIEM and infrastructure operations)"):tac;
    return '<details class="pbgrp"'+((q||gi===0)?' open':'')+'><summary class="pbtac" style="border-color:'+(TACCOL[tac]||"#39507a")+';color:'+(TACCOL[tac]||"#9fb2cf")+'">'+esc(lab)+' · '+groups[tac].length+'</summary>'+items+'</details>';
  }).join("");}

// charts
function socT(fr,en){return LANG==="en"?en:fr;}
/* chart.min.js (~200 Ko) n'est plus bloquant dans <head> : chargé à la première courbe (loadScript, app-loader.js). */
function socLight(){return document.documentElement.getAttribute("data-theme")==="light";}
function socCss(n,f){try{return(getComputedStyle(document.documentElement).getPropertyValue(n)||"").trim()||f;}catch(e){return f;}}
// Couleurs des graphiques : relues du thème actif (clair : texte --mut, grille sombre légère)
function chartDefaults(){if(!window.Chart)return;if(!chartDefaults.done){chartDefaults.done=1;Chart.defaults.font.family="Segoe UI";}
  Chart.defaults.color=socLight()?socCss("--mut","#55627a"):"#7c8aa6";Chart.defaults.borderColor=socLight()?"rgba(23,32,46,.14)":"rgba(255,255,255,.05)";}
chartDefaults();
const charts={};
try{new MutationObserver(()=>{chartDefaults();Object.keys(charts).forEach(k=>{try{charts[k].update("none");}catch(e){}});}).observe(document.documentElement,{attributes:true,attributeFilter:["data-theme"]});}catch(e){}
function mk(id,cfg){if(!$("#"+id))return;
  if(!window.Chart){if(typeof loadScript==="function")loadScript("/soc/chart.min.js").then(function(){chartDefaults();if(window.Chart)mk(id,cfg);},function(){});return;}
  chartDefaults();
  // Actualisation silencieuse : même type de graphique sur le même canvas -> mise à jour des données, sans recréation ni animation
  const old=charts[id],cv=$("#"+id);
  if(old&&old.canvas===cv&&old.config&&old.config.type===cfg.type){old.data=cfg.data;old.options=cfg.options;old.update("none");return;}
  if(old)old.destroy();charts[id]=new Chart(cv,cfg);}
const noLeg={plugins:{legend:{display:false}}};
/* Lot G (22/12/2026) : en affichage épuré, les courbes et colonnes sont dessinées par app-charts.js (SVG) à côté du canevas masqué ;
   l'affichage classique garde Chart.js, inchangé. */
let LAST_TS=null;const INVTL={};
function scHost(cv){const box=cv.parentNode;let h=box.querySelector(":scope > .sc-host");if(!h){h=document.createElement("div");h.className="sc-host";box.insertBefore(h,cv.nextSibling);}return h;}
function scHostOff(id){const cv=$("#"+id);if(!cv)return;const h=cv.parentNode.querySelector(":scope > .sc-host");if(h)h.remove();}
function scOn(){return !!(window.socChart&&window.socChart.enabled());}
function invTlChart(id,tl){INVTL[id]=tl;const cv=$("#"+id);if(!cv)return;
  if(scOn()){if(charts[id]){try{charts[id].destroy();}catch(e){}delete charts[id];}
    const lab=x=>{const m=/^\d{4}-(\d\d)-(\d\d)/.exec(x.t||"");return m?m[2]+"/"+m[1]:String(x.t||"").slice(5);};
    window.socChart.columns(scHost(cv),{aria:t("inv_timeline"),
      cols:tl.map(x=>({label:lab(x),title:String(x.t||""),parts:[{v:x.ok,tone:"ok",name:t("ch_ok")},{v:x.ko,tone:"bad",name:t("ch_ko")}]})),
      legend:[{tone:"ok",name:t("ch_ok")},{tone:"bad",name:t("ch_ko")}]});return;}
  scHostOff(id);
  mk(id,{type:"bar",data:{labels:tl.map(x=>(x.t||"").slice(5)),datasets:[
    {label:t("ch_ok"),data:tl.map(x=>x.ok),backgroundColor:socCss("--ok","#34d399"),stack:"s"},
    {label:t("ch_ko"),data:tl.map(x=>x.ko),backgroundColor:socCss("--sev-critical","#f87171"),stack:"s"}]},
    options:{maintainAspectRatio:false,plugins:{legend:{labels:{boxWidth:10,font:{size:10}}}},
      scales:{x:{stacked:true,grid:{display:false}},y:{stacked:true,beginAtZero:true}}}});}
document.addEventListener("soc:ui",function(){try{if(LAST_TS)renderTs(LAST_TS);Object.keys(INVTL).forEach(function(id){if($("#"+id))invTlChart(id,INVTL[id]);});}catch(e){}});

async function loadAll(opts){
  const page=opts&&opts.page||null,navOnly=!!(page&&opts.minAge!=null);
  const sc=window.socScope||"behavior";
  /* 23/12/2026 : une réponse demandée pour une portée quittée entre-temps n'est plus dessinée (elle s'affichait sous le titre de la nouvelle portée). */
  const inScope=show=>d=>{if((window.socScope||"behavior")===sc)show(d);};
  const all=[
    // 21/12/2026 : indicateurs en objets distincts (/overview-stats) ; courbe, tactiques et top suivent la portée choisie
    ["/overview-stats","",k=>renderKpis(k),"#kpis"],["/timeseries","?scope="+sc,inScope(ts=>renderTs(ts))],["/by-tactic","?scope="+sc,inScope(tac=>renderTac(tac))],
    ["/top-detections","?scope="+sc,inScope(det=>renderDet(det))],["/top-sources","",src=>renderSrc(src)],["/case-groups","",inc=>renderCases(inc)],
    ["/attack-matrix","",mtx=>renderMatrix(mtx.matrix)],["/health","",h=>{window.SOC_HEALTH={d:h,at:Date.now()};renderHealth(h);},"health"],["/risk","",r=>renderRisk(r),"risk"]];
  const parts=all.filter(x=>wantRead(x[0],opts)).map(x=>[x[0]+x[1],x[2],x[3],x[0]]);
  const tail=[["/leaks2",l=>renderLeaks(l)],["/kpi-trend",t=>{KTREND_FROM=t.data_from||null;renderKpiTrend(t.trend);}],
    ["/geo",g=>renderGeo(g)],["/attack-graph",a=>renderSentinelPosture(a)]].filter(x=>wantRead(x[0],opts));
  const needTodo=!!window.loadTodo&&(!page||page==="overview"),needGlobe=!navOnly&&!!$("#p-globe")&&$("#p-globe").classList.contains("on");
  if(page&&!parts.length&&!tail.length&&!(navOnly?false:needTodo)&&!needGlobe)return;
  // Actualisation automatique : silencieuse (aucune icône qui tourne toutes les minutes).
  QUIET_RELOAD=!!(opts&&opts.quiet)&&!document.body.classList.contains("firstload");
  RELOADING=true;if(!QUIET_RELOAD)setSpin(true);tickUpd();
  let completed=false,cachedAt=0;
  try{
    // Chaque bloc s'affiche dès que sa lecture répond : un point d'API lent ne bloque plus toute la page,
    // et une lecture en échec n'affiche « indisponible » que pour son propre bloc.
    const out=await Promise.all(parts.map(([u,show,,base])=>j(u).then(d=>{show(d);READ_OK[base]=Date.now();return {ok:true,d:d};}).catch(e=>({ok:false,e:e}))));
    if(out.some(x=>x.e==="auth"))throw"auth";
    if(!page||page==="detections")loadDetections();
    const cachedTimes=out.filter(x=>x.ok).map(x=>(x.d&&x.d._socCachedAt)||0).filter(Boolean);
    cachedAt=cachedTimes.length?Math.min(...cachedTimes):0;
    const ages=out.filter(x=>x.ok&&x.d&&typeof x.d.age_s==="number").map(x=>x.d.age_s);if(ages.length||!page)DATA_AGE=Math.max(0,...ages);
    const failed=parts.filter((p,i)=>!out[i].ok);
    failed.forEach(p=>{if(p[2])renderUnavailable(p[2]);});
    if(needGlobe&&!await loadGlobe())throw new Error("Map refresh failed");
    if(failed.length)throw new Error("SIEM partial refresh: "+failed.map(p=>p[0]).join(","));
    completed=true;
    tail.forEach(([u,show])=>j(u).then(d=>{show(d);READ_OK[u]=Date.now();}).catch(()=>{}));
    if(needTodo)loadTodo();
    // /graph et /report : charges a l'ouverture de leur onglet (cf. routeur #nav) -
    // evite de relancer le graphe lourd + la matrice 300-termes toutes les 60 s.
  }catch(e){if(e==="auth"||!(e&&e.message&&e.message.indexOf("SIEM partial refresh")===0))renderUnavailable();if(e==="auth"){toastWarn(LANG==="en"?"Session expired — signing in to the SOC console again…":"Session expirée — reconnexion à la console SOC…",{title:"Session",sticky:true});setTimeout(()=>location.reload(),1200);}else{toastNet();}}
  finally{
    RELOADING=false;QUIET_RELOAD=false;setSpin(false);document.body.classList.remove("firstload");
    document.body.classList.toggle("data-stale",!completed||!!cachedAt);
    if(completed&&!cachedAt){LAST_REFRESH_FAILED=false;markUpdated();}
    else{LAST_REFRESH_FAILED=true;tickUpd();}
    document.dispatchEvent(new CustomEvent("soc:data-state",{detail:{ok:completed&&!cachedAt,cachedAt:cachedAt,lastSuccess:UPD_AT}}));
    if(NAV_PENDING){const pg=NAV_PENDING;NAV_PENDING=null;setTimeout(()=>socPageRefresh(pg),0);}
  }
}
/* 24/12/2026 (qualité console) : actualisation ciblée.
   Avant, chaque cycle (60 s) relisait les 16 points d'API quelle que soit la page affichée. Désormais une lecture n'est refaite que si la
   page visible l'affiche ; les lectures lourdes ou lentes à changer (classements sur 7 jours par tactique, source et détection, tendance des indicateurs,
   pays, posture Sentinel) gardent un âge minimal. Le premier chargement, le bouton « Actualiser » et le changement de langue lisent tout.
   À l'ouverture d'une page, ses lectures sont refaites si elles ont plus de 20 s. Les incidents (titre de l'onglet, notifications) sont lus partout. */
const READ_PLAN={"/overview-stats":{p:["overview"]},"/timeseries":{p:["overview"]},"/risk":{p:["overview"]},
  "/by-tactic":{p:["overview"],age:180000},"/top-sources":{p:["overview"],age:180000},"/top-detections":{p:["overview"],age:180000},"/kpi-trend":{p:["overview"],age:300000},
  "/geo":{p:["overview"],age:300000},"/attack-graph":{p:["overview"],age:300000},
  "/case-groups":{p:["*"]},"/attack-matrix":{p:["attack"]},"/health":{p:["health"]},"/leaks2":{p:["leaks"]}};
const READ_OK={};
let NAV_PENDING=null;
function wantRead(url,opts){
  const pl=READ_PLAN[url];if(!pl||!opts||!opts.page)return true;
  if(pl.p.indexOf("*")<0&&pl.p.indexOf(opts.page)<0)return false;
  return Date.now()-(READ_OK[url]||0)>=(opts.minAge!=null?opts.minAge:(pl.age||0));
}
function socCurPage(){const a=document.querySelector("#nav a.on");return a&&a.getAttribute("data-p")||"overview";}
function socPageRefresh(pg){if(!pg)return;if(RELOADING){NAV_PENDING=pg;return;}loadAll({quiet:true,page:pg,minAge:20000});}
let TOPE=[];let MLT=[];let GUIDANCE={};
function toggleG(id){const e=$("#"+id);if(e)e.style.display=e.style.display==="none"?"block":"none";}
function guidanceBlock(tag){const g=GUIDANCE[tag];
  if(!g||!(g.ce_que_cest||g.remediation))return '<div class="gpad muted">'+t("g_none")+'</div>';
  const row=(lbl,v,cls)=>v?`<div class="grow ${cls}"><span class="glbl">${lbl}</span><span class="gval">${esc(v)}</span></div>`:'';
  return '<div class="gcard">'+row(t("g_what"),g.ce_que_cest,"gw")+row(t("g_check"),g.a_verifier,"gc")+row(t("g_remed"),g.remediation,"gr")+row(t("g_correct"),g.correction,"gf")+'</div>';}
function guidanceForMitre(mitreStr){
  if(!mitreStr||!Object.keys(GUIDANCE).length)return "";
  const techs=(mitreStr+"").split(/[,;]/).map(s=>s.trim()).filter(Boolean);
  if(!techs.length)return "";
  const seen={},tags=[];
  Object.keys(GUIDANCE).forEach(tag=>{const tech=GUIDANCE[tag].technique;
    if(tech&&techs.indexOf(tech)>=0&&!seen[tech]){seen[tech]=1;tags.push(tag);}});
  if(!tags.length)return "";
  return `<div class="blk"><div class="lbl">${t("g_title")}</div>`+tags.map(tag=>`<div class="pbcard"><div class="pbhd"><b>${nice(tag)}</b><span class="srcb">${esc(GUIDANCE[tag].technique)}</span></div>${guidanceBlock(tag)}</div>`).join("")+`</div>`;}
// --- Page Entités : recherche comptes/machines -> dossier 360° ---
let ENTB={users:[],machines:[]},ENTS=[];
/* 22/12/2026 (lot E2) : en affichage épuré, huit entités par colonne, la raison principale du score en clair, le reste derrière « Afficher les autres » */
let entAll=false;
function entRender(){const E=LANG==="en",u=$("#entUsers"),m=$("#entMachines");if(!u||!m)return;
  const fill=(host,list,k)=>{
    if(!list.length){if(epureOn()&&typeof window.socEmpty==="function")socEmpty(host,{title:E?"No entity":"Aucune entité",text:E?"Nothing to show for the period.":"Rien à afficher sur la période."});else host.innerHTML='<div class="muted gpad">—</div>';return;}
    const cut=epureOn()&&!entAll&&list.length>8;
    host.innerHTML=list.slice(0,cut?8:list.length).map((e,i)=>entRow(e,k,i)).join("")+(cut?`<button type="button" class="stb entmore" data-onclick="socEntAll()">${E?"Show the other ":"Afficher les "}${list.length-8}${E?"":" autres"}</button>`:"");};
  fill(u,ENTB.users||[],'u');fill(m,ENTB.machines||[],'m');}
window.socEntAll=function(){entAll=true;entRender();};
document.addEventListener("soc:ui",()=>{const p=$("#p-entities");if(p&&p.classList.contains("on"))entRender();});
function loadEntities(){loadWatchlist();j("/entities").then(d=>{ENTB=d||{users:[],machines:[]};entRender();}).catch(()=>{});}
function entWhy(e){const r=e&&e.risk;if(!r||!r.main||!epureOn())return "";const E=LANG==="en",sc=r.score||0;
  if(sc<15)return E?"Nothing notable":"Rien de notable";
  return {ml:E?"Unusual behaviour (ML)":"Comportement inhabituel (ML)",ueba:E?"Behavioural risk (UEBA)":"Risque comportemental (UEBA)",detection:sc>=60?(E?"Serious recent detections":"Détections graves récentes"):(E?"Recent detections":"Détections récentes")}[r.main]||"";}
let WATCHL=[];
function loadWatchlist(){var w=$("#entWatch");if(!w)return;
  j("/watchlist").then(d=>{WATCHL=(d&&d.watchlist)||[];
    w.innerHTML=WATCHL.length?('<div class="lbl2">'+ic("eyeoff")+' '+t("watch_section")+' ('+WATCHL.length+')</div>'+WATCHL.map((e,i)=>'<div class="entrow watchrow" data-onclick="openWatch('+i+')">'+rkChip(e.risk)+'<span class="entk">👁</span><span class="entn mono">'+esc(e.entity)+'</span>'+(e.note?'<span class="wnote" title="'+esc(e.note)+'">'+esc((e.note+"").slice(0,42))+'</span>':'')+'<span class="entn2 mono">'+esc((e.ts||"").slice(0,10))+'</span></div>').join("")):"";
  }).catch(()=>{});}
function openWatch(i){var e=WATCHL[i];if(e)openEntity(e.entity,((e.entity||"")+"").split("\\").pop());}
function toggleWatch(){var who=(ENT_CUR&&(ENT_CUR.full||ENT_CUR.label));if(!who)return;
  fetch(API+"/watch",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({entity:who,action:"toggle"})}).then(r=>{if(r.status===401)throw"auth";if(!r.ok)throw new Error("HTTP "+r.status);return r.json();}).then(r=>{
    if(!r||typeof r.watched!=="boolean")throw new Error("unexpected answer");   // 23/12/2026 : un refus ou une erreur n'est plus annoncé comme « Retirée de la surveillance »

    var b=$("#watchBtn");if(b){b.className="watchbtn"+(r.watched?" on":"");var sp=b.querySelector("span");if(sp)sp.textContent=r.watched?t("watch_on"):t("watch_off");}
    toast(r.watched?t("watch_added"):t("watch_removed"),"ok");loadWatchlist();
  }).catch(e=>{if(e==="auth"){location.reload();return;}
    toastErr(LANG==="en"?"The watchlist was not changed. Try again.":"La liste de surveillance n'a pas été modifiée. Réessayez.");});}
function rkChip(r){if(!r||r.score==null)return '';var c=r.score>=80?"rk-c":r.score>=60?"rk-h":r.score>=35?"rk-m":"rk-l";
  return '<span class="rkchip '+c+'" title="'+t("risk_"+(r.label||"minimal"))+' — '+t("risk_fused")+'">'+r.score+'</span>';}
function entRow(e,k,i){return '<div class="entrow" data-onclick="openEntB(\''+k+'\','+i+')">'+rkChip(e.risk)+'<span class="entk">'+(k==='m'?ic("cpu"):'👤')+'</span><span class="entn mono">'+esc(e.entity)+(e.watched?' <span class="weye" title="'+t("watch_on")+'">👁</span>':'')+'</span>'+(entWhy(e)?'<span class="entwhy">'+esc(entWhy(e))+'</span>':'')+'<span class="entn2 mono">'+((e.n||0).toLocaleString('fr'))+(epureOn()?' '+socT("dét.","det."):'')+'</span></div>';}
function openEntB(k,i){const e=(k==='m'?ENTB.machines:ENTB.users)[i];if(e)openEntity(e.entity,e.entity,20,k==='m'?"host":"user");}
function openEntS(i){const e=ENTS[i];if(e)openEntity(e.entity,e.entity,20,e.kind||"user");}
/* 23/12/2026 : une requête par pause de frappe (250 ms) et non par touche ; une réponse plus ancienne que la dernière saisie est ignorée. */
let ENT_Q_TOK=0,ENT_Q_TIMER=0;
function entSearchDo(q){q=(q||"").trim();const r=$("#entResults");if(!r)return;
  const tok=++ENT_Q_TOK;clearTimeout(ENT_Q_TIMER);
  if(q.length<2){r.innerHTML="";return;}
  ENT_Q_TIMER=setTimeout(()=>j("/entity-search?q="+encodeURIComponent(q)).then(d=>{if(tok!==ENT_Q_TOK)return;ENTS=d.results||[];
    r.innerHTML=ENTS.length?'<div class="lbl2">'+t("ent_res")+'</div>'+ENTS.map((e,i)=>'<div class="entrow" data-onclick="openEntS('+i+')"><span class="entk">'+(e.kind==='host'?ic("cpu"):'👤')+'</span><span class="entn mono">'+esc(e.entity)+'</span><span class="entn2 mono">'+(e.n||0).toLocaleString('fr')+' '+t("pal_evts")+'</span></div>').join(""):'<div class="muted gpad">'+t("ent_nores")+'</div>';
  }).catch(()=>{}),250);}
// --- Chronologie unifiée (timeline d'entité, dans le dossier) ---
function loadTimeline(who,kind){const w=$("#tlWrap");if(!w)return;w.innerHTML="";
  j("/entity-timeline?kind="+encodeURIComponent(kind||"user")+"&u="+encodeURIComponent(who)+"&days=14").then(d=>renderTimeline(w,d)).catch(()=>{if(w.isConnected)w.innerHTML='<div class="blk muted">'+(LANG==="en"?"Timeline unavailable.":"Chronologie indisponible.")+'</div>';});}
function renderTimeline(w,d){const items=(d&&d.items)||[];if(!w)return;if(!items.length){w.innerHTML="";return;}
  const row=x=>{let icon,cls,txt;
    if(x.kind==="detection"){cls="tl-"+(x.sev?sevClass(x.sev):"medium");icon=ic("warning");txt='<b>'+nice(x.label)+'</b> '+(x.tech?'<span class="srcb">'+esc(x.tech)+'</span>':'')+(x.src?'<span class="src">'+esc(x.src)+'</span>':'');}
    else if(x.kind==="m365"){cls=x.ok?"tl-ok":"tl-high";icon=ic("globe");txt='<b>M365</b> '+(x.ok?'<span style="color:var(--grn)">'+t("tl_ok")+'</span>':'<span style="color:var(--warn)">'+esc(x.detail||codeLabel(x.code))+'</span>')+' '+(x.ip?'<span class="mono">'+esc(x.ip)+'</span> '+(x.cc?flagOf(x.cc):''):'');}
    else {cls=x.ok?"tl-ok":"tl-high";icon=ic("alert");txt='<b>Windows</b> <span style="color:'+(x.ok?'var(--grn)':'var(--warn)')+'">'+t(x.ok?"tl_ok":"tl_fail")+'</span> '+(x.ip?'<span class="mono">'+esc(x.ip)+'</span>':'');}
    return '<div class="tlrow '+cls+'"><span class="tlt">'+ago(x.ts)+'</span><span class="tli">'+icon+'</span><span class="tlx">'+txt+'</span></div>';};
  w.innerHTML='<div class="blk"><div class="lbl">'+ic("bars")+' '+t("tl_title")+' <span class="muted" style="font-weight:400">'+t("tl_sub")+'</span></div><div class="tl">'+items.map(row).join("")+'</div></div>';
  if(window.bindSocEvidenceRows)bindSocEvidenceRows(w,items,".tlrow");}
function renderSentinelPosture(d){const c=$("#sentinelCard"),b=$("#sentinelBody");if(!c||!b||!d||d.error)return;
  const EN=LANG==="en";const jx=d.jewel_exposure||[];const minh=jx.length?jx[0].min_hops:null;
  const spof=(d.single_points_of_failure||[]).length;const chk=(d.chokepoints||[]).length;
  /* 22/12/2026 : libellés en toutes lettres, avec une phrase d'explication (le « ≤2 » disait « au plus 2 sauts » sans le dire) */
  const tile=(v,l,col,sub,tip)=>'<div class="kpi '+(col||'cy')+'" title="'+esc(tip)+'"><div class="lab">'+l+'</div><div class="val mono">'+v+'</div><div class="sub">'+esc(sub)+'</div></div>';
  b.innerHTML=tile(jx.length,(EN?"Crown jewels exposed":"Joyaux exposés"),jx.length?'red':'cy',
      EN?"critical systems reachable from a compromised workstation":"systèmes critiques atteignables depuis un poste compromis",
      EN?"Crown jewels (domain controllers, PKI, backup…) that an attacker could reach.":"Joyaux (contrôleurs de domaine, PKI, sauvegarde…) qu'un attaquant pourrait atteindre.")
    +tile(minh==null?'—':'≤'+minh,(EN?"Hops to the nearest jewel":"Sauts jusqu'au joyau le plus proche"),(minh!=null&&minh<=3)?'red':'amb',
      minh==null?(EN?"no jewel reachable":"aucun joyau atteignable"):(EN?"at most "+minh+" hop(s) from a foothold":"au plus "+minh+" saut(s) depuis un poste d'entrée"),
      EN?"Fewest steps an attacker needs from a first foothold to a crown jewel (the lower, the more urgent).":"Nombre minimal d'étapes entre un premier poste compromis et un joyau (plus il est bas, plus c'est urgent).")
    +tile(chk,(EN?"Chokepoints":"Points de passage"),'amb',
      EN?"nodes many attack paths go through":"nœuds où passent de nombreux chemins d'attaque",
      EN?"Chokepoints: securing them cuts the most attack paths.":"Points de passage obligés : les sécuriser coupe le plus de chemins d'attaque.")
    +tile(spof,(EN?"Single points of failure":"Points uniques"),spof?'red':'cy',
      EN?"one account or host the whole path depends on":"un seul compte ou poste dont dépend tout un chemin",
      EN?"Single points of failure on attack paths.":"Points uniques de défaillance sur les chemins d'attaque.");
  c.style.display="block";}
function renderUnavailable(which){
  const label=LANG==="en"?"Data unavailable":"Données indisponibles";
  const all=!which;
  if(all||which==="risk"){
    const threat=$("#threat");if(threat)threat.className="threat amb";
    const title=$("#tlabel");if(title)title.textContent=LANG==="en"?"UNAVAILABLE":"INDISPONIBLE";
    const subtitle=$("#tsub");if(subtitle)subtitle.textContent=label;
  }
  const ids=all?["#tstats","#topEnt","#mlTop","#uebaTop","#hkpis","#hsrc","#hdark","#hint"]:
    which==="risk"?["#tstats","#topEnt","#mlTop","#uebaTop"]:which==="health"?["#hkpis","#hsrc","#hdark","#hint"]:[];
  ids.forEach(id=>{const el=$(id);if(el){el.textContent=label;el.classList.add("data-unavailable");}});
  if(which&&which.charAt(0)==="#"){const el=$(which);if(el&&!el.children.length){el.textContent=label;el.classList.add("data-unavailable");}}
}
function renderRisk(d){d=d||{};
  if(!["CRITIQUE","ELEVE","SURVEILLE","NOMINAL"].includes(d.threat_level)){renderUnavailable("risk");throw new Error("Invalid risk response");}
  document.querySelectorAll(".data-unavailable").forEach(el=>el.classList.remove("data-unavailable"));
  const M={CRITIQUE:["red","Compromission probable — action immédiate"],ELEVE:["amb","Activité à traiter rapidement"],SURVEILLE:["blu","Signaux à surveiller"],NOMINAL:["grn","Aucune menace active"]};
  const m=M[d.threat_level]||M.NOMINAL;const threat=$("#threat");
  if(threat){threat.className="threat "+m[0];const EL={CRITIQUE:"CRITICAL",ELEVE:"HIGH",SURVEILLE:"WATCH",NOMINAL:"NOMINAL"},ES={CRITIQUE:"Probable compromise — act now",ELEVE:"Activity to handle promptly",SURVEILLE:"Signals to watch",NOMINAL:"No active threat"};$("#tlabel").textContent=LANG==="en"?(EL[d.threat_level]||d.threat_level):({CRITIQUE:"CRITIQUE",ELEVE:"ÉLEVÉ",SURVEILLE:"SURVEILLÉ",NOMINAL:"NOMINAL"}[d.threat_level]||d.threat_level||"NOMINAL");$("#tsub").textContent=LANG==="en"?"Threat level · "+(ES[d.threat_level]||""):"Niveau de menace · "+m[1];
    // Pas de doublon des KPI (deja dans la rangee canonique) : on pointe l'entite prioritaire.
    const te=(d.top_entities||[])[0];
    $("#tstats").innerHTML=te?`<div style="font-size:12px;color:var(--mut);align-self:center;white-space:nowrap">${(LANG==="en")?"Priority watch":"À surveiller"} · <b style="color:var(--fg)" class="mono">${esc(((te.k||"")+"").split("\\").pop())}</b></div>`:"";}
  TOPE=(typeof socMergeEnts==="function"?socMergeEnts:function(x){return x;})(d.top_entities||[]);
  $("#topEnt").innerHTML=TOPE.length?TOPE.map((e,i)=>{const who=((e.k||"")+"").split("\\").pop();
    return `<div class="inc" data-onclick="openTopE(${i})"><div class="top">${rkChip(e.risk)}<span class="ttl">👤 ${esc(who)}${e.watched?' <span class="weye" title="'+t("watch_on")+'">👁</span>':''}</span>
      <span class="ts" style="margin-left:auto">${(e.n||0).toLocaleString("fr")} ${socT("dét.","det.")} · ${e.tech||0} tech.</span></div></div>`;}).join(""):'<div class="empty">—</div>';
  const sevc=s=>s>=85?'var(--red)':s>=70?'var(--amb)':s>=40?'var(--blu)':'var(--grn)';
  MLT=d.ml_top||[];
  $("#mlTop").innerHTML=MLT.length?MLT.map((m,i)=>{const ic=m.type==='host'?'🖥️':'👤';
    return `<div class="inc" data-onclick="openMl(${i})"><div class="top"><span class="ttl">${ic} ${esc(m.entity)}</span>
      <span class="mono" style="color:${sevc(m.score)};margin-left:auto;font-weight:700">${m.score}</span></div>
      <div class="ts" style="white-space:normal;color:var(--mut)">${esc(m.reason||"")}</div></div>`;}).join(""):'<div class="empty">'+t("empty_ml")+'</div>';
  const UB=d.ueba_top||[];
  $("#uebaTop").innerHTML=UB.length?UB.map(u=>`<div class="inc"><div class="top"><span class="ttl">📍 ${esc(u.entity)}</span>
      <span class="mono" style="color:${sevc(u.score)};margin-left:auto;font-weight:700">${u.score}</span><span class="ts">${esc(u.factor||"")}</span></div></div>`).join(""):'<div class="empty">'+t("empty_ueba")+'</div>';}
function openTopE(i){const e=TOPE[i];if(e&&e.k)openEntity(e.k,((e.k||"")+"").split("\\").pop());}
function openMl(i){const m=MLT[i];if(m&&m.entity)openEntity(m.entity,((m.entity||"")+"").split("\\").pop());}
function flagOf(cc){if(NO_FLAG_EMOJI)return "";return (cc&&cc.length===2)?cc.toUpperCase().replace(/./g,ch=>String.fromCodePoint(127397+ch.charCodeAt(0))):"🏳️";}
function renderGeo(d){d=d||{};const cs=d.countries||[];const max=cs.length?cs[0].n:1;
  $("#geoFeed").innerHTML=cs.length?cs.map(c=>`<div class="georow"><span class="gflag">${flagOf(c.k)}</span><span class="gcc">${esc(c.k)}</span>
    <div class="gbar"><div style="width:${Math.max(3,Math.round(c.n/max*100))}%"></div></div>
    <span class="gn mono">${(c.n||0).toLocaleString("fr")}</span></div>`).join(""):'<div class="empty">'+t("empty_geo")+'</div>';}
/* ===== Accueil : indicateurs en objets distincts, portée, barres cliquables (21/12/2026, lot 6) ===== */
window.socScope=window.socScope||(function(){let v="";try{v=localStorage.getItem("soc.scope")||"";}catch(e){v="";}return v==="all"||v==="ti"?v:"behavior";})();
const OVROWS={};
function ovAlpha(c,a){const m=/^#([0-9a-f]{6})$/i.exec(c||"");if(!m)return c;const n=parseInt(m[1],16);return "rgba("+(n>>16)+","+((n>>8)&255)+","+(n&255)+","+a+")";}
function ovNum(v){return v===null||v===undefined?"—":Number(v).toLocaleString("fr");}
function ovGo(key){
  const kind=window.socScope==="ti"?"ti":"behavior";
  if(key==="situations")return socGo("incidents",{f:"hot"});
  if(key==="entities")return goNav("entities");
  if(key==="behavior")return socGo("detections",{kind:"behavior",w:1});
  if(key==="ti")return socGo("detections",{kind:"ti",w:1});
  if(key==="kev")return socGo("detections",{tag:"vuln_kev",kind:"all",w:1});
  return goNav("detections");
}
function renderKpis(k){k=k||{};window.SOC_OVST=k;
  const E=LANG==="en",box=$("#kpis");if(!box)return;
  const sit=k.situations,ueba=k.ueba,kev=k.kev,ti=k.ti,det=k.detections||{};
  const NA=E?"not configured on this site":"non configuré sur ce site";
  const tiles=[
    {key:"situations",sev:"critical",icon:"warning",v:sit?sit.critical_open:null,period:E?"7 d":"7 j",
      label:E?"Open critical situations":"Situations critiques ouvertes",
      tip:E?"A situation groups the correlated incidents of the same entity and technique. Only critical situations not yet closed are counted.":"Une situation regroupe les incidents corrélés d'une même entité et d'une même technique. Seules les situations critiques non closes sont comptées.",
      sub:sit?(sit.critical+(E?" critical in total · ":" critiques au total · ")+sit.documents+(E?" correlated incidents":" incidents corrélés")+(sit.truncated?(E?" · list truncated":" · liste tronquée"):"")):NA,go:"situations"},
    {key:"entites_risque_24h",sev:"high",icon:"target",v:ueba?ueba.entities:null,period:"24 h",
      label:E?"Entities at behavioural risk":"Entités à risque comportemental",
      tip:E?"Distinct users and hosts whose UEBA risk score reached the threshold. A host with many alerts counts once.":"Utilisateurs et postes distincts dont le score de risque UEBA a atteint le seuil. Un poste très bavard compte une seule fois.",
      sub:ueba?((E?"score ≥ ":"score ≥ ")+ueba.threshold+" · "+ovNum(ueba.documents)+(E?" scored events":" évaluations")):NA,go:"entities"},
    {key:"detections_comportement_24h",sev:"medium",icon:"antenna",v:det.behavior,period:"24 h",
      label:E?"Behaviour detections":"Détections de comportement",
      tip:E?"Detections raised by rules and analytics on observed behaviour (excludes threat-intelligence list matches).":"Détections levées par les règles et les analyses sur un comportement observé (hors correspondances avec des listes de renseignement).",
      sub:(E?"out of ":"sur ")+ovNum(det.total)+(E?" detections in total (incl. ":" détections au total (dont ")+ovNum(det.threat_intel)+(E?" threat intelligence)":" renseignement)"),go:"behavior"},
    {key:"correspondances_ti_24h",sev:"info",icon:"globe",v:ti?ti.matches:null,period:"24 h",
      label:E?"Threat-intelligence matches":"Correspondances de renseignement",
      tip:E?"Traffic involving addresses listed by threat feeds (Feodo, Tor, …). Not a behaviour detection: a match alone is not an incident.":"Trafic impliquant des adresses listées par des flux de renseignement (Feodo, Tor…). Ce n'est pas une détection de comportement : une correspondance seule n'est pas un incident.",
      sub:ti?(E?"listed addresses, all matches":"adresses listées, toutes correspondances"):NA,go:"ti"},
    {key:"postes_kev_24h",sev:"accent",icon:"shield",v:kev?kev.hosts:null,period:"24 h",
      label:E?"Hosts with exploited CVEs (CISA KEV)":"Postes avec CVE exploitées (CISA KEV)",
      tip:E?"Distinct hosts running software with a vulnerability from the CISA catalogue of actively exploited flaws.":"Postes distincts faisant tourner un logiciel affecté par une faille du catalogue CISA des vulnérabilités activement exploitées.",
      sub:kev?(ovNum(kev.findings)+(E?" findings on these hosts":" constats sur ces postes")):NA,go:"kev"}];
  box.className="ui-grid ov-stats";
  /* 23/12/2026 (prototype épuré) : quatre chiffres en tête ; les correspondances de renseignement passent dans « Plus de détails » */
  const more=$("#kpisMore"),isAux=x=>!!more&&x.key==="correspondances_ti_24h";
  if(more){more.className="ui-grid ov-stats";}
  const tileHtml=x=>{const na=x.v===null||x.v===undefined;
    return `<div class="ui-stat ui-stat--${x.sev}${na?" ui-stat--empty":""} ov-stat" data-key="${x.key}"${na?"":` role="link" tabindex="0" data-onclick="ovGo('${x.go}')" data-onkeydown="ovKey(event,'${x.go}')"`} style="${na?"":"cursor:pointer"}">
      <div class="ui-stat__head"><span class="ui-stat__label">${ic(x.icon)} ${esc(x.label)}</span><span class="ui-tip" tabindex="0" role="img" aria-label="${esc(x.tip)}" data-tip="${esc(x.tip)}">i</span></div>
      <div class="ui-stat__value">${ovNum(x.v)}</div>
      <div class="ui-stat__meta"><span class="ui-stat__period">${esc(x.period)}</span><span class="ov-trend" data-trend="${x.key}"></span></div>
      <div class="ui-stat__sub">${esc(x.sub)}</div></div>`;};
  box.innerHTML=tiles.filter(x=>!isAux(x)).map(tileHtml).join("");
  if(more)more.innerHTML=tiles.filter(isAux).map(tileHtml).join("");
  ovScopeBar();
  if(KTREND&&Object.keys(KTREND).length)renderKpiTrend(KTREND);
}
function ovKey(ev,key){if(ev&&(ev.key==="Enter"||ev.key===" ")){ev.preventDefault();ovGo(key);}}
/* Sélecteur de portée : toutes / comportement / renseignement. Pilote la courbe, les tactiques et le top. */
function ovScopeBar(){
  const page=$("#p-overview");if(!page)return;
  let bar=$("#ovScope");
  if(!bar){bar=document.createElement("div");bar.id="ovScope";bar.className="ov-scope";
    const anchor=page.querySelector(".grid.cols");if(anchor)anchor.parentNode.insertBefore(bar,anchor);else page.appendChild(bar);}
  const E=LANG==="en",sc=window.socScope;
  const opts=[["behavior",E?"Behaviour":"Comportement"],["ti",E?"Threat intelligence":"Renseignement"],["all",E?"All":"Toutes"]];
  const html='<span class="ov-scope__lab">'+(E?"Detections shown below:":"Détections affichées ci-dessous :")+'</span><span class="ui-seg" role="group" aria-label="'+(E?"Scope":"Portée")+'">'+
    opts.map(o=>'<button type="button" aria-pressed="'+(sc===o[0])+'" data-onclick="setScope(\''+o[0]+'\')">'+o[1]+'</button>').join("")+'</span>'
    /* 22/12/2026 : les périodes sont dites en clair (indicateurs et courbe : 24 h ; classements : 7 j) */
    +'<span class="ov-scope__note">'+(E?"Indicators and curve: last 24 h. Rankings below: last 7 days.":"Indicateurs et courbe : dernières 24 h. Classements en dessous : 7 derniers jours.")+'</span>';
  if(bar.getAttribute("data-sig")!==sc+LANG){bar.innerHTML=html;bar.setAttribute("data-sig",sc+LANG);}
}
function setScope(s){
  if(s!=="all"&&s!=="ti"&&s!=="behavior")return;
  window.socScope=s;try{localStorage.setItem("soc.scope",s);}catch(e){}
  ovScopeBar();
  const q="?scope="+s;
  const cur=show=>d=>{if(window.socScope===s)show(d);};   // deux clics rapprochés : seule la dernière portée choisie est dessinée
  j("/timeseries"+q).then(cur(renderTs)).catch(()=>{});
  j("/by-tactic"+q).then(cur(renderTac)).catch(()=>{});
  j("/top-detections"+q).then(cur(renderDet)).catch(()=>{});
}
/* Évolution : une clé explicite par tuile, « nouveau » quand la période précédente était vide. */
var KTREND={},KTREND_FROM=null;
function renderKpiTrend(t){KTREND=t||{};
  const E=LANG==="en";
  document.querySelectorAll("#kpis [data-trend]").forEach(el=>{
    const d=KTREND[el.getAttribute("data-trend")];
    if(!d){el.textContent="";el.removeAttribute("title");return;}
    /* 22/12/2026 (affichage épuré) : pas de tendance quand la période précédente n'est pas couverte par des données */
    if(window.socUi&&!window.socUi.classic()&&window.socTrend&&!window.socTrend.covers(KTREND_FROM,window.socTrend.windowDays(d.window))){el.className="ov-trend";el.textContent="";el.removeAttribute("title");return;}
    if(d.dir==="flat"){el.className="ov-trend ov-trend--flat";el.textContent=E?"= stable":"= stable";el.title=(E?"Unchanged vs previous ":"Inchangé par rapport aux ")+(d.window||"")+" ("+(d.prev||0).toLocaleString("fr")+")";return;}
    if(d.dir==="new"){el.className="ov-trend ov-trend--bad";el.textContent=E?"new":"nouveau";el.title=E?"Nothing in the previous period":"Rien sur la période précédente";return;}
    const up=d.dir==="up";
    el.className="ov-trend "+(d.bad?"ov-trend--bad":"ov-trend--good");
    el.textContent=(up?"▲ ":"▼ ")+(d.pct||0)+" %";
    el.title=(E?"vs previous period of the same length (":"par rapport à la période précédente de même durée (")+(d.prev||0).toLocaleString("fr")+")";
  });
}
document.addEventListener("soc:ui",function(){try{if(Object.keys(KTREND).length)renderKpiTrend(KTREND);}catch(e){}});
/* Courbe : instants ISO (UTC) convertis à l'heure locale, date affichée au changement de jour, dernière heure en pointillé. */
function renderTs(d){const s=(d&&d.series)||[];
  const E=LANG==="en",loc=E?"en-GB":"fr-FR";
  const lab=s.map((x,i)=>{const dt=new Date(x.t);if(isNaN(dt))return "";
    const hm=dt.toLocaleTimeString(loc,{hour:"2-digit",minute:"2-digit"});
    const prev=i>0?new Date(s[i-1].t):null;
    return (i===0||(prev&&prev.getDate()!==dt.getDate()))?[hm,dt.toLocaleDateString(loc,{day:"2-digit",month:"2-digit"})]:hm;});
  const vals=s.map(x=>x.n),tot=vals.reduce((a,b)=>a+(b||0),0);
  const sc=window.socScope;
  ovHead("cTs",sc==="ti"?(E?"Threat-intelligence matches per hour":"Correspondances de renseignement par heure"):sc==="all"?(E?"All detections per hour":"Toutes les détections par heure"):(E?"Behaviour detections per hour":"Détections de comportement par heure"),
    "24 h · "+ovNum(tot)+(E?" in total":" au total"));
  LAST_TS=d;
  if(scOn()){
    if(charts.cTs){try{charts.cTs.destroy();}catch(e){}delete charts.cTs;}
    const cvx=$("#cTs");
    if(cvx){const card=cvx.closest(".card"),hd=card?card.querySelector("h3 > span:not(.tag):not(.livedot)"):null;
      window.socChart.area(scHost(cvx),{points:s.map(x=>({t:Date.parse(x.t),v:x.n})),partialLast:true,
        aria:hd?hd.textContent:(E?"Detections per hour":"Détections par heure"),unit:E?"detections":"détections",
        partialNote:E?"(hour in progress)":"(heure en cours)",
        emptyTitle:E?"No detection in the last 24 hours":"Aucune détection sur les dernières 24 h"});}
    return;}
  scHostOff("cTs");
  mk("cTs",{type:"line",data:{labels:lab,datasets:[{data:vals,borderColor:()=>socCss("--chart-1","#5b9bff"),borderWidth:2,
    fill:true,tension:.3,pointRadius:0,pointHoverRadius:4,
    segment:{borderDash:c=>c.p1DataIndex===vals.length-1?[4,4]:undefined},
    backgroundColor:c=>{const g=c.chart.ctx.createLinearGradient(0,0,0,240);const col=socCss("--chart-1","#5b9bff");
      g.addColorStop(0,ovAlpha(col,.32));g.addColorStop(1,ovAlpha(col,0));return g;}}]},
    options:{...noLeg,maintainAspectRatio:false,scales:{x:{grid:{display:false},ticks:{maxTicksLimit:8,autoSkip:true}},y:{beginAtZero:true,grid:{color:()=>socCss("--chart-grid","rgba(128,140,160,.2)")}}},
      plugins:{legend:{display:false},tooltip:{callbacks:{title:it=>{const x=s[it[0].dataIndex];const dt=x?new Date(x.t):null;return dt?dt.toLocaleString(loc,{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"}):"";},
        label:c=>c.parsed.y.toLocaleString("fr")+(c.dataIndex===vals.length-1?(E?" (hour in progress)":" (heure en cours)"):"")}}}}});
}
/* Barres HTML triées, étiquetées « top N sur M » et cliquables vers les détections filtrées. */
function ovHead(id,title,tagTxt){
  const cv=$("#"+id)||document.querySelector('[data-box="'+id+'"]');const c=cv?cv.closest(".card"):null;if(!c)return;
  const sp=c.querySelector("h3 > span:not(.tag):not(.livedot)"),tg=c.querySelector("h3 .tag");
  if(sp){sp.removeAttribute("data-i18n");if(sp.textContent!==title)sp.textContent=title;}
  if(tg){tg.removeAttribute("data-i18n");if(tg.textContent!==tagTxt)tg.textContent=tagTxt;}
}
function ovBox(id){
  const cv=$("#"+id);
  if(cv){if(charts[id]){try{charts[id].destroy();}catch(e){}delete charts[id];}
    const b=cv.closest(".chartbox")||cv.parentNode;b.setAttribute("data-box",id);b.classList.remove("sm");b.classList.add("ov-bars");b.innerHTML="";return b;}
  return document.querySelector('[data-box="'+id+'"]');
}
function ovBars(id,d,kind,label){
  const E=LANG==="en",rows=(d&&d.data)||[],box=ovBox(id);if(!box)return;
  OVROWS[id]={rows:rows,kind:kind};
  const total=(d&&d.total)||rows.length,shown=rows.length,win=(d&&d.window_days)||7;
  ovHead(id,label,(E?"top ":"top ")+shown+(E?" of ":" sur ")+ovNum(total)+" · "+win+(E?" d":" j"));
  if(!rows.length){box.innerHTML='<div class="empty">'+(E?"No data over this period":"Aucune donnée sur cette période")+'</div>';return;}
  const max=Math.max(1,...rows.map(r=>r.n||0)),sum=rows.reduce((a,r)=>a+(r.n||0),0);
  box.innerHTML=rows.map((r,i)=>{const w=Math.max(2,Math.round((r.n||0)/max*100));const pct=sum?Math.round((r.n||0)/sum*100):0;
    return `<button type="button" class="ov-bar" data-onclick="ovOpen('${id}',${i})" title="${esc(String(r.k))} · ${(r.n||0).toLocaleString("fr")}${kind==="logs"?"":(E?" detections":" détections")} · ${E?"click to filter":"cliquer pour filtrer"}">
      <span class="ov-bar__k">${nice(r.k)}</span><span class="ov-bar__track"><span class="ov-bar__fill" style="width:${w}%;background:var(--chart-${(i%5)+1})"></span></span>
      <span class="ov-bar__n">${(r.n||0).toLocaleString("fr")}<small>${pct} %</small></span></button>`;}).join("");
}
function ovOpen(id,i){const o=OVROWS[id];if(!o||!o.rows[i])return;const k=o.rows[i].k,kind=window.socScope==="ti"?"ti":window.socScope==="all"?"all":"behavior";
  if(id==="cTac")return socGo("detections",{tactic:k,kind:kind,w:7});
  if(id==="cDet")return socGo("detections",{tag:k,kind:kind,w:7});
  if(id==="cSrc")return socGo("detections",{source:k,kind:"all",w:7});}
/* 22/12/2026 : quand la première tactique a exactement le total de la première détection, on dit pourquoi (une détection compte dans la tactique de sa technique) */
function ovNotes(){
  const tac=OVROWS.cTac,det=OVROWS.cDet,box=document.querySelector('[data-box="cTac"]');if(!box)return;
  const old=box.querySelector(".ov-note");if(old)old.remove();
  if(!tac||!det||!tac.rows.length||!det.rows.length)return;
  const t=tac.rows[0],d=det.rows[0];if(!t.n||t.n!==d.n)return;
  const E=LANG==="en",n=(t.n||0).toLocaleString("fr");
  const p=document.createElement("p");p.className="ov-note muted";
  p.textContent=E?"“"+nice(t.k)+"” ("+n+") equals “"+nice(d.k)+"” ("+n+"): these are the same detections, each counted under the tactic of its technique; it is not double counting."
    :"« "+nice(t.k)+" » ("+n+") est égal à « "+nice(d.k)+" » ("+n+") : ce sont les mêmes détections, chacune comptée dans la tactique de sa technique ; ce n'est pas un double comptage.";
  box.appendChild(p);}
function renderTac(d){ovBars("cTac",d,"det",LANG==="en"?"ATT&CK tactics":"Tactiques ATT&CK");ovNotes();}
function renderSrc(d){ovBars("cSrc",d,"logs",LANG==="en"?"Log volume by source":"Volume de journaux par source");}
function renderDet(d){ovBars("cDet",d,"det",LANG==="en"?"Most frequent detections":"Détections les plus fréquentes");ovNotes();}
let cy=null,GRAPH=null;
const GCFG={name:"cose",animate:false,padding:36,nodeRepulsion:22000,idealEdgeLength:120,nodeOverlap:24,gravity:.6,componentSpacing:90};
function renderGraph(d){GRAPH=d||{nodes:[],edges:[]};buildGraph();}
/* Chemins d'attaque (oms-graph v2) : graphe en colonnes pied-à-terre → relais → joyaux,
 * violations de tiering, chokepoints, postes exposés. Compatible avec un ancien artefact
 * (sans path_graph : graphe reconstruit depuis attack_paths). */
let TWIN=null,twCy=null,TW_SEL="";
function twCss(n,fb){try{const v=getComputedStyle(document.documentElement).getPropertyValue(n).trim();return v||fb;}catch(e){return fb;}}
function twFallbackGraph(pp){
  const nodes={},edges={};let maxc=1;
  (pp||[]).forEach(p=>{maxc=Math.max(maxc,(p.path||[]).length-1);});
  (pp||[]).forEach(p=>{const pa=p.path||[],pk=p.path_kinds||[];if(pa.length<2)return;
    const fid="F:"+pa[1];nodes[fid]=nodes[fid]||{id:fid,kind:"footholds",col:0,members:[]};
    if(nodes[fid].members.indexOf(pa[0])<0)nodes[fid].members.push(pa[0]);
    let prev=fid;
    for(let i=1;i<pa.length-1;i++){const id=(pk[i]==="host"?"H:":"A:")+pa[i];
      nodes[id]=nodes[id]||{id:id,kind:pk[i]==="host"?"host":"account",name:pa[i],col:i,members:[],klass:/^adm[-_]/i.test(pa[i])?"privileged":(pk[i]==="host"?"host":"user")};
      const k=prev+">"+id;edges[k]=edges[k]||{source:prev,target:id,kind:pk[i]==="host"?"admin":"session",weight:0};edges[k].weight++;prev=id;}
    const jid="J:"+(p.label||p.to);nodes[jid]=nodes[jid]||{id:jid,kind:"jewel",name:p.label||p.to,col:maxc,members:[],tier:0};
    if(nodes[jid].members.indexOf(p.to)<0)nodes[jid].members.push(p.to);
    const k=prev+">"+jid;edges[k]=edges[k]||{source:prev,target:jid,kind:"admin",weight:0};edges[k].weight++;});
  Object.values(nodes).forEach(n=>{if(n.kind==="footholds")n.name=n.members.length===1?n.members[0]:n.members.length+" postes";});
  return {nodes:Object.values(nodes),edges:Object.values(edges),columns:maxc+1};
}
function twT(){const EN=LANG==="en";return EN?{
  una:"Attack paths unavailable",hint:"the attack-path analysis runs once a day; if this message persists, ask the SIEM administrator to run it.",
  title:"Attack paths",gen:"generated",win:"window",
  k1:"Footholds reaching Tier 0",k2:"Tiering violations",k3:"Distinct routes",k4:"Shortest path",hops:"hops",
  gtitle:"Attack-path map",gsub:"foothold → harvested identity → relay → crown jewel",all:"All targets",
  c0:"Footholds (workstations)",c1:"Identities and relays",c2:"Crown jewels",
  lgF:"Workstations",lgP:"Privileged account",lgU:"Standard account",lgR:"Relay host",lgJ:"Tier 0 jewel",lgJ1:"Tier 1 jewel",
  lgS:"session — credentials exposed",lgA:"admin rights",
  info:"Click a node to follow its paths. Click the background to reset.",
  tv:"Tiering violations — root cause",tvs:"Tier 0 admin accounts with interactive sessions outside Tier 0",
  adminof:"admin of",sesson:"session on",ws:"workstation(s)",hostsx:"host(s)",
  cp:"Chokepoints — fix here first",onp:"paths",foots:"footholds",
  fr:"Most exposed workstations",t0:"Tier 0 in",privs:"privileged sessions",
  routes:"Aggregated routes",jw:"Crown jewels — exposure",from:"from",
  spof:"Single points of failure (management accounts admin everywhere)",adminon:"hosts admin",pam:"→ PAM + tiering",
  reco:"Recommended decoy placement (feeds the deception layer)",toplace:"TO PLACE",cov:"already covered",on:"on",near:"near",
  sim:"Simulate response",dos:"360° dossier",members:"Members",fix:"Remediation",
  blast:"Blast radius — if compromised, hosts reachable",reach:"hosts",jewels:"jewels",none:"No jewel reachable from a foothold — good news."}:{
  una:"Chemins d'attaque indisponibles",hint:"l'analyse des chemins d'attaque s'exécute une fois par jour ; si ce message persiste, demandez à l'administrateur du SIEM de la relancer.",
  title:"Chemins d'attaque",gen:"généré",win:"fenêtre",
  k1:"Postes pouvant atteindre le Tier 0",k2:"Violations de tiering",k3:"Routes distinctes",k4:"Chemin le plus court",hops:"sauts",
  gtitle:"Carte des chemins d'attaque",gsub:"poste → identité moissonnée → relais → joyau",all:"Toutes les cibles",
  c0:"Pieds-à-terre (postes)",c1:"Identités et relais",c2:"Joyaux",
  lgF:"Postes",lgP:"Compte à privilèges",lgU:"Compte ordinaire",lgR:"Hôte relais",lgJ:"Joyau Tier 0",lgJ1:"Joyau Tier 1",
  lgS:"session — identifiants exposés",lgA:"droits d'administration",
  info:"Cliquez un nœud pour suivre ses chemins. Cliquez le fond pour tout réafficher.",
  tv:"Violations de tiering — cause racine",tvs:"comptes d'administration Tier 0 ouvrant des sessions hors Tier 0",
  adminof:"admin de",sesson:"session sur",ws:"poste(s)",hostsx:"hôte(s)",
  cp:"Chokepoints — à corriger en priorité",onp:"chemins",foots:"postes",
  fr:"Postes les plus exposés",t0:"Tier 0 en",privs:"sessions à privilèges",
  routes:"Routes agrégées",jw:"Joyaux — exposition",from:"depuis",
  spof:"Points uniques catastrophiques (comptes de gestion admin partout)",adminon:"hôtes admin",pam:"→ PAM + tiering",
  reco:"Placement de leurres recommandé (alimente la déception)",toplace:"À POSER",cov:"déjà couvert",on:"sur",near:"près de",
  sim:"Simuler la réponse",dos:"Dossier 360°",members:"Membres",fix:"Correction",
  blast:"Rayon de souffle — si compromis, hôtes atteignables",reach:"hôtes",jewels:"joyaux",none:"Aucun joyau atteignable depuis un pied-à-terre — bonne nouvelle."};}
function twPill(txt,col){return '<span class="pill mono" style="background:'+col+'1f;border-color:'+col+'66;color:'+col+'">'+txt+'</span>';}
function twHopCol(h){return h==null?twCss("--mut","#9aa7bd"):h<=2?twCss("--red","#f0556a"):h<=4?twCss("--amb","#f0a838"):twCss("--blu","#4b87f0");}
function renderTwin(d){
  const w=$("#twinWrap");if(!w)return;d=d||{};TWIN=d;TW_SEL="";
  const T=twT(),EN=LANG==="en";
  if(d.error){w.innerHTML='<div class="card"><h3>'+ic("target")+' '+T.una+'</h3><p class="muted">'+esc(d.hint||T.hint)+'</p></div>';return;}
  const s=d.stats||{},RED=twCss("--red","#f0556a"),AMB=twCss("--amb","#f0a838"),CY=twCss("--cy","#22d3ee"),MUT=twCss("--mut","#9aa7bd");
  const kl=k=>k==="privileged"?RED:k==="management"?AMB:k==="host"?CY:MUT;
  const pg=d.path_graph||twFallbackGraph(d.attack_paths);d.__pg=pg;
  const groups=(d.jewel_groups&&d.jewel_groups.length)?d.jewel_groups:(()=>{const m={};(d.jewel_exposure||[]).forEach(j=>{const g=m[j.label]=m[j.label]||{label:j.label,tier:j.tier,members:[],reachable_from:0,min_hops:j.min_hops};g.members.push(j.jewel);g.reachable_from=Math.max(g.reachable_from,j.reachable_from);g.min_hops=Math.min(g.min_hops,j.min_hops);});return Object.values(m);})();
  const K=(v,l,c)=>'<div class="kpi cy"><div class="lab">'+l+'</div><div class="val mono"'+(c?' style="color:'+c+'"':'')+'>'+v+'</div></div>';
  const fmt=v=>v==null?"—":(""+v).replace(/\B(?=(\d{3})+(?!\d))/g," ");
  let H='';
  H+='<div class="card"><h3>'+ic("target")+' '+T.title+'<span class="tag">oms-graph · '+esc(d.window||"")+'</span></h3>'+
     '<div class="mono muted" style="font-size:12px;margin-bottom:8px">'+T.gen+' '+esc((d.generated_at||"").replace("T"," ").replace("Z"," UTC"))+
     ' · '+fmt(s.hosts)+' '+(EN?"hosts":"hôtes")+' · '+fmt(s.accounts)+' '+(EN?"accounts":"comptes")+' · '+fmt(s.jewels)+' '+T.jewels+'</div>'+
     '<div class="grid kpis">'+
       K(s.footholds_reaching_tier0!=null?fmt(s.footholds_reaching_tier0)+' <span class="muted" style="font-size:.55em">/ '+fmt(s.footholds)+'</span>':fmt(s.footholds),T.k1,s.footholds_reaching_tier0?RED:null)+
       K(fmt(s.tier_violations!=null?s.tier_violations:(d.tier_violations||[]).length),T.k2,(s.tier_violations||0)>0?AMB:null)+
       K(fmt(s.routes!=null?s.routes:(d.attack_paths||[]).length),T.k3)+
       K(s.min_hops!=null?s.min_hops+' <span class="muted" style="font-size:.55em">'+T.hops+'</span>':"—",T.k4,s.min_hops!=null&&s.min_hops<=2?RED:null)+
     '</div></div>';
  // Carte des chemins
  H+='<div class="card"><h3>'+ic("network")+' '+T.gtitle+'<span class="tag">'+T.gsub+'</span></h3>';
  if(!(pg.nodes||[]).length){H+='<p class="muted">'+T.none+'</p></div>';}
  else{
    H+='<div class="twbar">'+'<button class="stb twsel on" data-tw="" data-onclick="twPick(\'\')">'+T.all+'</button>'+
      groups.filter(g=>g.min_hops!=null).map(g=>'<button class="stb twsel" data-tw="'+esc(g.label)+'" data-onclick="twPick(\''+_jsq(g.label)+'\')">'+
        '<span class="twdot" style="background:'+(g.tier===0?RED:AMB)+'"></span>'+esc(g.label)+' <span class="muted">'+g.min_hops+'</span></button>').join('')+'</div>';
    H+='<div class="twcols"><span>'+T.c0+'</span><span>'+T.c1+'</span><span>'+T.c2+'</span></div>';
    H+='<div id="twCy" class="twcy"></div>';
    H+='<div class="twleg">'+
      '<span><i class="twsh sq" style="background:'+twCss("--blu","#4b87f0")+'"></i>'+T.lgF+'</span>'+
      '<span><i class="twsh ci" style="background:'+RED+'"></i>'+T.lgP+'</span>'+
      '<span><i class="twsh ci" style="background:'+MUT+'"></i>'+T.lgU+'</span>'+
      '<span><i class="twsh sq" style="background:'+CY+'"></i>'+T.lgR+'</span>'+
      '<span><i class="twsh di" style="background:'+RED+'"></i>'+T.lgJ+'</span>'+
      '<span><i class="twsh di" style="background:'+AMB+'"></i>'+T.lgJ1+'</span>'+
      '<span><i class="twln da" style="border-color:'+AMB+'"></i>'+T.lgS+'</span>'+
      '<span><i class="twln" style="border-color:'+RED+'"></i>'+T.lgA+'</span></div>';
    H+='<div id="twInfo" class="twinfo muted">'+T.info+'</div></div>';
  }
  // Violations de tiering
  const tv=d.tier_violations||[];
  if(tv.length){H+='<div class="card"><h3 style="color:'+RED+'">'+ic("unlock")+' '+T.tv+'<span class="tag">'+T.tvs+'</span></h3><div class="feed">'+
    tv.map(v=>'<div class="frow twrow" data-onclick="simResponse(\''+_jsq(v.account)+'\')" title="'+T.sim+'">'+
      '<div class="twrh"><b class="mono" style="color:'+kl(v.klass)+'">'+esc(v.account)+'</b>'+
      '<span class="muted" style="font-size:12px">'+T.adminof+' '+esc((v.admin_of||[]).join(", "))+'</span>'+
      '<span style="margin-left:auto;display:flex;gap:6px">'+twPill(v.footholds_count+' '+T.ws,v.footholds_count?RED:AMB)+twPill(v.exposed_on_count+' '+T.hostsx,MUT)+'</span></div>'+
      '<div class="twchips">'+(v.exposed_on||[]).map(h=>'<span class="pchip">'+esc(h)+'</span>').join('')+(v.exposed_on_count>(v.exposed_on||[]).length?' <span class="muted">…</span>':'')+'</div></div>').join('')+'</div></div>';}
  // Chokepoints + postes exposés
  H+='<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(320px,1fr))">';
  const cp=d.chokepoints||[];const cmax=cp.length?cp[0].on_paths:1;const fixSeen={};
  H+='<div class="card"><h3>'+T.cp+'<span class="tag">'+(EN?"click → graded response":"clic → réponse graduée")+'</span></h3><div class="feed">'+cp.map(c=>{
    // la correction n'est détaillée qu'une fois par type (le reste en infobulle et dans la carte)
    const showFix=!!c.fix&&!fixSeen[c.fix];if(c.fix)fixSeen[c.fix]=1;return ''+
    '<div class="frow twrow" data-onclick="simResponse(\''+_jsq(c.entity)+'\')" title="'+esc(c.fix||T.sim)+'">'+
    '<div class="twrh"><span class="mono" style="color:'+kl(c.klass)+';min-width:30px;text-align:right">'+c.on_paths+'</span>'+
    '<span style="flex:1;min-width:0"><span class="twbar2"><span style="background:'+kl(c.klass)+';width:'+Math.max(6,Math.round(100*c.on_paths/cmax))+'%"></span></span>'+esc(c.entity)+'</span>'+
    (c.tier0_admin?twPill("Tier 0",RED):'')+(c.footholds!=null?' <span class="muted" style="font-size:11px">'+c.footholds+' '+T.foots+'</span>':'')+'</div>'+
    (showFix?'<div class="muted twfix">'+esc(c.fix)+'</div>':'')+'</div>';}).join('')+'</div></div>';
  const fr=d.foothold_risk||[];
  if(fr.length){H+='<div class="card"><h3>'+T.fr+'<span class="tag">'+(EN?"click → graded response":"clic → réponse graduée")+'</span></h3><div class="feed">'+fr.map(f=>
    '<div class="frow twrow" data-onclick="simResponse(\''+_jsq(f.host)+'\')" title="'+T.sim+'"><div class="twrh">'+
    twPill(f.tier0_hops!=null?T.t0+' '+f.tier0_hops:'—',twHopCol(f.tier0_hops))+'<b class="mono" style="flex:1">'+esc(f.host)+'</b>'+
    '<span class="muted" style="font-size:11px">'+(f.jewels_reached||[]).length+' '+T.jewels+'</span></div>'+
    ((f.privileged_sessions||[]).length?'<div class="twchips"><span class="muted" style="font-size:11px">'+T.privs+' :</span> '+f.privileged_sessions.map(a=>'<span class="pchip" style="color:'+RED+'">'+esc(a)+'</span>').join('')+'</div>':'')+'</div>').join('')+'</div></div>';}
  else{const bl=d.blast_radius||[];const bmax=bl.length?bl[0].hosts_reached:1;
    H+='<div class="card"><h3>'+T.blast+'</h3><div class="feed">'+bl.map(b=>'<div class="frow twrow" data-onclick="simResponse(\''+_jsq(b.entity)+'\')"><div class="twrh"><span class="mono" style="color:'+kl(b.klass)+';min-width:30px;text-align:right">'+b.hosts_reached+'</span><span style="flex:1"><span class="twbar2"><span style="background:'+kl(b.klass)+';width:'+Math.max(6,Math.round(100*b.hosts_reached/bmax))+'%"></span></span>'+esc(b.entity)+'</span></div></div>').join('')+'</div></div>';}
  H+='</div>';
  // Routes agrégées
  const rt=d.routes||[];
  if(rt.length){H+='<div class="card"><h3>'+T.routes+'</h3><div class="feed">'+rt.map(r=>
    '<div class="frow mono twroute">'+twPill(r.hops+' '+T.hops,twHopCol(r.hops))+
    ' <b>'+(r.footholds_count>1?r.footholds_count+' '+T.foots:esc((r.footholds||[])[0]||""))+'</b>'+
    (r.via||[]).map((n,i)=>' <span class="muted">→</span> <span style="color:'+((r.via_kinds||[])[i]==="host"?CY:(/^adm[-_]/i.test(n)?RED:MUT))+'">'+esc(n)+'</span>').join('')+
    ' <span class="muted">→</span> '+(r.labels||[r.label]).map(l=>{const g=groups.find(x=>x.label===l);return '<b style="color:'+((g?g.tier:r.tier)===0?RED:AMB)+'">'+esc(l)+'</b>';}).join('<span class="muted">, </span>')+'</div>').join('')+'</div></div>';}
  // Joyaux
  if(groups.length){H+='<div class="card"><h3>'+ic("alert")+' '+T.jw+'</h3><div class="feed">'+groups.map(g=>
    '<div class="frow twrh">'+twPill(g.min_hops!=null?'≤'+g.min_hops+' '+T.hops:'—',twHopCol(g.min_hops))+
    '<b style="flex:1">'+esc(g.label)+' <span class="muted" style="font-weight:400;font-size:12px">'+(g.tier===0?"Tier 0":"Tier 1")+((g.members||[]).length>1?' · '+g.members.length+(EN?" servers":" serveurs"):'')+'</span></b>'+
    '<span class="muted" style="font-size:12px">'+(g.min_hops!=null?T.from+' '+g.reachable_from+' '+T.foots:'')+'</span></div>').join('')+'</div></div>';}
  // Points uniques
  const sp=d.single_points_of_failure||[];
  if(sp.length){H+='<div class="card"><h3 style="color:'+RED+'">'+ic("unlock")+' '+T.spof+'</h3><div class="feed">'+
    sp.map(p=>'<div class="frow twrh">'+twPill(p.admin_on_hosts+' '+T.adminon,RED)+'<b style="flex:1">'+esc(p.account)+'</b><span class="muted" style="font-size:12px">'+T.pam+'</span></div>').join('')+'</div></div>';}
  // Leurres
  const rc=d.decoy_recommendations||[];
  if(rc.length){H+='<div class="card"><h3>'+ic("target")+' '+T.reco+'</h3><div class="feed">'+
    rc.map(r=>{const loc=r.place_on_host||r.near_jewel||"";const where=r.place_on_host?T.on:T.near;
      return '<div class="frow twrh" title="'+esc(r.rationale||"")+'">'+twPill(r.already_covered?T.cov:T.toplace,r.already_covered?MUT:AMB)+
      '<span class="mono" style="flex:1">'+esc(r.suggested_key)+' <span class="muted">'+where+'</span> '+esc(loc)+'</span></div>';}).join('')+'</div></div>';}
  // Exposition de données (Kerberos)
  const de=d.data_exposure||[];
  if(de.length){H+='<div class="card"><h3>'+(EN?"Data exposure (Kerberos → jewels)":"Exposition de données (Kerberos → joyaux)")+'<span class="tag">'+(EN?"who can access — least privilege":"qui accède — moindre privilège")+'</span></h3><div class="feed">';
    de.forEach(x=>{const routine=x.count>30;
      H+='<div class="frow" style="padding:8px 0"><div class="twrh">'+twPill(x.count,routine?MUT:AMB)+'<b style="flex:1">'+esc(x.label)+'</b>'+(routine?'<span class="muted" style="font-size:11px">'+(EN?"routine (all auth here)":"routine (tous y authentifient)")+'</span>':'')+'</div>';
      if(!routine){H+='<div class="twchips">'+(x.accounts||[]).map(a=>'<span class="pchip" data-onclick="openEntity(\''+_jsq(a)+'\',\''+_jsq(a)+'\')" style="cursor:pointer">'+esc(a)+'</span>').join('')+(x.truncated?' <span class="muted">…</span>':'')+'</div>';}
      H+='</div>';});
    H+='</div></div>';}
  w.innerHTML=H;
  if((pg.nodes||[]).length){loadScript("/soc/cytoscape.min.js").then(twDraw).catch(()=>{});}
}
function twNarrow(){const e=$("#twCy");return !!e&&(e.clientWidth||0)<700;}
function twDraw(){
  const el=$("#twCy");if(!el||!window.cytoscape||!TWIN)return;
  const pg=TWIN.__pg||{nodes:[],edges:[]};
  const RED=twCss("--red","#f0556a"),AMB=twCss("--amb","#f0a838"),CY=twCss("--cy","#22d3ee"),BLU=twCss("--blu","#4b87f0"),
        MUT=twCss("--mut","#9aa7bd"),FG=twCss("--fg","#e6edf7"),CARD=twCss("--card","#0d131e"),BD=twCss("--bd2","#28354a");
  // Colonnes compactées (aucune colonne vide), hauteur selon la colonne la plus chargée,
  // ordre par barycentre des voisins (moins de croisements), deux passes.
  const used=[...new Set((pg.nodes||[]).map(n=>n.col))].sort((a,b)=>a-b),rank={};used.forEach((c,i)=>{rank[c]=i;});
  const cols=Math.max(2,used.length),byCol=[];
  (pg.nodes||[]).forEach(n=>{const c=rank[n.col];(byCol[c]=byCol[c]||[]).push(n);});
  const maxN=Math.max(1,...byCol.map(a=>(a||[]).length)),GAP=46;
  const Hh=Math.max(420,Math.min(1500,maxN*GAP+80));el.style.height=Hh+"px";
  const W=Math.max(el.clientWidth||900,cols*200);
  const nb={},yy={};(pg.edges||[]).forEach(e=>{(nb[e.target]=nb[e.target]||[]).push(e.source);(nb[e.source]=nb[e.source]||[]).push(e.target);});
  const place=arr=>arr.forEach((n,i)=>{yy[n.id]=Hh/2+(i-(arr.length-1)/2)*GAP;});
  const bary=n=>{const v=(nb[n.id]||[]).filter(x=>yy[x]!=null).map(x=>yy[x]);return v.length?v.reduce((a,b)=>a+b,0)/v.length:Hh/2;};
  const byName=(a,b)=>String(a.name).localeCompare(String(b.name));
  (byCol[0]||[]).sort((a,b)=>(b.members||[]).length-(a.members||[]).length||byName(a,b));place(byCol[0]||[]);
  for(let pass=0;pass<2;pass++){
    for(let c=1;c<cols;c++){const arr=byCol[c]||[];arr.sort((a,b)=>bary(a)-bary(b)||byName(a,b));place(arr);}
    for(let c=cols-2;c>=0;c--){const arr=byCol[c]||[];arr.sort((a,b)=>bary(a)-bary(b)||byName(a,b));place(arr);}
  }
  const pos={};byCol.forEach((arr,c)=>(arr||[]).forEach(n=>{pos[n.id]={x:70+(W-260)*c/(cols-1),y:yy[n.id]};}));
  const colOf=n=>n.kind==="footholds"?BLU:n.kind==="jewel"?(n.tier===0?RED:AMB):n.kind==="host"?CY:(n.klass==="privileged"||n.tier0_admin)?RED:n.klass==="management"?AMB:MUT;
  const els=[];
  (pg.nodes||[]).forEach(n=>{const m=(n.members||[]).length;
    els.push({group:"nodes",data:{id:n.id,label:(n.kind==="footholds"&&m>1)?(m+(LANG==="en"?" workstations":" postes")):(n.name||n.id.slice(2)),kind:n.kind,col:colOf(n),
      sz:n.kind==="jewel"?44:n.kind==="footholds"?Math.min(34,20+m*2):n.chokepoint?Math.min(32,20+Math.sqrt(n.chokepoint)*1.6):22},position:pos[n.id]});});
  (pg.edges||[]).forEach((e,i)=>{els.push({group:"edges",data:{id:"e"+i,source:e.source,target:e.target,kind:e.kind,w:e.weight||1,col:e.kind==="session"?AMB:RED}});});
  if(twCy){twCy.destroy();twCy=null;}
  twCy=cytoscape({container:el,elements:els,layout:{name:"preset",fit:!twNarrow(),padding:36},minZoom:.3,maxZoom:2.5,wheelSensitivity:.2,
    style:[
      {selector:"node",style:{"background-color":"data(col)","width":"data(sz)","height":"data(sz)","label":"data(label)","color":FG,"font-size":11,
        "text-valign":"bottom","text-margin-y":4,"text-wrap":"ellipsis","text-max-width":150,"text-background-color":CARD,"text-background-opacity":.85,
        "text-background-padding":2,"text-background-shape":"roundrectangle","border-width":2,"border-color":CARD,"transition-property":"opacity","transition-duration":"150ms"}},
      {selector:'node[kind="footholds"]',style:{"shape":"round-rectangle","font-weight":"bold"}},
      {selector:'node[kind="host"]',style:{"shape":"round-rectangle"}},
      {selector:'node[kind="jewel"]',style:{"shape":"diamond","font-weight":"bold","font-size":12,"text-valign":"center","text-halign":"right","text-margin-x":8,"text-margin-y":0,"border-color":FG,"border-width":1}},
      {selector:"edge",style:{"width":"mapData(w,1,20,1.2,5)","line-color":"data(col)","target-arrow-color":"data(col)","target-arrow-shape":"triangle","arrow-scale":.8,
        "curve-style":"bezier","opacity":.65}},
      {selector:'edge[kind="session"]',style:{"line-style":"dashed"}},
      {selector:".twdim",style:{"opacity":.08}},
      {selector:".twhit",style:{"opacity":1}},
      {selector:"node.twsel",style:{"border-color":FG,"border-width":3}}
    ]});
  twCy.on("tap","node",e=>twFocus(e.target.id()));
  twCy.on("tap",e=>{if(e.target===twCy)twFocus("");});
  if(twNarrow()){const bb=twCy.elements().boundingBox(),z=.72;el.style.height=Math.min(Hh*z+60,720)+"px";twCy.resize();twCy.viewport({zoom:z,pan:{x:-bb.x1*z+8,y:-bb.y1*z+12}});}
  twApplySel();
}
function twPick(lbl){TW_SEL=lbl||"";document.querySelectorAll(".twsel").forEach(b=>b.classList.toggle("on",(b.getAttribute("data-tw")||"")===TW_SEL));twApplySel();twFocus("");}
function twApplySel(){if(!twCy)return;twCy.elements().removeClass("twdim twhit twsel");
  if(!TW_SEL)return;const j=twCy.getElementById("J:"+TW_SEL);if(!j||!j.length)return;
  const keep=j.union(j.predecessors());twCy.elements().not(keep).addClass("twdim");}
function twFocus(id){if(!twCy)return;const T=twT(),EN=LANG==="en";const info=$("#twInfo");
  twCy.elements().removeClass("twdim twhit twsel");
  if(!id){twApplySel();if(info)info.innerHTML=T.info;return;}
  const n=twCy.getElementById(id);if(!n.length)return;
  const keep=n.union(n.predecessors()).union(n.successors());twCy.elements().not(keep).addClass("twdim");n.addClass("twsel");
  const pg=(TWIN&&TWIN.__pg)||{nodes:[]};const nd=(pg.nodes||[]).find(x=>x.id===id)||{};
  const name=nd.name||id.slice(2);const cp=((TWIN&&TWIN.chokepoints)||[]).find(c=>c.entity===name);
  const tv=((TWIN&&TWIN.tier_violations)||[]).find(v=>v.account===name);
  let h='<div class="twrh"><b class="mono" style="font-size:14px">'+esc(name)+'</b>';
  if(nd.kind==="jewel")h+=twPill(nd.tier===0?"Tier 0":"Tier 1",nd.tier===0?twCss("--red","#f0556a"):twCss("--amb","#f0a838"));
  if(cp)h+=twPill(cp.on_paths+' '+T.onp,twCss("--amb","#f0a838"));
  if(tv)h+=twPill(T.tv.split(" — ")[0],twCss("--red","#f0556a"));
  const ent=nd.kind==="footholds"?((nd.members||[]).length===1?nd.members[0]:""):nd.kind==="jewel"?"":name;
  if(ent)h+='<span style="margin-left:auto;display:flex;gap:6px"><button class="stb" data-onclick="simResponse(\''+_jsq(ent)+'\')">'+T.sim+'</button><button class="stb" data-onclick="openEntity(\''+_jsq(ent)+'\',\''+_jsq(ent)+'\')">'+T.dos+'</button></span>';
  h+='</div>';
  if(tv)h+='<div style="margin-top:6px;font-size:13px">'+T.adminof+' <b>'+esc((tv.admin_of||[]).join(", "))+'</b> · '+T.sesson+' '+tv.exposed_on_count+' '+T.hostsx+'</div>';
  if(cp&&cp.fix)h+='<div class="twfix" style="margin-top:6px"><b>'+T.fix+' :</b> '+esc(cp.fix)+'</div>';
  if((nd.members||[]).length>1||nd.kind==="footholds"){h+='<div class="twchips" style="margin-top:6px"><span class="muted" style="font-size:11px">'+T.members+' :</span> '+
    (nd.members||[]).map(m=>'<span class="pchip" style="cursor:pointer" data-onclick="simResponse(\''+_jsq(m)+'\')">'+esc(m)+'</span>').join('')+'</div>';}
  if(info){info.classList.remove("muted");info.innerHTML=h;}
}
function _jsq(s){return (s==null?"":""+s).replace(/[\\']/g,"\\$&").replace(/&/g,"&amp;").replace(/"/g,"&quot;").replace(/</g,"&lt;").replace(/>/g,"&gt;");}
function simClose(EN,ent){return '<div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px">'
  +(ent?'<button class="stb" data-onclick="simToDossier(\''+_jsq(ent)+'\')">'+(EN?"360° dossier":"Dossier 360°")+'</button>':'')
  +'<button class="stb" data-onclick="closeSim()">'+(EN?"Close":"Fermer")+'</button></div>';}
function simToDossier(ent){closeSim();openEntity(ent,((ent||"")+"").split("\\").pop());}
function closeSim(){var m=$("#simModal");if(m)m.style.display="none";}
function simResponse(ent){if(!ent)return;const EN=LANG==="en";const M=$("#simBody");if(!M)return;
  $("#simModal").style.display="block";
  M.innerHTML='<p class="muted">'+(EN?"Computing graded response…":"Calcul de la réponse graduée…")+'</p>';
  j("/sentinel-sim?entity="+encodeURIComponent(ent)).then(d=>{
    if(!d||d.error){M.innerHTML='<h3>'+esc(ent)+'</h3><p class="muted">'+esc((d&&d.error)||"?")+'</p>'+simClose(EN,ent);return;}
    const gc={critique:"var(--sev-critical)",eleve:"var(--sev-high)",modere:"var(--sev-info)"}[d.grade]||"var(--sev-info)";
    const gl=EN?{critique:"CRITICAL",eleve:"HIGH",modere:"MODERATE"}:{critique:"CRITIQUE",eleve:"ÉLEVÉ",modere:"MODÉRÉ"};
    const jr=d.jewels_at_risk||[];
    let h='<div style="display:flex;align-items:center;gap:10px;margin-bottom:6px"><span class="pill" style="background:'+gc+'22;border-color:'+gc+'66;color:'+gc+';font-weight:700">'+(gl[d.grade]||d.grade)+'</span><h3 style="margin:0">'+esc(ent)+'</h3></div>';
    h+='<div class="muted" style="font-size:12px;margin-bottom:8px">'+(EN?"Hypothetical compromise (tabletop)":"Compromission hypothétique (tabletop)")+' · '+(d.hosts_reachable||0)+' '+(EN?"hosts reachable":"hôtes atteignables")+(jr.length?' · '+(EN?"jewels at risk":"joyaux menacés")+': '+jr.map(esc).join(", "):"")+'</div>';
    h+='<div class="muted" style="font-size:11px;margin-bottom:10px;padding:6px 9px;background:var(--surface-sunken);border-radius:8px">Mode: <b style="color:'+(d.mode==="armed"?"var(--sev-critical)":"var(--sev-medium)")+'">'+(d.mode==="armed"?(EN?"ARMED":"ARMÉ"):"DRY-RUN")+'</b> — '+(EN?"recommendations until you arm + approve on the host":"recommandations tant que non armé + approuvé sur l'hôte")+'</div>';
    h+=(d.steps||[]).map(s=>'<div style="display:flex;gap:10px;padding:9px 0;border-top:1px solid var(--bd)"><span class="mono" style="color:'+gc+';min-width:140px">'+esc(s.action)+'</span><span style="flex:1;font-size:13px">'+esc(s.text)+'</span></div>').join("");
    h+=simClose(EN,ent);M.innerHTML=h;
  }).catch(()=>{M.innerHTML='<p class="muted">'+(EN?"Unavailable":"Indisponible")+'</p>'+simClose(EN,ent);});}
function buildGraph(){buildGraphView(GRAPH);}
function buildGraphView(view){
  if(!window.cytoscape||!$("#cy")||!view)return;
  if(cy){cy.destroy();cy=null;}
  cy=cytoscape({container:$("#cy"),
    elements:[...(view.nodes||[]).map(n=>({data:{...n,color:n.type==="technique"?(TACCOL[n.tactic]||"#a78bfa"):"#22d3ee"}})),...(view.edges||[]).map(e=>{const tn=(view.nodes||[]).find(n=>n.id===e.target);return {data:{...e,color:(tn&&TACCOL[tn.tactic])||"#2b3a55"}};})],
    style:[
      {selector:'node[type="entity"]',style:{'background-color':'#22d3ee','label':'data(label)','color':'#cde8f2','font-size':11,'font-weight':'bold','width':'mapData(weight,0,4000,26,52)','height':'mapData(weight,0,4000,26,52)','text-valign':'bottom','text-margin-y':3,'border-width':2,'border-color':'#0e7490','text-background-color':'#0a1424','text-background-opacity':.75,'text-background-padding':2,'text-background-shape':'roundrectangle'}},
      {selector:'node[type="technique"]',style:{'background-color':'data(color)','shape':'round-diamond','label':'data(label)','color':(window.socUi&&!window.socUi.classic()&&document.documentElement.getAttribute('data-theme')==='light')?'#334155':'#cdd6e6','font-size':9,'width':24,'height':24,'text-valign':'bottom','text-margin-y':2}},
      {selector:'edge',style:{'width':'mapData(weight,0,3000,1.2,7)','line-color':'data(color)','target-arrow-shape':'triangle','target-arrow-color':'data(color)','arrow-scale':.8,'curve-style':'bezier','opacity':.55}},
      {selector:'node:selected',style:{'border-width':3,'border-color':'#fff'}},
      {selector:'.gdim',style:{'opacity':.12}},
      {selector:'.ghit',style:{'border-width':4,'border-color':'#f5a623','opacity':1}}
    ],layout:GCFG});
  cy.on('tap','node[type="entity"]',e=>openEntity(e.target.data('full'),e.target.data('label')));
}
var ENT_TOK=0;
function openEntity(full,label,size,kind){
  kind=kind||"user";
  size=size||20;ENT_CUR={full:full,label:label,kind:kind};ENT_SIZE=size;const tok=++ENT_TOK;
  // Ouverture IMMEDIATE avec placeholder (evite l'attente + l'affichage de donnees perimees)
  $("#emc").innerHTML='<div class="grip"></div><p class="muted" style="padding:28px 0;text-align:center">'+((LANG==="en")?"Loading dossier ":"Chargement du dossier ")+esc(label||"")+'…</p>';
  $("#emodal").classList.add("on");
  j("/entity?u="+encodeURIComponent(full||label)+"&kind="+encodeURIComponent(kind)+"&size="+size).then(d=>{
    if(tok!==ENT_TOK)return; // une ouverture plus récente a pris la place : réponse périmée ignorée
    const techs=(d.techniques||[]).map(t=>`<span class="pchip">${esc(t.k)} · ${t.n}</span>`).join(" ")||'<span class="muted">—</span>';
    const tacs=(d.tactics||[]).map(t=>`<span class="pchip tac">${esc(t.k)}</span>`).join(" ");
    const evs=(d.events||[]).map(e=>`<div class="erow"><span class="ts">${ago(e.ts)}</span> <b>${nice(e.tag)}</b> <em>${esc(e.tech||"")}</em><div class="emsg">${esc((e.msg||"").slice(0,150))}</div></div>`).join("")||'<div class="muted">'+t("empty_event")+'</div>';
    const loaded=(d.events||[]).length;
    const more=d.has_more?`<button class="entMore" data-onclick="entMore()">${t("load_more")} (${loaded} / ${(d.total||0).toLocaleString("fr")})</button>`:(loaded>20?`<div class="muted" style="text-align:center;margin-top:8px;font-size:11px">${loaded} ${t("events_shown")}</div>`:'');
    $("#emc").innerHTML=`<div class="grip"></div>
      <div class="ehd"><div class="entsum"><span class="entsum__k">${LANG==="en"?"Identity":"Identité"}</span> <b class="entsum__id">${esc(full||label||"")}</b> <span class="muted">${epureOn()?"":"· "}<b style="color:var(--cy)">${(d.total||0).toLocaleString("fr")}</b> ${t("ent_detn")}</span></div><button class="watchbtn${d.watched?' on':''}" id="watchBtn" data-onclick="toggleWatch()" title="${t("watch_hint")}">👁 <span>${d.watched?t("watch_on"):t("watch_off")}</span></button></div>
      ${(d.linked&&d.linked.length>1)?`<div class="idu"><span class="idulb">${ic("network")} ${t("id_unified").replace("{n}",d.linked.length).replace(epureOn()?/\s*:\s*$/:/$^/,"")}</span> ${d.linked.slice(0,5).map(a=>`<span class="idchip">${esc(a)}</span>`).join("")}${d.linked.length>5?`<details class="idumore"><summary>${LANG==="en"?"+ "+(d.linked.length-5)+" more accounts":"+ "+(d.linked.length-5)+" autres comptes"}</summary>${d.linked.slice(5).map(a=>`<span class="idchip">${esc(a)}</span>`).join("")}</details>`:""}</div>`:''}
      ${entScoreBanner(d)}
      <div id="expWrap"></div>
      <div id="emsEntWrap"></div>
      <div id="netEntWrap"></div>
      <div id="invWrap"></div>
      <div id="tlWrap"></div>
      <div class="blk"><div class="lbl">${t("ent_tactics")}</div><div>${tacs}</div></div>
      <div class="blk"><div class="lbl">${t("ent_techniques")}</div><div>${techs}</div></div>
      <div class="blk"><div class="lbl">${t("ent_events")}</div>${evs}${more}</div>`;
    $("#emodal").classList.add("on");
    if(window.bindSocEvidenceRows)bindSocEvidenceRows($("#emc .blk:last-child"),d.events||[],".erow");
    loadInvestigation(full||label,kind);loadTimeline(full||label,kind);loadExposure(full||label);loadEntityEms(full||label);loadEntityNetwork(full||label);
  }).catch(e=>{if(e==="auth"){location.reload();return;}
    if(tok!==ENT_TOK)return;const m=$("#emc");if(m&&$("#emodal").classList.contains("on")&&ENT_CUR&&ENT_CUR.full===full)m.innerHTML='<div class="grip"></div>'+(window.socErrBox?socErrBox(LANG==="en"?"Dossier unavailable":"Dossier indisponible","entRetry()"):"");});
}
function entRetry(){if(ENT_CUR)openEntity(ENT_CUR.full,ENT_CUR.label,ENT_SIZE,ENT_CUR.kind);}
function loadEntityNetwork(u){const w=$("#netEntWrap");if(!w)return;w.innerHTML="";
  j("/entity-network?u="+encodeURIComponent(u)).then(d=>{if(!d||!d.found)return;const EN=LANG==="en";
    const hasSec=(d.tags||[]).length>0;const col=hasSec?"var(--sev-high)":"var(--sev-medium)";
    let h='<div class="blk entcard" style="border:1px solid color-mix(in srgb,'+col+' 27%,transparent);border-radius:10px;padding:10px 12px;background:color-mix(in srgb,'+col+' 5%,transparent)">'
      +'<div class="lbl" style="display:flex;align-items:center;gap:8px">'+ic("network")+' '+(EN?"Network / infra activity":"Activité réseau / infra")
      +'<span class="muted" style="margin-left:auto;font-size:11px">'+(d.total||0)+' '+(EN?"events / 14d":"events / 14j")+'</span></div>'
      +'<div style="font-size:13px;margin-top:6px">';
    (d.sources||[]).forEach(s=>{h+='<span class="pchip">'+esc(s.k)+' · '+s.n+'</span> ';});
    (d.tags||[]).forEach(x=>{h+='<span class="pchip" style="color:'+col+'">'+nice(x.k)+' · '+x.n+'</span> ';});
    h+='</div>';
    const ev=(d.events||[]).slice(0,4);
    if(ev.length)h+='<div style="margin-top:6px">'+ev.map(e=>'<div class="muted" style="font-size:11px;border-top:1px solid var(--bd);padding-top:4px;margin-top:4px">'+(e.tag?'<b style="color:'+col+'">'+nice(e.tag)+'</b> · ':'')+(e.host?esc(e.host)+' · ':'')+(e.ip?esc(e.ip)+' · ':'')+(e.seg?'<span style="color:var(--cy)">'+esc(e.seg)+'</span> · ':'')+esc((e.msg||'').slice(0,80))+'</div>').join('')+'</div>';
    h+='</div>';w.innerHTML=h;
  }).catch(()=>{});}
function loadEntityEms(u){const w=$("#emsEntWrap");if(!w)return;w.innerHTML="";
  j("/entity-ems?u="+encodeURIComponent(u)).then(d=>{if(!d||!d.found)return;const EN=LANG==="en";
    const crit=(d.malware||d.av_off);const col=crit?"var(--sev-critical)":(d.vuln?"var(--sev-high)":"var(--sev-medium)");
    let h='<div class="blk entcard" style="border:1px solid color-mix(in srgb,'+col+' 27%,transparent);border-radius:10px;padding:10px 12px;background:color-mix(in srgb,'+col+' 5%,transparent)">'
      +'<div class="lbl" style="display:flex;align-items:center;gap:8px">'+ic("cpu")+' '+(EN?"Endpoint state (FortiClient EMS)":"État endpoint (FortiClient EMS)")
      +'<span class="muted" style="margin-left:auto;font-size:11px">'+(d.total||0)+' '+(EN?"events / 30d":"events / 30j")+'</span></div>'
      +'<div style="font-size:13px;margin-top:6px">';
    if(d.malware)h+='<span class="pchip" style="color:var(--sev-critical)">'+d.malware+' '+(EN?"malware":"malware")+'</span> ';
    if(d.av_off)h+='<span class="pchip" style="color:var(--sev-critical)">'+(EN?"protection off":"protection désactivée")+'</span> ';
    if(d.vuln)h+='<span class="pchip" style="color:var(--sev-high)">'+d.vuln+' '+(EN?"critical vuln":"vuln. critiques")+'</span> ';
    if(!d.malware&&!d.av_off&&!d.vuln)h+='<span class="muted">'+(EN?"reporting, no security event":"remonte, aucun event sécurité")+'</span>';
    h+='</div>';
    const ev=(d.events||[]).filter(e=>e.tag).slice(0,3);
    if(ev.length)h+='<div style="margin-top:6px">'+ev.map(e=>'<div class="muted" style="font-size:11px;border-top:1px solid var(--bd);padding-top:4px;margin-top:4px"><b style="color:'+col+'">'+nice(e.tag)+'</b>'+(e.threat?' · '+esc(e.threat):'')+' · '+esc((e.msg||'').slice(0,80))+'</div>').join('')+'</div>';
    h+='</div>';w.innerHTML=h;
  }).catch(()=>{});}
function loadExposure(u){const w=$("#expWrap");if(!w)return;w.innerHTML="";
  j("/entity-exposure?u="+encodeURIComponent(u)).then(d=>{if(!d||!d.found){return;}
    const EN=LANG==="en";const jr=d.jewels_reached||[];
    const crit=jr.length>0;const col=crit?"var(--sev-critical)":(d.is_chokepoint?"var(--sev-high)":"var(--sev-medium)");
    let h='<div class="blk entcard" style="border:1px solid color-mix(in srgb,'+col+' 27%,transparent);border-radius:10px;padding:10px 12px;background:color-mix(in srgb,'+col+' 5%,transparent)">'
      +'<div class="lbl" style="display:flex;align-items:center;gap:8px">'+ic("target")+' '+(EN?"Attack-path exposure":"Exposition (chemins d'attaque)")
      +'<button class="stb" style="margin-left:auto" data-onclick="simResponse(\''+_jsq(d.entity)+'\')">'+(EN?"Simulate response":"Simuler la réponse")+'</button></div>'
      +'<div style="font-size:13px;margin-top:6px">';
    if(d.is_chokepoint)h+='<span class="pchip" style="color:var(--sev-high)">'+(EN?"Chokepoint":"Chokepoint")+' · '+d.on_paths+' '+(EN?"paths":"chemins")+'</span> ';
    h+='<span class="pchip">'+(d.hosts_reached||0)+' '+(EN?"hosts reachable":"hôtes atteignables")+'</span> ';
    if(jr.length)h+='<span class="pchip" style="color:var(--sev-critical)">'+(EN?"reaches: ":"atteint : ")+jr.map(esc).join(", ")+'</span>';
    h+='</div></div>';w.innerHTML=h;
  }).catch(()=>{});}
const M365CODE={
 fr:{"0":"Succès","50053":"Compte verrouillé (lockout)","50055":"Mot de passe expiré","50057":"Compte désactivé","50074":"MFA requise","50076":"MFA requise (CA)","50079":"MFA à enregistrer","50126":"Identifiants invalides","50158":"Conditional Access","53003":"Bloqué (Conditional Access)","500121":"MFA refusée / timeout"},
 en:{"0":"Success","50053":"Account locked (lockout)","50055":"Password expired","50057":"Account disabled","50074":"MFA required","50076":"MFA required (CA)","50079":"MFA registration required","50126":"Invalid credentials","50158":"Conditional Access","53003":"Blocked (Conditional Access)","500121":"MFA denied / timeout"}};
function codeLabel(c){return (M365CODE[LANG]||M365CODE.fr)[String(c)]||("code "+esc(String(c)));}
function loadInvestigation(who,kind){const w=$("#invWrap");if(!w)return;
  w.innerHTML=`<div class="blk inv"><div class="lbl">${ic("globe")} ${t("inv_title")}</div><div class="muted">${t("inv_analyzing")}</div></div>`;
  /* 23/12/2026 : la réponse d'un dossier remplacé entre-temps par un autre n'est plus écrite dans le dossier affiché. */
  const tok=ENT_TOK;
  j("/investigate?kind="+encodeURIComponent(kind||"user")+"&u="+encodeURIComponent(who)+"&days=14").then(d=>{if(tok===ENT_TOK)renderInvestigation(d);}).catch(()=>{if(tok!==ENT_TOK)return;const x=$("#invWrap");
    if(x)x.innerHTML='<div class="blk inv"><div class="lbl">'+ic("globe")+' '+t("inv_title")+'</div><div class="muted">'+(LANG==="en"?"Investigation data unavailable.":"Données d’investigation indisponibles.")+'</div></div>';});}
const LTYPE={"2":"Interactive","3":"Network","4":"Batch","5":"Service","7":"Unlock","8":"NetworkCleartext","9":"NewCredentials","10":"RDP","11":"CachedInteractive"};
function ltype(k){return (LTYPE[String(k)]||"type")+" ("+esc(String(k))+")";}
const FAILR_EN={"restriction_compte":"account restriction","utilisateur_inexistant":"unknown user","mot_de_passe_errone":"wrong password","compte_verrouille":"account locked","compte_desactive":"account disabled","desynchronisation_horloge":"clock skew","mot_de_passe_expire":"password expired","erreur_pendant_logon":"logon error"};
function niceReason(s){const k=String(s||"");if(LANG==="en"&&FAILR_EN[k])return esc(FAILR_EN[k]);return esc(k.replace(/_/g," "));}
function renderInvestigation(d){const w=$("#invWrap");if(!w||!d)return;
  const a=d.auth||{},wn=d.winauth||{},det=d.detections||[],src=d.sources||[];const daySuffix=(LANG==="en"?"d":"j");let h='';
  if(a.total){const cs=a.countries||[],cmax=cs.length?cs[0].n:1;
    h+=`<div class="invk">
      <div class="ik"><div class="ikv mono">${(a.total||0).toLocaleString("fr")}</div><div class="iks">${t("k_attempts")}</div></div>
      <div class="ik ok"><div class="ikv mono">${(a.success||0).toLocaleString("fr")}</div><div class="iks">${t("k_success")}</div></div>
      <div class="ik ko"><div class="ikv mono">${(a.fail||0).toLocaleString("fr")}</div><div class="iks">${t("k_fail")}</div></div>
      <div class="ik"><div class="ikv mono">${cs.length}</div><div class="iks">${t("k_countries")}</div></div>
      <div class="ik"><div class="ikv mono">${(a.ips||[]).length}</div><div class="iks">${t("k_ips")}</div></div></div>`;
    h+=`<div class="lbl2">${t("inv_authmap")}</div>`+
      (scOn()?'<div class="invgeo" id="invGeo"></div>':cs.slice(0,10).map(c=>`<div class="georow"><span class="gflag">${flagOf(c.k)}</span><span class="gcc">${esc(c.k)}</span>
        <div class="gbar"><div style="width:${Math.max(4,Math.round(c.n/cmax*100))}%"></div></div>
        <span class="gn mono">${(c.n||0).toLocaleString("fr")}</span></div>`).join(""));
    h+=`<div class="lbl2">${t("inv_timeline")}</div><div class="invtl"><canvas id="invTl"></canvas></div>`;
    h+=`<div class="lbl2">${t("inv_ips")} <span class="muted" style="font-weight:400">${t("inv_ips_hint")}</span></div>`+
      (a.ips||[]).map(i=>`<div class="iprow"><span class="gflag">${flagOf(i.cc)}</span>
        <span class="ipa mono">${esc(i.ip)}</span><span class="ipc">${esc(i.cc||"")}</span>
        <span class="ipn mono">${i.n}</span><span class="ipb ${i.ok>0?'bok':'bko'}">${i.ok>0?i.ok+" "+t("succ_suffix"):t("none_suffix")}</span></div>`).join("");
    h+=`<div class="lbl2">${t("inv_codes")}</div><div>`+
      (a.codes||[]).map(c=>`<span class="pchip">${codeLabel(c.k)} · ${c.n}</span>`).join(" ")+`</div>`;}
  if(wn.total){
    h+=`<div class="lbl2">${t("inv_winauth")}</div><div class="invk">
      <div class="ik"><div class="ikv mono">${(wn.total||0).toLocaleString("fr")}</div><div class="iks">${t("k_logons")}</div></div>
      <div class="ik ok"><div class="ikv mono">${(wn.success||0).toLocaleString("fr")}</div><div class="iks">${t("k_success")}</div></div>
      <div class="ik ko"><div class="ikv mono">${(wn.fail||0).toLocaleString("fr")}</div><div class="iks">${t("k_fail")}</div></div></div>`;
    h+=`<div class="lbl2">${t("inv_logontypes")}</div><div>`+
      (wn.logon_types||[]).map(x=>`<span class="pchip">${ltype(x.k)} · ${x.n}</span>`).join(" ")+`</div>`;
    if((wn.reasons||[]).length)h+=`<div class="lbl2">${t("inv_failreasons")}</div><div>`+
      (wn.reasons||[]).map(x=>`<span class="pchip">${niceReason(x.k)} · ${x.n}</span>`).join(" ")+`</div>`;
    h+=`<div class="lbl2">${t("inv_timeline")}</div><div class="invtl"><canvas id="invTlW"></canvas></div>`;
    h+=`<div class="lbl2">${t("inv_ips")}</div>`+
      (wn.ips||[]).map(i=>`<div class="iprow"><span class="ipa mono">${esc(i.ip)}</span>
        <span class="ipn mono">${i.n}</span><span class="ipb ${i.ok>0?'bok':'bko'}">${i.ok>0?i.ok+" "+t("succ_suffix"):t("none_suffix")}</span></div>`).join("");}
  if(det.length){h+=`<div class="lbl2">${t("inv_prov")} <span class="muted" style="font-weight:400">— ${t("g_hint")}</span></div>`+
    det.map((x,gi)=>`<div class="erow gxrow" data-onclick="toggleG('gx${gi}')"><span class="gcar">▸</span><b>${nice(x.tag)}</b> <span class="srcb">${esc(x.source||"")}</span> <span class="mono">${x.n}</span> <span class="ts">${ago(x.last)}</span></div><div id="gx${gi}" class="gwrap" style="display:none">${guidanceBlock(x.tag)}</div>`).join("");}
  if(src.length){h+=`<div class="lbl2">${t("inv_presence")} (${d.days} ${daySuffix})</div><div>`+
    src.map(s=>`<span class="pchip">${esc(s.k)} · ${(s.n||0).toLocaleString("fr")}</span>`).join(" ")+`</div>`;}
  w.innerHTML=`<div class="blk inv"><div class="lbl">${ic("globe")} ${t("inv_title")}</div>${h||'<div class="muted">'+t("inv_none")+'</div>'}</div>`;
  const geo=$("#invGeo");if(geo&&window.socChart&&window.socChart.bars)window.socChart.bars(geo,{aria:t("inv_authmap"),items:((a.countries||[]).slice(0,10)).map(c=>({label:(flagOf(c.k)+" "+c.k).trim(),v:c.n}))});
  if(a.total&&(a.timeline||[]).length){const tl=a.timeline;
    invTlChart("invTl",tl);}
  if(wn.total&&(wn.timeline||[]).length){const tl=wn.timeline;
    invTlChart("invTlW",tl);}}
function closeEnt(){$("#emodal").classList.remove("on");}

// --- Flux temps réel (SSE) ---
let liveN=0,liveES=null,liveTry=0,liveTimer=0;
const LIVE_DELAYS=[5000,15000,30000];
// Un EventSource refusé (plafond de flux atteint, nginx coupé) passe en CLOSED et ne se reconnecte pas seul :
// on le relance nous-mêmes, avec un délai croissant (5 s, 15 s, 30 s), et l'état est visible dans l'étiquette.
function startLive(){try{if(liveTimer){clearTimeout(liveTimer);liveTimer=0;}if(liveES)liveES.close();liveES=new EventSource(API+"/stream");
  liveES.onopen=()=>{liveTry=0;const b=$("#liveCount");if(b&&liveN===0)b.textContent="live";};
  liveES.onmessage=e=>{liveTry=0;try{addLive(JSON.parse(e.data));}catch(_){}};
  liveES.onerror=()=>{if(!liveES||liveES.readyState!==EventSource.CLOSED)return;
    const b=$("#liveCount");if(b)b.textContent=t("live_retry");
    const d=LIVE_DELAYS[Math.min(liveTry,LIVE_DELAYS.length-1)];liveTry++;
    if(!liveTimer)liveTimer=setTimeout(()=>{liveTimer=0;startLive();},d);};}catch(_){}}
function addLive(ev){const el=$("#liveFeed");if(!el)return;if(liveN===0)el.innerHTML="";liveN++;
  const c=ev.sev?sevClass(ev.sev):(ev.priority==3?"critical":ev.priority==2?"high":"medium");
  const who=((ev.user||ev.entity||"")+"").split("\\").pop();
  const r=document.createElement("div");r.className="lrow sev-"+c;
  if(who)r.onclick=()=>openEntity(ev.user||ev.entity,who);
  r.innerHTML=`<span class="ld"></span><b>${nice(ev.tag)}</b> <em>${esc(ev.tech||"")}</em> <span class="who">${esc(who)}</span><span class="lt">${new Date().toLocaleTimeString("fr")}</span>`;
  el.prepend(r);while(el.children.length>25)el.removeChild(el.lastChild);
  const b=$("#liveCount");if(b)b.textContent=liveN+(LANG==="en"?" events":" évén.");}

// --- Command palette (Cmd/Ctrl+K) ---
const CMDPAGES=["overview","kpi","soar","ops","admin","incidents","detections","entities","attack","graph","twin","ems","network","deploy","globe","leaks","health","report","playbooks"];
/* 21/12/2026 : la liste suit le menu réel (ordre, pages ajoutées à l'exécution comme dlp ou interactions) et non une liste figée de 19 pages. */
function CMDLIST(){const seen={};const out=[];
  const add=p=>{if(!p||seen[p])return;seen[p]=1;const lab=(titles[LANG]||titles.fr)[p]||(window.socPages?window.socPages.label(p):"")||p;out.push({k:lab,p:p});};
  document.querySelectorAll("#nav a[data-p]").forEach(a=>{if(!a.hidden)add(a.getAttribute("data-p"));});
  CMDPAGES.forEach(p=>{if(document.querySelector('#nav a[data-p="'+p+'"]'))add(p);});
  return out;}
function goNav(p){const a=document.querySelector('#nav a[data-p="'+p+'"]');if(a)a.click();}
function openPal(){$("#pal").classList.add("on");const i=$("#palIn");i.value="";renderPal("");setTimeout(()=>i.focus(),30);}
function closePal(){$("#pal").classList.remove("on");}
let PALTOK=0,PALENT=[];
function renderPal(q){q=(q||"").trim();const ql=q.toLowerCase();
  const cmds=CMDLIST().filter(c=>c.k.toLowerCase().includes(ql));
  const cmdHtml=cmds.map((c,i)=>`<div class="pi${i===0?" sel":""}" data-onclick="goNav('${c.p}');closePal();">▸ ${c.k}</div>`).join("");
  const logItem=q.length>=2?'<div class="pi" data-onclick="palSearchLogs('+JSON.stringify(q).replace(/"/g,'&quot;')+')">'+ic("search")+' '+(LANG==="en"?"Search":"Rechercher")+' « '+esc(q)+' » '+(LANG==="en"?"in logs":"dans les logs")+'</div>':'';
  $("#palList").innerHTML=cmdHtml+logItem||'<div class="muted" style="padding:12px">'+(LANG==="en"?"Type ≥ 2 chars…":"Tapez ≥ 2 caractères…")+'</div>';
  if(q.length>=2){const tok=++PALTOK;
    j("/entity-search?q="+encodeURIComponent(q)).then(r=>{if(tok!==PALTOK)return;PALENT=r.results||[];
      const ents=PALENT.map((e,i)=>`<div class="pi" data-onclick="openPalEnt(${i})">${e.kind==="host"?ic("cpu"):(e.kind==="ip"?ic("globe"):"👤")} ${esc(e.entity)} <span class="muted" style="font-size:11px">· ${(e.n||0).toLocaleString('fr')} ${t("pal_evts")}</span></div>`).join("");
      $("#palList").innerHTML=cmdHtml+logItem+(ents?'<div class="muted" style="padding:8px 12px 4px;font-size:10px;letter-spacing:1px">ENTITÉS</div>'+ents:'');
    }).catch(()=>{});}}
function palSearchLogs(q){const tok=++PALTOK;
  $("#palList").innerHTML='<div class="muted" style="padding:12px">'+(LANG==="en"?"Searching logs…":"Recherche dans les logs…")+'</div>';
  j("/search?q="+encodeURIComponent(q)+"&size=30").then(r=>{if(tok!==PALTOK)return;
    if(r&&r.error){$("#palList").innerHTML='<div class="muted" style="padding:12px">'+(LANG==="en"?"Invalid query.":"Requête invalide.")+'</div>';return;}
    const rs=(r&&r.results)||[];
    const head='<div class="muted" style="padding:8px 12px 4px;font-size:10px;letter-spacing:1px">LOGS · '+((r&&r.total)||0).toLocaleString('fr')+(LANG==="en"?" hits (2d)":" résultats (2j)")+'</div>';
    const rows=rs.map(e=>{const ent=e.ip||e.host||e.user;
      return '<div class="pi" style="display:block"'+(ent?' data-onclick="closePal();openEntity(\''+_jsq(ent)+'\',\''+_jsq(ent)+'\')"':'')+'>'
        +'<div style="display:flex;gap:7px;align-items:center;font-size:11px;flex-wrap:wrap"><span class="mono" style="color:var(--dim)">'+(e.ts?esc(socTime(e.ts)):'')+'</span>'
        +(e.src?'<span class="chip">'+esc(e.src)+'</span>':'')+(e.tag?'<b style="color:var(--cy)">'+nice(e.tag)+'</b>':'')
        +(e.ip?'<span class="mono">'+esc(e.ip)+'</span>':'')+(e.seg?'<span style="color:var(--cy)">'+esc(e.seg)+'</span>':'')+(e.host?'<span>'+esc(e.host)+'</span>':'')+'</div>'
        +'<div class="muted mono" style="font-size:11px;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">'+esc((e.msg||'').slice(0,150))+'</div></div>';}).join('');
    $("#palList").innerHTML=head+(rows||'<div class="muted" style="padding:12px">'+(LANG==="en"?"No result.":"Aucun résultat.")+'</div>');
  }).catch(()=>{$("#palList").innerHTML='<div class="muted" style="padding:12px">'+(LANG==="en"?"Search error.":"Erreur de recherche.")+'</div>';});}
function openPalEnt(i){const e=PALENT[i];if(!e)return;closePal();openEntity(e.entity,e.entity,20,e.kind||"user");}
document.addEventListener("keydown",e=>{
  if((e.metaKey||e.ctrlKey)&&(e.key==="k"||e.key==="K")){e.preventDefault();openPal();return;}
  // 21/12/2026 : Échap ferme UNE couche à la fois (tiroir de détail, palette, aide, fiche entité, simulation), la plus haute d'abord.
  if(e.key==="Escape"){
    if(socDrawerTop()){socDrawerBack();return;}
    if($("#pal")&&$("#pal").classList.contains("on")){closePal();return;}
    if($("#help")&&$("#help").classList.contains("on")){closeHelp();return;}
    if($("#emodal")&&$("#emodal").classList.contains("on")){closeEnt();return;}
    closeSim();return;}
  // Raccourcis chiffres : la touche N ouvre la page affichée avec ce numéro dans le menu (pastille visible), hors saisie, palette fermée.
  if(!e.metaKey&&!e.ctrlKey&&!e.altKey&&/^[1-9]$/.test(e.key)
     &&!/^(INPUT|TEXTAREA|SELECT)$/.test(((e.target||{}).tagName)||"")
     &&!$("#pal").classList.contains("on")&&!socDrawerTop()){
    const keyed=[].find.call(document.querySelectorAll("#nav .pro-nav-key"),k=>k.textContent===e.key);
    const link=keyed?keyed.closest("a"):document.querySelectorAll("#nav a")[+e.key-1];
    if(link){e.preventDefault();link.click();}return;}
  if(e.key==="Enter"&&$("#pal").classList.contains("on")){const f=$("#palList .pi.sel")||$("#palList .pi");if(f){e.preventDefault();f.click();}}
  if((e.key==="?"||((e.key==="/"||e.key==="Divide")&&e.shiftKey))&&!e.metaKey&&!e.ctrlKey&&!e.altKey){
    var t=e.target,tn=t&&t.tagName;
    if(tn==="INPUT"||tn==="TEXTAREA"||tn==="SELECT"||(t&&t.isContentEditable))return;
    if($("#pal")&&$("#pal").classList.contains("on"))return;
    if($("#emodal")&&$("#emodal").classList.contains("on"))return;
    e.preventDefault();_hToggleHelp();return;
  }});
function layoutGraph(){if(cy){cy.resize();cy.layout(GCFG).run();cy.fit(undefined,30);}}
// === Feedback non bloquant — toasts (verre + accent) =======================
var TOAST_META={
  ok:  {ic:"✓", ac:"grn", title:"Succès", en:"Success"},
  info:{ic:"◈", ac:"cy",  title:"Information", en:"Information"},
  warn:{ic:"▲", ac:"amb", title:"Attention", en:"Warning"},
  err: {ic:"✕", ac:"red", title:"Erreur", en:"Error"}
};
function toastHost(){
  var h=document.getElementById("toasts");
  if(!h){h=document.createElement("div");h.id="toasts";h.setAttribute("aria-live","polite");h.setAttribute("aria-atomic","false");document.body.appendChild(h);}
  return h;
}
function toastClose(el){
  if(!el||el.dataset.closing)return;
  el.dataset.closing="1";
  el.classList.add("out");
  setTimeout(function(){if(el&&el.parentNode)el.parentNode.removeChild(el);},260);
}
function toast(msg,type,opts){
  opts=opts||{};
  var m=TOAST_META[type]||TOAST_META.info;
  var host=toastHost();
  while(host.children.length>=5)toastClose(host.firstChild);
  var ttl=opts.sticky?0:(opts.ttl||(type==="err"?8000:4200));
  var el=document.createElement("div");
  el.className="toast t-"+m.ac;if(type==="err")el.setAttribute("role","alert");
  el.innerHTML='<div class="ti">'+m.ic+'</div>'
    +'<div class="tb"><div class="tt">'+esc(opts.title||(LANG==="en"?m.en:m.title))+'</div>'
    +'<div class="tm">'+esc(msg||"")+'</div></div>'
    +'<button class="tx" aria-label="'+(LANG==="en"?"Close":"Fermer")+'">×</button>'
    +(ttl?'<div class="tp"><i style="animation-duration:'+ttl+'ms"></i></div>':'');
  el.querySelector(".tx").onclick=function(){toastClose(el);};
  host.appendChild(el);
  if(ttl){
    var timer=setTimeout(function(){toastClose(el);},ttl);
    el.onmouseenter=function(){clearTimeout(timer);var bar=el.querySelector(".tp i");if(bar)bar.style.animationPlayState="paused";};
    el.onmouseleave=function(){var bar=el.querySelector(".tp i");if(bar)bar.style.animationPlayState="running";timer=setTimeout(function(){toastClose(el);},1400);};
  }
  return el;
}
function toastOk(m,o){return toast(m,"ok",o);}
function toastInfo(m,o){return toast(m,"info",o);}
function toastWarn(m,o){return toast(m,"warn",o);}
function toastErr(m,o){return toast(m,"err",o);}
var _netToastAt=0;
function toastNet(msg){
  var now=Date.now();
  if(now-_netToastAt<4000)return;
  _netToastAt=now;
  toastErr(msg||(LANG==="en"?"Connection to the SIEM lost — retrying automatically.":"Connexion au SIEM interrompue — nouvelle tentative automatique."),{title:LANG==="en"?"Network":"Réseau"});
}
// ===== Graphe d'attaque filtrable (filtrage 100% client) =====
function gFilterState(){
  var sel=$("#gTactic"),sl=$("#gMinVol"),se=$("#gSearch");
  return {tactic: sel?sel.value:"", minVol: sl?(parseInt(sl.value,10)||0):0, q: se?(se.value||"").trim().toLowerCase():""};
}
function gPopulate(){
  if(!GRAPH)return;
  var nodes=GRAPH.nodes||[],edges=GRAPH.edges||[];
  var present={};
  nodes.forEach(function(n){if(n.type==="technique"&&n.tactic&&n.tactic!=="?")present[n.tactic]=1;});
  var order=Object.keys(TACCOL),ordered=[];
  order.forEach(function(t){if(present[t]){ordered.push(t);delete present[t];}});
  Object.keys(present).forEach(function(t){ordered.push(t);});
  var sel=$("#gTactic");
  if(sel){var cur=sel.value;
    sel.innerHTML='<option value="">'+esc(t("opt_alltac"))+'</option>'+ordered.map(function(t){return '<option value="'+esc(t)+'">'+esc(t)+'</option>';}).join("");
    sel.value=cur;}
  var dl=$("#gEntList");
  if(dl){dl.innerHTML=nodes.filter(function(n){return n.type==="entity";}).map(function(n){return '<option value="'+esc(n.label)+'">';}).join("");}
  var mx=0;edges.forEach(function(e){if((e.weight||0)>mx)mx=e.weight||0;});
  var slv=$("#gMinVol");
  if(slv){slv.max=mx>1?mx:1;if((parseInt(slv.value,10)||0)>slv.max)slv.value=0;gMinLbl();}
}
function gMinLbl(){var sl=$("#gMinVol"),lb=$("#gMinVal");if(sl&&lb)lb.textContent="≥ "+(parseInt(sl.value,10)||0);}
function applyGraphFilter(){
  if(!GRAPH){return;}
  var f=gFilterState();
  var nodes=GRAPH.nodes||[],edges=GRAPH.edges||[];
  var byId={};nodes.forEach(function(n){byId[n.id]=n;});
  var keepEdges=edges.filter(function(e){
    if((e.weight||0)<f.minVol)return false;
    if(f.tactic){var tn=byId[e.target];if(!tn||tn.tactic!==f.tactic)return false;}
    return true;});
  var keepN={};keepEdges.forEach(function(e){keepN[e.source]=1;keepN[e.target]=1;});
  var keepNodes=nodes.filter(function(n){return keepN[n.id];});
  buildGraphView({nodes:keepNodes,edges:keepEdges});
  layoutGraph();
  gFocusEntity(f.q);
  var cnt=$("#gCount");if(cnt)cnt.textContent=keepNodes.length+(LANG==="en"?" nodes · ":" nœuds · ")+keepEdges.length+(LANG==="en"?" links":" liens");
}
function gFocusEntity(q){
  if(!cy)return;
  cy.elements().removeClass("ghit gdim");
  if(!q)return;
  var hits=cy.nodes('[type="entity"]').filter(function(el){return (""+el.data("label")).toLowerCase().indexOf(q)>=0;});
  if(hits.length===0)return;
  cy.elements().addClass("gdim");
  hits.closedNeighborhood().removeClass("gdim");
  hits.addClass("ghit");
  cy.animate({fit:{eles:hits,padding:120}},{duration:350});
}
function gClear(){if($("#gTactic"))$("#gTactic").value="";if($("#gMinVol"))$("#gMinVol").value=0;if($("#gSearch"))$("#gSearch").value="";gMinLbl();applyGraphFilter();}
// ===== Entite-360 : scores + pagination =====
var ENT_CUR=null,ENT_SIZE=20;
function entMore(){ENT_SIZE+=20;if(ENT_CUR)openEntity(ENT_CUR.full,ENT_CUR.label,ENT_SIZE,ENT_CUR.kind);}
function entScoreBanner(d){
  var r=d.risk||null, out="";
  var ml=d.scores&&d.scores.ml?d.scores.ml:null;
  var ue=d.scores&&d.scores.ueba?d.scores.ueba:null;
  // Jauge de RISQUE FUSIONNÉ (ML + UEBA + détections) = la priorisation
  if(r&&r.score!==null&&r.score!==undefined){
    var rc=r.score>=80?"red":r.score>=60?"amb":r.score>=35?"vio":"cy";
    var c=r.components||{};
    var bar=function(v,lab){v=v||0;var bc=v>=70?"var(--sev-critical)":v>=45?"var(--sev-high)":"var(--sev-medium)";
      return '<div class="rbk"><span class="rbl">'+lab+'</span><span class="rbt"><span class="rbf" style="width:'+Math.max(3,Math.min(100,v))+'%;background:'+bc+'"></span></span><span class="rbv mono">'+v+'</span></div>';};
    out+='<div class="riskbanner '+rc+'"><div class="rg"><div class="rgs mono">'+r.score+'</div>'+
      '<div class="rgmeta"'+(entWhy(d)?' title="'+esc(t("risk_fused"))+'"':'')+'><div class="rgl">'+t("risk_"+(r.label||"minimal"))+'</div><div class="rgsub">'+t("risk_fused")+'</div>'+(entWhy(d)?'<div class="rgwhy"><span class="rgwhy__k">'+(LANG==="en"?"Main reason":"Raison principale")+'</span> '+esc(entWhy(d))+'</div>':'')+'</div></div>'+
      '<div class="rcomp">'+bar(c.ml,t("esc_ml"))+bar(c.ueba,t("esc_ueba"))+bar(c.detection,t("risk_det"))+
      (r.corroboration>=2?'<div class="rcorr">'+ic("network")+' '+t("risk_corrob")+'</div>':'')+'</div></div>';
  }
  // Détail ML/UEBA (motif/facteur) en complément
  var cards="";
  if(ml&&ml.score!==null&&ml.score!==undefined&&ml.reason)
    cards+='<div class="escore cy"><div class="escK">'+t("esc_ml")+'</div><div class="escV">'+esc(""+ml.score)+'</div><div class="escR">'+esc((ml.reason+"").slice(0,80))+'</div></div>';
  if(ue&&ue.score!==null&&ue.score!==undefined&&ue.factor)
    cards+='<div class="escore vio"><div class="escK">'+t("esc_ueba")+'</div><div class="escV">'+esc(""+ue.score)+'</div><div class="escR">'+esc((ue.factor+"").slice(0,80))+'</div></div>';
  if(cards)out+='<div class="escRow">'+cards+'</div>';
  return out;
}
/* ===== Polish chargement / rafraichissement (additif) ===== */
var DATA_AGE=0, UPD_AT=0, UPD_T=null, REFRESH_T=null, RELOADING=false, LAST_REFRESH_FAILED=false, QUIET_RELOAD=false, SPIN_T=null;
function fmtAgoShort(ms){
  var en=LANG==="en";
  if(!ms)return en?"never":"jamais";
  var s=Math.max(0,Math.floor((Date.now()-ms)/1000));
  if(s<60)return en?s+" s ago":"il y a "+s+" s";
  if(s<3600)return en?Math.floor(s/60)+" min ago":"il y a "+Math.floor(s/60)+" min";
  return en?Math.floor(s/3600)+" h ago":"il y a "+Math.floor(s/3600)+" h";
}
function markUpdated(){UPD_AT=Date.now();tickUpd();}
function tickUpd(){
  var el=$("#updPill");if(!el)return;
  var lbl=el.querySelector(".updtxt");if(!lbl)return;
  if(RELOADING&&!QUIET_RELOAD){lbl.textContent=LANG==="en"?"refreshing…":"actualisation…";return;}
  if(LAST_REFRESH_FAILED){lbl.textContent=LANG==="en"?"Refresh failed · last success: "+fmtAgoShort(UPD_AT):"Actualisation échouée · dernier succès : "+fmtAgoShort(UPD_AT);return;}
  lbl.textContent=(LANG==="en"?"Updated ":"Mis à jour ")+fmtAgoShort(UPD_AT)+(DATA_AGE>=90?" · "+t("age_old").replace("{n}",Math.round(DATA_AGE/60)):"");
}
function setSpin(on){
  if(SPIN_T){clearTimeout(SPIN_T);SPIN_T=null;}
  var b=$("#refBtn");if(!b)return;
  if(on){b.classList.add("spin");SPIN_T=setTimeout(function(){setSpin(false);},SOC_FETCH_TIMEOUT_MS+5000);}
  else b.classList.remove("spin");
  b.setAttribute("aria-busy",on?"true":"false");
}
function refreshNow(){if(RELOADING)return;loadAll();}
function getCadence(){
  var v=null;try{v=localStorage.getItem("soc.cadence");}catch(_){v=null;}
  if(v!=="30000"&&v!=="60000"&&v!=="0")v="60000";
  return v;
}
function applyCadence(){
  if(REFRESH_T){clearInterval(REFRESH_T);REFRESH_T=null;}
  var v=getCadence();
  var sel=$("#cadSel");if(sel)sel.value=v;
  if(v==="0")return;
  REFRESH_T=setInterval(function(){if(!document.hidden&&!RELOADING)loadAll({quiet:true,page:socCurPage()});},parseInt(v,10));
}
function setCadence(v){
  try{localStorage.setItem("soc.cadence",v);}catch(_){}
  applyCadence();
}
function startRefresh(){
  if(!UPD_T){UPD_T=setInterval(function(){if(!document.hidden)tickUpd();},1000);}
  applyCadence();
}
// === AXE D — Aide & ergonomie (panneau d'aide + bascule de densité) ========
var SOC_BUILD = "v1 · build 2026-06-22";
function _hToggleHelp(){var m=$("#help");if(m&&m.classList.contains("on"))closeHelp();else openHelp();}
var HELP_OPENER=null;
function openHelp(){
  var m=$("#help");if(!m)return;
  buildHelp();
  var act=document.activeElement;
  if(act&&!m.contains(act))HELP_OPENER=act;
  m.classList.add("on");m.setAttribute("aria-hidden","false");
  var b=$("#helpBtn");if(b)b.setAttribute("aria-expanded","true");
  setTimeout(function(){var x=m.querySelector(".helpClose");if(x){try{x.focus();}catch(_){}}},40);
}
function closeHelp(){
  var m=$("#help");if(!m||!m.classList.contains("on"))return;
  m.classList.remove("on");m.setAttribute("aria-hidden","true");
  var b=$("#helpBtn");if(b)b.setAttribute("aria-expanded","false");
  if(HELP_OPENER){var o=HELP_OPENER;HELP_OPENER=null;setTimeout(function(){try{if(o&&o.focus)o.focus();}catch(_){}},0);}
}
document.addEventListener("keydown",function(e){
  if(e.key!=="Tab")return;
  var m=$("#help");if(!m||!m.classList.contains("on"))return;
  var scope=m.querySelector(".helpbox")||m;
  var nodes=scope.querySelectorAll('a[href],button,input,select,textarea,[tabindex]');
  var f=[];for(var i=0;i<nodes.length;i++){var el=nodes[i];if(el.disabled)continue;if(el.getAttribute("tabindex")==="-1")continue;if(el.offsetParent===null&&el.tagName!=="INPUT")continue;f.push(el);}
  if(!f.length){e.preventDefault();return;}
  var first=f[0],last=f[f.length-1],a=document.activeElement;
  if(!m.contains(a)){e.preventDefault();try{first.focus();}catch(_){}return;}
  if(e.shiftKey&&a===first){e.preventDefault();try{last.focus();}catch(_){}}
  else if(!e.shiftKey&&a===last){e.preventDefault();try{first.focus();}catch(_){}}
},true);
function _densRead(){var v=null;try{v=localStorage.getItem("soc.density");}catch(_){v=null;}return v==="compact"?"compact":"comfortable";}
function applyDensity(mode){
  var compact=mode==="compact";
  document.body.classList.toggle("compact",compact);
  try{localStorage.setItem("soc.density",compact?"compact":"comfortable");}catch(_){}
  var btn=$("#densBtn");
  if(btn){
    btn.setAttribute("aria-pressed",compact?"true":"false");
    btn.title=LANG==="en"?(compact?"Compact density — click for comfortable":"Comfortable density — click for compact"):(compact?"Densité compacte — cliquer pour confortable":"Densité confortable — cliquer pour compact");
    var lab=btn.querySelector(".densLab");if(lab)lab.textContent=compact?t("dens_compact"):t("dens_comfort");
  }
  var hb=$("#helpDensState");if(hb)hb.textContent=compact?"compacte":"confortable";
}
function toggleDensity(){applyDensity(_densRead()==="compact"?"comfortable":"compact");}
applyDensity(_densRead());
function buildHelp(){
  var box=$("#helpBody");if(!box||box.dataset.built)return;box.dataset.built="1";
  var EN=LANG==="en";
  var KEYS=EN?[
    ["Ctrl / Cmd + K","Global search — pages, incidents, entities, logs (↑ ↓ then Enter)"],
    ["/","Incidents: filter the queue · elsewhere: global search"],
    ["1 … 9","Open the page that carries this number in the menu"],
    ["j / k","Incidents: next / previous group (also in the case drawer)"],
    ["x","Incidents: select the group for a bulk action"],
    ["t","Take the group (assign to me, in progress)"],
    ["f / v","Drawer: go to “Close: false positive / true positive”, Enter confirms"],
    ["n","Drawer: write a note"],
    ["r","Refresh the data"],
    ["?","Open / close this help panel"],
    ["Esc","Close the palette, a drawer or help"],
    ["Enter / Space","Activate the focused element (rows, cells, KPIs)"]
  ]:[
    ["Ctrl / Cmd + K","Recherche globale — pages, incidents, entités, journaux (↑ ↓ puis Entrée)"],
    ["/","Incidents : filtrer la file · ailleurs : recherche globale"],
    ["1 … 9","Ouvrir la page qui porte ce numéro dans le menu"],
    ["j / k","Incidents : groupe suivant / précédent (aussi dans le tiroir)"],
    ["x","Incidents : sélectionner le groupe pour une action groupée"],
    ["t","Prendre en charge (m'assigner, en cours)"],
    ["f / v","Tiroir : aller à « Clore : faux / vrai positif », Entrée confirme"],
    ["n","Tiroir : saisir une note"],
    ["r","Rafraîchir les données"],
    ["?","Ouvrir / fermer ce panneau d'aide"],
    ["Échap","Fermer la palette, un tiroir ou l'aide"],
    ["Entrée / Espace","Activer l'élément ciblé (lignes, cellules, KPI)"]
  ];
  var PAGES=EN?[
    [ic("grid"),"Overview","Posture at a glance: KPIs, 24h activity, ATT&CK tactics and live feed. Everything is clickable."],
    [ic("alert"),"Incidents","Grouped queue of correlated incidents (same rule, same entities): take, close as false/true positive, bulk actions, notes."],
    [ic("target"),"Detections","Tagged detections from the last 24h, filterable by tactic and source; CSV export."],
    [ic("matrix"),"MITRE ATT&CK","Coverage matrix: each detected cell, colored by real activity volume."],
    [ic("network"),"ATT&CK graph","Links users and triggered techniques: size = volume, color = tactic."],[ic("target"),"Attack paths","How a compromised workstation reaches Tier 0 assets: map, tiering violations, chokepoints."],
    [ic("unlock"),"Leaks & Dark Web","Extortion sites (RansomLook), exposed accounts (HIBP/Dehashed), public code (GitHub)."],
    [ic("pulse"),"Health & Collection","Volume and freshness of each source; going dark = alerted blind spot (ISO A.8.15)."],
    [ic("doc"),"Report","Printable executive summary (PDF) for management and ISO audit."]
  ]:[
    [ic("grid"),"Vue d'ensemble","Posture en un coup d'œil : KPI, activité 24 h, tactiques ATT&CK et flux temps réel. Tout est cliquable."],
    [ic("alert"),"Incidents","File regroupée des incidents corrélés (même règle, mêmes entités) : prise en charge, clôture faux/vrai positif, actions groupées, notes."],
    [ic("target"),"Détections","Détections taguées des dernières 24 h, filtrables par tactique et par source ; export CSV."],
    [ic("matrix"),"MITRE ATT&CK","Matrice de couverture : chaque cellule détectée, colorée selon le volume réel d'activité."],
    [ic("network"),"Graphe ATT&CK","Relie utilisateurs et techniques déclenchées : taille = volume, couleur = tactique."],[ic("target"),"Chemins d'attaque","Comment un poste compromis atteint le Tier 0 : carte, violations de tiering, chokepoints."],
    [ic("unlock"),"Fuites & Dark Web","Sites d'extorsion (RansomLook), comptes exposés (HIBP/Dehashed), code public (GitHub)."],
    [ic("pulse"),"Santé & Collecte","Volume et fraîcheur de chaque source ; décrochage = angle mort alerte (ISO A.8.15)."],
    [ic("doc"),"Rapport","Synthèse exécutive imprimable (PDF) pour la direction et l'audit ISO."]
  ];
  var GLOSS=EN?[
    ["ML score","Anomaly assigned by the unsupervised oms-ml model (IsolationForest). The higher the score, the further the behavior deviates from the learned norm."],
    ["UEBA","User &amp; Entity Behavior Analytics — behavioral risk score aggregated per entity over 24h (volume, technique diversity, severity)."],
    ["Severity","Detection severity: critical (red), high (amber), medium, low. Drives alert routing and handling priority."],
    ["Go-dark","Silent host: no data received for &gt; 26h. Signals a loss of visibility (agent failure, isolation, bypass) to check."],
    ["KEV","Known Exploited Vulnerabilities (CISA) — actively exploited flaws; their exposure is tracked as a priority."],
    ["Kill-chain","Sequence of attack stages (initial access → execution → … → impact) reconstructed by incident correlation."]
  ]:[
    ["Score ML","Anomalie attribuée par le modèle non supervisé oms-ml (IsolationForest). Plus le score est élevé, plus le comportement s'écarte de la normale apprise."],
    ["UEBA","User &amp; Entity Behavior Analytics — score de risque comportemental agrégé par entité sur 24 h (volume, diversité de techniques, sévérité)."],
    ["Sévérité","Gravité d'une détection : critique (rouge), élevée (ambre), moyenne, faible. Pilote le routage des alertes et la priorité de traitement."],
    ["Go-dark","Hôte muet : aucune donnée reçue depuis &gt; 26 h. Signale une perte de visibilité (panne d'agent, isolement, contournement) à vérifier."],
    ["KEV","Known Exploited Vulnerabilities (CISA) — failles activement exploitées ; leur exposition est suivie en priorité."],
    ["Kill-chain","Enchaînement des étapes d'une attaque (accès initial → exécution → … → impact) reconstitué par la corrélation d'incidents."]
  ];
  var h="";
  h+='<div class="hsec"><div class="hsk">'+(EN?"Keyboard shortcuts":"Raccourcis clavier")+'</div><div class="hkeys">';
  for(var i=0;i<KEYS.length;i++)h+='<div class="hkey"><kbd>'+esc(KEYS[i][0])+'</kbd><span>'+esc(KEYS[i][1])+'</span></div>';
  h+='</div></div>';
  h+='<div class="hsec"><div class="hsk">'+(EN?"Pages":"Les pages")+'</div><div class="hpages">';
  // 21/12/2026 : la liste suit le menu réel (groupes et ordre), avec la description de chaque page ; l'ancienne liste de 9 pages ne sert plus que de secours.
  var navKids=$("#nav")?[].slice.call($("#nav").children):[],nPages=0;
  navKids.forEach(function(n){
    if(n.classList.contains("pro-nav-label")){if(!n.hidden)h+='<div class="hgrp">'+esc(n.textContent)+'</div>';return;}
    if(!n.matches||!n.matches("a[data-p]")||n.hidden)return;
    var pg=n.getAttribute("data-p"),raw=((PDESC[LANG]||{})[pg])||((PDESC.fr||{})[pg])||"",icn=n.querySelector(".ic");
    var desc=String(raw).replace(/<[^>]*>/g,"").replace(/&amp;/g,"&").replace(/\s+/g," ").trim();if(desc.length>230)desc=desc.slice(0,229)+"…";
    var ttl=(titles[LANG]||titles.fr)[pg]||(window.socPages?window.socPages.label(pg):"")||pg;
    h+='<div class="hpg"><span class="hic">'+(icn?icn.innerHTML:"")+'</span><div><b>'+esc(ttl)+'</b><em>'+esc(desc)+'</em></div></div>';nPages++;});
  if(!nPages)for(var p=0;p<PAGES.length;p++)h+='<div class="hpg"><span class="hic">'+PAGES[p][0]+'</span><div><b>'+esc(PAGES[p][1])+'</b><em>'+esc(PAGES[p][2])+'</em></div></div>';
  h+='</div></div>';
  h+='<div class="hsec"><div class="hsk">'+(EN?"Signal glossary":"Glossaire des signaux")+'</div><div class="hgloss">';
  for(var g=0;g<GLOSS.length;g++)h+='<div class="hgl"><b>'+esc(GLOSS[g][0])+'</b><span>'+GLOSS[g][1]+'</span></div>';
  h+='</div></div>';
  box.innerHTML=h;
  var bf=$("#helpBuild");if(bf)bf.textContent=SOC_BUILD;
  var hb=$("#helpDensState");if(hb)hb.textContent=EN?(_densRead()==="compact"?"compact":"comfortable"):(_densRead()==="compact"?"compacte":"confortable");
}
function renderReport(d){d=d||{};const k=d.kpis||{};const dt=new Date().toLocaleString("fr");
  const top=(d.top_detections||[]).map(t=>`<tr><td>${nice(t.k)}</td><td class="num">${(t.n||0).toLocaleString("fr")}</td></tr>`).join("");
  const inc=(d.incidents||[]).map(i=>`<tr><td>${esc((i.severity||'?').toUpperCase())}</td><td>${esc(i.title)}</td><td>${esc((i.entities||'').toString())}</td><td>${esc((i.mitre||'').toString())}</td></tr>`).join("")||`<tr><td colspan="4" class="muted">${t("rep_noinc")}</td></tr>`;
  const src=(d.sources||[]).slice(0,12).map(s=>`<tr><td>${esc(s.k)}</td><td class="num">${(s.n||0).toLocaleString("fr")}</td></tr>`).join("");
  const cov=d.coverage||{};const sla=d.sla||{},rob=d.robots||{};
  const mlr=(d.ml_top||[]).map(m=>`<tr><td>${esc(m.entity)}</td><td class="num">${m.score}</td><td>${esc((m.reason||"").slice(0,80))}</td></tr>`).join("")||'<tr><td colspan="3" class="muted">—</td></tr>';
  const ubr=(d.ueba_top||[]).map(u=>`<tr><td>${esc(u.entity)}</td><td class="num">${u.score}</td><td>${esc(u.factor||"")}</td></tr>`).join("")||'<tr><td colspan="3" class="muted">—</td></tr>';
  const dark=(d.dark_hosts||[]).map(h=>esc(h.host)+" ("+h.hours+"h)").join(", ");
  const REN=LANG==="en";const N=d.network||{},EM=d.endpoint_ems||{},integ=d.integrations||[];
  const integTxt=integ.map(i=>esc(i.k)+" : "+i.status).join(" · ");
  const onprem=`<h2>${REN?"On-prem sources & endpoint":"Sources on-prem & endpoint"}</h2>
   <p>${REN?"Aruba switches":"Switches Aruba"} : <b>${N.switches||0}</b> (${(N.aruba||0).toLocaleString("fr")} ev) · Linux : <b>${(N.linux||0).toLocaleString("fr")}</b> · DNS : <b>${(N.dns||0).toLocaleString("fr")}</b> · Endpoint EMS : <b>${EM.malware||0}</b> malware / <b>${EM.vuln||0}</b> vuln / <b>${EM.av_off||0}</b> ${REN?"protection off":"protection off"}.</p>
   ${integ.length?`<p class="muted">${REN?"Expected integrations":"Intégrations attendues"} — ${integTxt}.</p>`:''}`;
  $("#reportBody").innerHTML=`
   <div class="rhead"><div><h1>${t("rep_title")}</h1><div class="muted">${t("rep_gen")} ${dt} · ${t("rep_plat")}</div></div><div class="rlogo">⬢</div></div>
   <div class="rkpi"><div><b>${k.incidents_critiques_7j??0}</b><span>${t("rep_k_inc")}</span></div>
     <div><b>${(k.alertes_24h??0).toLocaleString("fr")}</b><span>${t("rep_k_det")}</span></div>
     <div><b>${cov.techniques??'?'}</b><span>${t("rep_k_tech")}</span></div>
     <div><b>${(d.events_24h??0).toLocaleString("fr")}</b><span>${t("rep_k_evt")}</span></div></div>
   <h2>${t("rep_cov")}</h2><p>${cov.techniques??'?'} ${t("rep_cov1")} ${cov.tactics??'?'} ${t("rep_cov2")} <b>${esc(d.cluster||'?')}</b>.</p>
   <h2>${t("rep_posture")}</h2><p>${t("rep_robots")} <b>${rob.health_ok??'?'}/${rob.health_total??'?'}</b> ${t("rep_oper")}${rob.health_fail?` — <b style="color:var(--sev-critical)">${rob.health_fail} ${t("rep_down")}</b>`:''}. ${t("rep_collect")} <b>${sla.sla_coverage_pct??'?'} %</b> (${sla.sla_go_dark??0} ${t("rep_sil1")} ${sla.sla_expected??0} ${t("rep_sil2")}).${dark?`<br><span class="muted">${t("rep_silh")} ${dark}.</span>`:''}</p>
   <h2>${t("rep_risk")}</h2>
   <div style="display:flex;gap:22px;flex-wrap:wrap">
     <div style="flex:1;min-width:300px"><h3 style="font-size:13px;margin:0 0 6px">${t("rep_mlanom")}</h3><table><thead><tr><th>${t("rep_h_ent")}</th><th class="num">${t("rep_h_score")}</th><th>${t("rep_h_reason")}</th></tr></thead><tbody>${mlr}</tbody></table></div>
     <div style="flex:1;min-width:300px"><h3 style="font-size:13px;margin:0 0 6px">${t("rep_uebar")}</h3><table><thead><tr><th>${t("rep_h_ent")}</th><th class="num">${t("rep_h_score")}</th><th>${t("rep_h_factor")}</th></tr></thead><tbody>${ubr}</tbody></table></div>
   </div>
   <h2>${t("rep_topdet")}</h2><table><thead><tr><th>${t("rep_h_det")}</th><th class="num">${t("rep_h_vol")}</th></tr></thead><tbody>${top}</tbody></table>
   <h2>${t("rep_recinc")}</h2><table><thead><tr><th>${t("rep_h_sev")}</th><th>${t("rep_h_title")}</th><th>${t("rep_h_ent")}</th><th>ATT&CK</th></tr></thead><tbody>${inc}</tbody></table>
   ${onprem}
   <h2>${t("rep_collsrc")}</h2><table><thead><tr><th>${t("rep_h_src")}</th><th class="num">${t("rep_h_vol")}</th></tr></thead><tbody>${src}</tbody></table>
   <div class="muted" style="margin-top:20px">${t("rep_foot")}</div>`;}
function renderHealth(d){d=d||{};const rb=d.robots||{},sl=d.sla||{},mt=d.maintenance||{};
  const mmsg=mt.message||mt.short_message||mt.health_reason;
  if($("#hmaint"))$("#hmaint").innerHTML=mmsg?`<div class="mbanner">${ic("warning")}<div><b>${t("maint_title")}</b><div class="msub">${esc(mmsg)}${mt.health_reason&&mt.health_reason!==mmsg?" — "+esc(mt.health_reason):""}</div></div></div>`:"";
  $("#hkpis").innerHTML=[
    ["cy","Cluster",esc(d.cluster||'?'),"OpenSearch"],
    ["cy",socT("Événements (24 h)","Events (24 h)"),(d.events_24h||0).toLocaleString(socT("fr","en")),socT("toutes sources","all sources")],
    ["vio",socT("Sources actives","Active sources"),(d.sources||[]).length,socT("sur 24 h","over 24 h")],
    ["amb",socT("Shards actifs","Active shards"),(d.shards!=null?d.shards:'?'),((d.nodes!=null?d.nodes:'?'))+socT(" nœud(s)"," node(s)")],
    ...(rb.health_total!=null?[[(rb.health_fail>0?"red":"cy"),socT("Robots actifs","Active robots"),(rb.health_ok||0)+"/"+rb.health_total,(rb.health_fail||0)+socT(" en panne · auto‑supervision"," down · self-monitoring")]]:[]),
    ...(sl.sla_coverage_pct!=null?[["cy",socT("Couverture collecte","Collection coverage"),sl.sla_coverage_pct+"%",(sl.sla_go_dark||0)+socT(" go‑dark / "," go-dark / ")+(sl.sla_expected||0)+socT(" attendus"," expected")]]:[])
  ].map(([c,l,v,s])=>`<div class="kpi ${c}"><div class="lab">${l}</div><div class="val mono">${v}</div><div class="sub">${s}</div></div>`).join("");
  const dk=d.dark_hosts||[];
  if($("#hdark"))$("#hdark").innerHTML=dk.length?dk.map(x=>`<div class="inc sev-high"><div class="top"><span class="ttl">🖥️ ${esc(x.host)}</span><span class="mono" style="color:var(--amb);margin-left:auto;font-weight:700">${x.hours} h</span></div></div>`).join(""):'<div class="empty">Aucun hôte silencieux ✅</div>';
  $("#hsrc").innerHTML=(d.sources||[]).map(x=>`<div class="inc"><div class="top">
    <span class="ttl">${esc(x.k)}</span>
    <span class="mono" style="color:var(--cy);margin-left:auto">${(x.n||0).toLocaleString("fr")}</span>
    <span class="ts">${ago(x.last)}</span></div></div>`).join("")||'<div class="empty">—</div>';
  const EN=LANG==="en";const SC={ok:"var(--ok)",stale:"var(--sev-high)",missing:"var(--sev-critical)"};
  const SL={ok:"ok",stale:(EN?"slow":"lent"),missing:(EN?"absent":"absent")};
  if($("#hint"))$("#hint").innerHTML=(d.integrations||[]).map(i=>{const c=SC[i.status]||"var(--border-strong)";
    const age=i.age_min==null?(EN?"never":"jamais"):(i.age_min<=0?(EN?"just now":"à l'instant"):i.age_min<60?i.age_min+" min":Math.round(i.age_min/60)+" h");
    return `<span class="pchip" style="border:1px solid ${c}66;color:${c}" title="${EN?'threshold':'seuil'} ${i.threshold_min} min">${esc(i.k)} · ${SL[i.status]||i.status} · ${age}</span>`;
  }).join("")||'<div class="empty">'+(EN?'No expected sources configured':'Aucune source attendue configurée')+'</div>';
  // Collecte par entrée : toutes les données reçues, normalisées ou non (volume, dernier message, émetteurs, champs).
  if($("#hinputs"))$("#hinputs").innerHTML=(d.inputs||[]).slice().sort((a,b)=>((a.state==="stopped"||a.state==="deleted")-(b.state==="stopped"||b.state==="deleted"))).map(x=>{
    /* entrée arrêtée ou supprimée volontairement (doublon, migration) : historique affiché, jamais signalé comme panne */
    const off=x.state==="stopped"||x.state==="deleted",silent=!x.n_24h&&!off,failed=x.state==="failed";
    const stTag=off?`<span class="pchip">${x.state==="deleted"?(EN?"deleted":"supprimée"):(EN?"stopped":"arrêtée")}</span>`:failed?`<span class="pchip" style="color:var(--red)">${EN?"failed":"en échec"}</span>`:"";
    return `<div class="inc${(silent||failed)?" sev-high":""}${off?" muted":""}"><div class="top"><span class="ttl">${esc(x.label||x.id)}</span>${stTag}
    <span class="mono" style="color:var(--cy);margin-left:auto">${(x.n_24h||0).toLocaleString("fr")} / 24 h · ${(x.n_7d||0).toLocaleString("fr")} / 7 j</span>
    <span class="ts">${x.last?ago(x.last):(EN?"never":"jamais")}</span></div>
    <div class="ts" style="white-space:normal;color:var(--mut)">${EN?"Senders":"Émetteurs"} : ${(x.sources||[]).map(s=>esc(s.k)).join(", ")||"—"} · ${EN?"types":"types"} : ${(x.event_sources||[]).map(esc).join(", ")||(EN?"not normalized":"non normalisé")}${x.unnormalized_7d?` · ${(x.unnormalized_7d).toLocaleString("fr")} ${EN?"raw messages (7 d)":"messages bruts (7 j)"}`:""}</div>
    <div class="ts" style="white-space:normal;color:var(--mut)">${EN?"Fields":"Champs"} (${x.fields_total||0}) : ${(x.fields||[]).map(esc).join(", ")}</div></div>`;}).join("")||'<div class="empty">—</div>';}
/* ===== Détections : fenêtre, filtres, recherche, tri et pagination côté serveur, total réel (21/12/2026, lot 6) ===== */
const DET_PAGE=50,DET_OFFSET_MAX=900,DET_KINDS=["behavior","ti","all"];
let DETI=[],DETV=[],detF={tactic:"",source:"",technique:"",tag:""},detQ="",detW=1,detKind="behavior",detSort="recent";
let detTok=0,detTotal=0,detOff=0,detErr=false,detLoaded=false,detTacs=[],detSrcs=[],detTimer=0;
/* 22/12/2026 (console épurée, lot E2) : l'affichage épuré regroupe les détections identiques (API group=1) et propose la liste à plat ;
   l'affichage classique demande toujours la liste à plat (group=0), comme avant le regroupement côté API. */
const epureOn=()=>{try{return !(window.socUi&&window.socUi.classic());}catch(e){return true;}};
let detFlat=false,detGrouped=false,detMoreOpen=false;try{detFlat=localStorage.getItem("soc.det.flat")==="1";}catch(e){}
const detGroupOn=()=>epureOn()&&!detFlat;
function detEnc(v){return encodeURIComponent(v||"");}
function detSevOf(x){return x.sev?sevClass(x.sev):(x.priority==3?"critical":x.priority==2?"high":"medium");}
function detWinLabel(){const E=LANG==="en";return detW===7?(E?"7 days":"7 jours"):detW===3?(E?"3 days":"3 jours"):"24 h";}
/* adresse partageable de la vue (seulement sur action de l'utilisateur : l'actualisation automatique ne doit pas réécrire l'adresse) */
function detSync(){if(window.socHashReplace)window.socHashReplace("detections",{kind:detKind==="behavior"?"":detKind,w:detW===1?"":detW,tactic:detF.tactic,source:detF.source,technique:detF.technique,tag:detF.tag,q:detQ,sort:detSort==="score"?"score":""});}
function detShell(){const c=document.querySelector("#p-detections .card");const SK=LANG+(epureOn()?"e":"c");if(!c||c.getAttribute("data-shell")===SK)return;c.setAttribute("data-shell",SK);
  const E=LANG==="en";
  const kinds=[["behavior",E?"Behaviour":"Comportement",E?"Rules and analytics on what happens":"Règles et analyses sur ce qui se passe"],["ti",E?"Threat intelligence":"Renseignement",E?"Traffic with listed addresses":"Trafic avec des adresses listées"],["all",E?"All":"Toutes",E?"Both types":"Les deux types"]];
  c.innerHTML=`<h3>${ic("target")} <span>${E?"Detections":"Détections"}</span><span class="tag" id="detCount"></span></h3>
    <div class="det-kinds"><span class="ui-seg" id="detKinds" role="group" aria-label="${E?"Type of detection":"Type de détection"}">${kinds.map(k=>`<button type="button" data-kind="${k[0]}" aria-pressed="false"${epureOn()?` title="${k[2]}"`:""} data-onclick="detSetKind('${k[0]}')">${k[1]}</button>`).join("")}</span>${epureOn()?`<span class="ui-seg" id="detGroup" role="group" aria-label="${E?"Display":"Affichage"}"><button type="button" data-g="1" aria-pressed="true" data-onclick="socDetGroup('1')" title="${E?"One row per identical detection, with a counter":"Une ligne par détection identique, avec un compteur"}">${E?"Grouped":"Regroupées"}</button><button type="button" data-g="0" aria-pressed="false" data-onclick="socDetGroup('0')" title="${E?"Every occurrence on its own row":"Chaque occurrence sur sa ligne"}">${E?"Flat list":"Liste à plat"}</button></span>`:`<span class="det-kinds__help">${E?"Behaviour: rules and analytics on what happens. Threat intelligence: traffic with listed addresses.":"Comportement : règles et analyses sur ce qui se passe. Renseignement : trafic avec des adresses listées."}</span>`}</div>
    <div class="dfilter">
      <input id="detSearch" class="search" type="search" data-oninput="applyDetSearch()" placeholder="${E?"Search: tag, entity, technique, message…":"Rechercher : balise, entité, technique, message…"}" aria-label="${E?"Search detections":"Rechercher dans les détections"}" autocomplete="off" style="flex:1;min-width:200px;margin:0">
      <select id="fWin"${epureOn()?' class="dfmobmore"':""} data-onchange="onFilter()" aria-label="${E?"Period":"Période"}"><option value="1">24 h</option><option value="3">${E?"3 days":"3 jours"}</option><option value="7">${E?"7 days":"7 jours"}</option></select>
      <select id="fTactic"${epureOn()?' class="dfmore"':""} data-onchange="onFilter()" aria-label="${E?"Tactic":"Tactique"}"><option value="">${E?"All tactics":"Toutes tactiques"}</option></select>
      <select id="fSource"${epureOn()?' class="dfmore"':""} data-onchange="onFilter()" aria-label="Source"><option value="">${E?"All sources":"Toutes sources"}</option></select>
      <select id="fSort"${epureOn()?' class="dfmore"':""} data-onchange="onFilter()" aria-label="${E?"Sort":"Tri"}"><option value="recent">${E?"Most recent":"Plus récentes"}</option><option value="score">${E?"Highest score":"Score le plus élevé"}</option></select>
      ${epureOn()?`<button type="button" class="ui-btn ui-btn--sm" id="detMoreBtn" aria-expanded="false" data-onclick="socDetMore()"></button>`:""}<button type="button" class="ui-btn ui-btn--sm${epureOn()?" dfmobmore":""}" data-onclick="clearFilter()">${E?"Reset":"Réinitialiser"}</button>
      <button type="button" class="ui-btn ui-btn--sm${epureOn()?" dfmobmore":""}" data-onclick="exportDetections()" title="${E?"Export the rows loaded below to CSV":"Exporter en CSV les lignes chargées ci-dessous"}">CSV</button>
    </div>
    <div class="det-sum" id="detSum" aria-live="polite"></div>
    <div class="feed" id="detFeed"></div><div class="det-more" id="detMore"></div>`;
  detControls();}
function detControls(){
  const set=(id,v)=>{const el=$(id);if(!el)return;if(el.tagName==="SELECT"&&v&&![].some.call(el.options,o=>o.value===v))el.add(new Option(v,v));if(el.value!==v)el.value=v;};
  [["#fTactic",detTacs],["#fSource",detSrcs]].forEach(p=>{const el=$(p[0]);if(!el)return;p[1].forEach(v=>{if(![].some.call(el.options,o=>o.value===v))el.add(new Option(v,v));});});
  set("#detSearch",detQ);set("#fTactic",detF.tactic);set("#fSource",detF.source);set("#fWin",String(detW));set("#fSort",detSort);
  document.querySelectorAll("#detKinds button").forEach(b=>b.setAttribute("aria-pressed",String(b.getAttribute("data-kind")===detKind)));
  document.querySelectorAll("#detGroup button").forEach(b=>b.setAttribute("aria-pressed",String((b.getAttribute("data-g")==="1")===detGroupOn())));
  const df=document.querySelector("#p-detections .dfilter"),mb=$("#detMoreBtn"),mo=epureOn()&&(detMoreOpen||!!detF.tactic||!!detF.source||detSort==="score");
  if(df)df.classList.toggle("dfilter--more",mo);
  const dcard=document.querySelector("#p-detections .card");if(dcard)dcard.classList.toggle("det--more",mo);
  if(mb){mb.setAttribute("aria-expanded",String(mo));mb.textContent=mo?(LANG==="en"?"Fewer filters":"Moins de filtres"):(LANG==="en"?"More filters":"Plus de filtres");}}
window.socDetGroup=function(g){detFlat=g==="0";try{localStorage.setItem("soc.det.flat",detFlat?"1":"0");}catch(e){}detControls();loadDetections();};
window.socDetMore=function(){const df=document.querySelector("#p-detections .dfilter");const forced=!!detF.tactic||!!detF.source||detSort==="score";
  if(forced&&df&&df.classList.contains("dfilter--more")){detF.tactic="";detF.source="";detSort="recent";detMoreOpen=false;detSync();detControls();loadDetections();return;}
  detMoreOpen=!detMoreOpen;detControls();};
window.detShowFlat=function(){const x=DRAWDET;if(!x)return;socDrawerCloseAll();detFlat=true;detF.tag=x.tag||"";detControls();detSync();loadDetections();};
document.addEventListener("soc:ui",()=>{const c=document.querySelector("#p-detections .card");if(!c||!c.getAttribute("data-shell"))return;detShell();renderDetRows();loadDetections();});
function onFilter(){detF.tactic=($("#fTactic")||{}).value||"";detF.source=($("#fSource")||{}).value||"";detF.technique="";detF.tag="";
  detW=parseInt(($("#fWin")||{}).value,10)||1;detSort=(($("#fSort")||{}).value)==="score"?"score":"recent";detSync();loadDetections();}
function clearFilter(){detF={tactic:"",source:"",technique:"",tag:""};detQ="";detW=1;detKind="behavior";detSort="recent";detControls();detSync();loadDetections();}
function detSetKind(k){if(DET_KINDS.indexOf(k)<0)return;detKind=k;detControls();detSync();loadDetections();}
function detDrop(key){if(key==="q")detQ="";else if(key in detF)detF[key]="";detControls();detSync();loadDetections();}
function applyDetSearch(){detQ=(($("#detSearch")||{}).value||"").trim().slice(0,120);clearTimeout(detTimer);detTimer=setTimeout(()=>{detSync();loadDetections();},350);}
/* appelé par le routeur (#p=detections&kind=…&w=…&tactic=…) : applique les paramètres puis charge */
window.socDetApply=function(o){o=o||{};detShell();
  detKind=DET_KINDS.indexOf(o.kind)>=0?o.kind:"behavior";
  detW=[1,3,7].indexOf(parseInt(o.w,10))>=0?parseInt(o.w,10):1;
  detF={tactic:o.tactic||"",source:o.source||"",technique:o.technique||"",tag:o.tag||""};
  detQ=(o.q||"").slice(0,120);detSort=o.sort==="score"?"score":"recent";
  detControls();loadDetections();};
function openTech(id){if(window.socGo)return window.socGo("detections",{technique:id,kind:"all",w:7});
  detF={tactic:"",source:"",technique:id,tag:""};detKind="all";detW=7;goNav("detections");detControls();loadDetections();}
function loadDetections(append){const more=append===true;
  if(!more&&detOff>0&&QUIET_RELOAD)return;     // l'actualisation automatique ne défait pas les pages déjà chargées
  detShell();const tok=++detTok;if(!more)detOff=0;detErr=false;
  const qs="tactic="+detEnc(detF.tactic)+"&source="+detEnc(detF.source)+"&technique="+detEnc(detF.technique)+"&tag="+detEnc(detF.tag)+
    "&days="+detW+"&offset="+detOff+"&size="+DET_PAGE+"&q="+detEnc(detQ)+"&kind="+detKind+"&sort="+detSort+"&group="+(detGroupOn()?1:0);
  return j("/detections?"+qs).then(d=>{if(tok!==detTok)return;renderDetections(d,more);}).catch(e=>{
    if(tok!==detTok||e==="auth")return;detErr=true;renderDetRows();});}
function renderDetections(d,more){d=d||{};const items=d.items||[];detLoaded=true;
  DETI=more?DETI.concat(items):items;detGrouped=!!d.grouped;detTotal=d.total||0;window.socDetEvents=d.total_events||0;detOff=(d.offset||0)+items.length;
  (d.tactics||[]).forEach(t=>{if(detTacs.indexOf(t)<0)detTacs.push(t);});(d.sources||[]).forEach(s=>{if(detSrcs.indexOf(s)<0)detSrcs.push(s);});
  detControls();renderDetRows();}
function detChips(){const E=LANG==="en",chips=[];
  const add=(k,lab,v)=>{if(v)chips.push(`<button type="button" class="det-chip" data-onclick="detDrop('${k}')" title="${E?"Remove this filter":"Retirer ce filtre"}">${lab} : <b>${esc(v)}</b> ×</button>`);};
  add("tactic",E?"Tactic":"Tactique",detF.tactic);add("source","Source",detF.source);add("technique",E?"Technique":"Technique",detF.technique);add("tag",E?"Tag":"Balise",detF.tag);add("q",E?"Search":"Recherche",detQ);
  return chips.join("");}
function renderDetRows(){
  DETV=DETI;const E=LANG==="en",feed=$("#detFeed");if(!feed)return;
  const kindLbl={behavior:E?"behaviour detections":"détections de comportement",ti:E?"threat-intelligence matches":"correspondances de renseignement",all:E?"detections (all types)":"détections (tous types)"}[detKind];
  const cnt=$("#detCount");if(cnt)cnt.textContent=detLoaded&&!detErr?detTotal.toLocaleString("fr")+" · "+detWinLabel():"";
  const sum=$("#detSum");
  const nf=v=>v.toLocaleString("fr"),nEv=window.socDetEvents||0;
  const sumHtml=(detGrouped&&detGroupOn())?`<span class="det-sum__n"><b>${nf(DETV.length)}</b> ${E?"of":"sur"} <b>${nf(detTotal)}</b> ${E?(detTotal>1?"groups":"group"):(detTotal>1?"groupes":"groupe")} · <b>${nf(nEv)}</b> ${nEv>1?"occurrences":"occurrence"} · ${kindLbl} · ${detWinLabel()}</span>`
    :`<span class="det-sum__n">${E?"Showing":"Affichées"} <b>${nf(DETV.length)}</b> ${E?"of":"sur"} <b>${nf(detTotal)}</b> ${kindLbl}${nEv>detTotal?(E?" (grouped, ":" (regroupées, ")+nf(nEv)+(E?" occurrences)":" occurrences)"):""} · ${detWinLabel()}</span>`;
  if(sum)sum.innerHTML=detErr||!detLoaded?"":sumHtml+detChips();
  const more=$("#detMore");
  if(more){more.innerHTML="";
    if(!detErr&&DETV.length<detTotal){more.innerHTML=detOff>DET_OFFSET_MAX?`<div class="muted">${E?"Display limited to the first ":"Affichage limité aux "}${DETV.length.toLocaleString("fr")}${E?" rows: narrow the search, the period or the type.":" premières lignes : affinez la recherche, la période ou le type."}</div>`
      :`<button type="button" class="ui-btn" data-onclick="detMore()">${E?"Load more":"Charger plus"} (${(detTotal-DETV.length).toLocaleString("fr")} ${E?"remaining":"restantes"})</button>`;}}
  if(detErr){feed.innerHTML=`<div class="empty"><div>${E?"Detections could not be loaded.":"Les détections n'ont pas pu être chargées."}</div><button type="button" class="ui-btn ui-btn--sm" style="margin-top:10px" data-onclick="loadDetections()">${E?"Retry":"Réessayer"}</button></div>`;return;}
  if(!detLoaded){feed.innerHTML=`<div class="empty">${E?"Loading detections…":"Chargement des détections…"}</div>`;return;}
  const SEV={critical:"CRIT",high:E?"HIGH":"HAUT",medium:E?"MED":"MOY",low:E?"LOW":"BAS"};
  if(!DETV.length&&epureOn()&&typeof window.socEmpty==="function"){const f=!!(detF.tactic||detF.source||detF.technique||detF.tag||detQ);
    socEmpty(feed,{title:E?"No detection":"Aucune détection",text:f?(E?"Nothing matches these filters.":"Rien ne correspond à ces filtres."):(E?"Nothing raised over this period.":"Rien n'a été levé sur cette période."),action:f?{label:E?"Reset filters":"Réinitialiser les filtres",run:clearFilter}:null});return;}
  feed.innerHTML=DETV.length?DETV.map((x,i)=>{const c=detSevOf(x);const who=((x.entity||"")+"").split("\\").pop();
    const dt=detTime(x.ts),clock=dt?dt.toLocaleTimeString(E?"en-GB":"fr-FR",{hour:"2-digit",minute:"2-digit",second:"2-digit"}):"";
    const msg=detSummary(x);
    return `<div class="inc sev-${c}" role="button" tabindex="0" data-onclick="openDet(${i})" data-onkeydown="detKey(event,${i})" style="cursor:pointer"><div class="top">
      <span class="ui-sev ui-sev--${c}" title="${esc(detSevWhy(x,c))}">${SEV[c]||esc((c||"").toUpperCase())}</span>
      <span class="chip">${esc((x.source||"").toUpperCase())}</span>
      <span class="ttl">${nice(x.tag)}</span>${x.count>1?`<span class="chip det-count" title="${esc((E?"Occurrences in the period: ":"Occurrences sur la période : ")+x.count+(x.first_ts?(E?" · first ":" · première ")+socTime(x.first_ts):""))}">×${x.count.toLocaleString("fr")}</span>`:""}${x.score?`<span class="mono det-score" title="${E?"Risk score (0 to 100) computed by the SIEM":"Score de risque (0 à 100) calculé par le SIEM"}">${E?"score":"score"} ${x.score}</span>`:""}<span class="ts" title="${esc(dt?dt.toISOString().replace("T"," ").slice(0,19)+" UTC":"")}">${esc(socTime(x.ts))} · ${ago(x.ts)}</span></div>
      <div class="meta">${[x.tech,x.tactic,who].filter(Boolean).map(esc).join(" · ")}${x.count>1&&x.first_ts?`<span class="det-first" title="${esc((E?"First occurrence: ":"Première occurrence : ")+socTime(x.first_ts))}">${E?"since ":"depuis "}${esc(socTime(x.first_ts))}</span>`:""}${x.entity?`<button type="button" class="ui-btn ui-btn--sm dgbtn" data-onclick="event.stopPropagation();markFP(${i})" title="${E?"Mute the non-critical mail of this detection for this entity (critical alerts stay)":"Mettre en sourdine le mail non critique de cette détection pour cette entité (les alertes critiques restent)"}">${E?"Mark as false positive":"Marquer comme faux positif"}</button>`:""}</div>
      ${msg?`<div class="det-msg">${esc(msg.length>220?msg.slice(0,220)+"…":msg)}</div>`:""}</div>`;}).join(""):'<div class="empty">'+t("empty_det")+'</div>';}
/* 22/12/2026 : résumé lisible d'une détection, tiré des champs du message (processus, commande, compte, poste) ; le message brut reste dans le tiroir */
function detSummary(x){const E=LANG==="en",f=x.fields||{};
  const m=(x.msg||"").toString().replace(/\s+/g," ").trim();if(!m&&!f.process_name&&!f.host)return "";
  const kv=k=>{const r=new RegExp("(?:^|\\s)"+k+":\\s+(.*?)(?=\\s+[A-Z][A-Za-z]{2,}:\\s|$)").exec(m);const v=r?r[1].trim():"";return v==="-"?"":v;};
  const base=p=>String(p||"").split(/[\\/]/).pop();
  const cut=(s,n)=>s.length>n?s.slice(0,n-1)+"…":s;
  const host=f.host||kv("Computer")||"";
  const parts=[];
  let s=/^sudo:\s*(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$/.exec(m);
  if(!s)s=/\bsudo\b.*?(\S+)\s*:.*?USER=(\S+)\s*;\s*COMMAND=(.*)$/.exec(m);
  if(s){parts.push((E?"sudo as ":"sudo en tant que ")+s[2]);parts.push((E?"command: ":"commande : ")+cut(s[3].trim(),90));parts.push((E?"account: ":"compte : ")+s[1]);}
  else{
    const img=kv("Image")||f.process_name||"";
    if(img)parts.push((E?"process: ":"processus : ")+base(img));
    const cl=kv("CommandLine");
    if(cl){let a=cl;const first=a.match(/^"[^"]*"|^\S+/);if(first&&base(first[0].replace(/"/g,""))===base(img))a=a.slice(first[0].length).trim();if(a)parts.push((E?"arguments: ":"arguments : ")+cut(a,80));}
    const u=kv("User");if(u)parts.push((E?"account: ":"compte : ")+u);
    const pi=kv("ParentImage");if(pi&&img)parts.push((E?"started by ":"lancé par ")+base(pi));
  }
  if(!parts.length){const g=m.replace(/\b(RuleName|UtcTime|ProcessGuid|LogonGuid|LogonId|ProcessId|TerminalSessionId):\s*\S+\s*/g,"");return cut(g,160);}
  if(host)parts.push((E?"host: ":"poste : ")+host);
  return parts.join(" · ");}
/* 22/12/2026 : pourquoi cette gravité, d'après ce que l'API fournit (score calculé, sinon priorité de la règle) */
function detSevWhy(x,c){const E=LANG==="en",lab={critical:E?"Critical":"Critique",high:E?"High":"Élevée",medium:E?"Medium":"Moyenne",low:E?"Low":"Faible",info:"Info"}[c]||c;
  if(x.sev)return lab+" — "+(E?"severity computed by the SIEM from its risk score":"gravité calculée par le SIEM à partir de son score de risque")+(x.score?(E?" (score ":" (score ")+x.score+"/100)":"");
  return lab+" — "+(E?"taken from the priority of the rule that raised it":"reprise de la priorité de la règle qui l'a levée")+(x.priority?" ("+x.priority+")":"")+(x.score?(E?" · score ":" · score ")+x.score+"/100":"");}
function detMore(){loadDetections(true);}
function detKey(ev,i){if(ev&&ev.target&&ev.target.closest&&ev.target.closest(".dgbtn"))return;   /* le bouton « faux positif » garde ses propres touches */
  if(ev&&(ev.key==="Enter"||ev.key===" ")){ev.preventDefault();openDet(i);}}
function markFP(i){var EN=LANG==="en";var x=DETV[i];if(!x||!x.entity){toastInfo(EN?"No entity to mute.":"Pas d'entité.");return;}
  var who=((x.entity||"")+"").split("\\").pop();var det=nice(x.tag||"")||(EN?"this detection":"cette détection");
  const lead=EN?"Only this detection's mail is muted for 30 days. Critical and kill-chain alerts are never touched.":"Seul le mail de cette détection est mis en sourdine pendant 30 jours. Les alertes critiques et de chaîne d'attaque ne sont jamais touchées.";
  /* 21/12/2026 : même boîte de confirmation que les incidents et l'administration (socAsk) ; confirm() natif seulement si elle est absente. */
  if(typeof window.socAsk==="function"){
    window.socAsk({title:(EN?"Mark as false positive: ":"Marquer comme faux positif : ")+det,level:null,lead:lead,kv:[[EN?"Entity":"Entité",who],[EN?"Detection":"Détection",det]],
      effects:[EN?"The mail for this detection on this entity is muted for 30 days.":"Le mail de cette détection sur cette entité est mis en sourdine 30 jours."],
      okLabel:EN?"Mark as false positive":"Marquer comme faux positif",tone:"danger",run:function(){return Promise.resolve({ok:true});}
    }).then(function(yes){if(yes)markFPGo(x,det,who);});return;}
  if(!confirm((EN?'Mark false positive: "':'Marquer faux positif : « ')+det+(EN?'" on ':' » sur ')+who+" ?\n"+lead))return;
  markFPGo(x,det,who);}
function markFPGo(x,det,who){var EN=LANG==="en";
  if(markFP.busy)return;markFP.busy=1;const FPT=EN?"False positive":"Faux positif";
  fetch(API+"/fp",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({entity:x.entity,tag:x.tag||"",title_sub:""})}).then(r=>{
    if(r.status===401){location.reload();throw "auth";}
    return r.json().catch(()=>({})).then(d=>({ok:r.ok,status:r.status,d:d||{}}));}).then(x2=>{
    if(x2.ok&&x2.d.ok!==false){toastOk((EN?"Recorded · ":"Enregistré · ")+det+" / "+who,{title:FPT});}
    else{toastErr((EN?"Not recorded: ":"Non enregistré : ")+socErrText(x2.status,x2.d.error),{title:FPT});}
  }).catch(function(e){if(e==="auth")return;toastErr(EN?"Not recorded: the server could not be reached. Try again.":"Non enregistré : le serveur est injoignable. Réessayez.",{title:FPT});}).finally(function(){markFP.busy=0;});}
function exportDetections(){const E=LANG==="en",rows=DETV;
  if(!rows.length){toastInfo(E?"No detection to export for this filter.":"Aucune détection à exporter pour ce filtre.");return;}
  const cols=["ts","sev","score","tag","tech","tactic","source","entity","msg","count","first_ts"];
  const cell=v=>{let s=(v==null?"":v)+"";if(/^[=+\-@\t\r]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';};   // neutralise les formules de tableur
  const csv=[["ts_utc","severity","score","tag","technique","tactic","source","entity","message","occurrences","first_seen_utc"].join(",")].concat(rows.map(r=>cols.map(k=>cell(r[k])).join(","))).join("\n");
  const n=new Date(),p=v=>String(v).padStart(2,"0");
  const name="detections_"+detKind+"_"+detW+"j_"+n.getFullYear()+p(n.getMonth()+1)+p(n.getDate())+"-"+p(n.getHours())+p(n.getMinutes())+".csv";
  const a=document.createElement("a");a.href=URL.createObjectURL(new Blob(["\ufeff"+csv],{type:"text/csv;charset=utf-8"}));a.download=name;a.click();
  toastOk((E?"CSV exported: ":"Export CSV généré : ")+rows.length.toLocaleString("fr")+(E?" row(s)":" ligne(s)")+(rows.length<detTotal?(E?" out of ":" sur ")+detTotal.toLocaleString("fr")+(E?" (load more to export more)":" (chargez la suite pour en exporter davantage)"):"")+".",{title:"Export"});}

/* ===== Tiroir de détail commun : une couche à la fois (Échap, Retour), focus rendu à l'ouvreur (21/12/2026, lot 6) ===== */
const DRW=[];let DRW_N=0;
function socDrawerTop(){return DRW.length?DRW[DRW.length-1]:null;}
function socDrawer(o){o=o||{};
  const E=LANG==="en",nested=DRW.length>0,id="socDrw"+(++DRW_N);
  const scrim=document.createElement("div");scrim.className="ui-scrim"+(nested?" ui-scrim--nested":"");scrim.setAttribute("data-onclick","socDrawerBack()");
  const el=document.createElement("div");el.className="ui-drawer"+(o.wide?" ui-drawer--wide":"")+(nested?" ui-drawer--nested":"");el.id=id;
  el.setAttribute("role","dialog");el.setAttribute("aria-modal","true");el.setAttribute("aria-labelledby",id+"t");
  el.innerHTML='<div class="ui-drawer__head">'+(nested?'<button type="button" class="ui-btn ui-btn--sm ui-btn--icon" data-onclick="socDrawerBack()" aria-label="'+(E?"Back":"Retour")+'">←</button>':"")
    +'<div style="flex:1;min-width:0"><h2 class="ui-drawer__title" id="'+id+'t"></h2>'+(o.subtitle?'<div class="ui-drawer__subtitle">'+o.subtitle+'</div>':"")+'</div>'
    +'<button type="button" class="ui-btn ui-btn--sm ui-btn--icon" data-onclick="socDrawerCloseAll()" aria-label="'+(E?"Close":"Fermer")+'">×</button></div>'
    +'<div class="ui-drawer__body">'+(o.body||"")+'</div>'+(o.foot?'<div class="ui-drawer__foot">'+o.foot+'</div>':"");
  el.querySelector(".ui-drawer__title").textContent=o.title||"";
  const rec={id:id,el:el,scrim:scrim,opener:document.activeElement,onClose:o.onClose};
  document.body.appendChild(scrim);document.body.appendChild(el);DRW.push(rec);
  const first=el.querySelector(".ui-drawer__head button:last-child");if(first)setTimeout(()=>{try{first.focus();}catch(e){}},30);
  return rec;}
function socDrawerBack(){const r=DRW.pop();if(!r)return;
  if(r.scrim.parentNode)r.scrim.parentNode.removeChild(r.scrim);if(r.el.parentNode)r.el.parentNode.removeChild(r.el);
  try{if(r.onClose)r.onClose();}catch(e){}
  if(!DRW.length&&typeof window.socCrumb==="function")window.socCrumb("");   /* le troisième niveau du fil d'Ariane disparaît avec le dernier tiroir */
  const next=socDrawerTop();const op=r.opener;
  if(op&&op.isConnected&&typeof op.focus==="function"&&(!next||next.el.contains(op))){try{op.focus();}catch(e){}}}
function socDrawerCloseAll(){while(DRW.length)socDrawerBack();}
window.socDrawer=socDrawer;window.socDrawerBack=socDrawerBack;window.socDrawerCloseAll=socDrawerCloseAll;
/* le focus reste dans le tiroir ouvert ; changer de page le ferme */
document.addEventListener("keydown",e=>{const top=socDrawerTop();if(!top||e.key!=="Tab")return;
  const f=[].filter.call(top.el.querySelectorAll('a[href],button:not([disabled]),input,select,textarea,[tabindex]:not([tabindex="-1"])'),x=>x.offsetParent!==null);
  if(!f.length)return;const a=f[0],z=f[f.length-1];
  if(!top.el.contains(document.activeElement)){e.preventDefault();a.focus();}
  else if(e.shiftKey&&document.activeElement===a){e.preventDefault();z.focus();}
  else if(!e.shiftKey&&document.activeElement===z){e.preventDefault();a.focus();}});
document.addEventListener("click",e=>{if(e.target&&e.target.closest&&e.target.closest("#nav a,#bnav a,#sheet button"))socDrawerCloseAll();},true);

/* ===== Détail d'une détection ===== */
let DRAWDET=null;
function detTime(ts){if(!ts)return null;const dt=new Date((""+ts).replace(" ","T").replace(/(Z|[+-]\d\d:?\d\d)?$/,"Z"));return isNaN(dt)?null:dt;}
function openDet(i){const x=DETV[i];if(x)detDrawer(x);}
function detOpenId(id){const x=DETV.find(r=>r.id===id);if(x)detDrawer(x);}
function detDrawer(x){DRAWDET=x;
  const E=LANG==="en",loc=E?"en-GB":"fr-FR",c=detSevOf(x),dt=detTime(x.ts);
  const SEV={critical:"CRIT",high:E?"HIGH":"HAUT",medium:E?"MED":"MOY",low:E?"LOW":"BAS"};
  const who=((x.entity||"")+"").split("\\").pop();
  const kv=(k,v)=>v?`<dt>${k}</dt><dd>${v}</dd>`:"";
  const when=dt?esc(dt.toLocaleString(loc,{year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",timeZoneName:"short"}))+`<div class="muted">UTC : ${esc(x.ts||"")} · ${ago(x.ts)}</div>`:esc(x.ts||"");
  const summary=`<dl class="ui-kv">
    ${kv(E?"Severity":"Gravité",`<span class="ui-sev ui-sev--${c}">${SEV[c]||esc(c)}</span>`+(x.score?` <span class="mono">${E?"score":"score"} ${esc(String(x.score))}</span>`:"")+`<div class="muted">${esc(detSevWhy(x,c))}</div>`)}
    ${kv(E?"Time":"Heure",when)}
    ${kv("Source",esc(x.source||""))}
    ${kv(E?"Entity":"Entité",x.entity?`<a href="#" data-onclick="event.preventDefault();detEntity()">${esc(who)}</a>`:"")}
    ${kv(E?"Technique":"Technique",x.tech?`<a href="#" data-onclick="event.preventDefault();detTech()">${esc(x.tech)}</a>`:"")}
    ${kv(E?"Tactic":"Tactique",esc(x.tactic||""))}</dl>`;
  const msg=(x.msg||"").toString();
  const message=msg?`<pre class="det-pre">${esc(msg)}</pre>${msg.length>=2000?`<div class="muted">${E?"Message truncated to 2,000 characters; open it in Graylog for the full text.":"Message tronqué à 2 000 caractères ; ouvrez-le dans Graylog pour le texte complet."}</div>`:""}`:`<div class="muted">${E?"No message recorded.":"Aucun message enregistré."}</div>`;
  const fl=Object.keys(x.fields||{});
  const fields=fl.length?`<dl class="ui-kv">${fl.map(k=>`<dt class="mono">${esc(k)}</dt><dd class="mono">${esc(String(x.fields[k]))}</dd>`).join("")}</dl>`:"";
  const guide=GUIDANCE[x.tag]?guidanceBlock(x.tag):"";
  const near=x.entity?DETV.filter(r=>r!==x&&r.entity===x.entity&&r.id&&/^[\w-]+$/.test(r.id)).slice(0,6):[];
  const nearHtml=near.length?`<ul class="ui-timeline">${near.map(r=>{const d2=detTime(r.ts);return `<li style="--ui-dot:var(--sev-${detSevOf(r)})"><time>${d2?esc(d2.toLocaleString(loc)):""}</time><a href="#" data-onclick="event.preventDefault();detOpenId('${r.id}')">${nice(r.tag)}</a></li>`;}).join("")}</ul>`:"";
  const sec=(h,b)=>b?`<section class="ui-drawer__section"><h3>${h}</h3>${b}</section>`:"";
  const occ=x.count>1?sec("Occurrences",`<dl class="ui-kv">${kv("Total",esc(x.count.toLocaleString("fr")))}${kv(E?"First":"Première",esc(socTime(x.first_ts)))}${kv(E?"Last":"Dernière",esc(socTime(x.last_ts||x.ts)))}</dl>`
    +((x.samples||[]).length?`<ul class="ui-timeline">${x.samples.map(s=>`<li style="--ui-dot:var(--sev-${c})"><time>${esc(socTime(s.ts))}</time><span class="det-sample">${esc(s.msg||"")}</span></li>`).join("")}</ul>`:"")):"";
  const body=sec(E?"Summary":"Résumé",summary)+occ+sec(E?"Message":"Message",message)+sec(E?"Context fields":"Champs de contexte",fields)
    +sec(E?"What to do":"Conduite à tenir",guide)+sec(E?"Other detections on the same entity (loaded)":"Autres détections de la même entité (chargées)",nearHtml);
  const gl=x.id&&x.index&&/^[\w.-]+$/.test(x.index)&&/^[\w-]+$/.test(x.id)?`<a class="ui-btn" href="/messages/${encodeURIComponent(x.index)}/${encodeURIComponent(x.id)}" target="_blank" rel="noopener">${E?"Open in Graylog":"Ouvrir dans Graylog"}</a>`:"";
  const foot=gl+(x.ref?`<button type="button" class="ui-btn" data-onclick="detEvidence()">${E?"Details and provenance":"Détails et provenance"}</button>`:"")+`<button type="button" class="ui-btn" data-onclick="detCopyMsg()">${E?"Copy message":"Copier le message"}</button>`
    +(x.count>1?`<button type="button" class="ui-btn" data-onclick="detShowFlat()">${E?"This rule, flat list":"Cette règle, à plat"}</button>`:"")+(x.entity?`<button type="button" class="ui-btn" data-onclick="detFP()">${E?"Mark false positive":"Marquer comme faux positif"}</button>`:"");
  const dsub=esc(x.source||"")+(who?" · "+esc(who):"");socDrawer({title:detLabel(x),subtitle:dsub,sub:dsub,body:body,foot:foot,onClose:()=>{DRAWDET=null;if(window.socCrumb)window.socCrumb("");}});
  if(window.socCrumb)window.socCrumb((x.tag?String(x.tag).replace(/_/g," "):"")+(who?" · "+who:""));}
function detEntity(){const x=DRAWDET;if(!x||!x.entity)return;socDrawerCloseAll();openEntity(x.entity,((x.entity||"")+"").split("\\").pop(),20,x.entity_kind||"user");}
function detLabel(x){const E=LANG==="en";return x.tag?String(x.tag).replace(/_/g," ").replace(/\b\w/g,ch=>ch.toUpperCase()):(E?"Detection":"Détection");}
/* 22/12/2026 : le panneau « Détails et provenance » s'ouvre comme une couche du tiroir commun ; message et champs de contexte restent ceux du tiroir de détection */
function detEvidence(){const x=DRAWDET;if(x&&x.ref&&window.openSocEvidence)window.openSocEvidence(x.ref,{label:detLabel(x),hideMessage:true,hideContext:true});}
function detTech(){const x=DRAWDET;if(!x||!x.tech)return;socDrawerCloseAll();openTech(x.tech);}
function detCopyMsg(){const x=DRAWDET;if(!x)return;const E=LANG==="en",m=(x.msg||"")+"";
  const ok=()=>toastOk(E?"Message copied.":"Message copié.");
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(m).then(ok,()=>toastInfo(E?"Copy refused by the browser.":"Copie refusée par le navigateur."));}
  else toastInfo(E?"Copy is not available in this browser.":"La copie n'est pas disponible dans ce navigateur.");}
function detFP(){const x=DRAWDET;if(!x)return;const i=DETV.indexOf(x);
  if(i<0){toastInfo(LANG==="en"?"This detection is no longer in the list: reopen it.":"Cette détection n'est plus dans la liste : rouvrez-la.");return;}
  markFP(i);}
/* ===== Palette : les détections deviennent cherchables (21/12/2026, lot 6) ===== */
let PALDET=[],PALDETQ="",palDetTok=0;
function palDetBox(){let b=$("#palDet");if(!b){const l=$("#palList");if(!l)return null;b=document.createElement("div");b.id="palDet";l.insertAdjacentElement("afterend",b);}return b;}
function palDetSearch(q){const b=palDetBox();if(!b)return;q=(q||"").trim();const tok=++palDetTok;
  if(q.length<2){b.innerHTML="";PALDET=[];return;}
  j("/detections?q="+encodeURIComponent(q.slice(0,120))+"&days=7&size=5&kind=all&group="+(detGroupOn()?1:0)).then(d=>{if(tok!==palDetTok)return;
    PALDET=(d&&d.items)||[];PALDETQ=q;const E=LANG==="en",n=(d&&d.total)||0;
    if(!PALDET.length){b.innerHTML="";return;}
    b.innerHTML='<div class="muted" style="padding:8px 12px 4px;font-size:10px;letter-spacing:1px">'+(E?"DETECTIONS · ":"DÉTECTIONS · ")+n.toLocaleString("fr")+(E?" (7 d)":" (7 j)")+'</div>'
      +PALDET.map((x,i)=>'<div class="pi" data-onclick="palDetGo()">'+ic("target")+' '+nice(x.tag)+' <span class="muted" style="font-size:11px">· '+esc(((x.entity||"")+"").split("\\").pop())+' · '+ago(x.ts)+'</span></div>').join("")
      +'<div class="pi" data-onclick="palDetGo()">'+(E?"See all detections matching":"Voir toutes les détections correspondant à")+' « '+esc(q)+' »</div>';
  }).catch(()=>{if(tok===palDetTok)b.innerHTML="";});}
function palDetGo(){const q=PALDETQ;closePal();if(window.socGo)window.socGo("detections",{q:q,kind:"all",w:7});else goNav("detections");}
window.addEventListener("load",()=>{const base=window.renderPal;if(typeof base!=="function")return;
  /* 23/12/2026 : la recherche de détections de la palette attend une pause de frappe (250 ms) au lieu de partir à chaque touche. */
  let palDetTimer=0;
  window.renderPal=function(q){const r=base.apply(this,arguments);clearTimeout(palDetTimer);palDetTimer=setTimeout(()=>{try{palDetSearch(q);}catch(e){}},250);return r;};});// deep-link depuis un mail : #e=<entite> -> ouvre directement le dossier 360
function deepLink(){var h=location.hash||"";var m=h.match(/[#&]e=([^&]+)/);if(!m)return;try{var ent=decodeURIComponent(m[1]);if(ent)openEntity(ent,((ent||"")+"").split("\\").pop());}catch(e){}}
var LEAK_CATS=[
  {id:"extortion",ic:ic("flame"),lab:"Extorsion ransomware",lab_en:"Ransomware extortion",sub:"sites de fuite (RansomLook)",sub_en:"leak sites (RansomLook)",kpi:"red",sev:"critical",vc:"red"},
  {id:"creds",ic:ic("key"),lab:"Identifiants exposés",lab_en:"Exposed credentials",sub:"comptes / breaches (HIBP · Dehashed)",sub_en:"accounts / breaches (HIBP · Dehashed)",kpi:"amb",sev:"high",vc:"amb"},
  {id:"github",ic:ic("code"),lab:"Fuites GitHub",lab_en:"GitHub leaks",sub:"secrets / code public exposé",sub_en:"exposed secrets / public code",kpi:"cy",sev:"medium",vc:"cy"}
];
function leakCatMeta(id){for(var i=0;i<LEAK_CATS.length;i++){if(LEAK_CATS[i].id===id)return LEAK_CATS[i];}return LEAK_CATS[0];}
function leakItemRow(x){
  var m=leakCatMeta(x.cat);
  var crit=x.tag==="ransomware_mention";
  var sev=crit?"critical":m.sev;
  var chipC=sev==="critical"?"":sev==="high"?"h":"m";
  var vc=sev==="critical"?"red":sev==="high"?"amb":"cy";
  var ext=x.url?'<a href="'+esc(x.url)+'" target="_blank" rel="noopener" style="margin-left:6px;color:var(--'+vc+');text-decoration:none">↗</a>':"";
  return '<div class="inc sev-'+sev+'"><div class="top">'
    +'<span class="chip '+chipC+'">'+m.ic+' '+esc((x.source||m.id).toUpperCase())+'</span>'
    +'<span class="ttl">'+esc(x.label||"—")+'</span><span class="ts">'+ago(x.ts)+ext+'</span></div>'
    +'<div class="meta">'+esc(x.msg||"")+(x.breaches?' · '+esc(x.breaches):"")+'</div></div>';
}
function renderLeaks(d){d=d||{};
  var items=d.items||[];var cats=d.cats||{};var srcs=d.sources||[];
  var total=d.total!=null?d.total:items.length;
  var bn=$("#leakSummary");
  if(bn){
    var cells=LEAK_CATS.map(function(m){
      var n=cats[m.id]!=null?cats[m.id]:0;
      return '<div class="kpi '+m.kpi+'"><div class="lab">'+m.ic+' '+esc(socT(m.lab,m.lab_en))+'</div>'
        +'<div class="val mono">'+(n).toLocaleString("fr")+'</div><div class="sub">'+esc(socT(m.sub,m.sub_en))+'</div></div>';
    });
    cells.push('<div class="kpi vio"><div class="lab">'+ic("chart")+' Total ('+socT('30 j','30 d')+')</div>'
      +'<div class="val mono">'+(total).toLocaleString("fr")+'</div><div class="sub">'+socT('événements de fuite','leak events')+'</div></div>');
    bn.innerHTML=cells.join("");
  }
  if($("#leakSrc"))$("#leakSrc").innerHTML=srcs.length
    ?srcs.map(function(s){return '<span class="pchip">'+esc((s.k||"?").toUpperCase())+' · '+s.n+'</span>';}).join(" ")
    :'<span class="muted">'+t("leak_none")+'</span>';
  var wrap=$("#leakCats");if(!wrap)return;
  /* 21/12/2026 : une source inactive ne vaut pas « rien trouvé » : l'absence de fuite n'est rassurante que si les trois sources répondent */
  var actv=srcs.map(function(s){return String(s.k||"").toLowerCase();});
  var inactive=["ransomlook","hibp","dehashed"].filter(function(k){return actv.indexOf(k)<0;});
  var warnC=inactive.length?"var(--amb)":"var(--grn)";
  if(!items.length){
    wrap.innerHTML='<div class="card"><div class="empty" style="padding:42px 20px">'
      +'<svg class="svi" style="width:40px;height:40px;color:'+warnC+';stroke-width:1.4"><use href="#i-'+(inactive.length?'warning':'shield')+'"></use></svg>'
      +'<div style="font-size:15px;font-weight:700;color:'+warnC+';margin-top:8px">'+(inactive.length?socT('Non vérifié en totalité : aucune fuite vue par les sources actives','Not fully checked: no leak seen by the active sources'):socT('Aucune fuite détectée','No leak detected'))+'</div>'
      +(inactive.length?'<div class="muted" style="margin-top:6px">'+socT('Sources inactives (clé ou accès manquant) : ','Inactive sources (missing key or access): ')+esc(inactive.map(function(k){return k.toUpperCase();}).join(", "))+'</div>':'')
      +'<div class="muted" style="margin-top:6px">'+socT('Aucune mention d\'extorsion, d\'identifiant exposé ni de fuite GitHub sur les 30 derniers jours.','No extortion mention, exposed credential or GitHub leak over the last 30 days.')+'</div>'
      +'</div></div>';
    return;
  }
  var html=LEAK_CATS.map(function(m){
    var rows=items.filter(function(x){return x.cat===m.id;});
    var head='<div class="card"><h3>'+m.ic+' '+esc(m.lab)+'<span class="tag">'+rows.length+' · '+esc(m.sub)+'</span></h3>';
    var body=rows.length?'<div class="feed">'+rows.map(leakItemRow).join("")+'</div>':'<div class="empty" style="padding:18px">Rien à signaler ✅</div>';
    return head+body+'</div>';
  }).join("");
  wrap.innerHTML=html;
}
function heat(n){return n===0?"h0":n<10?"h1":n<100?"h2":n<1000?"h3":"h4";}
function renderMatrix(m){m=m||[];$("#atkMatrix").innerHTML=m.map(col=>`<div class="mcol">
  <div class="mhead">${esc(col.tactic)}<span>${col.techniques.length} tech.</span></div>
  ${col.techniques.map(t=>`<div class="mcell ${heat(t.count)}" style="cursor:pointer" data-onclick="openTech('${_jsq(t.id)}')" title="${esc(t.id)} — ${esc(t.name)} (${t.count} ${LANG==="en"?(t.count===1?"detection":"detections")+" · 7d":(t.count>1?"détections":"détection")+" · 7 j"}${t.last?(LANG==="en"?" · last: ":" · dernière : ")+t.last.slice(0,16).replace("T"," ")+" UTC":""}) · ${LANG==="en"?"click for the detections":"cliquer pour les détections"}">
    <b>${esc(t.id)}</b><em>${esc(t.name)}</em>${t.count?`<i>${t.count.toLocaleString("fr")}</i>`:""}</div>`).join("")}
  </div>`).join("");}
function sevClass(s){s=(s||"").toLowerCase();return s.includes("crit")?"critical":s.includes("high")||s.includes("elev")?"high":s.includes("med")||s.includes("moy")?"medium":"low";}
const chipCls=c=>c==="high"?"h":c==="medium"?"m":c==="low"?"l":"";
const ST={new:["Nouveau","m"],in_progress:["En cours","h"],closed:["Clos","l"]};
let CASES=[];
function renderCases(list){CASES=list||[];const el=$("#incFeed");
  if(!CASES.length){el.innerHTML='<div class="empty">Aucun incident à traiter</div>';return;}
  el.innerHTML=CASES.map((x,i)=>{const c=sevClass(x.severity);const s=ST[x.status]||ST.new;
    return `<div class="inc sev-${c}" data-onclick="openCase(${i})"><div class="top">
      <span class="chip ${chipCls(c)}">${esc((x.severity||'?').toUpperCase())}</span>
      <span class="ttl">${esc(x.title)}</span>
      <span class="cstat ${s[1]}">${s[0]}</span><span class="ts">${ago(x.ts)}</span>${window.glSearch?`<a class="gl" style="margin-left:8px" href="${glSearch(caseQuery(x))}" target="_blank" rel="noopener" data-onclick="event.stopPropagation()" title="Ouvrir la recherche Graylog (7 j)">Graylog ↗</a>`:""}</div>
      <div class="meta">${esc(((x.entities||'')+' · '+(x.mitre||'')).toString())}${x.assignée?' · 👤 '+esc(x.assignée):''}${x.notes&&x.notes.length?' · 📝 '+x.notes.length:''}${x.disposition?' · '+(x.disposition==='true_positive'?'<b style="color:var(--red)">✓ VP</b>':'<b style="color:var(--grn)">✕ FP</b>'):''}</div></div>`;}).join("");}
function openCase(i){const x=CASES[i];if(!x)return;
  const notes=(x.notes||[]).map(n=>`<div class="erow"><span class="ts">${esc(socTime(n.ts))} · ${esc(n.by||'')}</span><div>${esc(n.text)}</div></div>`).join("")||'<div class="muted">Aucune note</div>';
  $("#emc").innerHTML=`<div class="grip"></div><h2>◈ ${esc(x.title)}</h2>
    <div class="muted" style="margin-bottom:12px">${esc((x.entities||'').toString())} · ${esc((x.mitre||'').toString())} · ${ago(x.ts)}</div>
    <div class="blk"><div class="lbl">Statut</div><div class="stbtns">
      ${["new","in_progress","closed"].map(s=>`<button class="stb ${x.status===s?'on':''}" data-onclick="caseAct('${x.id}','status','${s}')">${ST[s][0]}</button>`).join("")}</div></div>
    <div class="blk"><div class="lbl">Disposition · qualifié le cas (entraîne le modèle ML de réduction des faux positifs)</div><div class="stbtns">
      <button class="stb ${x.disposition==='true_positive'?'on':''}" style="${x.disposition==='true_positive'?'background:var(--red);border-color:var(--red);color:#fff':''}" data-onclick="caseAct('${x.id}','disposition','true_positive')">✓ Vrai positif</button>
      <button class="stb ${x.disposition==='false_positive'?'on':''}" style="${x.disposition==='false_positive'?'background:var(--grn);border-color:var(--grn);color:#04121a':''}" data-onclick="caseAct('${x.id}','disposition','false_positive')">✕ Faux positif</button></div></div>
    <div class="blk"><div class="lbl">Assigné à</div><input id="caseAsg" value="${esc(x.assignée||'')}" placeholder="compte AD"> <button class="stb" data-onclick="caseAct('${x.id}','assign',document.getElementById('caseAsg').value)">Assigner</button></div>
    ${x.narrative?`<div class="blk"><div class="lbl">Analyse</div><div class="emsg">${esc(x.narrative)}</div></div>`:''}
    ${x.remediation?`<div class="blk rem"><div class="lbl">Remédiation</div><div class="emsg">${esc(x.remediation)}</div></div>`:''}
    ${guidanceForMitre(x.mitre)}
    <div class="blk"><div class="lbl">Notes</div>${notes}
      <textarea id="caseNote" placeholder="Ajouter une note d'investigation…" rows="2"></textarea>
      <button class="stb" data-onclick="caseAct('${x.id}','note',document.getElementById('caseNote').value)">Ajouter la note</button></div>`;
  if(window.bindSocEvidenceRows)bindSocEvidenceRows($("#emc"),[x],"h2");
  $("#emodal").classList.add("on");}
function caseAct(id,action,value){
  // Qualification OBLIGATOIRE avant clôture : un cas clôturé sans disposition = label perdu
  // pour le modèle ML de réduction des FP (oms-ml, bloqué faute de labels).
  if(action==="status"&&value==="closed"){
    var _cc=(CASES||[]).filter(function(c){return c.id===id;})[0];
    if(!_cc||!_cc.disposition){
      toastWarn((LANG==="en")?"Qualify the case (True / False positive) before closing — it trains the FP‑reduction model.":"Qualifie le cas (Vrai / Faux positif) avant de clôturer — ça entraîne le modèle de réduction des FP.",{title:(LANG==="en")?"Disposition required":"Qualification requise"});
      return;
    }
  }
  var CASE_MSG={status:t("case_status"),disposition:t("case_disp"),assign:t("case_assign"),note:t("case_note")};
  fetch(API+"/case",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({id:id,action:action,value:value})})
   .then(r=>{if(r.status===401)throw"auth";if(!r.ok)throw"http";return r.json();})
   .then(()=>{toastOk(CASE_MSG[action]||t("case_def"));closeEnt();loadAll();})
   .catch(e=>{if(e==="auth"){toastWarn("Session expirée — reconnexion…",{title:"Session"});setTimeout(()=>location.reload(),1100);}
     else toastErr("Échec de la mise à jour du cas. Réessayez.");});}
function renderAlerts(list){list=list||[];$("#alFeed").innerHTML=list.length?list.map(a=>{const c=a.priority==3?"critical":a.priority==2?"high":"medium";
  const fcss='background:#0c1525;border:1px solid var(--bd);border-radius:5px;padding:1px 7px;font-size:11px';
  const f=a.fields||{};const piv={user:1,src_ip:1,host:1,source:1,aruba_client_ip:1};
  const fchips=Object.keys(f).map(k=>{const v=f[k];const clk=piv[k]?` data-onclick="openEntity('${_jsq(v)}','${_jsq(v)}')" style="cursor:pointer;${fcss}" title="Dossier 360°"`:` style="${fcss}"`;
    return `<span${clk}><b style="color:var(--cy)">${esc(k)}</b> ${esc(v)}</span>`;}).join(" ");
  const ctx=fchips||(a.entity?`<span style="${fcss}">${esc(a.entity)}</span>`:"");
  return `<div class="inc sev-${c}"><div class="top"><span class="chip ${c=='high'?'h':c=='medium'?'m':''}">P${a.priority||'-'}</span>
    <span class="ttl">${esc(a.title)}</span><span class="ts">${ago(a.ts)}</span></div>
    ${ctx?`<div class="meta" style="display:flex;flex-wrap:wrap;gap:6px;margin-top:4px">${ctx}</div>`:""}</div>`;}).join(""):'<div class="empty">RAS</div>';if(window.bindSocEvidenceRows)bindSocEvidenceRows($("#alFeed"),list,".inc");}

setInterval(()=>{if(!document.hidden&&$("#clock"))$("#clock").textContent=new Date().toLocaleTimeString("fr")},1000);
document.documentElement.lang=LANG;applyI18n();updateLangBtn();
j("/me").then(d=>{if(d.user){window.SOC_ME_USER=d.user;start();}}).catch(()=>{});
/* ===================== ACCESSIBILITE & CLAVIER (P3) ===================== */
(function(){
  var A11Y_SEL = ".kpi,.inc,.mcell,.pi,.entMore,.georow";
  function a11yFocusables(root){
    if(!root) return [];
    var nodes = root.querySelectorAll('a[href],a[data-p],button,input,select,textarea,[tabindex],[role="button"],[data-onclick]');
    var out = [];
    for(var i=0;i<nodes.length;i++){
      var el = nodes[i];
      if(el.disabled) continue;
      if(el.getAttribute("tabindex")==="-1") continue;
      if(el.offsetParent===null && el.tagName!=="INPUT") continue;
      out.push(el);
    }
    return out;
  }
  function a11yMakeButton(el){
    if(!el || el.dataset.a11y) return;
    var tag = el.tagName;
    if(tag==="A"||tag==="BUTTON"||tag==="INPUT"||tag==="SELECT"||tag==="TEXTAREA"){
      el.dataset.a11y = "1";
      if(tag==="A" && !el.getAttribute("href") && !el.hasAttribute("role")) el.setAttribute("role","button");
      if((tag==="A") && !el.hasAttribute("tabindex")) el.setAttribute("tabindex","0");
      return;
    }
    el.dataset.a11y = "1";
    if(!el.hasAttribute("role")) el.setAttribute("role","button");
    if(!el.hasAttribute("tabindex")) el.setAttribute("tabindex","0");
  }
  function a11yScan(root){
    if(!root) return;
    var list = root.querySelectorAll(A11Y_SEL);
    for(var i=0;i<list.length;i++) a11yMakeButton(list[i]);
    var withClick = root.querySelectorAll("[data-onclick]");
    for(var k=0;k<withClick.length;k++){ if(!withClick[k].dataset.a11y) a11yMakeButton(withClick[k]); }
  }
  function a11yInitStatic(){
    var logo = document.querySelector(".brand .logo");
    if(logo){ logo.setAttribute("role","img"); logo.setAttribute("aria-label","Logo OMNI SOC"); }
    var nav = document.getElementById("nav");
    if(nav){
      nav.setAttribute("role","navigation"); nav.setAttribute("aria-label",t("al_main_nav"));
      var as = nav.querySelectorAll("a[data-p]");
      for(var n=0;n<as.length;n++){
        var a = as[n];
        if(!a.hasAttribute("tabindex")) a.setAttribute("tabindex","0");
        if(!a.hasAttribute("role")) a.setAttribute("role","button");
        a.setAttribute("aria-current", a.classList.contains("on") ? "page" : "false");
      }
    }
    var em = document.getElementById("emodal");
    if(em){ em.setAttribute("role","dialog"); em.setAttribute("aria-modal","true"); em.setAttribute("aria-label",t("al_detail")); if(!em.classList.contains("on")) em.setAttribute("aria-hidden","true"); }
    var pal = document.getElementById("pal");
    if(pal){ pal.setAttribute("role","dialog"); pal.setAttribute("aria-modal","true"); pal.setAttribute("aria-label",t("al_pal_dialog")); if(!pal.classList.contains("on")) pal.setAttribute("aria-hidden","true"); }
    var pin = document.getElementById("palIn");
    if(pin){ pin.setAttribute("role","combobox"); pin.setAttribute("aria-expanded","true"); pin.setAttribute("aria-autocomplete","list"); pin.setAttribute("aria-label",t("al_pal_input")); }
    var main = document.querySelector("main");
    if(main) a11yScan(main);
  }
  function a11yIsActivable(el){
    if(!el) return false;
    if(el.getAttribute("role")==="button") return true;
    if(el.hasAttribute("data-p")) return true;
    if(el.hasAttribute("data-onclick")) return true;
    return false;
  }
  document.addEventListener("keydown", function(e){
    if(e.key!=="Enter" && e.key!==" " && e.key!=="Spacebar") return;
    var t = e.target;
    var tn = t && t.tagName;
    if(tn==="INPUT"||tn==="TEXTAREA"||tn==="SELECT"||(t&&t.isContentEditable)) return;
    var el = t, hops=0;
    while(el && el!==document.body && hops<4){ if(a11yIsActivable(el)) break; el = el.parentElement; hops++; }
    if(!el || !a11yIsActivable(el)) return;
    e.preventDefault();
    el.click();
  }, true);
  function a11ySyncNav(){
    var nav = document.getElementById("nav"); if(!nav) return;
    var as = nav.querySelectorAll("a[data-p]");
    for(var i=0;i<as.length;i++) as[i].setAttribute("aria-current", as[i].classList.contains("on")?"page":"false");
  }
  document.addEventListener("click", function(e){
    var a = e.target && e.target.closest ? e.target.closest("#nav a[data-p]") : null;
    if(a) setTimeout(a11ySyncNav, 0);
  }, true);
  var A11Y_OPENER = null;
  function a11yTopModal(){
    var pal = document.getElementById("pal"); var em  = document.getElementById("emodal");
    if(pal && pal.classList.contains("on")) return pal;
    if(em && em.classList.contains("on")) return em;
    return null;
  }
  function a11yOnModalOpen(modal){
    var act = document.activeElement;
    if(!A11Y_OPENER && act && !modal.contains(act)) A11Y_OPENER = act;
    modal.setAttribute("aria-hidden","false");
    setTimeout(function(){
      if(!modal.classList.contains("on")) return;
      var pin = modal.querySelector("#palIn");
      if(pin){ try{ pin.focus(); }catch(_){ } return; }
      if(modal.contains(document.activeElement) && document.activeElement!==document.body) return;
      var f = a11yFocusables(modal.querySelector(".emc,.palbox")||modal);
      var card = modal.querySelector(".emc,.palbox");
      if(f.length){ try{ f[0].focus(); }catch(_){ } }
      else if(card){ card.setAttribute("tabindex","-1"); try{ card.focus(); }catch(_){ } }
    }, 40);
  }
  function a11yOnModalClose(modal){
    modal.setAttribute("aria-hidden","true");
    if(!a11yTopModal() && A11Y_OPENER){
      var o = A11Y_OPENER; A11Y_OPENER = null;
      setTimeout(function(){ try{ if(o && o.focus) o.focus(); }catch(_){ } }, 0);
    }
  }
  function a11yWatchModal(id){
    var m = document.getElementById(id); if(!m) return;
    var was = m.classList.contains("on");
    new MutationObserver(function(){
      var now = m.classList.contains("on");
      if(now===was) return;
      was = now;
      if(now) a11yOnModalOpen(m); else a11yOnModalClose(m);
    }).observe(m, {attributes:true, attributeFilter:["class"]});
  }
  document.addEventListener("keydown", function(e){
    if(e.key!=="Tab") return;
    var modal = a11yTopModal(); if(!modal) return;
    var scope = modal.querySelector(".emc,.palbox") || modal;
    var f = a11yFocusables(scope);
    if(!f.length){ e.preventDefault(); return; }
    var first = f[0], last = f[f.length-1], act = document.activeElement;
    if(!modal.contains(act)){ e.preventDefault(); try{ first.focus(); }catch(_){ } return; }
    if(e.shiftKey && act===first){ e.preventDefault(); try{ last.focus(); }catch(_){ } }
    else if(!e.shiftKey && act===last){ e.preventDefault(); try{ first.focus(); }catch(_){ } }
  }, true);
  function a11yBoot(){
    a11yInitStatic();
    a11yWatchModal("emodal"); a11yWatchModal("pal");
    var main = document.querySelector("main");
    if(main){
      new MutationObserver(function(muts){
        for(var i=0;i<muts.length;i++){
          var added = muts[i].addedNodes;
          for(var k=0;k<added.length;k++){
            var node = added[k];
            if(node.nodeType!==1) continue;
            if(node.matches && node.matches(A11Y_SEL+",[data-onclick]")) a11yMakeButton(node);
            a11yScan(node);
          }
        }
      }).observe(main, {childList:true, subtree:true});
      a11yScan(main);
    }
    var emc = document.getElementById("emc");
    if(emc) new MutationObserver(function(){ a11yScan(emc); }).observe(emc,{childList:true,subtree:true});
    var pl = document.getElementById("palList");
    if(pl) new MutationObserver(function(){ a11yScan(pl); }).observe(pl,{childList:true,subtree:true});
  }
  if(document.readyState==="loading") document.addEventListener("DOMContentLoaded", a11yBoot);
  else a11yBoot();
})();
