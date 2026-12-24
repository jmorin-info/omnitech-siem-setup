/* OMNITECH-SOC-20261111 : pages SOAR et Exploitation, bande « À traiter », liens Graylog, thème clair */
(function(){
const SEVC={ok:"var(--grn)",warn:"var(--amb)",crit:"var(--red)"};
const EN=()=>typeof LANG!=="undefined"&&LANG==="en",T=(fr,en)=>EN()?en:fr;
const SEVL={get ok(){return T("Tout va bien","All good");},get warn(){return T("À surveiller","Watch");},get crit(){return T("Critique","Critical");}};
let OPSD=null;
const fmtAge=s=>{if(s==null)return"?";if(s<120)return s+" s";if(s<7200)return Math.round(s/60)+" min";return Math.round(s/3600)+" h";};
/* 21/12/2026 : une seule forme d'heure (socTime, app.js) : jj/MM/aaaa hh:mm:ss, heure locale */
const fmtUntil=e=>window.socTimeText?window.socTimeText(new Date(e*1000)):new Date(e*1000).toLocaleString(EN()?"en-GB":"fr");
const d16=v=>window.socTimeText?window.socTimeText(v):String(v||"").slice(0,16).replace("T"," ");
const dTxt=v=>window.socDateText?window.socDateText(v):v;
window.glSearch=function(q,sec){return "/search?q="+encodeURIComponent(q||"*")+"&rangetype=relative&relative="+(sec||604800);};
window.caseQuery=function(x){const t=String((x&&x.entities)||"").split(/[,;\s]+/).map(v=>v.replace(/^[a-z_]+:/i,"").replace(/"/g,"")).filter(v=>v&&v.length>2).slice(0,4);
  return t.length?t.map(v=>'"'+v+'"').join(" OR "):String((x&&(x.rule||x.title))||"*");};
let SOARD={};
window.loadSoar=function(){j("/soar").then(renderSoar).catch(e=>{if(e==="auth")location.reload();else toastNet();});};
window.renderSoar=function(d){SOARD=d||{};const a=SOARD.active||[],ex=SOARD.exclusions||{},st=ex.dynamic_stats||{};
  $("#skpis").innerHTML=[
    [a.length?"amb":"grn",T("IP bloquées","Blocked IPs"),a.length,T("Bordeaux + Ivry","all site firewalls")],
    [(SOARD.feed_age_s!=null&&SOARD.feed_age_s<3900)?"cy":"red",T("Liste publiée","Published list"),fmtAge(SOARD.feed_age_s),T("âge du fichier lu par les FortiGate (réécrit à :30 chaque heure et à chaque blocage)","age of the file read by the firewalls (rewritten at :30 every hour and on each block)")],
    ["vio",T("Exclusions automatiques","Automatic exclusions"),((st.vpn||0)+(st.m365||0)).toLocaleString("fr"),T("IP légitimes (VPN, M365) sur ","legitimate IPs (VPN, M365) over ")+(ex.dynamic_days||90)+T(" j"," d")],
    ["cy",T("Exclusions fixes","Static exclusions"),ex.static||0,T("sites, partenaires, prestataires","sites, partners, providers")]
  ].map(([c,l,v,s])=>`<div class="kpi ${c}"><div class="lab">${l}</div><div class="val mono">${esc(String(v))}</div><div class="sub">${s}</div></div>`).join("");
  const adm=!!SOARD.is_admin;
  $("#sactive").innerHTML=a.length?a.map((x,i)=>`<div class="inc sev-high"><div class="top"><span class="ttl mono">${esc(x.ip)}</span>${x.pays?`<span class="pchip">${esc(x.pays)}</span>`:""}<span class="ts" style="margin-left:auto">${T("jusqu'au ","until ")}${fmtUntil(x.until)} · ${T("reste ","")}${esc(String(x.remaining_h))} h${T(""," left")}</span>${adm?`<button class="iconbtn" type="button" style="margin-left:10px" data-onclick="event.stopPropagation();socUnblockForm(${i})" aria-expanded="false">${T("Débloquer","Unblock")}</button>`:""}</div><div class="meta">${esc(x.detection||x.motif||T("détection SOAR","SOAR detection"))}${x.hits?" · "+esc(String(x.hits))+T(" occurrences"," hits"):""}${x.since?T(" · depuis "," · since ")+esc(d16(x.since)):""} · <a href="${glSearch('"'+x.ip+'"')}" target="_blank" rel="noopener">${T("voir dans Graylog","open in Graylog")} ↗</a></div><div id="sub${i}"></div></div>`).join(""):`<div class="empty">${T("Aucune IP bloquée actuellement","No IP currently blocked")}</div>`;
  const rq=SOARD.requests||[];
  $("#sreq").innerHTML=rq.length?rq.map(r=>`<div class="inc"><div class="top"><span class="ttl mono">${esc(r.ip||"")}</span><span class="pchip">${esc(r.status||"")}</span><span class="ts" style="margin-left:auto">${esc(d16(r.t))} · ${esc(r.user||"")}</span></div>${r.resultat?`<div class="meta">${esc(r.resultat)}</div>`:""}</div>`).join(""):`<div class="empty">${T("Aucune demande depuis la console","No request from the console")}</div>`;
  const hi=SOARD.history||[];
  $("#shist").innerHTML=hi.length?hi.map(e=>`<div class="inc"><div class="top"><span class="chip">${esc(String(e.action||"").replace(/_/g," "))}</span><span class="ttl mono">${esc(e.ip||"")}</span><span class="ts" style="margin-left:auto">${esc(d16(e.t))}</span></div><div class="meta">${esc(e.motif||e.detection||"")}${e.par?T(" · par "," · by ")+esc(e.par):""}</div></div>`).join(""):'<div class="empty">—</div>';
};
window.socUnblockForm=function(i){const x=(SOARD.active||[])[i];if(!x)return;const el=$("#sub"+i);if(!el)return;if(el.innerHTML){el.innerHTML="";return;}
  el.innerHTML=`<div class="socform"><label><input type="checkbox" id="sx${i}"> ${T("Ne plus jamais bloquer cette IP","Never block this IP again")}</label><input class="motif" id="sm${i}" maxlength="80" placeholder="${T("Motif (obligatoire pour une exclusion), ex. : domicile d'un collaborateur","Reason (required for an exclusion), e.g. an employee's home")}" aria-label="${T("Motif de l'exclusion","Exclusion reason")}"><button class="iconbtn" type="button" data-onclick="socUnblock(${i})">${T("Confirmer le déblocage de ","Confirm unblocking ")}${esc(x.ip)}</button></div>`;
  const m=$("#sm"+i);if(m)m.focus();};
window.socUnblock=function(i){const x=(SOARD.active||[])[i];if(!x)return;const ex=!!($("#sx"+i)&&$("#sx"+i).checked),m=(($("#sm"+i)||{}).value||"").trim();
  if(ex&&m.length<4){toastWarn(T("Indiquez un motif pour l'exclusion définitive.","Enter a reason for the permanent exclusion."));return;}
  fetch(API+"/soar/unblock",{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify({ip:x.ip,exclure:ex,motif:m})})
    .then(r=>{if(r.status===401)throw"auth";return r.json();})
    .then(r=>{if(r.ok){toastOk(r.message||T("Demande enregistrée","Request recorded"));loadSoar();setTimeout(loadSoar,15000);}else toastErr(r.error||T("Refusé","Refused"));})
    .catch(e=>{if(e==="auth")location.reload();else toastNet();});};
window.loadOps=function(){j("/siem-ops").then(renderOps).catch(()=>toastNet());};
/* libellés anglais des points d'exploitation (le serveur les rend en français) */
const OPSL={maj:"Automatic updates",reboot:"Reboot pending",snap:"Index snapshot (daily)",snaptest:"Restore test (weekly)",backup:"Configuration backup (daily)",failed:"Failed services",cert:"Console certificate"};
const opsEn=v=>String(v||"").replace(/pas encore exécutée/,"not run yet").replace(/^oui$/,"yes").replace(/^non$/,"no").replace(/^aucune?$/,"none").replace(/^(\d+) unités?$/,"$1 unit(s)").replace(/Go libres sur/g,"GB free of").replace(/(\d) Go\b/g,"$1 GB").replace(/(\d) Mo\b/g,"$1 MB").replace(/il y a (\d+) h/g,"$1 h ago").replace(/il y a (\d+) j/g,"$1 d ago").replace(/prochaine :/g,"next:").replace(/\(périodique\)/g,"(periodic)").replace(/^(\d+) j$/,"$1 d").replace(/RESULTAT :/,"RESULT:");
window.renderOps=function(d){d=d||{};OPSD=d;const it=d.items||[];const c=SEVC[d.status]||"var(--mut)";const nb=it.filter(x=>x.status!=="ok").length;
  $("#ostatus").innerHTML=`<div class="todo" style="border-left-color:${c}"><b style="color:${c}">${SEVL[d.status]||"?"}</b><span>${nb?nb+T(" point(s) à regarder"," item(s) to check"):T("aucun point à regarder","nothing to check")}${T(" sur "," of ")}${it.length} · ${T("noyau","kernel")} ${esc(d.kernel||"")} · ${T("calculé à","computed at")} ${esc(String(d.generated||"").slice(11,16))}</span></div>`;
  $("#oitems").innerHTML=it.map(x=>`<div class="kpi" style="border-left:4px solid ${SEVC[x.status]||"var(--bd)"}"><div class="lab">${esc(EN()?(OPSL[x.k]||(String(x.k).indexOf("disk")===0?"Disk "+String(x.k).slice(4):x.label)):x.label)}</div><div class="val mono" style="font-size:18px">${esc(dTxt(EN()?opsEn(x.value):x.value))}</div><div class="sub">${esc(dTxt(EN()?opsEn(x.detail):(x.detail||"")))}</div></div>`).join("");
  $("#overs").innerHTML=(d.versions||[]).map(v=>`<span class="pchip mono">${esc(v)}</span>`).join("")||'<div class="empty">—</div>';};
document.addEventListener("soc:lang",function(){try{if(SOARD&&SOARD.active)renderSoar(SOARD);if(OPSD)renderOps(OPSD);}catch(e){}});
/* 22/12/2026 (lot E2) : une ligne « À traiter » ouvre la page concernée, déjà filtrée (situations critiques et élevées, jamais qualifiées) */
window.socTodoGo=function(k){const go=(p,o)=>{if(o&&typeof window.socGo==="function")return window.socGo(p,o);return goNav(p);};
  if(k==="hot")return go("incidents",{f:"hot"});if(k==="new")return go("incidents",{f:"new"});return goNav(k);};
window.socTodoKey=function(ev,k){if(ev&&(ev.key==="Enter"||ev.key===" ")){ev.preventDefault();window.socTodoGo(k);}};
document.addEventListener("soc:ui",function(){try{if($("#todo")&&$("#todo").firstChild)window.loadTodo();}catch(e){}});
window.loadTodo=function(){const EN=(typeof LANG!=="undefined"&&LANG==="en"),T=(fr,en)=>EN?en:fr;
  const cg=window.SOC_CG?Promise.resolve(window.SOC_CG):j("/case-groups").catch(()=>null);
  /* 23/12/2026 : la lecture /health que l'actualisation vient de faire est réutilisée (une lecture par cycle au lieu de deux). */
  /* 24/12/2026 : l'exploitation, les blocages et la santé ne changent pas à la minute : leur dernière lecture est réutilisée 5 min (2 min pour les blocages)
     (avant, chaque actualisation de la vue d'ensemble les relisait). Les pages Santé, Blocages et Exploitation rafraîchissent ce cache. */
  const TC=window.SOC_TODO_CACHE=window.SOC_TODO_CACHE||{},FRESH=300000,FRESH_SOAR=120000;
  const slow=(k,url)=>{const c=TC[k];if(c&&Date.now()-c.at<(k==="soar"?FRESH_SOAR:FRESH))return Promise.resolve(c.d);return j(url).then(d=>{TC[k]={d:d,at:Date.now()};return d;}).catch(()=>null);};
  const hs=window.SOC_HEALTH,hp=hs&&hs.d&&Date.now()-hs.at<FRESH?Promise.resolve(hs.d):j("/health").then(d=>{window.SOC_HEALTH={d:d,at:Date.now()};return d;}).catch(()=>null);
  Promise.all([slow("ops","/siem-ops"),slow("soar","/soar"),hp,cg]).then(([o,s,h,c])=>{
  const L=[];const gs=((c&&c.groups)||[]).filter(g=>g.open);
  /* 22/12/2026 (console épurée, lot E2) : singulier / pluriel corrects, ancienneté du plus vieux élément (épuré seulement), chaque ligne ouvre la page déjà filtrée */
  const EP=!(window.socUi&&window.socUi.classic&&window.socUi.classic());
  const pl=(k,fr1,frN,en1,enN)=>k+" "+(k>1?(EN?enN:frN):(EN?en1:fr1));
  const cr=gs.filter(g=>sevClass(g.severity)==="critical"),hi=gs.filter(g=>sevClass(g.severity)==="high"),nw=gs.filter(g=>g.status==="new");
  const n=a=>a.reduce((x,g)=>x+(g.open||0),0);
  const old=(window.SOC_OVST&&window.SOC_OVST.oldest_todo)||{};
  const ageOf=o=>{if(!EP||!o||typeof o.age_hours!=="number")return "";const h=o.age_hours;
    const txt=(o.window_days&&h>=o.window_days*24-1)?"≥ "+o.window_days+T(" j"," d"):h<1?T("moins d'1 h","under 1 h"):h<48?Math.round(h)+" h":Math.round(h/24)+T(" j"," d");
    return T("le plus ancien : ","oldest: ")+txt;};
  const inc=old.incidents,dkAge=old.silent_hosts;let incAge=ageOf(inc);
  const nInc=a=>pl(n(a),"incident","incidents","incident","incidents");
  if(cr.length){L.push(["crit",pl(cr.length,"situation critique","situations critiques","critical situation","critical situations")+T(" à traiter ("," to handle (")+nInc(cr)+")","hot",incAge]);incAge="";}
  if(hi.length){L.push(["warn",pl(hi.length,"situation élevée","situations élevées","high situation","high situations")+T(" à traiter ("," to handle (")+nInc(hi)+")","hot",incAge]);incAge="";}
  if(nw.length>=5)L.push(["warn",pl(nw.length,"situation jamais qualifiée","situations jamais qualifiées","situation never triaged","situations never triaged"),"new",incAge]);
  const dk=(h&&h.dark_hosts)||[];if(dk.length)L.push(["warn",pl(dk.length,"hôte silencieux","hôtes silencieux","silent host","silent hosts"),"health",ageOf(dkAge)]);
  const rb=(h&&h.robots)||{};if(rb.health_fail>0)L.push(["warn",pl(rb.health_fail,"robot SIEM en panne","robots SIEM en panne","SIEM robot down","SIEM robots down"),"health",""]);
  ((o&&o.items)||[]).filter(x=>x.status!=="ok").forEach(x=>L.push([x.status,x.label+" : "+x.value,"ops",""]));
  if(s&&s.count)L.push(["info",pl(s.count,"IP bloquée par le SOAR","IP bloquées par le SOAR","IP blocked by SOAR","IPs blocked by SOAR"),"soar",""]);
  const el=$("#todo");if(!el)return;
  /* 23/12/2026 (prototype épuré) : quatre lignes au plus, le reste est replié */
  /* 22/12/2026 (intégration) : l'affichage classique garde la liste complète et la navigation d'origine (goNav) ; il est redessiné au changement d'affichage */
  const tdi=([v,t,p,ag])=>{const pg=EP?p:(p==="hot"||p==="new"?"incidents":p);
    return `<span class="tdi tdi-${v}" role="button" tabindex="0" data-onclick="${EP?"socTodoGo":"goNav"}('${pg}')" data-onkeydown="${EP?"socTodoKey":"socNavKey"}(event,'${pg}')">${esc(t)}${ag?`<span class="tdi-age">${esc(ag)}</span>`:""}</span>`;};
  const TOPN=EP?4:L.length,rest=L.slice(TOPN);
  el.innerHTML=`<div class="todo"><b>${T("À traiter","To handle")}</b>`+(L.length?L.slice(0,TOPN).map(tdi).join("")+(rest.length?`<details class="todo-more"><summary>${T("Voir les "+rest.length+" autres","Show "+rest.length+" more")}</summary>${rest.map(tdi).join("")}</details>`:""):`<span class="tdi tdi-ok">${T("Rien d'urgent","Nothing urgent")}</span>`)+`</div>`;});};window.socTheme=function(v){if(v){try{localStorage.setItem("soc_theme",v)}catch(e){}}
  let th=v;if(!th){try{th=localStorage.getItem("soc_theme")}catch(e){}}th=th||window.SOC_THEME_DEFAULT||((window.matchMedia&&matchMedia("(prefers-color-scheme: light)").matches)?"light":"dark");
  document.documentElement.setAttribute("data-theme",th);const b=document.getElementById("themeBtn");if(b){const en=(typeof LANG!=="undefined"&&LANG==="en");b.textContent=th==="light"?(en?"☾ Dark":"☾ Sombre"):(en?"☀ Light":"☀ Clair");b.setAttribute("aria-label",en?"Toggle light / dark theme":"Basculer thème clair / sombre");}};
socTheme();
})();
