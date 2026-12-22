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
window.loadTodo=function(){const EN=(typeof LANG!=="undefined"&&LANG==="en"),T=(fr,en)=>EN?en:fr;
  const cg=window.SOC_CG?Promise.resolve(window.SOC_CG):j("/case-groups").catch(()=>null);
  Promise.all([j("/siem-ops").catch(()=>null),j("/soar").catch(()=>null),j("/health").catch(()=>null),cg]).then(([o,s,h,c])=>{
  const L=[];const gs=((c&&c.groups)||[]).filter(g=>g.open);
  const cr=gs.filter(g=>sevClass(g.severity)==="critical"),hi=gs.filter(g=>sevClass(g.severity)==="high"),nw=gs.filter(g=>g.status==="new");
  const n=a=>a.reduce((x,g)=>x+(g.open||0),0);
  if(cr.length)L.push(["crit",cr.length+T(" groupe(s) critique(s) à traiter ("," critical group(s) to handle (")+n(cr)+T(" incidents)"," incidents)"),"incidents"]);
  if(hi.length)L.push(["warn",hi.length+T(" groupe(s) élevé(s) à traiter ("," high group(s) to handle (")+n(hi)+T(" incidents)"," incidents)"),"incidents"]);
  if(nw.length>=5)L.push(["warn",nw.length+T(" groupes jamais qualifiés"," groups never triaged"),"incidents"]);
  const dk=(h&&h.dark_hosts)||[];if(dk.length)L.push(["warn",dk.length+T(" hôte(s) silencieux"," silent host(s)"),"health"]);
  const rb=(h&&h.robots)||{};if(rb.health_fail>0)L.push(["warn",rb.health_fail+T(" robot(s) SIEM en panne"," SIEM robot(s) down"),"health"]);
  ((o&&o.items)||[]).filter(x=>x.status!=="ok").forEach(x=>L.push([x.status,x.label+" : "+x.value,"ops"]));
  if(s&&s.count)L.push(["info",s.count+T(" IP bloquée(s) par le SOAR"," IP(s) blocked by SOAR"),"soar"]);
  const el=$("#todo");if(!el)return;
  /* 23/12/2026 (prototype épuré) : quatre lignes au plus, le reste est replié */
  const tdi=([v,t,p])=>`<span class="tdi tdi-${v}" role="button" tabindex="0" data-onclick="goNav('${p}')" data-onkeydown="socNavKey(event,'${p}')">${esc(t)}</span>`;
  const TOPN=4,rest=L.slice(TOPN);
  el.innerHTML=`<div class="todo"><b>${T("À traiter","To handle")}</b>`+(L.length?L.slice(0,TOPN).map(tdi).join("")+(rest.length?`<details class="todo-more"><summary>${T("Voir les "+rest.length+" autres","Show "+rest.length+" more")}</summary>${rest.map(tdi).join("")}</details>`:""):`<span class="tdi tdi-ok">${T("Rien d'urgent","Nothing urgent")}</span>`)+`</div>`;});};window.socTheme=function(v){if(v){try{localStorage.setItem("soc_theme",v)}catch(e){}}
  let th=v;if(!th){try{th=localStorage.getItem("soc_theme")}catch(e){}}th=th||window.SOC_THEME_DEFAULT||((window.matchMedia&&matchMedia("(prefers-color-scheme: light)").matches)?"light":"dark");
  document.documentElement.setAttribute("data-theme",th);const b=document.getElementById("themeBtn");if(b){const en=(typeof LANG!=="undefined"&&LANG==="en");b.textContent=th==="light"?(en?"☾ Dark":"☾ Sombre"):(en?"☀ Light":"☀ Clair");b.setAttribute("aria-label",en?"Toggle light / dark theme":"Basculer thème clair / sombre");}};
socTheme();
})();
