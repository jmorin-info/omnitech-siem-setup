"""Browser acceptance using only synthetic data; never contacts a deployed SIEM.

Run: python tests/browser/console_smoke.py [--screenshots DIRECTORY]
Requires: pip install playwright; python -m playwright install chromium
"""
import argparse
import json, mimetypes
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[2] / 'mobile' / 'soc'
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--screenshots',type=Path)
args=parser.parse_args()
OUT=args.screenshots or Path(tempfile.mkdtemp(prefix='soc-browser-'))
OUT.mkdir(parents=True,exist_ok=True)
checks=[]
fixtures={
 '/me':{'user':'demo-analyst'},
 '/kpis':{'kpis':{'incidents_critiques_7j':3,'hotes_risque_ueba':8,'alertes_24h':1246,'kev_exposees':2}},
 '/timeseries':{'series':[{'t':f'2026-11-20T{h:02}:00:00Z','n':v} for h,v in enumerate([12,19,8,15,22,40,58,85,66,110,95,143])]},
 '/by-tactic':{'data':[{'k':'Initial Access','n':183},{'k':'Credential Access','n':95},{'k':'Discovery','n':67}]},
 '/top-detections':{'data':[{'k':'Brute force','n':125},{'k':'Firewall denied','n':95},{'k':'Admin login','n':43}]},
 '/top-sources':{'data':[{'k':'WatchGuard','n':1642},{'k':'UniFi','n':890},{'k':'Palo Alto','n':1052}]},
 '/cases':{'cases':[{'id':'demo-1','severity':'high','status':'new','title':'Authentifications répétées depuis une adresse externe','ts':'2026-11-20T08:12:00Z','entities':'demo-account','mitre':'T1110'},{'id':'demo-2','severity':'medium','status':'in_progress','title':'Modification de la configuration réseau','ts':'2026-11-20T08:05:00Z','entities':'demo-switch','mitre':'T1562'}]},
 '/overview-stats':{'situations':{'critical_open':2,'critical':2,'documents':7,'truncated':False},'ueba':{'entities':8,'threshold':80,'documents':240},'kev':{'hosts':2,'findings':5},'ti':{'matches':120},'detections':{'total':1400,'behavior':1246,'threat_intel':154}},
 '/attack-matrix':{'matrix':[]},'/detections':{'items':[]},
 '/network':{'days':7,'total_exact':True,'aruba':{'total':4,'switches_seen':1,'hosts_total':1,'hosts':[{'k':'demo-switch','n':4}],'tags':[{'k':'auth_failure','n':2}],'events':[{'ts':'2026-11-20T08:12:00Z','sw':'demo-switch','sub':'auth','tag':'auth_failure','client':'192.0.2.9','port':'1','msg':'Fixture: authentication failed'}]},
  'linux':{'total':10,'hosts_total':1,'hosts':[{'k':'demo-linux','n':10}],'tags':[]},'dns':{'total':0,'tags':[]}},
 '/fortiems':{'total':12,'days':7,'malware':1,'vuln':0,'av_off':2,'subtypes':[{'k':'status','n':9}],'hosts':[{'host':'demo-endpoint','n':12}],'events':[{'ts':'2026-11-20T08:12:00Z','subtype':'av','level':3,'host':'demo-endpoint','tag':'malware','sev':'critique','threat':'Demo.Threat','msg':'Fixture: threat quarantined'},{'ts':'2026-11-20T08:00:00Z','subtype':'status','host':'demo-endpoint','msg':'Fixture: status'}]},
 '/deploy':{'siem':{'fqdn':'siem.example.test','ip':'192.0.2.10','ports':{'windows':5044,'linux':1519,'aruba':1520,'console':443},'identity_configured':True},'artifacts':[{'name':'install.sh','sha256':'a'*64,'size':3417}],'enrolled':{'windows':[{'host':'demo-win-1','n':5,'last':'2026-11-20T08:10:00Z'}],'linux':[],'aruba':[]}},
 '/entity-search':{'results':[{'entity':'demo-account','kind':'user','n':42}]},
 '/search':{'total':1,'results':[{'ts':'2026-11-20T08:12:00Z','src':'WatchGuard','msg':'Fixture: authentication rejected for demo-account','host':'demo-firewall','ip':'192.0.2.20'}]},
 '/health':{'cluster':'green','events_24h':32432722,'nodes':1,'shards':657,'sources_total':3,'robots':{'health_ok':17,'health_fail':1,'health_total':18,'failed':[{'job':'demo-robot'}]},
  'sla':{'sla_coverage_pct':82.7,'sla_active_24h':115,'sla_go_dark':3,'sla_expected':139},
  'dark_hosts':[{'host':'demo-pc-new','hours':30.5,'last_event':'2026-11-19T02:00:00Z'},{'host':'demo-pc-old','hours':400,'last_event':'2026-11-03T10:00:00Z'},{'host':'demo-pc-recent','hours':27,'last_event':'2026-11-19T05:00:00Z'}],
  'integrations':[{'k':'demo-fw','status':'ok','age_min':3,'threshold_min':60},{'k':'demo-mail','status':'stale','age_min':300,'threshold_min':120},{'k':'demo-dns','status':'missing','age_min':None,'threshold_min':60}],
  'inputs':[{'id':'in1','label':'Demo syslog','state':'running','n_24h':19621337,'n_7d':119642282,'last':'2026-11-20T08:12:00Z','unnormalized_7d':120,'sources':[{'k':'192.0.2.7','n':5}],'event_sources':['demo-fw'],'fields':['source','message'],'fields_total':2},{'id':'in2','label':'Demo old input','state':'stopped','n_24h':0,'n_7d':0,'last':None,'sources':[],'event_sources':[],'fields':[],'fields_total':0}],
  'sources':[{'k':'WatchGuard','n':1642,'last':'2026-11-20T08:12:00Z'},{'k':'UniFi','n':890,'last':'2026-11-20T08:11:00Z'},{'k':'Palo Alto','n':1052,'last':'2026-11-20T08:10:00Z'}]},
 '/siem-ops':{'status':'warn','kernel':'6.0.0-demo','generated':'2026-11-20T08:12:00+0100','versions':['demo-server 1.2.3','demo-index 4.5.6'],'items':[
  {'k':'maj','label':'Mises à jour automatiques','status':'ok','value':'2026-11-19 04:46:14','detail':'RESULTAT : OK'},
  {'k':'snap','label':'Snapshot des index (quotidien)','status':'ok','value':'20/11/2026 01:40','detail':'il y a 7 h'},
  {'k':'disk/','label':'Disque /','status':'ok','value':'40 %','detail':'32 Go libres sur 54 Go'},
  {'k':'failed','label':'Services en échec','status':'warn','value':'2','detail':'demo-job.service (périodique)'},
  {'k':'cert','label':'Certificat de la console','status':'ok','value':'536 j','detail':'Jun 11 16:49:21 2028 GMT'}]},'/vapid':{},'/risk':{'threat_level':'SURVEILLE'},'/guidance':{'guidance':{'fixture':{'ce_que_cest':'Fixture'}}},
 '/admin/me':{'is_admin':False,'role':'analyste'},
 '/modules':{'revision':1,'pages':[{'id':'watchguard','title':'WatchGuard','stream_ids':['a'*24],'days':1}]},
 '/modules/page':{'page':{'id':'watchguard','title':'WatchGuard','stream_ids':['a'*24],'days':1},'generated':'2026-11-24T10:00:00Z',
                  'widgets':[{'id':'volume','title':'Volume reçu','type':'count','status':'ok','data':{'value':1642}}]},
}

# The incident list reads /case-groups; a plain list is the legacy shape the console groups itself.
fixtures['/case-groups']=[dict(c,entities=[c['entities']]) for c in fixtures['/cases']['cases']]
with sync_playwright() as p:
 browser=p.chromium.launch(headless=True)
 for width,height in [(1440,1000),(1024,900),(390,844)]:
  for theme in ['dark','light']:
   context=browser.new_context(viewport={'width':width,'height':height},service_workers='block')
   context.add_init_script('localStorage.setItem("soc_theme",'+json.dumps(theme)+');localStorage.setItem("soc_lang","fr");')
   page=context.new_page(); errors=[]; mode={'value':'ok'}; geo_requests=[]; delayed=[]; det_groups=[]
   page.on('pageerror',lambda e:errors.append(str(e)))
   def route(r):
    path=urlsplit(r.request.url).path
    if path=='/soc/globe.gl.min.js':
     # Test the controls/data lifecycle independently of GPU availability.
     return r.fulfill(content_type='application/javascript',body='window.Globe=()=>()=>{const globe=new Proxy({},{get:(o,k)=>k in o?o[k]:(...args)=>k==="controls"?{}:globe,set:(o,k,v)=>(o[k]=v,true)});return globe;};')
    if path=='/m/api/geo-flows':
     hours=int(parse_qs(urlsplit(r.request.url).query)['hours'][0]);geo_requests.append(hours)
     data={'hours':hours,'arcs':[],'recent':[],'top_countries':[],'totals':{'menace':hours*10,'flux':hours*100}}
     if mode['value']=='geo_error':return r.fulfill(status=503,content_type='application/json',body='{}')
     if mode['value']=='geo_delayed' and hours==24:
      delayed.append((r,data));return
     return r.fulfill(content_type='application/json',body=json.dumps(data))
    if path=='/m/api/detections':
     grp=parse_qs(urlsplit(r.request.url).query).get('group',[''])[0];det_groups.append(grp)
     item={'id':'d1','index':'omni-x_1','tag':'powershell_suspect','source':'sysmon','entity':'demo-account','sev':'moyen','score':5,'ts':'2026-11-20 08:12:00.000','msg':'sample message'}
     if grp=='1':item.update({'count':3,'first_ts':'2026-11-19 08:12:00.000','last_ts':'2026-11-20 08:12:00.000','group_key':'a0504cf424ab','samples':[{'id':'d1','ts':'2026-11-20 08:12:00.000','msg':'sample message'}]})
     return r.fulfill(content_type='application/json',body=json.dumps({'grouped':grp=='1','total':1,'total_events':3 if grp=='1' else 1,'offset':0,'size':50,'items':[item]}))
    if path.startswith('/m/api/'):
     if mode['value']=='error' and path=='/m/api/risk':return r.fulfill(status=503,content_type='application/json',body='{"available":false}')
     if mode['value']=='network_error' and path=='/m/api/network':return r.fulfill(status=503,content_type='application/json',body='{"available":false}')
     headers={'X-SOC-Cache':'1795161600000'} if mode['value']=='cached' and path in ('/m/api/kpis','/m/api/overview-stats') else {}
     return r.fulfill(status=200,headers=headers,content_type='application/json',body=json.dumps(fixtures.get(path[6:],{})))
    if path=='/soc/':path='/soc/index.html'
    file=ROOT/path.removeprefix('/soc/')
    if file.is_file():return r.fulfill(status=200,content_type=mimetypes.guess_type(file.name)[0] or 'application/octet-stream',body=file.read_bytes())
    return r.fulfill(status=404,body='not found')
   page.route('**/*',route)
   def open_group(group,first):
    # merged menu entry: the left menu on desktop, the Plus sheet on mobile
    if width>820:page.locator(f'#nav a[data-ep-group={group}]').click()
    else:
     page.locator('#bMore').click()
     page.locator(f'#shBody button[data-onclick="goNav(\'{first}\')"]').click()
   def open_tab(name):
    page.locator(f'[data-ep-tab={name}]').click()
   page.goto('http://127.0.0.1/soc/')
   page.wait_for_selector('#app',state='visible')
   page.wait_for_timeout(700)
   page.evaluate('''()=>{window.fixtureErrors=[];for(const n of ["renderKpis","renderTs","renderTac","renderDet","renderSrc","renderMatrix","renderCases","renderHealth","renderRisk"]){const fn=window[n];window[n]=function(){try{return fn.apply(this,arguments)}catch(e){window.fixtureErrors.push(n+": "+e.stack);throw e;}}}}''')
   page.screenshot(path=str(OUT/f'overview-{width}-{theme}.png'),full_page=True)
   assert page.locator('#kpis > *').count()>=4
   assert page.locator('.pro-nav-label').count()>=3
   if width>820:assert page.locator('.pro-nav-label:visible').count()==3
   assert page.locator('html').evaluate('(e)=>e.scrollWidth<=innerWidth'), 'document horizontal overflow'
   assert page.locator('main').evaluate('(e)=>e.scrollWidth<=e.clientWidth+1'), 'main horizontal overflow'
   page.keyboard.press('Control+k')
   page.wait_for_selector('#pal.on')
   page.locator('#palIn').fill('demo-account')
   assert page.locator('#palIn').input_value()=='demo-account'
   page.locator('#palList .pi').filter(has_text='dans les journaux').click()
   page.wait_for_selector('#palList',state='visible')
   page.wait_for_timeout(150)
   assert 'Fixture:' in page.locator('#palList').inner_text()
   page.keyboard.press('Escape')
   open_group('platform','health')
   page.wait_for_timeout(120)
   assert page.locator('#p-health').is_visible()
   assert 'WatchGuard' in page.locator('#hsrc').inner_text()
   assert 'UniFi' in page.locator('#hsrc').inner_text()
   assert 'Palo Alto' in page.locator('#hsrc').inner_text()
   # lot E4: each Plateforme tab opens with one status sentence, 3 or 4 master figures at most, no horizontal overflow, and keeps its data reachable
   def platform_tab(tab,root_sel,sentence_root=None):
    open_tab(tab) if tab!='health' else None
    page.wait_for_selector(f'{sentence_root or root_sel} .pf-sentence')
    assert page.locator(f'{sentence_root or root_sel} .pf-sentence').count()==1
    masters=page.locator(f'{root_sel} .pf-master').count()
    assert 3<=masters<=4,(tab,masters)
    assert page.locator('main').evaluate('(e)=>e.scrollWidth<=e.clientWidth+1'),(tab,'overflow')
    page.screenshot(path=str(OUT/f'plateforme-{tab}-{width}-{theme}.png'),full_page=True)
   platform_tab('health','#hkpis')
   assert 'points à regarder' in page.locator('#hkpis .pf-sentence').inner_text()
   assert page.locator('#hkpis .pf-issue').count()>=4
   assert page.locator('#hkpis .pf-row--crit').count()>=2, 'failed robot and missing integration are the coloured rows'
   assert page.locator('#hkpis .pf-row--ok:visible').count()<=3, 'what goes well is folded, not listed'
   page.locator('#hkpis .pf-ok > summary').first.click()
   page.locator('#hkpis [data-pf-id="dark"] .pf-row--warn').first.click()
   page.wait_for_selector('#admDrawerHost .ui-drawer')
   assert 'demo-pc-recent' in page.locator('#admDrawerHost .ui-drawer').inner_text() and 'demo-pc-new' not in page.locator('#admDrawerHost .ui-drawer__title').inner_text()
   assert page.locator('#admDrawerHost [data-pf-act="entity"]').count()==1
   page.wait_for_timeout(400)
   page.screenshot(path=str(OUT/f'plateforme-tiroir-{width}-{theme}.png'))
   page.keyboard.press('Escape');page.wait_for_selector('#admDrawerHost',state='detached')
   # hosts silent for under 48 h come first, the most recent silence on top; the old ones are folded
   names=page.locator('#hkpis [data-pf-id="dark"] > .pf-list .pf-n').all_inner_texts()
   assert names==['demo-pc-recent','demo-pc-new'],names
   platform_tab('ops','#p-ops')
   assert 'point à regarder' in page.locator('#ostatus .pf-sentence').inner_text()
   assert '2001' not in page.locator('#p-ops').inner_text() and '2 unités' in page.locator('#oitems').inner_text(), 'failed services is a count, never a date'
   platform_tab('deploy','#depWrap')
   page.locator('#depWrap [data-pf-id="dep-win"]').click()
   page.wait_for_selector('#admDrawerHost .ui-drawer');assert 'irm https://siem.example.test/kit/install.ps1' in page.locator('#admDrawerHost .ui-drawer').inner_text()
   page.keyboard.press('Escape');page.wait_for_selector('#admDrawerHost',state='detached')
   platform_tab('ems','#emsWrap')
   assert 'point à regarder' in page.locator('#emsWrap .pf-sentence').inner_text() or 'points à regarder' in page.locator('#emsWrap .pf-sentence').inner_text()
   platform_tab('network','#netWrap')
   open_tab('modules');page.locator('#modulesRoot .modules-value').wait_for()
   assert page.locator('#modulesRoot .modules-state').inner_text()=='Tout fonctionne'
   # the classic display brings the production markup back (no minimalist element left visible) and the minimalist one returns
   page.evaluate('socUi.set(true)');page.wait_for_timeout(150)
   assert page.locator('#modulesRoot .modules-state').is_visible()==False
   page.evaluate('goNav("health")');page.wait_for_timeout(150)
   assert page.locator('#hkpis .pf-sentence').count()==0 and 'WatchGuard' in page.locator('#hsrc').inner_text()
   assert page.locator('#hint .ui-pill, #hint .pchip').count()>=1
   page.evaluate('socUi.set(false)');page.wait_for_timeout(150)
   assert page.locator('#hkpis .pf-sentence').count()==1
   # merged menu (lot E1): one entry with tabs; the old routes still open the right tab; the sub-page links stay in the DOM
   assert page.locator('.pro-page-title').inner_text()=='Plateforme'
   assert page.locator('[data-ep-tab=health]').get_attribute('aria-selected')=='true'
   assert page.locator('[data-ep-tab]').count()>=4
   assert page.locator('#nav a[data-p=graph]').count()==1 and not page.locator('#nav a[data-p=graph]').is_visible()
   if width>820:
    assert 9<=page.locator('#nav a:visible').count()<=12, page.locator('#nav a:visible').count()
   page.evaluate('location.hash="#p=graph"')
   page.wait_for_selector('#p-graph.on')
   assert page.locator('[data-ep-tab=graph]').get_attribute('aria-selected')=='true'
   assert page.locator('.pro-page-title').inner_text()=='ATT&CK'
   assert page.locator('.pro-crumbs').evaluate('(e)=>getComputedStyle(e).position')=='static', 'breadcrumb hidden on a sub-tab'
   page.evaluate('location.hash="#p=health"')
   page.wait_for_selector('#p-health.on')
   if width>820:
    # digit shortcuts follow the visible entries: the number shown on the ATT&CK entry opens that entry
    key=page.locator('#nav a[data-ep-group=attack] .pro-nav-key').inner_text()
    page.evaluate('document.activeElement&&document.activeElement.blur&&document.activeElement.blur()')
    page.keyboard.press(key)
    # the entry reopens the tab last used in it (the graph, opened a moment ago)
    page.wait_for_selector('#nav a[data-ep-group=attack].ep-on')
    assert page.locator('[data-ep-tab=graph]').get_attribute('aria-selected')=='true'
    # palette still finds a merged page by its own name
    page.keyboard.press('Control+k');page.wait_for_selector('#pal.on')
    page.locator('#palIn').fill('Chemins')
    page.locator('#palList .pi').filter(has_text='Chemins').first.click()
    page.wait_for_selector('#p-twin.on')
    page.wait_for_selector('[data-ep-tab=twin][aria-selected=true]')
    page.evaluate('location.hash="#p=health"')
    page.wait_for_selector('#p-health.on')
    # account menu: one button, Escape closes it and gives the focus back, classic display swaps the menu and back
    page.locator('#acctBtn').click()
    page.wait_for_selector('#acctMenu:visible')
    page.keyboard.press('Escape')
    assert not page.locator('#acctMenu').is_visible()
    assert page.evaluate('document.activeElement.id')=='acctBtn'
    page.locator('#acctBtn').click()
    page.locator('#acctMenu [data-k="ui:1"]').click()
    assert page.locator('html').get_attribute('data-ui')=='classic'
    page.wait_for_timeout(200)
    assert page.locator('#nav a[data-p=graph]').is_visible() and not page.locator('#nav a[data-ep-group=platform]').is_visible()
    assert page.locator('.ep-tabs').is_hidden()
    page.locator('#acctMenu [data-k="ui:0"]').click()
    assert page.locator('html').get_attribute('data-ui') is None
    page.wait_for_timeout(200)
    assert page.locator('#nav a[data-ep-group=platform]').is_visible() and not page.locator('#nav a[data-p=graph]').is_visible()
    page.keyboard.press('Escape')
   # common drawer and confirmation box
   page.evaluate('socDrawer({title:"Drawer test",body:"<p>x</p>"})')
   assert page.locator('.ui-drawer').is_visible()
   page.keyboard.press('Escape')
   assert page.locator('.ui-drawer').count()==0
   page.evaluate('()=>{socAsk({title:"Confirm test",lead:"x"});}')
   assert page.locator('#admAskBox').is_visible()
   page.locator('#admAskCancel').click()
   assert page.locator('#admAskBox').count()==0
   if width>820:
    page.locator('#nav a[data-p=incidents]').click()
   else:
    page.locator('#bnav [data-bp=incidents]').click()
   page.wait_for_timeout(120)
   assert page.locator('.pro-page-title').inner_text()=='Incidents'
   assert page.locator('#nav a[aria-current=page]').get_attribute('data-p')=='incidents'
   row=page.locator('#incFeed .inc').first
   row.evaluate('(el)=>{window.rowClicks=0;el.addEventListener("click",()=>window.rowClicks++)}')
   row.focus();page.keyboard.press('Enter')
   assert page.evaluate('window.rowClicks')==1, 'keyboard activated incident more than once'
   page.keyboard.press('Escape')
   page.screenshot(path=str(OUT/f'incidents-{width}-{theme}.png'),full_page=True)
   open_group('platform','health');open_tab('modules')
   page.locator('#modulesRoot .modules-value').wait_for()
   assert page.locator('#p-modules').is_visible()
   assert page.locator('#modulesRoot .modules-value').inner_text()=='1 642' or page.locator('#modulesRoot .modules-value').inner_text()=='1\u202f642'
   assert page.locator('main').evaluate('(e)=>e.scrollWidth<=e.clientWidth+1')
   page.screenshot(path=str(OUT/f'modules-{width}-{theme}.png'),full_page=True)
   if width>820:
    page.locator('#acctBtn').click()
    page.locator('#acctMenu [data-k="lang:en"]').click()
    page.keyboard.press('Escape')
   else:
    page.locator('#bMore').click()
    page.locator('#shBody button[data-onclick="setLang(\'en\')"]').click()
    page.keyboard.press('Escape')
   page.wait_for_timeout(120)
   assert page.locator('.pro-nav-label').first.inner_text().lower()=='now'
   assert page.locator('html').get_attribute('lang')=='en'
   # lot E4: the Platform tabs follow the language without a reload
   open_tab('health');page.wait_for_selector('#hkpis .pf-sentence')
   page.wait_for_function('document.querySelector("#hkpis .pf-sentence").textContent.includes("items to check")')
   assert 'En panne' not in page.locator('#hkpis').inner_text() and 'Down' in page.locator('#hkpis').inner_text()
   page.keyboard.press('Control+k');page.wait_for_selector('#pal.on');page.keyboard.press('Escape')
   def navigate_network():
    open_group('platform','health');open_tab('network')
    page.wait_for_timeout(180)
   navigate_network()
   assert 'Aruba' in page.locator('#netWrap').inner_text()
   mode['value']='network_error';navigate_network()
   assert 'data unavailable for this view' in page.locator('.pro-context').inner_text().lower()
   assert page.locator('#p-network').evaluate('(e)=>e.classList.contains("view-stale")')
   # Core requests can succeed while the optional view remains unavailable.
   page.locator('#netbar button').click() if page.locator('#netbar').is_visible() else page.locator('#refBtn').click()
   page.wait_for_timeout(180)
   assert 'data unavailable for this view' in page.locator('.pro-context').inner_text().lower()
   mode['value']='ok';navigate_network()
   assert 'data unavailable for this view' not in page.locator('.pro-context').inner_text().lower()
   assert not page.locator('#p-network').evaluate('(e)=>e.classList.contains("view-stale")')
   mode['value']='error'
   page.locator('#refBtn').click()
   page.wait_for_timeout(180)
   assert page.locator('body').evaluate('(e)=>e.classList.contains("data-stale")')
   assert page.locator('#tlabel').inner_text()=='UNAVAILABLE'
   assert 'failed' in page.locator('.pro-context').inner_text().lower()
   mode['value']='ok'
   page.locator('#netbar button').click() if page.locator('#netbar').is_visible() else page.locator('#refBtn').click()
   page.wait_for_timeout(350)
   assert not page.locator('body').evaluate('(e)=>e.classList.contains("data-stale")')
   mode['value']='cached';page.locator('#refBtn').click();page.wait_for_timeout(180)
   assert page.locator('body').evaluate('(e)=>e.classList.contains("data-stale")')
   assert 'cached' in page.locator('.pro-context').inner_text().lower()
   mode['value']='ok'
   # lot E2: dense incident rows with the secondary filters folded, grouped detections with a flat switch, classic display asks for the flat list
   page.evaluate('goNav("incidents")');page.wait_for_selector('#incFeed .inc.grp')
   assert page.locator('#incChips .fchip--toggle').is_visible()
   assert page.locator('#incChips .fchip--more').first.is_hidden()
   page.locator('#incChips .fchip--toggle').click()
   assert page.locator('#incChips .fchip--more').first.is_visible()
   page.locator('#incChips .fchip--toggle').click()
   page.evaluate('goNav("detections")');page.wait_for_selector('#detFeed .inc')
   assert det_groups and det_groups[-1]=='1', det_groups
   assert '\u00d73' in page.locator('#detFeed').inner_text().replace(' ','')
   page.locator('#detFeed .inc').first.click();page.wait_for_selector('.ui-drawer')
   assert 'sample message' in page.locator('.ui-drawer').inner_text()
   page.keyboard.press('Escape')
   if page.viewport_size['width']<=640:
      # phone: the display switch, period, reset and CSV sit behind "More filters" (integration, 22/12/2026)
      assert page.locator('#detGroup').is_hidden() and page.locator('#fWin').is_hidden()
      page.locator('#detMoreBtn').click();page.wait_for_timeout(150)
      assert page.locator('#detGroup').is_visible() and page.locator('#fWin').is_visible()
   page.locator('#detGroup button[data-g="0"]').click();page.wait_for_timeout(250)
   assert det_groups[-1]=='0', det_groups
   page.locator('#detGroup button[data-g="1"]').click();page.wait_for_timeout(250)
   page.evaluate('socUi.set(true)');page.wait_for_timeout(350)
   assert det_groups[-1]=='0' and page.locator('#detGroup').count()==0, det_groups
   page.evaluate('goNav("incidents")');page.wait_for_selector('#incFeed .inc.grp')
   assert page.locator('#incChips .fchip--toggle').count()==0
   page.evaluate('socUi.set(false)');page.wait_for_timeout(250)
   mode['value']='ok'
   page.evaluate('goNav("globe")')
   page.wait_for_function('document.querySelector("#globeKpis").textContent.includes("3 h")')
   assert page.locator('[data-globe-hours]').count()==5
   for hours in (12,24,48,72):
    page.locator(f'[data-globe-hours="{hours}"]').click()
    page.wait_for_function('(h)=>document.querySelector("#globeWindow").textContent===h+" h"',arg=hours)
    assert page.locator(f'[data-globe-hours="{hours}"]').get_attribute('aria-pressed')=='true'
    assert f'{hours} h' in page.locator('#globeKpis').inner_text()
    assert geo_requests[-1]==hours
   mode['value']='geo_delayed'
   page.locator('[data-globe-hours="24"]').click()
   page.wait_for_function('document.querySelector("#p-globe").getAttribute("aria-busy")==="true"')
   page.wait_for_timeout(80)
   page.locator('[data-globe-hours="72"]').click()
   page.wait_for_function('document.querySelector("#globeWindow").textContent==="72 h"')
   assert delayed, 'delayed request was not exercised'
   for request,data in delayed:request.fulfill(content_type='application/json',body=json.dumps(data))
   page.wait_for_timeout(100)
   assert '72 h' in page.locator('#globeKpis').inner_text(), 'older request replaced selected period'
   mode['value']='geo_error';page.locator('[data-globe-hours="48"]').click()
   page.wait_for_function('document.querySelector("#globeStatus").textContent.includes("unavailable")')
   assert page.locator('#globeKpis').inner_text()=='—', 'failed query displayed zero or old totals'
   mode['value']='ok';page.locator('[data-globe-hours="48"]').click()
   page.wait_for_function('document.querySelector("#globeKpis").textContent.includes("48 h")')
   page.screenshot(path=str(OUT/f'globe-{width}-{theme}.png'),full_page=True)
   assert page.locator('main').evaluate('(e)=>e.scrollWidth<=e.clientWidth+1'), 'map period controls overflow on mobile'
   page.locator('[data-globe-hours="72"]').click()
   page.wait_for_function('document.querySelector("#globeWindow").textContent==="72 h"')
   page.reload();page.wait_for_selector('#app',state='visible');page.evaluate('goNav("globe")')
   page.wait_for_function('document.querySelector("#globeKpis").textContent.includes("72 h")')
   assert page.locator('[data-globe-hours="72"]').get_attribute('aria-pressed')=='true'
   assert not page.evaluate('window.fixtureErrors'), page.evaluate('window.fixtureErrors')
   assert not errors, errors
   checks.append({'width':width,'theme':theme,'errors':errors,'passed':True})
   context.close()
 browser.close()
print(json.dumps(checks,indent=2))
