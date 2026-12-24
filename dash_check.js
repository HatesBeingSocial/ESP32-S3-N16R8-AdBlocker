
const $=id=>document.getElementById(id),NS='http://www.w3.org/2000/svg';
function toast(t,bad){const e=$('toast');e.textContent=t;e.className=bad?'bad':'';e.style.display='block';clearTimeout(e._t);e._t=setTimeout(()=>e.style.display='none',4500)}
let apiUser='',apiPass='',apiToken='';
const nativeFetch=window.fetch.bind(window);
window.fetch=async(input,init={})=>{
 const url=new URL(typeof input==='string'?input:input.url,location.href),localApi=url.origin===location.origin;
 if(localApi){
  const headers=new Headers(init.headers||(input instanceof Request?input.headers:undefined));
  if(apiUser){const bytes=new TextEncoder().encode(apiUser+':'+apiPass);let binary='';for(const b of bytes)binary+=String.fromCharCode(b);headers.set('Authorization','Basic '+btoa(binary))}
  if((init.method||'GET').toUpperCase()==='POST'&&apiToken&&url.pathname!=='/api/login')headers.set('X-CSRF-Token',apiToken);
  init={...init,headers};
 }
 const response=await nativeFetch(input,init);
 if(localApi&&url.pathname==='/api/stats'&&response.ok){try{apiToken=(await response.clone().json()).token||''}catch(e){apiToken=''}}
 if(localApi&&response.status===401){apiUser='';apiPass='';apiToken=''}
 return response;
};
function post(path,data,body){
 if(path==='/api/login'&&data){apiUser=data.user||'';apiPass=data.pass||'';apiToken=''}
 const opt={method:'POST',credentials:'same-origin',headers:{'X-Requested-With':'adblock'}};
 if(body){opt.body=body}else{opt.headers['Content-Type']='application/x-www-form-urlencoded';opt.body=new URLSearchParams(data||{})}
 return fetch(path,opt)}
async function api(path,data,body){
 try{const r=await post(path,data,body);const t=await r.text();if(r.status===401){setAuth('out');toast('Session ended. Log in again.',true);return false}
 if(r.ok&&path==='/api/password'&&data){apiPass=data.next||'';apiToken=''}
 toast(t||r.statusText,!r.ok);if(r.ok)load();return r.ok}catch(e){toast('request failed: '+e.message,true);return false}}
// Login: nothing but the form shows until /api/stats answers with the session cookie.
function setAuth(a){if(document.body.dataset.auth===a)return;document.body.dataset.auth=a;if(a==='out')$('loginForm').user.focus()}
const EYE_OPEN='<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_SHUT='<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
function pwEye(b){const i=b.parentNode.querySelector('input');i.type=i.type==='password'?'text':'password';b.innerHTML=i.type==='password'?EYE_OPEN:EYE_SHUT;b.setAttribute('aria-label',i.type==='password'?'Show password':'Hide password')}
document.querySelectorAll('#loginForm .pweye').forEach(b=>{b.innerHTML=EYE_OPEN;b.onclick=()=>pwEye(b)});
$('loginForm').onsubmit=async e=>{e.preventDefault();const f=e.target,b=f.querySelector('button'),err=$('loginErr');b.disabled=true;err.hidden=true;
 try{const r=await post('/api/login',{user:f.user.value.trim(),pass:f.pass.value});
  if(r.ok){f.pass.value='';await load()}
  else{err.textContent=r.status===429?'Too many failed attempts. Try again in '+(r.headers.get('Retry-After')||'a few')+' s.':(await r.text()||'Login failed.');err.hidden=false;f.pass.select()}}
 catch(x){err.textContent='Can\'t reach the device.';err.hidden=false}finally{b.disabled=false}};
$('dnsflush').onclick=()=>api('/api/dnscacheflush');
$('reboot').onclick=()=>{if(confirm('Reboot the device now? The dashboard will disconnect for a few seconds.'))api('/api/reboot')};
$('devReboot').onclick=$('reboot').onclick;
$('logout').onclick=async()=>{try{await post('/api/logout')}catch(e){}apiUser='';apiPass='';apiToken='';try{sessionStorage.removeItem('ab.hist')}catch(e){}location.reload()};
function el(tag,text,cls){const e=document.createElement(tag);if(text!==undefined&&text!==null)e.textContent=text;if(cls)e.className=cls;return e}
function sv(tag,a,p){const e=document.createElementNS(NS,tag);for(const k in a)e.setAttribute(k,a[k]);if(p)p.append(e);return e}
function fmt(n){return Number(n).toLocaleString()}
function compact(n){n=Number(n);return n>=1e6?(n/1e6).toFixed(n>=1e7?0:1)+'M':n>=1e4?(n/1e3).toFixed(n>=1e5?0:1)+'K':fmt(n)}
function mb(b){return (b/1048576).toFixed(b>=104857600?0:1)+' MB'}
function pct(a,b){return b?Math.round(100*a/b):0}
const MON=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
function fmtDate(y,m,d){return String(d).padStart(2,'0')+'-'+MON[m]+'-'+String(y%100).padStart(2,'0')}
function fmtTime12(d){const p=n=>String(n).padStart(2,'0'),h=d.getHours();return p(h%12||12)+':'+p(d.getMinutes())+' '+(h>=12?'PM':'AM')}
function fmtDateLong(d){return d.getDate()+' '+MON[d.getMonth()]+', '+d.getFullYear()}
function setPill(id,text,state){const p=$(id);p.className='pill is-'+state;p.lastChild.textContent=text}
function key(color,label,val,line){const k=el('span',undefined,'key');k.append(el('i',undefined,line?'ln':'sw'));k.firstChild.style.background=color;k.append(label);if(val!==undefined){k.append(' ',el('b',val))}return k}

// Theme: auto (OS) / light / dark, remembered in this browser only.
const themes=['auto','light','dark'];let theme='auto';try{theme=localStorage.getItem('ab.theme')||'auto'}catch(e){}
function applyTheme(){if(theme==='auto')delete document.documentElement.dataset.theme;else document.documentElement.dataset.theme=theme;$('theme').title='Theme: '+theme}
$('theme').onclick=()=>{theme=themes[(themes.indexOf(theme)+1)%3];try{localStorage.setItem('ab.theme',theme)}catch(e){}applyTheme();if(last)render(last)};applyTheme();

// Section nav: each menu shows only its own cards (no continuous scroll).
const navLinks=[...document.querySelectorAll('nav.tabs a')];
const sections=[...document.querySelectorAll('main section')];
let curSec='overview';try{curSec=localStorage.getItem('ab.tab')||'overview'}catch(e){}
function showSec(id,save){if(!sections.some(s=>s.id===id))id='overview';curSec=id;
 sections.forEach(s=>s.hidden=s.id!==id);
 navLinks.forEach(a=>a.classList.toggle('on',a.hash==='#'+id));
 if(save!==false){try{localStorage.setItem('ab.tab',id)}catch(e){}}
 scrollTo(0,0);if(last)render(last);
 if(id==='dnslog')loadDnsLog();else if(id==='qstats')loadQStats()}
navLinks.forEach(a=>a.addEventListener('click',()=>showSec(a.hash.slice(1))));
addEventListener('hashchange',()=>{const id=location.hash.slice(1);if(sections.some(s=>s.id===id))showSec(id)});
// Deferred: `last`/`render` are declared later in this script - calling
// showSec() now would hit the let-TDZ and kill the rest of the page.
addEventListener('DOMContentLoaded',()=>showSec(sections.some(s=>s.id===location.hash.slice(1))?location.hash.slice(1):curSec,false));

// History of counter samples, kept in this browser (no extra load on the device).
const WINDOW=30*60*1000;let hist=[],devHist=[];
try{const h=JSON.parse(sessionStorage.getItem('ab.hist')||'{}');if(Array.isArray(h.s))hist=h.s;if(Array.isArray(h.d))devHist=h.d}catch(e){}
function record(s){const now=Date.now(),d=s.dns,p=hist[hist.length-1];
 if(p&&(d.queries<p.q||d.blocked<p.b))hist=[];  // counters restarted: the device rebooted
 hist.push({t:now,q:d.queries,b:d.blocked});while(hist.length&&now-hist[0].t>WINDOW)hist.shift();
 devHist.push({t:now,temp:s.temp,rssi:s.rssi,heap:s.heap,psram:s.psram,fs:s.fsused});while(devHist.length&&now-devHist[0].t>WINDOW)devHist.shift();
 try{sessionStorage.setItem('ab.hist',JSON.stringify({s:hist,d:devHist}))}catch(e){}}
// Per-minute rates over a ~20 s sliding window (smooths the 4 s polls). Samples also come
// from button presses and logins, a moment apart: a rate over under 10 s would scale a
// few queries up to thousands a minute, so those points wait for more history.
function rates(){const out=[];let j=0;for(let i=1;i<hist.length;i++){const z=hist[i];while(j+1<i&&z.t-hist[j+1].t>=20000)j++;
 const a=hist[j],dt=(z.t-a.t)/60000;if(dt<10000/60000)continue;
 const q=(z.q-a.q)/dt,b=(z.b-a.b)/dt;out.push({t:z.t,a:Math.max(0,q-b),b:Math.max(0,b)})}return out}
// Round time ticks (every 5 s, 1 min, 15 min, ...) aligned to local clock time, at most `max` of them.
function timeTicks(t0,t1,max){const steps=[1,2,5,10,15,30,60,120,300,600,900,1800].map(s=>s*1000),off=-new Date(t0).getTimezoneOffset()*60000;let step=steps[steps.length-1];for(const s of steps)if((t1-t0)/s<=max){step=s;break}const ticks=[];for(let t=Math.ceil((t0+off)/step)*step-off;t<=t1;t+=step)ticks.push(t);return {step,ticks}}
function niceMax(v){if(v<=0)return 4;const p=Math.pow(10,Math.floor(Math.log10(v))),f=v/p;return (f<=1?1:f<=2?2:f<=5?5:10)*p}
const p2=n=>String(n).padStart(2,'0');
function hhmm(t,sec){const d=new Date(t);return p2(d.getHours())+':'+p2(d.getMinutes())+(sec?':'+p2(d.getSeconds()):'')}

function spark(svg,vals,color){svg.replaceChildren();if(vals.length<2)return;const w=100,h=28,mx=Math.max(...vals,1e-9),mn=Math.min(...vals,0);
 svg.setAttribute('viewBox','0 0 '+w+' '+h);svg.setAttribute('preserveAspectRatio','none');
 const pts=vals.map((v,i)=>[i*w/(vals.length-1),h-2-(h-4)*(v-mn)/((mx-mn)||1)]);
 sv('polyline',{points:pts.map(p=>p.join(',')).join(' '),fill:'none',stroke:color,'stroke-width':1.5,'vector-effect':'non-scaling-stroke','stroke-linejoin':'round'},svg);
 const l=pts[pts.length-1];sv('circle',{cx:l[0],cy:l[1],r:2.5,fill:color},svg)}

let chartPts=[],hover=-1;
function drawChart(){const box=$('qChart'),tip=$('tip');[...box.children].forEach(c=>{if(c!==tip)c.remove()});
 const pts=chartPts;if(pts.length<2){box.prepend(el('div','Collecting data… the chart fills in while this page stays open.','empty'));tip.style.display='none';return}
 const W=Math.max(260,box.clientWidth),H=190,L=34,R=8,T=8,B=22,iw=W-L-R,ih=H-T-B;
 const t0=pts[0].t,t1=pts[pts.length-1].t,span=Math.max(t1-t0,1),ymax=niceMax(Math.max(...pts.map(p=>Math.max(p.a,p.b))));
 const x=t=>L+iw*(t-t0)/span,y=v=>T+ih-ih*v/ymax;
 const svg=sv('svg',{viewBox:'0 0 '+W+' '+H,height:H});
 for(let i=0;i<=4;i++){const v=ymax*i/4,yy=y(v);sv('line',{x1:L,x2:W-R,y1:yy,y2:yy,stroke:i?'var(--line)':'var(--axis)','stroke-width':1},svg);
  const tx=sv('text',{x:L-6,y:yy+4,'text-anchor':'end','font-size':11,fill:'var(--muted)'},svg);tx.textContent=compact(Math.round(v*10)/10)}
 const tk=timeTicks(t0,t1,Math.min(6,Math.max(2,Math.floor(iw/80))));for(const t of tk.ticks){const xx=x(t),tx=sv('text',{x:xx,y:H-5,'text-anchor':xx<L+30?'start':xx>W-R-30?'end':'middle','font-size':11,fill:'var(--muted)'},svg);tx.textContent=hhmm(t,tk.step<60000)}
 const path=k=>pts.map((p,i)=>(i?'L':'M')+x(p.t).toFixed(1)+' '+y(p[k]).toFixed(1)).join('');
 sv('path',{d:path('a')+'L'+x(t1)+' '+y(0)+'L'+x(t0)+' '+y(0)+'Z',fill:'var(--s-allowed)','fill-opacity':.1},svg);
 for(const [k,c] of [['a','var(--s-allowed)'],['b','var(--s-blocked)']]){sv('path',{d:path(k),fill:'none',stroke:c,'stroke-width':2,'stroke-linejoin':'round','stroke-linecap':'round'},svg);
  const p=pts[pts.length-1];sv('circle',{cx:x(p.t),cy:y(p[k]),r:4,fill:c,stroke:'var(--surface)','stroke-width':2},svg)}
 const g=sv('g',{},svg),hit=sv('rect',{x:L,y:T,width:iw,height:ih,fill:'transparent'},svg);
 function show(i){g.replaceChildren();if(i<0||i>=pts.length){tip.style.display='none';return}const p=pts[i],xx=x(p.t);
  sv('line',{x1:xx,x2:xx,y1:T,y2:T+ih,stroke:'var(--axis)','stroke-width':1},g);
  for(const [k,c] of [['a','var(--s-allowed)'],['b','var(--s-blocked)']])sv('circle',{cx:xx,cy:y(p[k]),r:4,fill:c,stroke:'var(--surface)','stroke-width':2},g);
  tip.replaceChildren(el('div',hhmm(p.t,1),'t'),key('var(--s-allowed)','allowed',Math.round(p.a)+'/min'),el('br'),key('var(--s-blocked)','blocked',Math.round(p.b)+'/min'));
  tip.style.display='block';const sx=box.clientWidth/W,left=xx*sx;tip.style.top='4px';tip.style.left=(left>box.clientWidth/2?left-tip.offsetWidth-12:left+12)+'px'}
 function at(ev){const r=svg.getBoundingClientRect(),px=(ev.clientX-r.left)*W/r.width;let best=0;for(let i=1;i<pts.length;i++)if(Math.abs(x(pts[i].t)-px)<Math.abs(x(pts[best].t)-px))best=i;return best}
 hit.onpointermove=ev=>{hover=at(ev);show(hover)};hit.onpointerdown=hit.onpointermove;hit.onpointerleave=()=>{hover=-1;show(-1)};
 box._show=show;box.prepend(svg);if(hover>=0)show(Math.min(hover,pts.length-1))}
$('qChart').onkeydown=e=>{if(!chartPts.length)return;if(e.key==='ArrowLeft')hover=Math.max(0,(hover<0?chartPts.length:hover)-1);else if(e.key==='ArrowRight')hover=Math.min(chartPts.length-1,hover+1);else if(e.key==='Escape')hover=-1;else return;e.preventDefault();$('qChart')._show&&$('qChart')._show(hover)};
$('qChart').onblur=()=>{hover=-1;$('qChart')._show&&$('qChart')._show(-1)};
let rz;window.addEventListener('resize',()=>{clearTimeout(rz);rz=setTimeout(drawChart,150)});

function tile(label,value,sub,trend,color){const c=el('div',undefined,'card tile');c.append(el('div',label,'l'),el('div',value,'v'));if(sub)c.append(el('div',sub,'s'));
 if(trend){const s=sv('svg',{'aria-hidden':'true'});spark(s,trend,color);c.append(s)}return c}
function transport(n,enc){return /doh/.test(n)?'DoH':/udp/.test(n)||!enc?'UDP (plain)':'DoT'}
function stateBadge(st){const m={up:['is-good','up'],down:['is-bad','down'],unknown:['','standby']}[st]||['',st];const b=el('span',undefined,'badge '+m[0]);b.append(el('i',undefined,'dot'),m[1]);return b}

// Dropdown helpers. setVal() keeps a value the list doesn't offer (set by a script or an
// older dashboard) by adding it, so saving never changes it behind the user's back.
function setVal(i,v){v=String(v);if(i.tagName==='SELECT'&&![...i.options].some(o=>o.value===v)){const o=el('option',v);o.value=v;i.append(o)}i.value=v}
// Time picker: hour + minute (5-minute steps) dropdowns.
function tpInit(id){const w=$(id),h=el('select'),m=el('select');h.setAttribute('aria-label','Hour');m.setAttribute('aria-label','Minute');
 for(let i=0;i<24;i++){const o=el('option',p2(i));o.value=p2(i);h.append(o)}for(let i=0;i<60;i+=5){const o=el('option',p2(i));o.value=p2(i);m.append(o)}
 w.append(h,el('span',':'),m);w.onchange=()=>{w.dataset.dirty=1}}
function tpSet(id,t){const m=/^(\d{1,2}):(\d{2})$/.exec(t||'');if(!m)return;const s=$(id).querySelectorAll('select');setVal(s[0],p2(+m[1]));setVal(s[1],m[2])}
function tpGet(id){const s=$(id).querySelectorAll('select');return s[0].value+':'+s[1].value}
tpInit('rbTime');
const DAYS=['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'];
function syncRb(){const f=$('rbCfg').elements,m=f.rb_mode.value;$('rbDayF').hidden=m!=='weekly';$('rbTimeF').hidden=m==='off'}
$('rbCfg').elements.rb_mode.onchange=syncRb;
function syncDnsIp(){$('dnsIpF').hidden=$('cfg').elements.dns_mode.value!=='custom'}
$('cfg').elements.dns_mode.onchange=syncDnsIp;syncDnsIp();
{const d=$('rbCfg').elements.rb_day;DAYS.forEach((n,i)=>{const o=el('option',n);o.value=String(i);d.append(o)})}
// Backup & restore: one JSON file (Device card).
$('exp').onclick=async()=>{try{const r=await fetch('/api/settings/export',{cache:'no-store'});if(r.status===401){setAuth('out');return}if(!r.ok)throw Error(await r.text()||r.statusText);
 const blob=await r.blob(),a=el('a'),m=/filename="([^"]+)"/.exec(r.headers.get('Content-Disposition')||'');a.href=URL.createObjectURL(blob);a.download=m?m[1]:'adblock-settings.json';
 document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(a.href),4000);toast('Settings exported to '+a.download)}catch(e){toast('export failed: '+e.message,true)}};
$('imp').onclick=async()=>{const f=$('imFile').files[0];if(!f)return toast('choose a settings file first',true);
 if(!confirm('Import settings from '+f.name+'?\n\nValues present in this target backup replace the matching device settings, rules, active DNS rewrites, bans and aliases. Wi-Fi credentials and dashboard passwords are not included.'))return;
 const fd=new FormData();fd.append('f',f);if(await api('/api/settings/import',null,fd)){$('imFile').value='';cfgLoaded=false;load()}};
let cfgLoaded=false,last=null,updChecked=false;
async function load(){let s;
 try{const r=await fetch('/api/stats',{cache:'no-store'});if(r.status===401){setAuth('out');return}s=adapt(await r.json())}catch(e){setAuth('in');$('offline').hidden=false;setPill('pUp','offline','bad');return}
 setAuth('in');$('offline').hidden=true;record(s);last=s;render(s);
 if(!updChecked){updChecked=true;checkUpdate()}
 if(!cfgLoaded){try{const c=await (await fetch('/api/config')).json();for(const [k,v] of Object.entries(c)){const i=$('cfg').elements[k];if(!i)continue;if(i.type==='checkbox')i.checked=v;else setVal(i,v)}
  const tx=$('txCfg').elements;setVal(tx.txpower,c.txpower);setVal(tx.wifips,c.wifips);
  const rb=$('rbCfg').elements;setVal(rb.rb_mode,c.rb_mode);setVal(rb.rb_day,c.rb_day);tpSet('rbTime',c.rb_time||'04:00');syncRb();syncDnsIp();cfgLoaded=true}catch(e){}}}
function adapt(s){
 const queries=Number(s.blocked||0)+Number(s.allowed||0),wifi=String(s.ip||'')!=='0.0.0.0',nd=new Date();
 return {version:s.version,hostname:'s3adblock',ip:s.ip,uptime:s.uptime,blocking:!!s.blocking,resumeIn:s.resumeIn||0,
  dns:{queries,blocked:Number(s.blocked||0),cacheHits:0,cacheEntries:0,forwarded:Number(s.allowed||0),local:0,rewritten:Number(s.rewritten||0)},
  blocklist:{entries:Number(s.domains||0),inMemory:String(s.bloom||'').includes('PSRAM'),lastResult:s.upstat||'not run',time:'every '+(s.upiv||24)+' hours',intervalH:s.upiv||24,url:s.upurl||''},
  clients:s.clients||[],rules:{block:s.custom||[],allow:s.allow||[]},rewrites:s.rewrites||{items:[],max:64},
  upstreams:[{name:(s.dnsSource||'DNS')+' · '+(s.dns||''),encrypted:false,state:wifi?'up':'down'}],
  timeSynced:!!s.timesynced,now:fmtDateLong(nd),nowT:fmtTime12(nd),
  reboot:s.reboot?{mode:s.reboot.m===1?'daily':s.reboot.m===2?'weekly':'off',day:s.reboot.d||0,time:s.reboot.t||'',next:s.reboot.n}:{mode:'off'},rssi:Number(s.rssi||0),temp:Number(s.temp||0),heap:Number(s.heap||0),
  psram:Number(s.psramfree||0)*1024,psramTotal:Number(s.psram||0)*1024,fwstate:s.fwstate||'unknown',fwlatest:s.fwlatest||'',fwcheckmsg:s.fwcheckmsg||'',
  dhcp:!!s.dhcp,staticip:!!s.staticip,sip:s.sip||'',sgw:s.sgw||'',smask:s.smask||'',sdns:s.sdns||'',
  sigreq:!!s.sigreq,otapw:s.otapw||'',fstotal:Number(s.fstotal||0),fsused:Number(s.fsused||0),wifi:s.wifi||'',heaptop:Number(s.heaptop||0),
  fwsize:Number(s.fwsize||0),fwfree:Number(s.fwfree||0),blsize:Number(s.blsize||0),bloomsz:Number(s.bloomsz||0),bloomTxt:s.bloom||'',
  bloomChecks:Number(s.bloomChecks||0),bloomMisses:Number(s.bloomMisses||0),flashChecks:Number(s.flashChecks||0),bloomFpr:Number(s.bloomFprTheory||0)};
}
function render(s){const d=s.dns,bl=s.blocklist;
 document.title=(s.blocking?'':'(paused) ')+'AdBlock · '+s.hostname;
 setPill('pBlock',s.ip||'…');
 setPill('pUp',(s.upstreams[0]&&s.upstreams[0].name)||'DNS',String(s.ip||'')!=='0.0.0.0'?'good':'bad');
 setPill('pDate',s.now);
 setPill('pTime',s.timeSynced?s.nowT:'clock not synced',s.timeSynced?'good':'warn');
 setPill('pUpT',s.uptime,'info');
 // Hero + blocking control
 $('heroPct').textContent=pct(d.blocked,d.queries)+'%';
 $('heroSub').textContent=fmt(d.blocked)+' of '+fmt(d.queries)+' queries blocked since boot ('+s.uptime+')';
 const bs=$('blkState');bs.className='badge solid is-'+(s.blocking?'good':s.resumeIn?'warn':'bad');bs.textContent=s.blocking?'Blocking is on':(s.resumeIn?'Paused, resumes in '+Math.ceil(s.resumeIn/60)+' min':'Paused until you resume');
 $('resume').hidden=s.blocking;
 // Tiles
 const r=rates();chartPts=r;const qr=r.slice(-24).map(p=>p.a+p.b),br=r.slice(-24).map(p=>p.b);
 const lastRate=r.length?Math.round(r[r.length-1].a+r[r.length-1].b):null;
 const rw=s.rewrites,rwLive=rw.items.filter(x=>!x.wait),rwExp=rwLive.filter(x=>!x.forever),rwNext=rwExp.length?Math.min(...rwExp.map(x=>x.s)):0;
 const bm=s.bloomsz||0,bmPsram=/PSRAM/.test(s.bloomTxt||'');
 const bmTxt=bm>=1048576?mb(bm):(bm>=1024?kb(bm)+' KB':bm+' B');
 $('tiles').replaceChildren(
  tile('Queries',compact(d.queries),lastRate===null?'since boot':lastRate+' per min now',qr,'var(--s-allowed)'),
  tile('Blocked',compact(d.blocked),pct(d.blocked,d.queries)+'% of queries',br,'var(--s-blocked)'),
  tile('Rewrites',fmt(rw.items.length),fmt(d.rewritten)+' answered since boot'+(rwExp.length?' · next expiry '+left(rwNext):rwLive.length?' · none expire':' · none active')+(rw.items.length>rwLive.length?' · '+(rw.items.length-rwLive.length)+' pending clock':'')),
  tile('Blocklist',compact(bl.entries),'domains on LittleFS'+(bl.inMemory?' (PSRAM bloom)':'')),
  tile('Bloom filter',bm?bmTxt:'off',bm?((bmPsram?'PSRAM':'SRAM')+' pre-filter · fpr '+(s.bloomFpr*100).toFixed(1)+'%'):'lookups check flash directly'),
  tile('Clients',fmt(s.clients.length),s.clients.filter(c=>c.banned).length+' banned'));
 // Chart legend + chart
 const lp=r[r.length-1];$('qLegend').replaceChildren(key('var(--s-allowed)','allowed',lp?Math.round(lp.a)+'/min':'–',1),key('var(--s-blocked)','blocked',lp?Math.round(lp.b)+'/min':'–',1));drawChart();
 // Answer breakdown (part of whole). Forwarded lookups that later failed also count as SERVFAIL.
 const parts=[['Blocked',d.blocked,'--s-blocked'],['Cache',d.cacheHits,'--s-cache'],['Forwarded',d.forwarded,'--s-fwd'],['Local',d.local,'--s-local']];
 parts.push(['Other (errors, dropped)',Math.max(0,d.queries-parts.reduce((a,p)=>a+p[1],0)),'--s-other']);
 const tot=Math.max(1,parts.reduce((a,p)=>a+p[1],0));
 $('ansBar').replaceChildren(...parts.filter(p=>p[1]>0).map(p=>{const i=el('i');i.style.flexGrow=p[1];i.style.background='var('+p[2]+')';i.title=p[0]+': '+fmt(p[1])+' ('+pct(p[1],tot)+'%)';return i}));
 if(!d.queries){const i=el('i');i.style.flexGrow=1;i.style.background='var(--raised)';$('ansBar').replaceChildren(i)}
 $('ansList').replaceChildren(...parts.flatMap(p=>{const sw=el('i',undefined,'sw');sw.style.background='var('+p[2]+')';return [sw,el('span',p[0]),el('span',fmt(p[1]),'n'),el('span',pct(p[1],tot)+'%','p')]}));
 // Upstreams: single resolver - name, transport, state.
 $('ups').tBodies[0].replaceChildren(...s.upstreams.map(u=>{const tr=el('tr'),td=el('td');td.append(stateBadge(u.state));
  tr.append(el('td',u.name,'mono'),el('td',transport(u.name,u.encrypted)),td);return tr}));
 if(!s.upstreams.length){const tr=el('tr'),td=el('td','No lookups forwarded yet','hint');td.colSpan=3;tr.append(td);$('ups').tBodies[0].append(tr)}
 // Blocklist
 const st=el('div',undefined,'badge is-warn');st.append(el('i',undefined,'dot'),'Last Update: '+(bl.lastResult||'Never'));
 const dl=el('dl',undefined,'kv');for(const [k,v] of [['Domains',fmt(bl.entries)+' on LittleFS'+(bl.inMemory?' (PSRAM bloom)':'')]])dl.append(el('dt',k),el('dd',v));
 $('blInfo').replaceChildren(dl,el('div',undefined,'row'));$('blInfo').lastChild.append(st);
 if(document.activeElement!==$('blUrl'))$('blUrl').value=bl.url;
 if(document.activeElement!==$('blInterval'))$('blInterval').value=String(bl.intervalH||24);
 const rb=s.reboot||{mode:'off'};
 const rbNext=rb.next>=0?(rb.next>=86400?Math.floor(rb.next/86400)+' d '+Math.floor(rb.next%86400/3600)+' h':left(rb.next)):'waiting for clock sync';
 $('rbNext').textContent=rb.mode==='off'?'The device restarts only when it needs to (updates, settings).':
  'Reboots '+(rb.mode==='weekly'?(DAYS[rb.day]||'')+' ':'every day ')+'at '+(rb.time||'--:--')+' · next in '+rbNext;
 for(const [list,id] of [['block','ruleBlock'],['allow','ruleAllow']]){const items=s.rules[list];
  $(id).replaceChildren(...(items.length?items.map(dm=>{const c=el('div',undefined,'chip'),b=el('button','×');b.title='Remove '+dm;b.setAttribute('aria-label','Remove '+dm);b.onclick=()=>api('/api/rules/remove',{list,d:dm});c.append(el('span',dm,'mono'),b);return c}):[el('span','No rules yet','hint')]))}
 renderClients();renderRewrites(s);
 // Device health cards (kept separate from ad-blocking stats on Overview)
 const rq=s.rssi>=-55?['excellent','var(--good)']:s.rssi>=-67?['good','var(--s-allowed)']:s.rssi>=-75?['fair','var(--warn)']:s.rssi>=-85?['weak','var(--s-fwd)']:['worst','var(--bad)'],q=rq[0],qc=rq[1],qp=Math.max(5,Math.min(100,(s.rssi+95)*100/60));
 const dv=el('dl',undefined,'kv');for(const [k,v] of [['Address',s.hostname+'.local · '+s.ip],['Firmware','v'+s.version],['Uptime',s.uptime],['Wi-Fi',s.wifi||'—'],['IP mode',s.staticip?'static '+s.sip:'DHCP'],['Upstream DNS',s.upstreams[0]?s.upstreams[0].name:'—']])dv.append(el('dt',k),el('dd',v));
 $('devSys').replaceChildren(dv);
 const tP=s.temp>=0?Math.max(0,Math.min(100,(s.temp+40)/105*100)):0;
 $('tmpV').textContent=s.temp>=0?s.temp.toFixed(1)+' °C':'n/a';$('tmpB').style.width=tP+'%';
 $('tmpB').style.background=s.temp>55?'var(--bad)':s.temp>45?'var(--warn)':s.temp>=0&&s.temp<10?'var(--s-allowed)':'var(--good)';
 $('rssiV').textContent=s.rssi+' dBm ('+q+')'+(s.wifi?' · ('+s.wifi+')':'');
 $('rssiB').style.width=qp+'%';$('rssiB').style.background=qc;
 $('rssiH').textContent='higher is better; above −55 dBm is excellent';
 const hpTot=s.heaptop||0,usedPct=hpTot?100*(1-s.heap/hpTot):0,kb=n=>(n/1024)>=100?(n/1024).toFixed(0):(n/1024).toFixed(1);
 $('sramV').textContent=hpTot?kb(hpTot-s.heap)+' KB of '+kb(hpTot)+' KB used':'—';
 $('sramB').style.width=hpTot?Math.max(2,Math.min(100,usedPct))+'%':'0%';$('sramB').style.background=usedPct>85?'var(--bad)':'var(--accent)';
 const PSRAM=s.psramTotal,psFree=s.psram,psUsed=PSRAM?100*(1-psFree/PSRAM):0;$('psV').textContent=PSRAM?mb(PSRAM-psFree)+' of '+mb(PSRAM)+' used':'not detected';
 $('psB').style.width=PSRAM?Math.max(2,Math.min(100,psUsed))+'%':'0%';
 $('psB').style.background=psUsed>85?'var(--bad)':'var(--good)';
 const ft=s.fstotal,fu=s.fsused,fsUsed=ft?100*fu/ft:0;$('fsV').textContent=ft?mb(fu)+' of '+mb(ft)+' used':'n/a';
 $('fsB').style.width=ft?Math.max(2,Math.min(100,fsUsed))+'%':'0%';
 $('fsB').style.background=fsUsed>85?'var(--bad)':'var(--s-fwd)';
 const fwT=(s.fwsize||0)+(s.fwfree||0),fwU=s.fwsize||0,fwP=fwT?100*fwU/fwT:0;
 $('fwV').textContent=fwT?mb(fwU)+' of '+mb(fwT)+' used':'—';
 $('fwB').style.width=fwT?Math.max(2,Math.min(100,fwP))+'%':'0%';$('fwB').style.background=fwP>90?'var(--bad)':'var(--accent)';
 const blU=s.blsize||0,blP=ft?100*blU/ft:0;
 $('blV').textContent=ft?mb(blU)+' of '+mb(ft)+' LittleFS':'—';
 $('blB').style.width=ft?Math.max(2,Math.min(100,blP))+'%':'0%';$('blB').style.background=blP>90?'var(--bad)':'var(--s-blocked)';
 // Network addressing card (settings tab)
 const db=$('dhcpBtn');db.textContent=s.dhcp?'Disable':'Enable';db.className=s.dhcp?'danger':'primary';
 $('dhcpState').textContent=s.dhcp?'On - clients get IPs from this device.':'Off - clients get IPs from your router.';
 $('dhcpWrap').hidden=!s.dhcp;
 $('sipCur').textContent=s.staticip?('Static: '+s.sip+' · gateway '+s.sgw+' · mask '+s.smask+(s.sdns?' · DNS '+s.sdns:'')):'Using DHCP from the router.';
 if(s.staticip&&!sipDirty){const f=$('sipForm');f.ip.placeholder=s.sip;f.gw.placeholder=s.sgw;f.mask.placeholder=s.smask;f.dns.placeholder=s.sdns===''+s.sgw?'':s.sdns}
 $('sigReq').textContent='Require signed: '+(s.sigreq?'on':'off');
 $('otaPw').textContent=s.otapw||'unavailable'}

// Fixed order (by IP): the table redraws every poll, and sorting by activity moved rows
// under the cursor, so a Ban click could land on another client (found on hardware).
const ipNum=ip=>ip.split('.').reduce((n,o)=>n*256+(+o||0),0);
function renderClients(){if(!last)return;const f=$('cFilter').value.trim().toLowerCase(),list=last.clients.slice().sort((a,b)=>ipNum(a.ip)-ipNum(b.ip));
 const max=Math.max(1,...list.map(c=>c.blocked+c.allowed)),shown=list.filter(c=>!f||c.ip.includes(f)||c.mac.includes(f)||c.name.toLowerCase().includes(f));
 const tb=$('clientT').tBodies[0];tb.replaceChildren(...shown.map(c=>{const tr=el('tr'),b=el('button',c.banned?'Unban':'Ban',c.banned?'':'danger');b.onclick=()=>{if(c.banned||confirm('Ban '+c.ip+'? It gets no DNS answers until you unban it.'))api('/api/clients/ban',{ip:c.ip})};
  const ip=el('td',undefined,'mono');
  if(c.name){ip.append(el('div',c.name,'hint'));ip.append(el('div',c.ip))}
  else{ip.append(c.ip)}
  if(c.banned){ip.append(' ',el('span','banned','tag'))}
  const sh=el('td'),bar=el('div',undefined,'mini'),tot=c.blocked+c.allowed;bar.style.width=Math.max(6,100*tot/max)+'%';bar.title=pct(c.blocked,tot)+'% blocked';
  for(const [n,v] of [[c.allowed,'--s-allowed'],[c.blocked,'--s-blocked']])if(n){const i=el('i');i.style.flexGrow=n;i.style.background='var('+v+')';bar.append(i)}sh.append(bar);
  const ac=el('td');ac.style.cssText='display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;margin-left:auto';const rn=el('button','Rename');
  rn.setAttribute('aria-label','Rename client '+c.ip);
  rn.onclick=()=>openRename(c);
  ac.append(rn,b);tr.append(ip,el('td',c.mac.toUpperCase(),'mono ink2'),el('td',fmt(c.allowed),'n'),el('td',fmt(c.blocked),'n'),sh,ac);return tr}));
 if(!shown.length){const tr=el('tr'),td=el('td',list.length?'No client matches the filter':'No clients yet','hint');td.colSpan=6;tr.append(td);tb.append(tr)}}
$('cFilter').oninput=renderClients;
let rnClient=null;
function openRename(c){rnClient=c;$('rnTitle').textContent='Rename '+c.ip;$('rnName').value=c.name||'';$('rnDlg').classList.add('open');setTimeout(()=>$('rnName').focus(),30)}
function closeRename(){$('rnDlg').classList.remove('open')}
$('rnDlg').addEventListener('click',e=>{if(e.target.id==='rnDlg')closeRename()});
$('rnCancel').onclick=closeRename;
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&$('rnDlg').classList.contains('open'))closeRename()});
$('rnForm').onsubmit=async e=>{e.preventDefault();const c=rnClient,n=$('rnName').value.trim();closeRename();if(!c)return;
 if(n&&n!==c.name)api('/alias',{ip:c.ip,name:n});else if(!n&&c.name)api('/alias',{ip:c.ip,del:1})};

function left(sec){const m=Math.ceil(sec/60),h=Math.floor(m/60);return sec<60?'under 1 min':h?h+' h'+(m%60?' '+(m%60)+' min':''):m+' min'}
const KIND={ipv4:'IPv4',ipv6:'IPv6',alias:'CNAME'};
function renderRewrites(s){const rw=s.rewrites||{items:[],max:64},tb=$('rwT').tBodies[0];
 tb.replaceChildren(...rw.items.map(r=>{const tr=el('tr'),dm=el('td',undefined,'mono'),an=el('td',undefined,'mono'),ac=el('td'),b=el('button','Remove','ghost');
  dm.append(r.d);if(r.d.startsWith('*.'))dm.append(' ',el('span','subdomains','tag'));
  an.append(r.t,' ',el('span',KIND[r.k]||r.k,'tag'));
  const ends=r.wait?'waiting for the clock':r.forever?'indefinite':'in '+left(r.s);
  b.setAttribute('aria-label','Remove rewrite '+r.d+' to '+r.t);
  b.onclick=()=>api('/api/rewrites/remove',{d:r.d,t:r.t});
  ac.append(b);tr.append(dm,an,el('td',ends,r.wait?'hint':undefined),ac);return tr}));
 if(!rw.items.length){const tr=el('tr'),td=el('td','No rewrites. Add one above.','hint');td.colSpan=4;tr.append(td);tb.append(tr)}
 $('rwCount').textContent=rw.items.length+' of '+rw.max+' in use · '+fmt(s.dns.rewritten||0)+' DNS queries answered by rewrites since boot';
 const b=$('rwForm').querySelector('button');b.disabled=rw.items.length>=rw.max;
 if(!s.timeSynced){$('rwCount').textContent+=' · Waiting for device clock synchronization before adding rewrites.'}}
$('rwForm').onsubmit=async e=>{e.preventDefault();const f=e.target,d=f.d.value.trim(),t=f.t.value.trim();if(!d||!t)return;
 const b=f.querySelector('button');b.disabled=true;try{if(await api('/api/rewrites/add',{d,t,m:f.m.value})){f.d.value='';f.t.value='';f.d.focus()}}finally{if(b.isConnected)b.disabled=false}};

document.querySelectorAll('[data-pause]').forEach(b=>b.onclick=()=>api('/api/blocking/pause',{s:b.dataset.pause}));
$('resume').onclick=()=>api('/api/blocking/resume');
document.querySelectorAll('form[data-add]').forEach(f=>f.onsubmit=async e=>{e.preventDefault();const list=f.dataset.add,i=f.querySelector('input');if(i.value.trim()&&await api('/api/rules/add',{list,d:i.value.trim()}))i.value=''});
$('blSave').onclick=async()=>{const b=$('blSave');b.classList.add('on');await api('/api/blocklist/settings',{u:$('blUrl').value.trim(),h:$('blInterval').value});b.classList.remove('on')};
$('blNow').onclick=async()=>{const b=$('blNow');b.classList.add('on');await api('/api/blocklist/update');b.classList.remove('on')};
async function upload(path,input){const f=$(input).files[0];if(!f)return toast('choose a file first',true);const fd=new FormData();fd.append('f',f);
 const mb=(f.size/1048576).toFixed(1);
 toast('uploading '+mb+' MB - keep this page open; the device may reboot');
 const t=setInterval(()=>toast('still working - '+mb+' MB upload in progress'),4000);
 const ok=await api(path,null,fd);clearInterval(t);
 if(!ok)setTimeout(()=>toast('upload did not finish - if the device rebooted, wait ~1 min and refresh; an empty list retries the remote update automatically',true),5200)}
$('blUpload').onclick=async()=>{const b=$('blUpload');b.classList.add('on');await upload('/api/blocklist/upload','blFile');b.classList.remove('on')};

// Updates: checked automatically when the page loads. The device checks its
// own release channel and reports the result; installs go through the manual
// firmware upload (same health check and rollback apply).
function updState(icon,title,detail,link){const box=$('upd'),txt=el('div');txt.append(el('b',title));if(detail)txt.append(el('div',detail,'hint'));
 if(link&&/^https:\/\//.test(link)){const a=el('a','Release notes');a.href=link;a.target='_blank';a.rel='noopener';txt.append(a)}
 box.replaceChildren(el('span',icon,'ic'),txt);box.firstChild.setAttribute('aria-hidden','true')}
async function checkUpdate(){$('upCheck').hidden=true;updState('↻','Checking for updates…');
 try{const r=await post('/api/firmware/check');const text=await r.text();if(!r.ok)throw Error(text||r.statusText);
  updState('✓',text||'Update check complete','The device checks its own release channel. Use the manual firmware upload below to install a build.');$('upCheck').hidden=false}
 catch(e){updState('!','Couldn\'t check for updates',e.message);$('upCheck').hidden=false}}
$('upCheck').onclick=checkUpdate;
$('fwUpload').onclick=()=>{if(confirm('Flash this firmware? The device reboots and rolls back if the new firmware is unhealthy.'))upload('/api/firmware','fwFile')};
$('flush').onclick=()=>api('/api/dnscacheflush');
$('reboot').onclick=()=>{if(confirm('Reboot the device?'))api('/api/reboot')};
$('forget').onclick=()=>{if(confirm('Forget Wi-Fi and reboot into the setup access point?'))api('/api/wifi/forget')};

// Wi-Fi join: async scan via /wifiscan (non-blocking on the device), tap a
// network to fill the SSID, then POST /setwifi which saves and reboots.
let wfPoll=null,wfNets=[];
const wfEye=document.querySelector('#wfDlgForm .pweye');if(wfEye)wfEye.innerHTML=EYE_OPEN;
function openWifi(){ $('wfDlg').classList.add('open'); setTimeout(()=> $('wfDlgScan').focus(),30); wfScan(true)}
function closeWifi(){ clearInterval(wfPoll); wfPoll=null; $('wfDlg').classList.remove('open')}
$('wfOpen').onclick=openWifi;
$('wfDlg').addEventListener('click',e=>{if(e.target.id==='wfDlg')closeWifi()});
$('wfDlgCancel').onclick=closeWifi;
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&$('wfDlg').classList.contains('open'))closeWifi()});
function wfMsg(t){$('wfDlgMsg').textContent=t}
async function wfScan(force){wfMsg('starting scan…');
 try{const r=await fetch('/wifiscan'+(force?'?rescan=1':''),{credentials:'same-origin'});const s=await r.json();
  if(s.state==='done'){wfShow(s);return}
  if(s.state==='error'){wfMsg('scan failed - try again');return}
  wfMsg('scanning… (takes a few seconds)');
  clearInterval(wfPoll);let tries=0;
  wfPoll=setInterval(async()=>{if(++tries>40){clearInterval(wfPoll);wfMsg('scan timed out - try again');return}
   try{const r2=await fetch('/wifiscan',{credentials:'same-origin'});const s2=await r2.json();
    if(s2.state==='done'){clearInterval(wfPoll);wfShow(s2)}
    else if(s2.state==='error'){clearInterval(wfPoll);wfMsg('scan failed - try again')}}catch(e){}},1500);
 }catch(e){wfMsg('scan request failed')}}
function wfShow(s){wfNets=(s.networks||[]).filter(n=>n.ssid);$('wfDlgScan').textContent='Refresh';
 wfMsg(wfNets.length?('found '+wfNets.length+' network'+(wfNets.length>1?'s':'')+' - tap a name to use it'):'no named networks found');
 const box=$('wfDlgNets');box.replaceChildren();
 if(!wfNets.length)return;
 const t=el('table'),tb=el('tbody');t.append(tb);box.append(t);
 wfNets.forEach((n,i)=>{const tr=el('tr'),a=el('td',n.ssid),b=el('td',n.rssi+' dBm','mono'),c=el('td','ch '+n.ch,'dim'),d=el('td',n.enc?'secured':'open','dim');
  if(n.cur)a.append(' ',el('span','current','tag'));
  tr.style.cursor='pointer';tr.title='Use '+n.ssid;
  tr.onclick=()=>{$('wfDlgSsid').value=n.ssid;$('wfDlgPw').focus();wfMsg('selected: '+n.ssid)};
  tr.append(a,b,c,d);tb.append(tr)})}
$('wfDlgScan').onclick=()=>wfScan(true);
$('wfDlgForm').onsubmit=async e=>{e.preventDefault();
 const ssid=$('wfDlgSsid').value.trim();if(!ssid)return toast('enter a network name',true);
 if(!confirm('Connect to "'+ssid+'"? The device saves the credentials and reboots.'))return;
 await api('/setwifi',{ssid,pass:$('wfDlgPw').value})};

// Network addressing: DHCP server toggle + device static IP.
let sipDirty=false;$('sipForm').addEventListener('input',()=>sipDirty=true);
$('dhcpBtn').onclick=()=>{const en=!last.dhcp;
 if(en&&!confirm('Enable the DHCP server?\n\nClients will get IPs from the ad blocker. Disable DHCP on your router first - two DHCP servers on one network conflict.'))return;
 api('/dhcp').then(ok=>{if(ok&&en)loadDhcp()})};
$('dhcpPoolBtn').onclick=()=>{const lo=$('dhcpLo').value.trim(),hi=$('dhcpHi').value.trim();
 if(!lo||!hi){toast('Enter both pool start and end',true);return}
 api('/dhcp/pool',{lo,hi}).then(ok=>{if(ok)loadDhcp()})};
$('sipForm').onsubmit=async e=>{e.preventDefault();const f=e.target;
 const ip=f.ip.value.trim()||f.ip.placeholder||'',gw=f.gw.value.trim()||f.gw.placeholder||'',mask=f.mask.value.trim()||f.mask.placeholder||'',dns=f.dns.value.trim()||f.dns.placeholder||'';
 if(await api('/setstaticip',{on:'1',ip,gw,mask,dns}))sipDirty=false};
$('sipOff').onclick=()=>{if(confirm('Go back to DHCP for this device? Takes effect on the next Wi-Fi reconnect or reboot.'))api('/setstaticip',{on:'0'})};
$('cfg').onsubmit=e=>{e.preventDefault();const data={};for(const i of $('cfg').elements){if(!i.name)continue;data[i.name]=i.type==='checkbox'?(i.checked?'1':'0'):i.value}api('/api/config',data)};
$('txCfg').onsubmit=async e=>{e.preventDefault();const f=e.target;await api('/api/config',{txpower:f.txpower.value,wifips:f.wifips.value})};
$('rbCfg').onsubmit=async e=>{e.preventDefault();const f=e.target;await api('/api/config',{rb_mode:f.rb_mode.value,rb_day:f.rb_day.value,rb_time:tpGet('rbTime')})};
$('pSave').onclick=()=>api('/api/password',{current:$('pCur').value,next:$('pNew').value});

// ---- DNS query log ----
// /dnslog returns the persisted ring buffer newest-first: {t:uptime s,
// ts:epoch s (0 until SNTP sync), ip, d, q:qtype, r:allowed|blocked|failed, w:reason}.
const DL_REASON={1:'custom rule',2:'blocklist',3:'banned client',4:'dropped',5:'no reply',6:'rewrite'};
const QT={1:'A',2:'NS',5:'CNAME',6:'SOA',12:'PTR',15:'MX',16:'TXT',28:'AAAA',33:'SRV',64:'SVCB',65:'HTTPS',255:'ANY'};
const qtypeName=q=>QT[q]||('TYPE'+q);
let dlData=null,dlFilter='',tzMin=0,dlClient='',dlResult='',dlDate='',dlClientMap=new Map(),dlSugSet=[];
function dlClientName(ip){const c=(last&&last.clients||[]).find(x=>x.ip===ip);return c&&c.name?c.name:''}
function syncDlClients(){dlClientMap=new Map();const known=new Map((last&&last.clients||[]).map(c=>[c.ip,c]));
 const macOf=c=>{const m=(c&&c.mac||'').toLowerCase();return m&&m!=='00:00:00:00:00:00'?m:''};
 for(const e of dlData.e){const c=known.get(e.ip);dlClientMap.set(e.ip,{name:dlClientName(e.ip),mac:macOf(c)})}
 for(const [ip,c] of known)if(!dlClientMap.has(ip))dlClientMap.set(ip,{name:c.name||'',mac:macOf(c)})}
function fmtDlTime(e){if(e.ts>1600000000){const d=new Date((e.ts+tzMin*60)*1000),p=n=>String(n).padStart(2,'0'),h=d.getUTCHours();
 return [fmtDate(d.getUTCFullYear(),d.getUTCMonth(),d.getUTCDate()),p(h%12||12)+':'+p(d.getUTCMinutes())+':'+p(d.getUTCSeconds())+' '+(h>=12?'PM':'AM')]}
 const s=e.t,h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60,p=n=>String(n).padStart(2,'0');
 return ['up '+(h?h+':':'')+p(m)+':'+p(x),'']}
function dlDateOf(e){if(e.ts<=1600000000)return'';const d=new Date((e.ts+tzMin*60)*1000),p=n=>String(n).padStart(2,'0');
 return d.getUTCFullYear()+'-'+p(d.getUTCMonth()+1)+'-'+p(d.getUTCDate())}
function dlClientMatch(e){const v=dlClient.trim().toLowerCase();if(!v)return true;
 if(e.ip.toLowerCase().includes(v))return true;const c=dlClientMap.get(e.ip);if(!c)return false;
 if(c.name&&c.name.toLowerCase().includes(v))return true;return!!(c.mac&&c.mac.toLowerCase().includes(v))}
function dlComboItems(v){v=(v||'').trim().toLowerCase();const out=[['','All clients']];
 for(const [ip,c] of [...dlClientMap].sort((a,b)=>a[0].localeCompare(b[0],undefined,{numeric:true})))
  if(!v||ip.toLowerCase().includes(v)||(c.name&&c.name.toLowerCase().includes(v))||(c.mac&&c.mac.toLowerCase().includes(v)))out.push([ip,c]);
 return out.slice(0,12)}
function renderDlCombo(v){dlClist.replaceChildren(...dlComboItems(v).map(([ip,c])=>{const d=el('div');
 if(!ip)d.append(el('span','All clients','cip'));
 else{if(c.name){d.append(el('div',c.name,'cip'));d.append(el('div',ip,'cmeta'))}
  else{d.append(el('div',ip,'cip'))}
  if(c.mac)d.append(el('div',c.mac.toUpperCase(),'cmeta'))}
 d.onmousedown=e=>{e.preventDefault();$('dlClient').value=ip;dlClient=ip;dlClist.hidden=true;renderDnsLog()};return d}))}
function openDlCombo(){dlClist.hidden=false;renderDlCombo('')}
const dlCombo=$('dlCombo'),dlClist=$('dlComboList');
$('dlClient').addEventListener('focus',openDlCombo);
$('dlClient').addEventListener('click',openDlCombo);
$('dlClient').addEventListener('input',e=>{dlClient=e.target.value;renderDnsLog();dlClist.hidden=false;renderDlCombo(dlClient)});
$('dlClient').addEventListener('blur',()=>setTimeout(()=>dlClist.hidden=true,150));
$('dlClient').addEventListener('keydown',e=>{if(e.key==='Escape'||e.key==='Enter')dlClist.hidden=true});
document.addEventListener('click',e=>{if(dlCombo&&!dlCombo.contains(e.target))dlClist.hidden=true});
function renderDnsLog(){const tb=$('dlT').tBodies[0];if(!tb)return;
 if(!dlData){tb.replaceChildren();$('dlInfo').textContent='';$('dlEmpty').textContent='';return}
 const f=dlFilter.toLowerCase(),rows=(dlData.e||[]).filter(e=>(!f||(e.d+' '+e.ip+' '+e.r).toLowerCase().includes(f))&&(!dlResult||e.r===dlResult)&&(!dlDate||dlDateOf(e)===dlDate)&&dlClientMatch(e));
 $('dlPause').textContent=dlData.on?'Pause':'Resume';
 $('dlInfo').textContent='['+(dlData.e||[]).length+' entries of '+dlData.cap+' entries'+(dlData.on?'':' · collection paused')+']';
 tb.replaceChildren(...rows.map(e=>{const tr=el('tr'),tm=el('td',undefined,'mono'),ip=el('td',undefined,'mono'),dm=el('td',undefined,'mono'),qt=el('td',qtypeName(e.q),'mono'),rs=el('td'),ac=el('td');
  const[f1,f2]=fmtDlTime(e);tm.append(el('div',f1));if(f2)tm.append(el('div',f2,'ink2'));
  const nm=dlClientName(e.ip);if(nm){ip.append(el('div',nm,'hint'));ip.append(el('div',e.ip))}
  else{ip.append(e.ip)};
  dm.append(e.d);qt.title='qtype '+e.q;rs.append(el('span',e.r,'tag'),document.createTextNode(' '));
  rs.firstChild.style.color=e.r==='blocked'?'var(--bad-ink)':e.r==='failed'?'var(--warn-ink)':e.r==='rewritten'?'var(--accent)':'var(--good-ink)';
  ac.append(el('span',DL_REASON[e.w]||'','hint'));
  const ac2=el('td');ac2.style.cssText='display:flex;gap:6px;flex-wrap:wrap';
  if(e.r==='blocked'||e.r==='failed'){const b=el('button','Allow','allowbtn');b.onclick=()=>api('/api/rules/add',{list:'allow',d:e.d});ac2.append(b)}
  if(e.r==='allowed'||e.r==='failed'){const b=el('button','Block','blkbtn');b.onclick=()=>api('/api/rules/add',{list:'block',d:e.d});ac2.append(b)}
  tr.append(tm,ip,dm,qt,rs,ac,ac2);return tr}));
 $('dlEmpty').textContent=rows.length?'':'No queries'+(f||dlClient.trim()||dlResult||dlDate?' match the filters':dlData.on?' yet':' (collection paused)')}
async function loadDnsLog(){try{const r=await fetch('/dnslog',{cache:'no-store'});if(r.ok){dlData=await r.json();tzMin=dlData.tz||0;syncTzSel();syncDlClients();syncDlSug();renderDnsLog()}}catch(e){}}
// DHCP lease table (settings > Network addressing) - router-style client list.
const fmtLeft=s=>{s=Math.max(0,|0 s);const h=(s/3600)|0,m=((s%3600)/60)|0;return h?h+'h '+m+'m':m?m+'m '+(s%60)+'s':'<1m'};
async function loadDhcp(){if(!last||!last.dhcp)return;
 try{const r=await fetch('/dhcp/leases',{cache:'no-store'});if(!r.ok)return;const d=await r.json();
  $('dhcpWrap').hidden=false;$('dhcpPool').textContent='Pool '+(d.pool||'—')+' · 24h leases';
  if(document.activeElement!==$('dhcpLo'))$('dhcpLo').value=d.lo;
  if(document.activeElement!==$('dhcpHi'))$('dhcpHi').value=d.hi;
  const leases=d.leases||[],lmacs=new Set(leases.map(l=>l.mac)),rows=leases.map(l=>({ip:l.ip,mac:l.mac,host:l.host,name:l.name,left:l.left,res:!!l.res}));
  for(const r2 of d.res||[])if(!lmacs.has(r2.mac))rows.push({ip:r2.ip,mac:r2.mac,host:'',name:r2.name,res:true,static:true});
  rows.sort((a,b)=>ipNum(a.ip)-ipNum(b.ip));
  const tb=$('dhcpT').tBodies[0];tb.replaceChildren(...rows.map(l=>{const tr=el('tr');
   const dv=el('td');dv.append(el('span',l.name||l.host||'—'));
   if(l.name&&l.host&&l.name!==l.host)dv.append(el('div',l.host,'hint'));
   tr.append(dv,el('td',l.ip,'mono'),el('td',l.mac,'mono'),el('td',l.static?'static':fmtLeft(l.left)));
   const ac=el('td');
   if(!l.static){const rn=el('button','Renew');rn.onclick=()=>api('/dhcp/lease',{mac:l.mac,op:'renew'}).then(ok=>{if(ok)loadDhcp()});ac.append(rn)}
   if(l.res){const ur=el('button','Unreserve','danger');ur.onclick=()=>{if(confirm('Remove the reservation for '+l.mac+'?'))api('/dhcp/unreserve',{mac:l.mac}).then(ok=>{if(ok)loadDhcp()})};ac.append(ur)}
   else{const rl=el('button','Release','danger'),rv=el('button','Reserve');
    rl.onclick=()=>{if(confirm('Release '+l.ip+'? The client keeps its address until it renews, then may get a different one.'))api('/dhcp/lease',{mac:l.mac,op:'release'}).then(ok=>{if(ok)loadDhcp()})};
    rv.onclick=()=>{if(confirm('Reserve '+l.ip+' for '+l.mac+'? It will always get this address.'))api('/dhcp/reserve',{mac:l.mac,ip:l.ip}).then(ok=>{if(ok)loadDhcp()})};
    ac.append(rl,rv)}
   tr.append(ac);return tr}));
  $('dhcpEmpty').hidden=rows.length>0;
 }catch(e){}}
function syncTzSel(){const s=$('tzOff');if(s&&String(s.value)!==String(tzMin)){for(const o of s.options)if(+o.value===tzMin){s.value=o.value;break}}}
// timezone select: real-world UTC offsets, each labelled with a representative city
(function(){const s=$('tzOff'),zones=[
 [-720,'Baker Island'],[-660,'Pago Pago'],[-600,'Honolulu'],[-570,'Marquesas Is.'],[-540,'Adak'],
 [-480,'Los Angeles'],[-420,'Denver'],[-360,'Chicago'],[-300,'New York'],[-240,'Santiago'],
 [-210,"St. John's"],[-180,'São Paulo'],[-120,'Noronha'],[-60,'Praia'],[0,'London'],
 [60,'Berlin'],[120,'Cairo'],[180,'Moscow'],[210,'Tehran'],[240,'Dubai'],[270,'Kabul'],
 [300,'Karachi'],[330,'Mumbai'],[345,'Kathmandu'],[360,'Dhaka'],[390,'Yangon'],[420,'Bangkok'],
 [480,'Beijing'],[525,'Eucla'],[540,'Tokyo'],[570,'Adelaide'],[600,'Sydney'],[630,'Lord Howe'],
 [660,'Solomon Is.'],[690,'Norfolk'],[720,'Auckland'],[765,'Chatham'],[780,'Tonga'],[840,'Kiritimati']];
 for(const [m,city] of zones){const h=m/60,sign=m<0?'-':'+',a=Math.abs(h),hh=Math.floor(a),mm=Math.round((a-hh)*60);
  const o=el('option',sign+String(hh).padStart(2,'0')+':'+String(mm).padStart(2,'0')+' '+city);o.value=m;s.append(o)}
 s.value=String(tzMin);s.onchange=()=>{tzMin=+s.value;api('/settz',{off:s.value})}})();
function syncDlSug(){const s=new Set();for(const e of dlData.e){s.add(e.d);s.add(e.ip)}dlSugSet=[...s].sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}))}
function dlSugItems(v){v=(v||'').trim().toLowerCase();if(!v)return[];return dlSugSet.filter(t=>t.toLowerCase().includes(v)).slice(0,12)}
function renderDlSug(v){dlSugClist.replaceChildren(...dlSugItems(v).map(t=>{const d=el('div');d.append(el('span',t,'cip'));
 d.onmousedown=e=>{e.preventDefault();const i=$('dlFilter');i.value=t;dlFilter=t;dlSugClist.hidden=true;renderDnsLog()};return d}))}
const dlSug=$('dlSug'),dlSugClist=$('dlSugList');
$('dlFilter').addEventListener('input',e=>{dlFilter=e.target.value;renderDnsLog();dlSugClist.hidden=!dlFilter.trim();if(!dlSugClist.hidden)renderDlSug(dlFilter)});
$('dlFilter').addEventListener('blur',()=>setTimeout(()=>dlSugClist.hidden=true,150));
$('dlFilter').addEventListener('keydown',e=>{if(e.key==='Escape'||e.key==='Enter')dlSugClist.hidden=true});
document.addEventListener('click',e=>{if(dlSug&&!dlSug.contains(e.target))dlSugClist.hidden=true});
$('dlResult').onchange=e=>{dlResult=e.target.value;renderDnsLog()};
$('dlDate').onchange=e=>{dlDate=e.target.value;renderDnsLog()};
$('dlPause').onclick=async()=>{await api('/dnslogpause');loadDnsLog()};
$('dlClear').onclick=()=>{if(confirm('Clear the DNS query log?'))api('/dnslogclear').then(ok=>{if(ok)loadDnsLog()})};

// ---- per-domain query statistics ----
let qsData=null,qsFilter='all',qsTop=0;
const QS_CATS={a:['qc-g','allowed'],b:['qc-b','blocked'],f:['qc-w','failed'],r:['qc-ac','rewritten']};
function renderQStats(){const tb=$('qsT').tBodies[0];if(!tb||!qsData)return;
 $('qsTop').classList.toggle('factive',qsTop>0);
 const rows=[];
 for(const e of qsData.e||[])for(const k in QS_CATS){const n=k==='r'?(e.w||0):e[k];if(n>0)rows.push({e,k,n})}
 rows.sort((x,y)=>y.n-x.n||String(x.e.d).localeCompare(String(y.e.d)));
 const shown=rows.filter(r=>qsFilter==='all'||r.k===qsFilter);
 const topN=qsTop>0?Math.min(qsTop,qsData.cap||qsTop):shown.length,disp=shown.slice(0,topN);
 $('qsInfo').textContent='Show '+topN+': '+disp.length+' of '+shown.length+' rows'+(qsData.e.length?' ('+qsData.e.length+' tracked)':'');
 tb.replaceChildren(...disp.map(r=>{const tr=el('tr'),[cls,lab]=QS_CATS[r.k],hits=el('td',undefined,'n');
  hits.append(el('b',fmt(r.n),cls),document.createTextNode(' '),el('span',lab,'hint'));
  tr.append(el('td',r.e.d,'mono'),el('td',r.e.ip,'mono'),hits);return tr}));
 $('qsEmpty').textContent=shown.length?'':'No statistics yet'}
async function loadQStats(){try{const r=await fetch('/querystats',{cache:'no-store'});if(r.ok){qsData=await r.json();renderQStats()}}catch(e){}}
$('qsTop').onchange=e=>{qsTop=+e.target.value;renderQStats()};
document.querySelectorAll('[data-qs]').forEach(b=>b.onclick=()=>{qsFilter=b.dataset.qs;
 document.querySelectorAll('[data-qs]').forEach(x=>x.classList.toggle('on',x===b));renderQStats()});
$('qsReset').onclick=()=>{if(confirm('Reset all per-domain query counters?'))api('/querystatsreset').then(ok=>{if(ok)loadQStats()})};

// ---- update signing + factory reset ----
$('sigReq').onclick=()=>api('/sigrequire');
$('factory').onclick=()=>{if(confirm('FACTORY RESET?\n\nThis erases Wi-Fi credentials, the dashboard login, all settings, rules, bans and aliases, then reboots into the setup portal. The blocklist is kept.'))api('/factoryreset',{confirm:'FACTORY RESET'})};

load();setInterval(()=>{if(document.body.dataset.auth!=='out')load()},4000);
setInterval(()=>{if(document.body.dataset.auth==='out')return;if(curSec==='dnslog')loadDnsLog();else if(curSec==='qstats')loadQStats();else if(curSec==='settings'&&last&&last.dhcp)loadDhcp()},3000);
