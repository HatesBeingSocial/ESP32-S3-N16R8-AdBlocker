#pragma once
// Dashboard single page (served from flash). Security rules for this file:
//  - never put server data into innerHTML: build nodes, set textContent/value
//  - changes use the target's Basic Auth and CSRF-protected API
//  - no external resources: the CSP only allows this device and the update site
// Design rules (tokens, charts, components): skill `web-ui`. The charts are drawn
// from /api/stats polls kept in this browser, so they need nothing new on the board.
// Kept in its own header so the Arduino IDE preprocessor doesn't choke on it.

#include <pgmspace.h>

namespace dashboard_page {

const char kPage[] PROGMEM = R"HTML(<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><meta name=color-scheme content="light dark">
<title>AdBlock</title><style>
:root{color-scheme:light;--page:#f6f6f4;--surface:#fcfcfb;--raised:#f0efec;--line:#e1e0d9;--axis:#c3c2b7;
--ink:#0b0b0b;--ink2:#52514e;--muted:#76746e;--accent:#256abf;--accent-ink:#fff;--focus:#2a78d6;
--good:#0ca30c;--good-ink:#006300;--warn:#fab219;--warn-ink:#8a5a00;--bad:#FF0000;--bad-ink:#FF0000;
--bad-wash:#FFF0F0;--warn-wash:#fdf3dc;--info-wash:#e8f0fb;
--s-allowed:#2a78d6;--s-blocked:#FF0000;--s-cache:#1baf7a;--s-fwd:#eb6834;--s-local:#e87ba4;--s-other:#c3c2b7;
--r:10px;--shadow:0 1px 2px rgba(0,0,0,.06)}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--raised:#242423;
--line:#2c2c2a;--axis:#383835;--ink:#f0efec;--ink2:#c3c2b7;--muted:#9a988f;--accent:#3987e5;--accent-ink:#06121f;--focus:#5598e7;
--good-ink:#3fc23f;--warn-ink:#fab219;--bad:#FF0000;--bad-ink:#FF0000;--bad-wash:#331111;--warn-wash:#2b2210;--info-wash:#13202f;
--s-allowed:#3987e5;--s-blocked:#FF0000;--s-cache:#199e70;--s-fwd:#d95926;--s-local:#d55181;--s-other:#4a4a46;--shadow:none}}
:root[data-theme=dark]{color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--raised:#242423;
--line:#2c2c2a;--axis:#383835;--ink:#f0efec;--ink2:#c3c2b7;--muted:#9a988f;--accent:#3987e5;--accent-ink:#06121f;--focus:#5598e7;
--good-ink:#3fc23f;--warn-ink:#fab219;--bad:#FF0000;--bad-ink:#ff9999;--bad-wash:#331111;--warn-wash:#2b2210;--info-wash:#13202f;
--s-allowed:#3987e5;--s-blocked:#FF0000;--s-cache:#199e70;--s-fwd:#d95926;--s-local:#d55181;--s-other:#4a4a46;--shadow:none}
*{box-sizing:border-box}[hidden]{display:none!important}.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}html{scroll-padding-top:124px}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
a{color:var(--accent)}a:hover{text-decoration:none}code{background:var(--raised);padding:1px 6px;border-radius:5px;font-size:12.5px}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
.top{position:sticky;top:0;z-index:5;background:var(--surface);border-bottom:1px solid var(--line)}
.bar{width:100%;margin:0;padding:10px 12px;display:flex;gap:8px 12px;align-items:center}
.header-left{display:flex;align-items:center;gap:12px}
.sidebar .header-left{flex-direction:column;align-items:flex-start;gap:12px;margin:0 0 16px}
.sidebar .left-pills{align-items:flex-start}
.header-right{display:flex;align-items:center;gap:8px;margin-left:auto}
.brand{display:flex;align-items:center;gap:9px;font-weight:600;font-size:17px;letter-spacing:-.01em}.brand svg{color:var(--good)}
.pills{display:flex;flex-wrap:wrap;gap:6px}
.left-pills{flex-direction:column;align-items:center;gap:4px}
.right-pills{flex-direction:column;align-items:center;gap:4px}
.pill{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);border-radius:99px;padding:4px 11px;font-size:12px;font-weight:500;color:var(--ink2);background:var(--surface);text-decoration:none;white-space:nowrap}
.pill.is-good{border-color:var(--good);color:var(--good-ink)}
.pill.is-warn{border-color:var(--warn);color:var(--warn-ink)}
.pill.is-bad{border-color:var(--bad);color:var(--bad-ink)}
.pill.is-info{border-color:var(--accent);color:var(--accent)}
.left-pills .pill.is-good{background:var(--good);border-color:var(--good);color:#fff}
.left-pills .pill.is-bad{background:var(--bad);border-color:var(--bad);color:#fff}
.left-pills .pill.is-warn{background:var(--warn);border-color:var(--warn);color:#241700}
.right-pills #pTime{background:var(--surface);border-color:var(--line);color:var(--ink2)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--muted);flex:none}
.is-good .dot{background:var(--good)}.is-warn .dot{background:var(--warn)}.is-bad .dot{background:var(--bad)}
a.pill.is-info{border-color:var(--accent);color:var(--accent)}
.sidebar{position:sticky;top:0;height:100vh;margin-top:-82px;z-index:6;overflow-y:auto;width:200px;background:var(--surface);border-right:1px solid var(--line);flex:none;padding:14px 12px}
.sidebar a{display:block;padding:9px 12px;color:var(--ink2);text-decoration:none;border-radius:8px;font-weight:500;font-size:13.5px;letter-spacing:.01em;margin:0 0 2px}
.sidebar a:hover{background:var(--raised);color:var(--ink)}.sidebar a.on{background:var(--accent);color:var(--accent-ink);font-weight:600}
.hamburger{display:none;position:fixed;top:12px;left:12px;z-index:20;background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:8px 10px;cursor:pointer;font-size:18px;min-width:40px;min-height:40px;align-items:center;justify-content:center}
.hamburger:focus{outline:2px solid var(--focus);outline-offset:2px}
@media (max-width:768px){
.hamburger{display:flex}
.sidebar{position:fixed;top:0;left:0;width:240px;height:100vh;max-height:100vh;margin-top:0;overflow-y:auto;background:var(--surface);border-right:1px solid var(--line);padding:10px 12px 14px;z-index:15;transform:translateX(-100%);transition:transform .3s ease-in-out}
.sidebar .header-left{padding-left:48px}
.sidebar.open{transform:translateX(0)}
.sidebar a{display:block;padding:12px 14px;font-size:14px;margin:0 0 4px}
.sidebar a:hover{background:var(--raised);color:var(--ink)}
.sidebar a.on{background:var(--accent);color:var(--accent-ink);font-weight:600}
}
@media (max-width:480px){
.hamburger{top:10px;left:10px;padding:6px 8px;font-size:16px}
.sidebar{top:0;left:0;width:220px;padding:10px 10px 12px}
.sidebar a{padding:10px 12px;font-size:13.5px}
}
main{flex:1;min-width:0;padding:14px 20px 80px}
section{padding-top:8px}
h2{font-size:17px;margin:26px 0 12px;font-weight:600;letter-spacing:-.01em}h3{font-size:13.5px;margin:0 0 9px;font-weight:600;color:var(--ink2);letter-spacing:.01em}
.card{background:var(--surface);border:1px solid var(--line);border-radius:var(--r);padding:14px 16px;box-shadow:var(--shadow);min-width:0}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(100%,340px),1fr))}
#networkCards{grid-template-columns:repeat(auto-fit,minmax(min(100%,440px),1fr))}
.tiles{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:12px}
.tile .l{color:var(--ink2);font-size:12.5px;font-weight:500;letter-spacing:.02em}.tile .v{font-size:24px;font-weight:600;letter-spacing:-.01em;margin-top:3px;font-variant-numeric:tabular-nums}.tile .s{color:var(--muted);font-size:12.5px;line-height:1.4}
.tile svg{display:block;margin-top:6px;width:100%;height:28px}
.hero{display:flex;flex-wrap:wrap;gap:16px 28px;align-items:center;justify-content:space-between}
.hero .big{font-size:56px;font-weight:600;line-height:1;letter-spacing:-.02em;font-variant-numeric:tabular-nums}.hero .sub{color:var(--ink2);margin-top:8px;font-size:14px}
.ctl{display:flex;flex-direction:column;gap:8px;align-items:center}
.seg{display:inline-flex;flex-wrap:wrap;gap:6px}.seg button.on{background:var(--accent);color:var(--accent-ink);border-color:var(--accent)}
.seg button.on[data-qs=all]{background:var(--raised);border-color:var(--accent);color:var(--accent)}
.seg button.on[data-qs=a]{background:var(--raised);border-color:var(--good);color:var(--good-ink)}
.seg button.on[data-qs=b]{background:var(--raised);border-color:var(--bad);color:var(--bad-ink)}
.seg button.on[data-qs=f]{background:var(--raised);border-color:var(--warn);color:var(--warn-ink)}
.seg button.on[data-qs=r]{background:var(--raised);border-color:var(--accent);color:var(--accent)}
.banner{display:flex;flex-wrap:wrap;gap:8px 14px;align-items:center;justify-content:center;text-align:center;border:1px solid var(--line);border-radius:var(--r);padding:10px 14px;margin:0 0 10px;background:var(--surface)}
.banner.bad{background:var(--bad-wash)}.banner.warn{background:var(--warn-wash)}.banner.info{background:var(--info-wash)}
.banner p{margin:0;flex:1 1 320px;text-align:center}
button,input,select{font:inherit;color:var(--ink)}
button{background:var(--raised);border:1px solid var(--line);border-radius:8px;padding:8px 13px;cursor:pointer;min-height:36px;font-weight:600;letter-spacing:.01em;transition:background-color .15s ease,border-color .15s ease,color .15s ease,transform .08s ease,box-shadow .15s ease,filter .15s ease}
button:not(:disabled):hover{border-color:var(--axis);transform:translateY(-1px);box-shadow:0 2px 6px rgba(0,0,0,.14);filter:brightness(1.06)}
button:not(:disabled):active{transform:translateY(0) scale(.97);box-shadow:none;filter:brightness(.94)}
button:disabled{opacity:.55;cursor:default;transform:none;box-shadow:none;filter:none}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink);font-weight:600}
button.header-action{font-weight:600;padding:8px 13px;min-height:36px}
#dnsflush.header-action{background:#256abf;border-color:#256abf;color:#fff}
#reboot.header-action{background:#fab219;border-color:#fab219;color:#241700}
#logout.header-action{background:#FF0000;border-color:#FF0000;color:#fff}
#dlClear.danger{background:var(--raised);border-color:var(--line);color:#FF0000;padding:8px 13px;min-height:36px}
button.header-action:not(:disabled):hover,#dlClear.danger:not(:disabled):hover{filter:brightness(1.08);transform:translateY(-1px)}
button.header-action:not(:disabled):active,#dlClear.danger:not(:disabled):active{transform:translateY(0) scale(.97);box-shadow:none}
button#theme.ghost{width:36px;height:36px;padding:6px;font-size:18px;display:inline-flex;align-items:center;justify-content:center}
button.danger{color:var(--bad-ink)}button.warn{color:var(--warn-ink)}button.blkbtn{background:var(--raised);border-color:var(--bad);color:var(--bad-ink)}button.allowbtn{background:var(--raised);border-color:var(--good);color:var(--good-ink)}button.ghost{background:none;border-color:transparent;color:var(--accent);padding:4px 6px;min-height:0}
button.hv-good:not(:disabled):hover,button.allowbtn:not(:disabled):hover,#blSave:not(:disabled):hover,#dhcpPoolBtn:not(:disabled):hover,#dhcpBtn:not(:disabled):hover,#pSave:not(:disabled):hover,.seg button[data-qs=a]:not(:disabled):hover{background:var(--good);border-color:var(--good);color:#fff}
button.hv-accent:not(:disabled):hover,#blNow:not(:disabled):hover,#blUpload:not(:disabled):hover,#upCheck:not(:disabled):hover,#fwUpload:not(:disabled):hover,#imp:not(:disabled):hover,#flush:not(:disabled):hover,#sipOff:not(:disabled):hover,#sigReq:not(:disabled):hover,.seg button[data-qs=all]:not(:disabled):hover,.seg button[data-qs=r]:not(:disabled):hover{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
button.hv-warn:not(:disabled):hover,button.warn:not(:disabled):hover,#devReboot:not(:disabled):hover,.seg button[data-qs=f]:not(:disabled):hover,.seg button[data-pause]:not(:disabled):hover{background:var(--warn);border-color:var(--warn);color:#241700}
button.hv-bad:not(:disabled):hover,button.danger:not(:disabled):hover,button.blkbtn:not(:disabled):hover,.seg button[data-qs=b]:not(:disabled):hover,.chip button:not(:disabled):hover{background:var(--bad);border-color:var(--bad);color:#fff}
#dlClear.danger:not(:disabled):hover{background:var(--bad);border-color:var(--bad);color:#fff}
button.ghost:not(:disabled):hover{background:var(--raised);border-color:var(--line);filter:none;box-shadow:none}
button.on{border-color:var(--accent);color:var(--accent);font-weight:600}
.row button.on{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}
input,select{background:var(--surface);border:1px solid var(--axis);border-radius:8px;padding:7px 10px;min-height:34px;min-width:0}
.factive{border-color:var(--accent)!important;box-shadow:0 0 0 1px var(--accent)}
input[type=checkbox]{min-height:0;width:16px;height:16px;accent-color:var(--accent)}input[type=file]{border-style:dashed;max-width:100%}
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:8px 0}.row>input:not([type=checkbox]){flex:1 1 160px}
.dlbar{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0;flex-wrap:nowrap;overflow-x:auto}
.dlfilters{display:flex;align-items:center;gap:8px;min-width:0;flex:1 1 auto}
.dlfilters>#dlSug{flex:1 1 200px;min-width:150px}
.dlfilters>#dlCombo{flex:0 1 160px;min-width:120px}
.dlfilters>#dlResult,.dlfilters>#dlDate{flex:0 0 auto}
.dl-tz{position:relative}
.dl-tz select{color:transparent;width:110px}
.dl-tz select option{color:var(--ink)}
.dl-tz .tz-label{position:absolute;left:10px;top:50%;transform:translateY(-50%);color:var(--ink);pointer-events:none;font-size:12.5px;white-space:nowrap}
#dlDate{width:134px;height:36px;padding:6px 8px}
.dlfilters .dl-tz{flex:none}
.dlactions{display:flex;align-items:center;gap:8px;flex:none}
.dl-count{font-size:12.5px;font-weight:500;letter-spacing:0;color:var(--muted);white-space:nowrap}
.hint{color:var(--muted);font-size:12.5px;line-height:1.5}.ink2{color:var(--ink2)}
.legend{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12.5px;color:var(--ink2);margin:0 0 6px}
.key{display:inline-flex;align-items:center;gap:6px}.sw{width:10px;height:10px;border-radius:3px;flex:none}.ln{width:14px;height:2px;border-radius:1px;flex:none}
.key b{color:var(--ink);font-weight:600}
.chart{position:relative}.chart svg{display:block;width:100%;overflow:visible}.chart:focus-visible{outline-offset:4px}
.empty{color:var(--muted);text-align:center;padding:52px 8px}
#tip{position:absolute;pointer-events:none;background:var(--surface);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font-size:12.5px;box-shadow:0 4px 14px rgba(0,0,0,.18);white-space:nowrap;display:none;z-index:2}
#tip .t{color:var(--muted);margin-bottom:2px;font-size:11.5px}
.stack{display:flex;gap:2px;height:14px;margin:6px 0 12px}.stack>i{display:block;min-width:2px}.stack>i:first-child{border-radius:4px 0 0 4px}.stack>i:last-child{border-radius:0 4px 4px 0}.stack>i:only-child{border-radius:4px}
.blist{display:grid;grid-template-columns:auto 1fr auto auto;gap:6px 10px;align-items:center;font-size:13.5px}.blist .n{text-align:right;font-variant-numeric:tabular-nums}.blist .p{color:var(--muted);text-align:right;font-variant-numeric:tabular-nums;min-width:3.2em}
.tqrow{display:grid;grid-template-columns:minmax(0,32%) 1fr auto;gap:4px 10px;align-items:center;font-size:13px;padding:3px 0}
.tqname{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tqtrack{height:9px;background:var(--raised);border-radius:5px;overflow:hidden}
.tqtrack>i{display:block;height:100%;min-width:2px;background:var(--accent);border-radius:5px}
.tqn{text-align:right;font-variant-numeric:tabular-nums;color:var(--ink2);min-width:3.5em}
table{width:100%;border-collapse:collapse}th,td{padding:9px 8px;text-align:left;border-bottom:1px solid var(--line);font-size:13.5px;vertical-align:middle}
th{color:var(--muted);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em}tr:last-child td{border-bottom:0}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
#dlT th,#dlT td,#qsT th,#qsT td,#clientT th,#clientT td{text-align:center;padding:10px 12px;line-height:1.4}
#dlT th,#qsT th,#clientT th{padding-top:11px;padding-bottom:11px;white-space:nowrap}
#dlT tbody tr:hover,#qsT tbody tr:hover,#clientT tbody tr:hover{background:var(--raised)}
#dlT{table-layout:fixed;min-width:820px}
#dlT th,#dlT td{padding:9px 10px}
#dlT th:nth-child(1){width:13%}#dlT th:nth-child(2){width:15%}#dlT th:nth-child(3){width:29%}#dlT th:nth-child(4){width:7%}#dlT th:nth-child(5){width:10%}#dlT th:nth-child(6){width:11%}#dlT th:nth-child(7){width:15%}
#dlT td:nth-child(1),#dlT td:nth-child(4),#dlT td:nth-child(5),#dlT td:nth-child(6),#dlT td:nth-child(7){white-space:nowrap}
#dlT td:nth-child(2){overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#dlT td:nth-child(2)>div{overflow:hidden;text-overflow:ellipsis}
#dlT td:nth-child(3){overflow-wrap:anywhere;word-break:break-word}
#dlT td:nth-child(7) button{padding:5px 10px;min-height:30px;font-size:12.5px}
#qsT{table-layout:fixed;min-width:540px}
#qsT th:nth-child(1){width:44%}#qsT th:nth-child(2){width:12%}#qsT th:nth-child(3){width:22%}#qsT th:nth-child(4){width:22%}
#qsT td:nth-child(1){overflow-wrap:anywhere;word-break:break-word}
#qsT td:nth-child(2),#qsT td:nth-child(3),#qsT td:nth-child(4){white-space:nowrap;font-variant-numeric:tabular-nums}
#clientT{table-layout:fixed;min-width:680px}
#clientT th:nth-child(1){width:22%}#clientT th:nth-child(2){width:19%}#clientT th:nth-child(3){width:10%}#clientT th:nth-child(4){width:10%}#clientT th:nth-child(5){width:18%}#clientT th:nth-child(6){width:21%}
#clientT td:nth-child(1),#clientT td:nth-child(2),#clientT td:nth-child(3),#clientT td:nth-child(4),#clientT td:nth-child(6){white-space:nowrap}
#clientT td:nth-child(1){overflow:hidden;text-overflow:ellipsis}
#clientT td:nth-child(3),#clientT td:nth-child(4){font-variant-numeric:tabular-nums}
.tw{overflow-x:auto}#rwT td:nth-child(3){white-space:nowrap}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:12.5px}
.mini{display:flex;gap:2px;height:8px;min-width:60px}.mini i{display:block;border-radius:2px}
.badge{display:inline-flex;align-items:center;gap:5px;font-size:12px;font-weight:500;color:var(--ink2);white-space:nowrap}
.badge.solid{padding:4px 12px;border-radius:99px;color:#fff}
.badge.solid.is-good{background:var(--good)}
.badge.solid.is-warn{background:var(--warn);color:#33270a}
.badge.solid.is-bad{background:var(--bad)}
.tag{font-size:11px;font-weight:500;border:1px solid var(--line);border-radius:5px;padding:1px 6px;color:var(--ink2);white-space:nowrap;letter-spacing:.01em}
.chips{display:flex;flex-direction:column;gap:6px;max-height:220px;overflow:auto;padding:2px}
.combo{position:relative}.combo>input{width:100%}
.combo-list{position:absolute;top:calc(100% + 4px);left:0;right:0;background:var(--surface);border:1px solid var(--line);border-radius:8px;box-shadow:0 6px 18px rgba(0,0,0,.2);max-height:230px;overflow-y:auto;z-index:6;padding:4px}
.combo-list>div{padding:7px 10px;border-radius:6px;cursor:pointer;font-size:13px}
.combo-list>div:hover{background:var(--raised)}
.combo-list .cip{font-weight:500}
.combo-list .cmeta{color:var(--ink2);font-size:12px;margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chip{display:flex;align-items:center;gap:6px;background:var(--raised);border:1px solid var(--line);border-radius:8px;padding:6px 10px;font-size:13px}
.qc-g{color:var(--good-ink)}.qc-b{color:var(--bad-ink)}.qc-w{color:var(--warn-ink)}.qc-ac{color:var(--accent)}
.chip span{overflow:hidden;text-overflow:ellipsis}.chip button{min-height:0;padding:0 7px;border:0;background:none;color:var(--muted);font-size:16px;line-height:1.3}.chip button:hover{color:var(--bad-ink)}
fieldset{border:1px solid var(--line);border-radius:var(--r);padding:12px 16px;margin:0;background:var(--surface);min-width:0}
legend{font-weight:600;padding:0 6px;letter-spacing:.01em}
.chk{display:flex;gap:9px;align-items:flex-start;margin:9px 0}.chk input{margin-top:3px}.chk small{display:block;color:var(--muted)}
.fld{display:flex;flex-direction:column;gap:5px;flex:1 1 140px;font-size:12.5px;font-weight:500;color:var(--ink2);letter-spacing:.01em}
.tp{display:inline-flex;align-items:center;gap:4px}.tp select{padding-right:4px}
.kv{display:grid;grid-template-columns:auto 1fr;gap:7px 14px;font-size:13.5px}.kv dt{color:var(--muted)}.kv dd{margin:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}
.meter{height:8px;border-radius:4px;background:var(--raised);overflow:hidden;margin:4px 0 10px}.meter i{display:block;height:100%;border-radius:4px;background:var(--accent)}
.devrow{margin:12px 0}.devrow:first-of-type{margin-top:2px}.devrow:last-child{margin-bottom:0}
.devsec{font-size:11px;font-weight:600;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);margin:14px 0 0}
.devsec:first-of-type{margin-top:4px}
.devlab{display:flex;justify-content:space-between;align-items:baseline;font-size:13.5px;color:var(--ink2)}.devlab b{color:var(--ink);font-weight:600;font-variant-numeric:tabular-nums}
.status{display:flex;gap:10px;align-items:flex-start}.status .ic{font-size:18px;line-height:1.2}
details summary{cursor:pointer;color:var(--accent);font-size:12.5px;margin-top:8px}
#toast{position:fixed;left:50%;bottom:20px;transform:translateX(-50%);max-width:calc(100% - 32px);background:var(--ink);color:var(--page);border-radius:10px;padding:11px 17px;font-size:13.5px;font-weight:500;box-shadow:0 6px 20px rgba(0,0,0,.25);display:none;z-index:9}
#toast.bad{background:var(--bad);color:#fff}
#rnDlg,#wfDlg{position:fixed;inset:0;background:rgba(10,12,18,.5);display:none;place-items:center;padding:16px;z-index:10}
#rnDlg.open,#wfDlg.open{display:grid}
#rnDlg .card{width:min(100%,380px)}
#wfDlg .card{width:min(100%,520px)}
#rnDlg .row,#wfDlg .row{justify-content:flex-end;margin-bottom:0;margin-top:14px}
[data-auth=wait] .top,[data-auth=wait] main,[data-auth=wait] #login,[data-auth=wait] .sidebar,[data-auth=out] .top,[data-auth=out] main,[data-auth=out] .sidebar,[data-auth=in] #login{display:none}
#login{min-height:100vh;display:grid;place-items:center;padding:16px}#loginForm{width:min(100%,360px);display:flex;flex-direction:column;gap:12px;padding:24px}
#loginForm .fld{flex:none}#loginForm input{min-height:44px}#loginForm>button{min-height:44px}#loginForm p{margin:0}.err{color:var(--bad-ink)}
.pwwrap{position:relative;display:block;width:100%}.pwwrap input{width:100%;padding-right:42px}
.pweye{position:absolute;right:6px;top:50%;transform:translateY(-50%);width:auto!important;min-height:0!important;height:auto;padding:6px!important;margin:0;background:none;border:none;color:var(--muted);cursor:pointer;display:flex;align-items:center;justify-content:center;line-height:0}
.pweye:not(:disabled):hover{color:var(--ink);background:none;border-color:transparent;box-shadow:none;filter:none;transform:translateY(-50%)}
.pweye:not(:disabled):active{transform:translateY(-50%) scale(.92);box-shadow:none;filter:none}
@media (max-width:560px){.hero .big{font-size:40px}.bar{padding:8px 12px}main{padding:10px 12px 72px}.blist{grid-template-columns:auto 1fr auto}.blist .p{display:none}}
@media (max-width:700px){.bar{flex-wrap:wrap}.header-right{width:100%;margin-left:0;display:grid;grid-template-columns:repeat(5,max-content);justify-content:end;gap:4px}.right-pills{display:flex;flex-direction:column;grid-column:1;grid-row:1;gap:4px}button.header-action{padding:5px;font-size:12px}html{scroll-padding-top:124px}}
@media (max-width:390px){.header-right{grid-template-columns:repeat(3,max-content)}#theme{grid-column:2;grid-row:1}#dnsflush{grid-column:1;grid-row:2}#reboot{grid-column:2;grid-row:2}#logout{grid-column:3;grid-row:2}}
@media (max-width:768px){
html{scroll-padding-top:124px}
main{padding:10px 12px 50px}
.card{padding:12px 14px}
.grid{grid-template-columns:1fr}
.tiles{grid-template-columns:repeat(2,1fr);gap:8px}
.tile .v{font-size:20px}
.tile .s{font-size:11.5px}
.hero{flex-direction:column;align-items:stretch;gap:10px;padding:12px}
.hero .big{font-size:32px}
.hero .sub{font-size:13px}
.ctl{align-items:stretch;flex-direction:column;gap:8px}
.seg{display:flex;flex-wrap:wrap;gap:6px}
.seg button{flex:1 1 auto;min-width:70px;padding:7px 10px;font-size:12.5px}
.row{flex-direction:column;align-items:stretch;gap:8px;margin:8px 0}
/* px flex-basis values are widths in the row layout but become heights once
   .row/.dlfilters switch to column - reset them to auto on mobile. */
.fld{flex:1 1 auto!important}
#cFilter{flex:1 1 auto!important;width:100%}
.row>input:not([type=checkbox]),.row>select{width:100%;flex:1 1 100%}
.row button:not(.pweye){width:100%}
.dlbar{flex-direction:column;align-items:stretch;gap:8px}
.dlfilters{flex-direction:row;flex-wrap:wrap;align-items:center;gap:6px}
.dlfilters>#dlSug,.dlfilters>#dlCombo{flex:1 1 calc(50% - 3px);min-width:0}
.dlfilters>#dlResult{flex:1 1 100%}
.dlfilters>.dl-tz{flex:1 1 calc(50% - 3px);min-width:0}
.dlfilters>#dlDate{flex:1 1 calc(50% - 3px);min-width:0}
.dlfilters .dl-tz select{flex:1;min-width:0}
.dlactions{justify-content:space-between;gap:8px}
.dlactions button{flex:1}
.tw{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{font-size:12px;min-width:550px}
th,td{padding:6px 6px}
h2{font-size:15px;margin:18px 0 8px}
h3{font-size:12.5px;margin-bottom:8px}
.fld{gap:3px;font-size:12px}
input,select{padding:6px 8px;min-height:32px;font-size:14px}
button{padding:7px 10px;min-height:32px;font-size:13px}
}
@media (max-width:480px){
.tiles{grid-template-columns:1fr;gap:8px}
.hero .big{font-size:26px}
.hero{padding:10px}
.seg button{min-width:60px;padding:6px 8px;font-size:12px}
button{padding:6px 8px;min-height:30px;font-size:12.5px}
input,select{padding:5px 7px;min-height:30px;font-size:13px}
.brand{font-size:14px}
.pill{font-size:10.5px;padding:3px 8px}
main{padding:8px 10px 40px}
.card{padding:10px 12px}
h2{font-size:14px}
h3{font-size:12px}
.table-responsive{overflow-x:auto;-webkit-overflow-scrolling:touch}
table{min-width:500px}
th,td{padding:5px 5px}
}
@media (prefers-reduced-motion:no-preference){.meter i,.stack>i{transition:flex-grow .4s,width .4s}}
@media (prefers-reduced-motion:reduce){button{transition:none}button:not(:disabled):hover,button:not(:disabled):active{transform:none}}
</style></head><body data-auth=wait>
<div id=login><form id=loginForm class=card>
<div class=brand><svg width=22 height=22 viewBox="0 0 24 24" aria-hidden=true><path fill=currentColor d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Zm-1.2 13.6L7.4 12.2l1.4-1.4 2 2 4.4-4.4 1.4 1.4-5.8 5.8Z"/></svg>AdBlock</div>
<p class=ink2>Log in to manage this ad blocker.</p>
<label class=fld>Username<input name=user autocomplete=username autocapitalize=off spellcheck=false required></label>
<label class=fld>Password<span class=pwwrap><input name=pass type=password autocomplete=current-password required><button type=button class=pweye aria-label="Show password"></button></span></label>
<p id=loginErr class=err role=alert hidden></p>
<button class=primary>Log in</button>
<p class=hint>Fresh installs use <code>admin</code> / <code>admin</code>. Change the password after logging in for security reasons.</p>
</form></div>
<header class=top><div class=bar>
<button class=hamburger id=hamburger aria-label="Toggle navigation" aria-expanded="false">&#9776;</button>
<div class=header-right><div class="pills right-pills"><span id=pTime class=pill><span>…</span></span><span id=pDate class=pill><span>…</span></span></div>
<button id=theme class=ghost title="Theme: auto" aria-label="Switch theme">&#9680;</button><button id=dnsflush class="header-action">Flush DNS</button><button id=reboot class="header-action">Reboot</button><button id=logout class="header-action">Log Out</button></div></div></header>
<div style="display:flex;min-height:calc(100vh-64px)">
<nav class=sidebar id=sidebar aria-label=Sections>
<div class=header-left><div class=brand><svg width=22 height=22 viewBox="0 0 24 24" aria-hidden=true><path fill=currentColor d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Zm-1.2 13.6L7.4 12.2l1.4-1.4 2 2 4.4-4.4 1.4 1.4-5.8 5.8Z"/></svg>AdBlock</div>
<div class="pills left-pills"><span id=pBlock class=pill><span>IP · …</span></span><span id=pUp class=pill><span>…</span></span></div></div>
<a href=#overview class=on>Overview</a><a href=#dnslog>Query Log</a><a href=#qstats>Statistics</a><a href=#lists>Blocklist &amp; Rules</a><a href=#rewrites>Rewrites</a><a href=#clients>Clients</a><a href=#settings>Network</a><a href=#device>Device</a></nav>
<main>
<div id=offline class="banner bad" hidden><p><b>Can't reach the device.</b> Retrying every few seconds; the page keeps the last values.</p></div>
<section id=overview aria-labelledby=hOv><h2 id=hOv class=sr>Overview</h2>
<div class="card hero"><div><div class=big id=heroPct>–</div><div class=sub id=heroSub>of queries blocked</div></div>
<div class=ctl><div class=badge id=blkState></div><div class=seg role=group aria-label="Pause blocking"><button data-pause=300>Pause 5 min</button><button data-pause=3600>Pause 1 h</button><button data-pause=0>Pause</button><button id=resume class=primary hidden>Resume blocking</button></div></div></div>
<div class=tiles id=tiles></div>
<div class=grid style="margin-top:12px;align-items:start">
<div class=card><h3>How Queries Were Answered</h3><div class=stack id=ansBar></div><div class=blist id=ansList></div></div>
<div class=card><h3>Top Queries</h3><div id=topQ></div></div>
<div class=card><h3>Device Diagnostics</h3>
<div class=devsec>Hardware</div>
<div class=devrow><div class=devlab>Temperature<b id=tmpV>–</b></div><div class=meter style="margin:4px 0"><i id=tmpB></i></div></div>
<div class=devrow><div class=devlab>Wi-Fi signal<b id=rssiV>–</b></div><div class=meter style="margin:4px 0"><i id=rssiB></i></div><div class=hint id=rssiH></div></div>
<div class=devsec>Memory</div>
<div class=devrow><div class=devlab>SRAM<b id=sramV>–</b></div><div class=meter style="margin:4px 0"><i id=sramB></i></div></div>
<div class=devrow><div class=devlab>PSRAM<b id=psV>–</b></div><div class=meter style="margin:4px 0"><i id=psB></i></div></div>
<div class=devsec>Storage</div>
<div class=devrow><div class=devlab>File System<b id=fsV>–</b></div><div class=meter style="margin:4px 0"><i id=fsB></i></div></div>
<div class=devrow><div class=devlab>Firmware<b id=fwV>–</b></div><div class=meter style="margin:4px 0"><i id=fwB></i></div></div>
<div class=devrow><div class=devlab>Blocklist<b id=blV>–</b></div><div class=meter style="margin:4px 0"><i id=blB></i></div></div>
 </div></div>
</section>

<section id=dnslog hidden><h2>DNS Query Log <span id=dlInfo class=dl-count aria-live=polite></span></h2><div class=card>
<div class="dlbar row">
<div class=dlfilters>
<div class=combo id=dlSug><input id=dlFilter type=search placeholder="Filter domain, IP or result" aria-label="Filter query log" autocomplete=off><div id=dlSugList class=combo-list hidden></div></div>
<div class=combo id=dlCombo><input id=dlClient placeholder="All clients" aria-label="Filter by client" autocomplete=off><div id=dlComboList class=combo-list hidden></div></div>
<select id=dlResult aria-label="Filter by result"><option value="">All results<option value=allowed style="color:var(--good-ink)">Allowed<option value=blocked style="color:var(--bad-ink)">Blocked<option value=failed style="color:var(--warn-ink)">Failed<option value=rewritten style="color:var(--accent)">Rewritten</select>
<span class="hint dl-tz" style="display:inline-flex;align-items:center;gap:6px;margin:0"><span id=tzLabel class=tz-label>UTC +00:00</span><select id=tzOff aria-label="Time zone"></select></span>
<input id=dlDate type=date aria-label="Filter by date">
</div>
<div class=dlactions><button id=dlPause class=warn>Pause</button><button id=dlClear class=danger>Clear log</button></div></div>
<div class=tw style="margin-top:10px"><table id=dlT><thead><tr><th>Date &amp;<br>Time</th><th>Client</th><th>Domain</th><th>Type</th><th>Result</th><th>Reason</th><th>Action</th></tr></thead><tbody></tbody></table></div>
<div class=hint id=dlEmpty></div></div></section>

<section id=qstats hidden><h2>Query Types</h2><div class=card>
<div class=row style=margin-top:0>
<div class=seg role=group aria-label="Filter"><button data-qs=all class=on>All</button><button data-qs=a>Allowed</button><button data-qs=b>Blocked</button><button data-qs=f>Failed</button><button data-qs=r>Rewritten</button></div>
<label class=hint style="display:inline-flex;align-items:center;gap:6px;margin:0">Show<select id=qsTop aria-label="Rows to show"><option value=0>All<option value=10>10<option value=25>25<option value=50>50<option value=100>100<option value=250>250<option value=500>500</select></label>
<span class=hint id=qsInfo style="align-self:center"></span>
<button id=qsReset class=danger style="margin-left:auto">Reset Counters</button></div>
<div class=tw style="margin-top:10px"><table id=qsT><thead><tr><th>Domain</th><th>Type</th><th>Client</th><th class=n>Hits</th></tr></thead><tbody></tbody></table></div>
<div class=hint id=qsEmpty></div></div></section>

<section id=lists hidden><h2>Blocklist &amp; Rules</h2><div class=grid id=blGrid>
<div class=card><h3>Blocklist</h3><div id=blInfo></div>
<div class=row><label class=fld style=flex-basis:100%>List URL<input id=blUrl placeholder="https://.../blocklist.bin"></label></div>
<div class=row><label class=fld style="flex:0 1 180px">Update Interval<select id=blInterval><option value=1>Every hour<option value=6>Every 6 hours<option value=12>Every 12 hours<option value=24>Daily</select></label></div>
<div class=row><button id=blSave>Save</button><button id=blNow>Update Now</button></div>
<h4 style=margin:14px 0 8px>Upload Blocklist</h4>
<div class=row><input type=file id=blFile accept=.bin,.bin.sig multiple aria-label="Blocklist file"><button id=blUpload>Upload List</button></div>
<div class=hint>Accepts both unverified and signed blocklists. Format v2 lists from <code>tools/build_blocklist.py</code>. A bad download or upload never replaces the current list.</div></div>
<div class=card><h3>Blacklist</h3><form class=row data-add=block><input id=addBlock placeholder="ads.example.com" aria-label="Domain to block" autocapitalize=off spellcheck=false><button class=blkbtn>Block</button></form><div id=ruleBlock></div>
<div class=hint>Blocks the domain and its subdomains. Devices cache DNS answers — if a blocked site still loads, flush the device's DNS cache or wait for the record's TTL to expire.</div></div>
<div class=card><h3>Whitelist</h3><form class=row data-add=allow><input id=addAllow placeholder="cdn.example.com" aria-label="Domain to allow" autocapitalize=off spellcheck=false><button class=allowbtn>Allow</button></form><div id=ruleAllow></div>
<div class=hint>Always resolves, even if the blocklist has it.</div></div></div></section>

<section id=rewrites hidden><h2>Rewrites</h2><div class=card id=rwCard>
<p class="hint" style=margin-top:0>Answer a name with your own IPv4 or IPv6 address, or make it an alias of another domain. Rewrites override block and allow rules; banned clients remain blocked. They survive reboot and expire automatically.</p>
<form id=rwForm class=row><label class=fld>Domain<input name=d placeholder="nas.home or *.example.com" autocapitalize=off autocomplete=off spellcheck=false required maxlength=255></label>
<label class=fld>Answer with<input name=t placeholder="IP address or domain name" autocapitalize=off autocomplete=off spellcheck=false required maxlength=253></label>
<label class=fld style="flex:0 1 130px">For<select name=m><option value=15>15 minutes<option value=30>30 minutes<option value=60 selected>1 hour<option value=120>2 hours<option value=240>4 hours<option value=480>8 hours<option value=720>12 hours<option value=1440>24 hours<option value=0>Indefinite</select></label>
<button class=primary style=align-self:flex-end>Add rewrite</button></form>
<div class=tw><table id=rwT><thead><tr><th>Domain</th><th>Answer</th><th>Ends</th><th></th></tr></thead><tbody></tbody></table></div>
<div class=hint id=rwCount></div>
<details><summary>How rewrites work</summary><ul class=hint style="margin:6px 0 0;padding-left:18px">
<li><code>*.example.com</code> matches subdomains, not <code>example.com</code>. Exact names take precedence; the most specific wildcard wins.</li>
<li>Address rewrites answer A or AAAA queries locally; a missing address family returns an empty answer. A domain target returns a CNAME, which clients then resolve normally.</li>
<li>A name can have both IPv4 and IPv6 rewrites, but cannot mix an address with a CNAME. Adding the same kind again replaces its target and expiry.</li>
<li>Answers use a TTL of at most 30 seconds. Timed rewrites require the device clock to be synchronized so expiry survives reboot correctly; <b>Indefinite</b> rewrites never expire.</li>
<li>Clients cache DNS answers — flush the device's DNS cache or wait for the TTL if a rewrite does not take effect immediately.</li></ul></details>
</div></section>

<section id=clients hidden><h2>Clients</h2><div class=card id=clientCard><div class=row style=margin-top:0><input id=cFilter type=search placeholder="Filter by IP or MAC" aria-label="Filter clients" style="flex:0 1 260px"><span class=legend style=margin:0><span class=key><i class=sw style=background:var(--s-allowed)></i>allowed</span><span class=key><i class=sw style=background:var(--s-blocked)></i>blocked</span></span></div>
<div class=tw><table id=clientT><thead><tr><th>Device</th><th>MAC</th><th class=n>Allowed</th><th class=n>Blocked</th><th>Share</th><th>Action</th></tr></thead><tbody></tbody></table></div></div></section>

<section id=settings hidden><h2>Network</h2><div id=networkCards class=grid>
<div class=card><h3>Upstream DNS Resolver</h3><form id=cfg>
<label class=fld>Resolver<select name=dns_mode><option value=cf>Cloudflare — 1.1.1.1<option value=cfam>Cloudflare Family — 1.1.1.3<option value=cfmal>Cloudflare (malware blocking) — 1.1.1.2<option value=google>Google — 8.8.8.8<option value=adguard>AdGuard DNS — 94.140.14.14<option value=adgfam>AdGuard Family — 94.140.15.15<option value=quad9>Quad9 — 9.9.9.9<option value=opendns>OpenDNS — 208.67.222.222<option value=mullvad>Mullvad — 194.242.2.2<option value=router>Router DNS (DHCP)<option value=custom>Custom IPv4</select></label>
<label class=fld id=dnsIpF style="margin-top:10px">Custom resolver IP<input name=dns_ip inputmode=decimal placeholder="1.1.1.1"></label>
<p class=hint>Family and malware-blocking variants add content filtering at the resolver, on top of the blocklist. Custom accepts one IPv4 address. All upstream queries use plain UDP.</p>
<div class=row><button class=primary>Save settings</button></div></form></div>
<div class=card><h3>Join a Wi-Fi network</h3>
<p class=hint style=margin-top:0>Scan for nearby networks and connect the device to one, like the setup portal. Scanning hops radio channels for about a second and doesn't interrupt DNS filtering; connecting saves the credentials and reboots the device.</p>
<div class=row style=margin-top:0><button type=button id=wfOpen class=primary>Scan Wi-Fi</button></div></div>
</div>
<div class=card style="margin-top:14px"><h3>Network addressing</h3>
<div class=row style="align-items:center;justify-content:space-between;margin-top:0">
 <div><b>DHCP server</b><div class=hint id=dhcpState style="margin:2px 0 0"></div></div>
 <button type=button id=dhcpBtn>Enable</button></div>
<p class=hint>Hand out IP addresses from the ad blocker instead of your router: enable this <b>and disable DHCP on your router</b> - two DHCP servers on one network conflict. The device assigns addresses in the same /24, .100-.200, offers itself as DNS and gateway, and learns client hostnames for automatic naming.</p>
<div id=dhcpWrap hidden style="margin-top:12px">
<div class=hint id=dhcpPool style="margin:0 0 6px"></div>
<div class=tw><table id=dhcpT><thead><tr><th>Device</th><th>IP address</th><th>MAC address</th><th>Lease left</th><th></th></tr></thead><tbody></tbody></table></div>
<p class=hint id=dhcpEmpty hidden style="margin:6px 0 0">No leases yet - clients appear here after they request an address.</p>
<div class=row style="margin-top:12px;align-items:flex-end">
<label class=fld>Pool start<input id=dhcpLo type=number min=1 max=254 inputmode=numeric></label>
<label class=fld>Pool end<input id=dhcpHi type=number min=1 max=254 inputmode=numeric></label>
<button type=button id=dhcpPoolBtn>Apply</button></div>
<p class=hint style="margin:4px 0 0">Last octet of the assignable range inside the device's subnet. Applies to new leases; existing leases keep their addresses until they expire.</p>
</div>
<div style="margin-top:14px"><b>Static IP for this device</b><div class=hint id=sipCur style="margin:2px 0 0"></div></div>
<form id=sipForm class=row><label class=fld>IP address<input name=ip placeholder="192.168.1.10" inputmode=decimal autocomplete=off></label>
<label class=fld>Gateway<input name=gw placeholder="192.168.1.1" inputmode=decimal autocomplete=off></label>
<label class=fld>Subnet mask<input name=mask placeholder="255.255.255.0" inputmode=decimal autocomplete=off></label>
<label class=fld>DNS (optional)<input name=dns placeholder="same as gateway" inputmode=decimal autocomplete=off></label>
<button class=primary style=align-self:flex-end>Save static IP</button><button type=button id=sipOff style=align-self:flex-end>Use DHCP</button></form>
<p class=hint>Saved immediately, applied on the next Wi-Fi reconnect or reboot - your current session isn't dropped. Pick an address outside the DHCP pool (.100-.200) to avoid conflicts.</p></div></section>

<section id=device hidden><h2>Device</h2><div class=grid>
<div class=card><h3>Signal Strength</h3>
<form id=txCfg>
<fieldset><legend>Wi-Fi radio</legend>
<label class=fld>Transmit power<select name=txpower><option value=2>2 dBm<option value=5>5 dBm<option value=8.5>8.5 dBm<option value=11>11 dBm<option value=13>13 dBm<option value=15>15 dBm<option value=17>17 dBm<option value=18.5>18.5 dBm<option value=19.5>19.5 dBm</select></label>
<p class=hint style="margin:6px 0 0">Lower power draws less current and runs cooler but shortens range - 2 dBm is the minimum power &amp; heat. Raise it only if clients show a weak signal.</p>
<label class=fld style=margin-top:10px>Power save<select name=wifips><option value=min>Minimum power<option value=none>Off</select></label>
<p class=hint>These settings are supported by this target firmware. Encrypted upstream DNS (DoT/DoH) is not implemented; all resolvers use plain UDP.</p></fieldset>
<div class="row" style="grid-column:1/-1"><button class=primary>Save signal settings</button></div></form></div>
<div class=card><h3>Scheduled Reboot</h3>
<form id=rbCfg>
<div class=row>
<label class=fld style="flex:0 1 150px">Frequency<select name=rb_mode><option value=off>Never<option value=daily>Daily<option value=weekly>Weekly</select></label>
<label class=fld id=rbDayF style="flex:0 1 150px">Day<select name=rb_day></select></label>
<label class=fld id=rbTimeF style="flex:0 1 150px">At<span id=rbTime></span></label>
</div>
<p class=hint id=rbNext style="margin:6px 0 0"></p>
<p class=hint>The device reboots at the scheduled local time; all settings are kept. It needs the clock synced (SNTP) to fire.</p>
<div class="row" style="grid-column:1/-1"><button class=primary>Save reboot schedule</button></div></form></div>
<div class=card><h3>Firmware</h3><div class=status id=upd><span class=ic aria-hidden=true>&#8635;</span><div><b>Checking for updates…</b></div></div>
<div class=row><button id=upCheck hidden>Check again</button></div>
<details><summary>Install a firmware file manually</summary><div class=row><input type=file id=fwFile accept=.bin aria-label="Firmware file"><button id=fwUpload>Flash firmware</button></div>
<div class=hint>The device reboots and rolls back if the new firmware is unhealthy.</div></details>
<h3 style=margin-top:14px>Update signing</h3>
<div class=row style=margin-top:0><button id=sigReq>Require signed: off</button></div>
<p class=hint>When on, firmware and blocklist replacements without a valid signature are rejected. Turn on only if you always install signed releases.</p>
<h3 style=margin-top:14px>Network OTA</h3>
<div class=hint id=otaInfo style=margin-top:0>ArduinoOTA password: <b class=mono id=otaPw>…</b></div>
<p class=hint>For <code>pio run -t upload</code> or <code>curl -T firmware.bin esp32://OTA_PASSWORD@s3adblock.local</code>. The password is derived from your login credentials - it is not your dashboard password.</p></div>
<div class=card><h3>System</h3><div id=devSys></div></div>
<div class=card><h3>Maintenance</h3><div class=row><button id=flush>Flush DNS cache</button><button id=devReboot>Reboot</button><button id=forget class=danger>Forget Wi-Fi</button></div>
<h3 style=margin-top:14px>Factory reset</h3><div class=row><button id=factory class=danger>Factory reset</button></div>
<p class=hint>Erases Wi-Fi credentials, dashboard login, upstream DNS, custom rules, rewrites, bans, aliases, timezone and update settings, then reboots into the setup portal. The blocklist is kept.</p>
<h3 style=margin-top:14px>Change password</h3><div class=row><input id=pCur type=password placeholder=current autocomplete=current-password aria-label="Current password"><input id=pNew type=password placeholder="new (10+ characters)" autocomplete=new-password aria-label="New password"><button id=pSave>Change</button></div></div>
<div class=card><h3>Backup &amp; restore</h3><p class=hint style=margin-top:0>Export target settings, custom rules, active DNS rewrites, banned clients and aliases. Wi-Fi credentials and dashboard passwords are excluded.</p>
<div class=row><button id=exp class=primary>Export settings</button></div>
<div class=row><input type=file id=imFile accept=".json,application/json" aria-label="Settings file"><button id=imp>Import settings</button></div>
<div class=hint>Importing restores the target firmware's backup format. A file with an error changes nothing.</div></div>
</div></section>
</main></div><div id=toast role=status aria-live=polite></div>
<div id=rnDlg role=dialog aria-modal=true aria-labelledby=rnTitle><form id=rnForm class=card>
<h3 id=rnTitle>Rename client</h3>
<label class=fld>Device name<input id=rnName maxlength=32 autocomplete=off autocapitalize=off spellcheck=false placeholder="e.g. living-room-tv"></label>
<p class=hint>Shown in the client list. Leave empty to remove the name.</p>
<div class=row><button type=button id=rnCancel>Cancel</button><button type=submit class=primary>Rename</button></div>
</form></div>
<div id=wfDlg role=dialog aria-modal=true aria-labelledby=wfTitle><div class=card>
<h3 id=wfTitle>Scan Wi-Fi</h3>
<p class=hint style=margin-top:0>Scan for nearby networks and connect the device to one. Scanning hops radio channels for about a second and doesn't interrupt DNS filtering; connecting saves the credentials and reboots the device.</p>
<div class=row style=margin-top:0><button type=button id=wfDlgScan class=primary>Scan</button><span class=hint id=wfDlgMsg style="align-self:center"></span></div>
<div id=wfDlgNets class=tw style="margin-top:8px"></div>
<form id=wfDlgForm class=row><label class=fld>Network (SSID)<input id=wfDlgSsid placeholder="Wi-Fi name" autocomplete=off></label>
<label class=fld>Password<span class=pwwrap><input id=wfDlgPw type=password placeholder="Wi-Fi password" autocomplete=off><button type=button class=pweye aria-label="Show password" onclick="pwEye(this)"></button></span></label>
<button class=primary style=align-self:flex-end>Connect</button></form>
<div class=row style=margin-top:10px><button type=button id=wfDlgCancel>Cancel</button></div>
</div></div>
<script>
const $=id=>document.getElementById(id),NS='http://www.w3.org/2000/svg';
function toast(t,bad){const e=$('toast');e.textContent=t;e.className=bad?'bad':'';e.style.display='block';clearTimeout(e._t);e._t=setTimeout(()=>e.style.display='none',4500)}
let apiUser='',apiPass='',apiToken='',BLUP_PORT=8081;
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
const navLinks=[...document.querySelectorAll('nav.sidebar a')];
const sections=[...document.querySelectorAll('main section')];
const sidebar=$('sidebar'),hamburger=$('hamburger');
hamburger.onclick=()=>{const open=sidebar.classList.toggle('open');hamburger.setAttribute('aria-expanded',open);if(open)document.body.style.overflow='hidden';else document.body.style.overflow=''};
document.addEventListener('click',e=>{if(window.innerWidth<=768&&sidebar.classList.contains('open')&&!sidebar.contains(e.target)&&!hamburger.contains(e.target)){sidebar.classList.remove('open');hamburger.setAttribute('aria-expanded','false');document.body.style.overflow=''}});
let curSec='overview';try{curSec=localStorage.getItem('ab.tab')||'overview'}catch(e){}
function showSec(id,save){if(!sections.some(s=>s.id===id))id='overview';curSec=id;
 sections.forEach(s=>s.hidden=s.id!==id);
 navLinks.forEach(a=>a.classList.toggle('on',a.hash==='#'+id));
 // Close mobile sidebar on navigation
 if(window.innerWidth<=768){sidebar.classList.remove('open');hamburger.setAttribute('aria-expanded','false');document.body.style.overflow=''}
 if(save!==false){try{localStorage.setItem('ab.tab',id)}catch(e){}}
 scrollTo(0,0);if(last)render(last);
 if(id==='dnslog')loadDnsLog();else if(id==='qstats')loadQStats();else if(id==='overview')loadTopQ()}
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
 setPill('pBlock','IP · '+(s.ip||'…'),String(s.ip||'')!=='0.0.0.0'?'good':'bad');
 setPill('pUp',(s.upstreams[0]&&s.upstreams[0].name)||'DNS',String(s.ip||'')!=='0.0.0.0'?'good':'bad');
 setPill('pDate',s.now);
 setPill('pTime',s.timeSynced?s.nowT:'clock not synced','undefined');
 // Hero + blocking control
 $('heroPct').textContent=pct(d.blocked,d.queries)+'%';
 $('heroSub').textContent=fmt(d.blocked)+' of '+fmt(d.queries)+' queries blocked since boot';
 const bs=$('blkState');bs.className='badge solid is-'+(s.blocking?'good':s.resumeIn?'warn':'bad');bs.textContent=s.blocking?'Blocking is on':(s.resumeIn?'Paused, resumes in '+Math.ceil(s.resumeIn/60)+' min':'Paused until you resume');
 $('resume').hidden=s.blocking;
 // Tiles
 const r=rates();const qr=r.slice(-24).map(p=>p.a+p.b),br=r.slice(-24).map(p=>p.b);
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
 // Answer breakdown (part of whole). Forwarded lookups that later failed also count as SERVFAIL.
 const parts=[['Blocked',d.blocked,'--s-blocked'],['Cache',d.cacheHits,'--s-cache'],['Forwarded',d.forwarded,'--s-fwd'],['Local',d.local,'--s-local']];
 parts.push(['Other (errors, dropped)',Math.max(0,d.queries-parts.reduce((a,p)=>a+p[1],0)),'--s-other']);
 const tot=Math.max(1,parts.reduce((a,p)=>a+p[1],0));
 $('ansBar').replaceChildren(...parts.filter(p=>p[1]>0).map(p=>{const i=el('i');i.style.flexGrow=p[1];i.style.background='var('+p[2]+')';i.title=p[0]+': '+fmt(p[1])+' ('+pct(p[1],tot)+'%)';return i}));
 if(!d.queries){const i=el('i');i.style.flexGrow=1;i.style.background='var(--raised)';$('ansBar').replaceChildren(i)}
 $('ansList').replaceChildren(...parts.flatMap(p=>{const sw=el('i',undefined,'sw');sw.style.background='var('+p[2]+')';return [sw,el('span',p[0]),el('span',fmt(p[1]),'n'),el('span',pct(p[1],tot)+'%','p')]}));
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
 const tb=$('clientT').tBodies[0];tb.replaceChildren(...shown.map(c=>{const tr=el('tr'),b=el('button',c.banned?'Unban':'Ban',c.banned?'hv-good':'danger');b.onclick=()=>{if(c.banned||confirm('Ban '+c.ip+'? It gets no DNS answers until you unban it.'))api('/api/clients/ban',{ip:c.ip})};
  const ip=el('td',undefined,'mono');
  if(c.name){ip.append(el('div',c.name,'hint'));ip.append(el('div',c.ip))}
  else{ip.append(c.ip)}
  if(c.banned){ip.append(' ',el('span','banned','tag'))}
  const sh=el('td'),bar=el('div',undefined,'mini'),tot=c.blocked+c.allowed;bar.style.width=Math.max(6,100*tot/max)+'%';bar.title=pct(c.blocked,tot)+'% blocked';
  for(const [n,v] of [[c.allowed,'--s-allowed'],[c.blocked,'--s-blocked']])if(n){const i=el('i');i.style.flexGrow=n;i.style.background='var('+v+')';bar.append(i)}sh.append(bar);
  const ac=el('td'),acw=el('div');acw.style.cssText='display:flex;gap:6px;flex-wrap:nowrap;justify-content:center;align-items:center';const rn=el('button','Rename','hv-accent');
  rn.setAttribute('aria-label','Rename client '+c.ip);
  rn.onclick=()=>openRename(c);
  acw.append(rn,b);ac.append(acw);tr.append(ip,el('td',c.mac.toUpperCase(),'mono ink2'),el('td',fmt(c.allowed),'n'),el('td',fmt(c.blocked),'n'),sh,ac);return tr}));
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
 tb.replaceChildren(...rw.items.map(r=>{const tr=el('tr'),dm=el('td',undefined,'mono'),an=el('td',undefined,'mono'),ac=el('td'),b=el('button','Remove','hv-bad');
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
$('blUpload').onclick=async()=>{const files=$('blFile').files;if(!files.length)return toast('choose a file first',true);const bin=[...files].find(f=>f.name.endsWith('.bin')),sig=[...files].find(f=>f.name.endsWith('.sig'));if(!bin)return toast('choose a blocklist .bin file',true);const b=$('blUpload');b.classList.add('on');try{await api('/api/blocklist/uploadstart');const up=async(f,path)=>{const r=await fetch('http://'+location.hostname+':'+BLUP_PORT+path,{method:'POST',headers:{'X-CSRF-Token':apiToken,'Content-Type':'application/octet-stream'},body:f});if(!r.ok)throw new Error((await r.text())||r.statusText)};toast('uploading blocklist...');await up(bin,'/bin');if(sig)await up(sig,'/sig');toast('upload received - verifying and installing...')}catch(e){toast('upload failed: '+e.message,true)}b.classList.remove('on')};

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
 $('dlInfo').textContent='('+(dlData.e||[]).length+' entries of '+dlData.cap+' entries'+(dlData.on?'':' · collection paused')+')';
 tb.replaceChildren(...rows.map(e=>{const tr=el('tr'),tm=el('td',undefined,'mono'),ip=el('td',undefined,'mono'),dm=el('td',undefined,'mono'),qt=el('td',qtypeName(e.q),'mono'),rs=el('td'),ac=el('td');
  const[f1,f2]=fmtDlTime(e);tm.append(el('div',f1));if(f2)tm.append(el('div',f2,'ink2'));
  const nm=dlClientName(e.ip);if(nm){ip.append(el('div',nm,'hint'));ip.append(el('div',e.ip))}
  else{ip.append(e.ip)};
  dm.append(e.d);qt.title='qtype '+e.q;rs.append(el('span',e.r,'tag'),document.createTextNode(' '));
  rs.firstChild.style.color=e.r==='blocked'?'var(--bad-ink)':e.r==='failed'?'var(--warn-ink)':e.r==='rewritten'?'var(--accent)':'var(--good-ink)';
  ac.append(el('span',DL_REASON[e.w]||'','hint'));
  const ac2=el('td'),acw=el('div');acw.style.cssText='display:flex;gap:6px;flex-wrap:nowrap;justify-content:center;align-items:center';
  if(e.r==='blocked'||e.r==='failed'){const b=el('button','Allow','allowbtn');b.onclick=()=>api('/api/rules/add',{list:'allow',d:e.d});acw.append(b)}
  if(e.r==='allowed'||e.r==='failed'){const b=el('button','Block','blkbtn');b.onclick=()=>api('/api/rules/add',{list:'block',d:e.d});acw.append(b)}
  ac2.append(acw);tr.append(tm,ip,dm,qt,rs,ac,ac2);return tr}));
 $('dlEmpty').textContent=rows.length?'':'No queries'+(f||dlClient.trim()||dlResult||dlDate?' match the filters':dlData.on?' yet':' (collection paused)')}
async function loadDnsLog(){try{const r=await fetch('/dnslog',{cache:'no-store'});if(r.ok){dlData=await r.json();tzMin=dlData.tz||0;syncTzSel();syncDlClients();syncDlSug();renderDnsLog()}}catch(e){}}
// Top queries card (overview) - busiest domains by total hits, Pi-hole style.
async function loadTopQ(){try{const r=await fetch('/querystats',{cache:'no-store'});if(!r.ok)return;const d=await r.json();
 const rows=(d.e||[]).map(x=>({d:x.d,n:(x.a||0)+(x.b||0)+(x.f||0)+(x.w||0),a:x.a||0,b:x.b||0,f:x.f||0,w:x.w||0})).filter(x=>x.n>0).sort((a,b)=>b.n-a.n).slice(0,10);
 const tb=$('topQ');tb.replaceChildren();
 if(!rows.length){tb.append(el('div','No queries yet.','empty'));return}
 const mx=Math.max(1,...rows.map(x=>x.n));
 for(const x of rows){const row=el('div',undefined,'tqrow'),trk=el('span',undefined,'tqtrack'),bar=el('i');
  bar.style.width=Math.max(1.5,x.n/mx*100)+'%';trk.append(bar);
  const n=el('span',fmt(x.n),'tqn');n.title=x.a+' allowed · '+x.b+' blocked · '+x.f+' failed'+(x.w?' · '+x.w+' rewritten':'');
  row.append(el('span',x.d,'tqname'),trk,n);tb.append(row)}}catch(e){}}
// DHCP lease table (settings > Network addressing) - router-style client list.
const fmtLeft=s=>{s=Math.max(0,s|0);const h=(s/3600)|0,m=((s%3600)/60)|0;return h?h+'h '+m+'m':m?m+'m '+(s%60)+'s':'<1m'};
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
   if(!l.static){const rn=el('button','Renew','hv-good');rn.onclick=()=>api('/dhcp/lease',{mac:l.mac,op:'renew'}).then(ok=>{if(ok)loadDhcp()});ac.append(rn)}
   if(l.res){const ur=el('button','Unreserve','danger');ur.onclick=()=>{if(confirm('Remove the reservation for '+l.mac+'?'))api('/dhcp/unreserve',{mac:l.mac}).then(ok=>{if(ok)loadDhcp()})};ac.append(ur)}
   else{const rl=el('button','Release','danger'),rv=el('button','Reserve','hv-accent');
    rl.onclick=()=>{if(confirm('Release '+l.ip+'? The client keeps its address until it renews, then may get a different one.'))api('/dhcp/lease',{mac:l.mac,op:'release'}).then(ok=>{if(ok)loadDhcp()})};
    rv.onclick=()=>{if(confirm('Reserve '+l.ip+' for '+l.mac+'? It will always get this address.'))api('/dhcp/reserve',{mac:l.mac,ip:l.ip}).then(ok=>{if(ok)loadDhcp()})};
    ac.append(rl,rv)}
   tr.append(ac);return tr}));
  $('dhcpEmpty').hidden=rows.length>0;
 }catch(e){}}
function utcLabel(m){const h=m/60,sign=m<0?'-':'+',a=Math.abs(h),hh=Math.floor(a),mm=Math.round((a-hh)*60);return 'UTC '+sign+String(hh).padStart(2,'0')+':'+String(mm).padStart(2,'0')}
function syncTzSel(){const s=$('tzOff');if(s&&String(s.value)!==String(tzMin)){for(const o of s.options)if(+o.value===tzMin){s.value=o.value;break}}if($('tzLabel'))$('tzLabel').textContent=utcLabel(tzMin)}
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
  const o=el('option','UTC '+sign+String(hh).padStart(2,'0')+':'+String(mm).padStart(2,'0')+' '+city);o.value=m;s.append(o)}
 s.value=String(tzMin);$('tzLabel').textContent=utcLabel(tzMin);s.onchange=()=>{tzMin=+s.value;$('tzLabel').textContent=utcLabel(tzMin);api('/settz',{off:s.value})}})();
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
 tb.replaceChildren(...disp.map(r=>{const tr=el('tr'),[cls,lab]=QS_CATS[r.k],qt=el('td',qtypeName(r.e.q),'mono'),hits=el('td',undefined,'n');
  qt.title='qtype '+r.e.q;hits.append(el('b',fmt(r.n),cls),document.createTextNode(' '),el('span',lab,'hint'));
  tr.append(el('td',r.e.d,'mono'),qt,el('td',r.e.ip,'mono'),hits);return tr}));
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
setInterval(()=>{if(document.body.dataset.auth==='out')return;if(curSec==='dnslog')loadDnsLog();else if(curSec==='qstats')loadQStats();else if(curSec==='overview')loadTopQ();else if(curSec==='settings'&&last&&last.dhcp)loadDhcp()},3000);
</script></body></html>)HTML";

}  // namespace dashboard_page
