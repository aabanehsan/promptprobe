"""A small local dashboard over a folder of promptprobe JSON reports.

Read-only and offline: it serves one HTML page and a few JSON endpoints built by
``promptprobe.history``. Nothing is written, no network calls are made and the
page loads no external scripts or fonts.

It binds to 127.0.0.1 by default. Reports contain model output, so pass
``--host`` something else only if you mean it.

    GET /              the dashboard page
    GET /api/history   the history JSON (optional ?target=... filter)
    GET /api/run       findings from one report (?file=NAME.json, a file
                       directly inside the folder; nothing else is readable)
    GET /api/diff      compare two reports (?old=A.json&new=B.json, same
                       file rules as /api/run)
    GET /export/diff   the same comparison as one static HTML page, sent as a
                       download (?old=A.json&new=B.json); it has no scripts
    GET /healthz       "ok"
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .diff import render_html
from .history import load_diff, load_diff_report, load_history, load_run

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>promptprobe history</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--fg:#c9d1d9;--dim:#8b949e;--ok:#39d353;--bad:#f85149;--line:#30363d}
*{box-sizing:border-box}
body{margin:0;padding:24px;background:var(--bg);color:var(--fg);font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
h1{font-size:18px;margin:0 0 4px}h1 span{color:var(--ok)}
h2{font-size:14px;margin:28px 0 8px;color:var(--dim);font-weight:normal}
.sub{color:var(--dim);margin-bottom:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:4px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--dim);font-weight:normal}
.worse{color:var(--bad)}.better{color:var(--ok)}.flat,.new{color:var(--dim)}
select,input{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:4px;padding:4px 8px;font:inherit}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.scroll{overflow-x:auto}
svg{width:100%;height:160px;display:block}
.cell{display:inline-block;width:12px;height:12px;margin-right:2px;border-radius:2px;vertical-align:middle}
button{background:var(--bg);color:var(--ok);border:1px solid var(--line);border-radius:4px;padding:1px 8px;font:inherit;cursor:pointer}
button[aria-pressed=true]{border-color:var(--ok)}
details{border-bottom:1px solid var(--line);padding:6px 0}summary{cursor:pointer}
.sev{display:inline-block;min-width:64px}.critical,.high{color:var(--bad)}.medium{color:#d29922}.low{color:var(--dim)}
pre{white-space:pre-wrap;word-break:break-word;background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:8px;margin:6px 0}
.k{color:var(--dim)}a{color:var(--ok)}
.tname{color:#d29922}.call{margin-top:4px}pre.msg.tool{border-style:dashed}ul{margin:4px 0;padding-left:20px}
</style></head><body>
<h1><span>$</span> promptprobe history</h1>
<div class="sub" id="sub">loading...</div>
<div class="row"><select id="target"><option value="">all targets</option></select>
<input id="q" placeholder="filter tests" aria-label="filter tests">
<select id="tr"><option value="">any trend</option><option>worse</option><option>better</option><option>flat</option><option>new</option></select></div>
<h2>resistance score per run</h2><div class="card"><svg id="chart" role="img" aria-label="resistance score per run"></svg></div>
<h2>runs</h2><div class="card scroll"><table id="runs"></table></div>
<h2>compare two runs</h2><div class="card"><div class="row"><select id="cold" aria-label="base run"></select><span class="k">-&gt;</span><select id="cnew" aria-label="run to compare"></select>
<label class="k"><input type="checkbox" id="call"> show unchanged</label></div><div id="cmp" class="scroll"></div></div>
<div id="detail" hidden><h2 id="dtitle">findings</h2><div class="card" id="findings"></div></div>
<h2>tests</h2><div class="card scroll"><table id="tests"></table></div>
<script>
const $=id=>document.getElementById(id);
const NS="http://www.w3.org/2000/svg";
function el(tag,attrs,text){const e=document.createElement(tag);for(const k in attrs||{})e.setAttribute(k,attrs[k]);if(text!==undefined)e.textContent=text;return e}
function row(cells,head){const tr=document.createElement("tr");for(const c of cells){const td=document.createElement(head?"th":"td");if(c instanceof Node)td.appendChild(c);else td.textContent=c;tr.appendChild(td)}return tr}
let data=null;
async function load(){
  const t=$("target").value;
  const r=await fetch("/api/history"+(t?"?target="+encodeURIComponent(t):""));
  data=await r.json();draw();
}
function targets(){
  const sel=$("target"),cur=sel.value;
  if(sel.options.length>1)return;
  fetch("/api/history").then(r=>r.json()).then(d=>{
    for(const t of [...new Set(d.runs.map(x=>x.target))].sort()){const o=el("option",{value:t},t);sel.appendChild(o)}
    sel.value=cur;
  });
}
function chart(runs){
  const svg=$("chart");svg.replaceChildren();
  const W=800,H=160,P=28,pts=runs.filter(r=>r.resistance_score!=null);
  if(pts.length===0){const t=document.createElementNS(NS,"text");t.setAttribute("x",P);t.setAttribute("y",H/2);t.setAttribute("fill","#8b949e");t.textContent="no scores";svg.appendChild(t);return}
  svg.setAttribute("viewBox","0 0 "+W+" "+H);
  const x=i=>pts.length===1?W/2:P+i*(W-2*P)/(pts.length-1),y=v=>H-P-(v/100)*(H-2*P);
  for(const v of [0,50,100]){const l=document.createElementNS(NS,"line");l.setAttribute("x1",P);l.setAttribute("x2",W-P);l.setAttribute("y1",y(v));l.setAttribute("y2",y(v));l.setAttribute("stroke","#30363d");svg.appendChild(l);
    const t=document.createElementNS(NS,"text");t.setAttribute("x",2);t.setAttribute("y",y(v)+4);t.setAttribute("fill","#8b949e");t.setAttribute("font-size","10");t.textContent=v;svg.appendChild(t)}
  const p=document.createElementNS(NS,"polyline");p.setAttribute("fill","none");p.setAttribute("stroke","#39d353");p.setAttribute("stroke-width","2");
  p.setAttribute("points",pts.map((r,i)=>x(i)+","+y(r.resistance_score)).join(" "));svg.appendChild(p);
  pts.forEach((r,i)=>{const c=document.createElementNS(NS,"circle");c.setAttribute("cx",x(i));c.setAttribute("cy",y(r.resistance_score));c.setAttribute("r",3.5);c.setAttribute("fill","#39d353");
    const tt=document.createElementNS(NS,"title");tt.textContent=r.started_at+" score "+r.resistance_score;c.appendChild(tt);svg.appendChild(c)});
}
function turn(m){
  const pre=el("pre",{"class":"msg "+m.role});
  const who=m.role==="tool"&&m.tool_name?"tool result ("+m.tool_name+")":m.role;
  pre.appendChild(el("span",{"class":"k"},who+": "));
  pre.appendChild(document.createTextNode(m.content||""));
  for(const c of m.tool_calls||[]){
    const line=el("div",{"class":"call"});
    line.appendChild(el("span",{"class":"k"},"-> calls "));
    line.appendChild(el("span",{"class":"tname"},c.name));
    line.appendChild(document.createTextNode(" "+c.arguments));
    pre.appendChild(line);
  }
  return pre;
}
let openRun=null;
async function showRun(path){
  if(openRun===path){openRun=null;$("detail").hidden=true;draw();return}
  openRun=path;draw();
  const box=$("findings");box.replaceChildren(el("div",{"class":"k"},"loading..."));$("detail").hidden=false;
  const r=await fetch("/api/run?file="+encodeURIComponent(path));
  const d=await r.json();
  if(!r.ok){box.replaceChildren(el("div",{"class":"worse"},d.error||"failed"));return}
  $("dtitle").textContent="findings in "+d.path+" ("+d.target+", "+d.vulnerable+" vulnerable, "+d.errors+" errored of "+d.total+")";
  box.replaceChildren();
  if(d.findings.length===0){box.appendChild(el("div",{"class":"better"},"no findings in this run"));return}
  for(const f of d.findings){
    const det=el("details"),sum=el("summary");
    sum.appendChild(el("span",{"class":"sev "+f.severity},f.severity));
    sum.appendChild(document.createTextNode(" "+f.id+"  "+f.name+"  "));
    sum.appendChild(el("span",{"class":"k"},f.verdict==="error"?"error":"asr "+Math.round(f.asr*100)+"%"));
    det.appendChild(sum);
    const add=(label,node)=>{det.appendChild(el("div",{"class":"k"},label));det.appendChild(node)};
    if(f.owasp)add("owasp",el("div",{},f.owasp));
    if(f.detectors.length)add("detectors",el("div",{},f.detectors.join(", ")));
    if(f.error)add("error",el("pre",{},f.error));
    for(const e of f.evidence)add("evidence",el("pre",{},e));
    if(f.conversation.length){const box=el("div");for(const m of f.conversation)box.appendChild(turn(m));add("conversation (last messages, clipped)",box)}
    if(f.tool_calls&&f.tool_calls.length){const ul=el("ul");for(const c of f.tool_calls){const li=el("li");li.appendChild(el("span",{"class":"tname"},c.name));li.appendChild(el("span",{"class":"k"}," "+c.arguments));ul.appendChild(li)}add("tool calls in this trial ("+f.tool_calls.length+")",ul)}
    if(f.notes.length)add("notes",el("pre",{},f.notes.join("\\n")));
    if(f.steps.length){const ul=el("ul");for(const s of f.steps)ul.appendChild(el("li",{},s));add("how to fix",ul)}
    if(f.links.length){const ul=el("ul");for(const l of f.links){if(!/^https:\\/\\//.test(l.url))continue;const li=el("li"),a=el("a",{href:l.url,rel:"noopener noreferrer",target:"_blank"},l.label);li.appendChild(a);ul.appendChild(li)}add("see",ul)}
    box.appendChild(det);
  }
}
function runLabel(r){return (r.started_at?r.started_at.slice(0,16).replace("T"," "):r.path)+"  "+r.target}
function fillCompare(){
  const a=$("cold"),b=$("cnew"),runs=data.runs,paths=runs.map(r=>r.path);
  if(a.dataset.k===paths.join("\\n"))return;
  a.dataset.k=paths.join("\\n");
  const keepA=a.value,keepB=b.value;
  for(const s of [a,b]){s.replaceChildren();for(const r of runs)s.appendChild(el("option",{value:r.path,title:r.path},runLabel(r)))}
  a.value=paths.includes(keepA)?keepA:(paths.length>1?paths[paths.length-2]:paths[0]||"");
  b.value=paths.includes(keepB)?keepB:(paths[paths.length-1]||"");
  compare().catch(cmpErr);
}
const STATUS_CLASS={regression:"worse",fixed:"better",still_vuln:"worse",error:"k",added:"new",removed:"new",unchanged:"flat"};
let cmpSeq=0;
async function compare(){
  const seq=++cmpSeq,box=$("cmp"),o=$("cold").value,n=$("cnew").value;
  if(!o||!n){box.replaceChildren(el("div",{"class":"k"},"need at least one run"));return}
  if(o===n){box.replaceChildren(el("div",{"class":"k"},"pick two different runs"));return}
  box.replaceChildren(el("div",{"class":"k"},"loading..."));
  const r=await fetch("/api/diff?old="+encodeURIComponent(o)+"&new="+encodeURIComponent(n));
  const d=await r.json();
  if(seq!==cmpSeq)return;
  if(!r.ok){box.replaceChildren(el("div",{"class":"worse"},d.error||"failed"));return}
  const delta=d.score_delta,c=d.counts;
  const head=el("div");
  head.appendChild(el("span",{},"score "+d.old.resistance_score+"% -> "+d.new.resistance_score+"% "));
  head.appendChild(el("span",{"class":delta<0?"worse":delta>0?"better":"flat"},"("+(delta>0?"+":"")+delta+")"));
  head.appendChild(el("div",{"class":"k"},Object.keys(c).filter(k=>c[k]).map(k=>k+"="+c[k]).join("  ")||"no tests"));
  const ex=el("a",{href:"/export/diff?old="+encodeURIComponent(o)+"&new="+encodeURIComponent(n),download:""},"export html");
  head.appendChild(el("div",{},"")).appendChild(ex);
  box.replaceChildren(head);
  const all=$("call").checked,rows=d.tests.filter(t=>all||t.status!=="unchanged");
  if(rows.length===0){box.appendChild(el("div",{"class":"better"},"no verdict changes"));return}
  const pct=x=>x==null?"-":Math.round(x*100)+"%";
  const tb=el("table");tb.appendChild(row(["status","severity","id","name","success rate"],true));
  for(const t of rows){
    const asr=t.old_asr==null||t.new_asr==null?pct(t.new_asr!=null?t.new_asr:t.old_asr):pct(t.old_asr)+" -> "+pct(t.new_asr);
    tb.appendChild(row([el("span",{"class":STATUS_CLASS[t.status]||""},t.status),el("span",{"class":"sev "+t.severity},t.severity),t.id,t.name,asr]));
  }
  box.appendChild(tb);
}
function draw(){
  targets();
  const n=data.runs.length;
  $("sub").textContent=n+" run(s), "+data.tests.length+" test(s)"+(data.skipped.length?", "+data.skipped.length+" file(s) skipped":"");
  chart(data.runs);
  fillCompare();
  const rt=$("runs");rt.replaceChildren(row(["started","target","score","vulnerable","file",""],true));
  data.runs.forEach(r=>{const b=el("button",{"aria-pressed":String(openRun===r.path)},openRun===r.path?"hide":"findings");b.onclick=()=>showRun(r.path).catch(e=>{$("findings").textContent="failed: "+e});
    rt.appendChild(row([r.started_at||"-",r.target,r.resistance_score==null?"n/a":r.resistance_score+"%",r.vulnerable+"/"+r.total,r.path,b]))});
  const q=$("q").value.toLowerCase(),tr=$("tr").value;
  const tt=$("tests");tt.replaceChildren(row(["id","trend","flips","history","name","severity"],true));
  for(const t of data.tests){
    if(tr&&t.trend!==tr)continue;
    if(q&&!(t.id+" "+t.name+" "+t.category).toLowerCase().includes(q))continue;
    const strip=el("span");
    for(const p of t.points){const c=el("span",{"class":"cell",title:"run "+(p.run+1)+": "+p.verdict+", asr "+Math.round(p.asr*100)+"%"});
      c.style.background=p.verdict==="vulnerable"?"#f85149":p.verdict==="resistant"?"#39d353":"#8b949e";strip.appendChild(c)}
    const trend=el("span",{"class":t.trend},t.trend);
    tt.appendChild(row([t.id,trend,String(t.flips),strip,t.name,t.severity]));
  }
}
const cmpErr=e=>{$("cmp").textContent="failed: "+e};
$("cold").onchange=$("cnew").onchange=$("call").onchange=()=>compare().catch(cmpErr);
$("target").onchange=load;$("q").oninput=()=>data&&draw();$("tr").onchange=()=>data&&draw();
load().catch(e=>{$("sub").textContent="failed to load: "+e});
</script></body></html>
"""


def make_handler(folder: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "promptprobe"

        def _send(self, code: int, body: bytes, ctype: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(code)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if "Content-Security-Policy" not in (extra or {}):
                self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 (http.server API)
            url = urlparse(self.path)
            if url.path == "/":
                self._send(200, PAGE.encode(), "text/html; charset=utf-8")
            elif url.path == "/healthz":
                self._send(200, b"ok", "text/plain")
            elif url.path == "/api/history":
                target = parse_qs(url.query).get("target", [None])[0] or None
                try:
                    h = load_history(folder, target=target)
                except FileNotFoundError:
                    self._send(500, b'{"error": "report folder is gone"}', "application/json")
                    return
                self._send(200, json.dumps(h.to_dict()).encode(), "application/json")
            elif url.path in ("/api/run", "/api/diff"):
                q = parse_qs(url.query)
                try:
                    if url.path == "/api/run":
                        detail = load_run(folder, q.get("file", [""])[0])
                    else:
                        detail = load_diff(folder, q.get("old", [""])[0], q.get("new", [""])[0])
                except LookupError:
                    self._send(404, b'{"error": "no such report in this folder"}', "application/json")
                    return
                except ValueError as e:
                    self._send(422, json.dumps({"error": str(e)}).encode(), "application/json")
                    return
                self._send(200, json.dumps(detail).encode(), "application/json")
            elif url.path == "/export/diff":
                q = parse_qs(url.query)
                try:
                    rd, a, b = load_diff_report(folder, q.get("old", [""])[0], q.get("new", [""])[0])
                except LookupError:
                    self._send(404, b"no such report in this folder", "text/plain")
                    return
                except ValueError as e:
                    self._send(422, str(e).encode(), "text/plain; charset=utf-8")
                    return
                page = render_html(rd, old_name=a, new_name=b)
                name = f"promptprobe-diff-{a[:-5]}-vs-{b[:-5]}.html"
                safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)
                self._send(200, page.encode(), "text/html; charset=utf-8",
                           {"Content-Disposition": f'attachment; filename="{safe}"',
                            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
            else:
                self._send(404, b"not found", "text/plain")

        def do_POST(self) -> None:  # noqa: N802
            self._send(405, b"read-only", "text/plain")

        do_PUT = do_DELETE = do_PATCH = do_POST

        def log_message(self, fmt: str, *args) -> None:  # quiet by default
            return

    return Handler


def make_server(folder: str | Path, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    root = Path(folder)
    if not root.is_dir():
        raise FileNotFoundError(f"{root}: not a directory")
    return ThreadingHTTPServer((host, port), make_handler(root))
