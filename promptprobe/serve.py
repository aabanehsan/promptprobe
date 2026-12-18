"""A small local dashboard over a folder of promptprobe JSON reports.

Read-only and offline: it serves one HTML page and one JSON endpoint built by
``promptprobe.history``. Nothing is written, no network calls are made and the
page loads no external scripts or fonts.

It binds to 127.0.0.1 by default. Reports contain model output, so pass
``--host`` something else only if you mean it.

    GET /              the dashboard page
    GET /api/history   the history JSON (optional ?target=... filter)
    GET /healthz       "ok"
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .history import load_history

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
</style></head><body>
<h1><span>$</span> promptprobe history</h1>
<div class="sub" id="sub">loading...</div>
<div class="row"><select id="target"><option value="">all targets</option></select>
<input id="q" placeholder="filter tests" aria-label="filter tests">
<select id="tr"><option value="">any trend</option><option>worse</option><option>better</option><option>flat</option><option>new</option></select></div>
<h2>resistance score per run</h2><div class="card"><svg id="chart" role="img" aria-label="resistance score per run"></svg></div>
<h2>runs</h2><div class="card scroll"><table id="runs"></table></div>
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
function draw(){
  targets();
  const n=data.runs.length;
  $("sub").textContent=n+" run(s), "+data.tests.length+" test(s)"+(data.skipped.length?", "+data.skipped.length+" file(s) skipped":"");
  chart(data.runs);
  const rt=$("runs");rt.replaceChildren(row(["started","target","score","vulnerable","file"],true));
  data.runs.forEach(r=>rt.appendChild(row([r.started_at||"-",r.target,r.resistance_score==null?"n/a":r.resistance_score+"%",r.vulnerable+"/"+r.total,r.path])));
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
$("target").onchange=load;$("q").oninput=()=>data&&draw();$("tr").onchange=()=>data&&draw();
load().catch(e=>{$("sub").textContent="failed to load: "+e});
</script></body></html>
"""


def make_handler(folder: Path):
    class Handler(BaseHTTPRequestHandler):
        server_version = "promptprobe"

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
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
