#!/usr/bin/env python3
"""Local web dashboard for MCP server activity recorded by mcp_proxy.py.

Serves a single-page activity view on http://127.0.0.1:8787 by default,
reading the JSONL log at ~/.local/share/opencode/mcp-activity/events.jsonl.

Usage:
    python3 scripts/mcp_watch.py [--host 127.0.0.1] [--port 8787] [--log PATH]
"""

from __future__ import annotations

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DEFAULT_LOG = Path.home() / ".local/share/opencode/mcp-activity/events.jsonl"
TAIL_BYTES = 4 * 1024 * 1024

PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP Activity — ctf-skills</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
--ok:#3fb950;--err:#f85149;--accent:#58a6ff;--warn:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.45;padding:18px}
h1{font-size:1.35rem;font-weight:650}
header{display:flex;flex-wrap:wrap;align-items:baseline;gap:14px;margin-bottom:14px}
header .sub{color:var(--muted);font-size:.85rem}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 14px;min-width:170px}
.card .name{font-weight:600;margin-bottom:4px;display:flex;align-items:center;gap:8px}
.dot{width:8px;height:8px;border-radius:50%;background:#484f58;display:inline-block}
.dot.live{background:var(--ok);box-shadow:0 0 6px var(--ok)}
.card .nums{color:var(--muted);font-size:.82rem}
.card .nums b{color:var(--text)}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:10px}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-size:13px}
input{min-width:260px}
button{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 12px;cursor:pointer}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden}
th,td{padding:6px 9px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:.78rem;text-transform:uppercase;letter-spacing:.04em;position:sticky;top:0;background:var(--panel)}
tr:last-child td{border-bottom:none}
td.time{color:var(--muted);white-space:nowrap;font-variant-numeric:tabular-nums}
td.kind{white-space:nowrap}
td.tool{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
td.preview{color:var(--muted);max-width:640px;overflow-wrap:anywhere;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.ok{color:var(--ok)} .bad{color:var(--err)} .muted{color:var(--muted)}
.badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;border:1px solid var(--border)}
.b-start{border-color:#2f81f7;color:#79c0ff}
.b-end{border-color:#3fb950;color:#3fb950}
.b-err{border-color:#f85149;color:#f85149}
.b-reply{color:var(--muted)}
footer{color:var(--muted);font-size:.78rem;margin-top:12px}
#status{color:var(--muted);font-size:.8rem;margin-left:auto}
</style></head><body>
<header>
  <h1>MCP Activity</h1>
  <span class="sub">log: <code id="logpath"></code></span>
  <span id="status">connecting…</span>
</header>
<div class="cards" id="cards"></div>
<div class="toolbar">
  <input id="q" placeholder="filter text (tool, args, preview, server)…" autocomplete="off">
  <select id="server"><option value="">all servers</option></select>
  <button id="clear">clear filter</button>
  <span class="muted" id="count"></span>
</div>
<table><thead><tr>
  <th>Time</th><th>Server</th><th>Kind</th><th>Tool / Method</th><th>OK</th><th>ms</th><th>Preview / Args</th>
</tr></thead><tbody id="rows"></tbody></table>
<footer>Proxies append JSONL events via <code>scripts/mcp_proxy.py</code>; this page polls every 1.5 s. Flags are redacted to &lt;FLAG&gt; by the proxy.</footer>
<script>
const $=s=>document.querySelector(s);
let lastEvents=[]; let selServers=new Set();
function esc(s){return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
function fmtTs(ts){const d=new Date(ts*1000);return d.toLocaleTimeString([], {hour12:false})+'.'+String(d.getMilliseconds()).padStart(3,'0');}
function kindBadge(e){
  if(e.kind==='call_start') return '<span class="badge b-start">call_start</span>';
  if(e.kind==='call_end') return '<span class="badge '+(e.ok?'b-end':'b-err')+'">'+(e.ok?'call_end':'call_err')+'</span>';
  if(e.kind==='reply') return '<span class="badge b-reply">reply</span>';
  if(e.kind==='proxy_start') return '<span class="badge b-reply">proxy_start</span>';
  if(e.kind==='proxy_exit') return '<span class="badge b-reply">proxy_exit</span>';
  return '<span class="badge b-reply">'+esc(e.kind||'?')+'</span>';
}
function render(data){
  const evs=data.events||[];
  lastEvents=evs;
  $('#logpath').textContent=data.log||'';
  const stats=data.stats||{};
  $('#cards').innerHTML=Object.entries(stats).map(([name,s])=>{
    const live=(Date.now()/1000 - (s.last||0)) < 60;
    return `<div class="card"><div class="name"><span class="dot ${live?'live':''}"></span>${esc(name)}</div>
      <div class="nums">calls <b>${s.calls||0}</b> · err <b class="${s.errors?'bad':''}">${s.errors||0}</b> · avg <b>${s.avg_ms||0}</b> ms · last ${s.last?fmtTs(s.last):'—'}</div></div>`;
  }).join('')||'<div class="muted">No events yet. Restart OpenCode to use the wrapped MCP servers, or run the proxy manually.</div>';
  const sel=$('#server'); const cur=sel.value; const names=new Set(evs.map(e=>e.server).filter(Boolean));
  const opts=['<option value="">all servers</option>',...[...names].sort().map(n=>`<option ${n===cur?'selected':''} value="${esc(n)}">${esc(n)}</option>`)];
  sel.innerHTML=opts.join('');
  const q=$('#q').value.trim().toLowerCase();
  const rows=evs.slice().reverse().filter(e=>{
    if(cur && e.server!==cur) return false;
    if(!q) return true;
    return JSON.stringify(e).toLowerCase().includes(q);
  }).slice(0,400);
  $('#count').textContent=`${rows.length} shown / ${evs.length} loaded`;
  $('#rows').innerHTML=rows.map(e=>{
    const ok=(e.kind==='call_end'||e.kind==='reply')?(e.ok?'<span class="ok">yes</span>':'<span class="bad">no</span>'):'';
    const ms=(e.duration_ms!==undefined)?e.duration_ms:'';
    const tool=e.tool||e.method||'';
    const prev=e.preview||e.args||e.summary||e.command||'';
    return `<tr><td class="time">${fmtTs(e.ts||0)}</td><td>${esc(e.server||'')}</td><td class="kind">${kindBadge(e)}</td>
      <td class="tool">${esc(tool)}</td><td>${ok}</td><td>${ms}</td><td class="preview">${esc(prev)}</td></tr>`;
  }).join('')||'<tr><td colspan="7" class="muted">no matching events</td></tr>';
}
async function poll(){
  try{
    const r=await fetch('/api/activity?limit=300',{cache:'no-store'});
    const data=await r.json();
    render(data);
    $('#status').textContent='live · '+new Date().toLocaleTimeString();
  }catch(e){ $('#status').textContent='disconnected: '+e; }
}
$('#q').addEventListener('input',()=>poll());
$('#server').addEventListener('change',()=>poll());
$('#clear').addEventListener('click',()=>{$('#q').value='';$('#server').value='';poll();});
poll(); setInterval(poll,1500);
</script></body></html>
"""


def load_events(log_path: str | Path, limit: int = 300) -> list[dict]:
    path = Path(log_path).expanduser()
    if not path.is_file():
        return []
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            if size > TAIL_BYTES:
                fh.seek(size - TAIL_BYTES)
            data = fh.read()
    except OSError:
        return []
    events: list[dict] = []
    for raw in data.splitlines():
        try:
            event = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events[-limit:] if limit > 0 else events


def summarize(events: list[dict]) -> dict:
    stats: dict[str, dict] = {}
    for event in events:
        name = str(event.get("server") or "unknown")
        row = stats.setdefault(name, {"calls": 0, "ok": 0, "errors": 0,
                                     "total_ms": 0, "last": 0, "last_kind": ""})
        ts = float(event.get("ts") or 0)
        if ts >= row["last"]:
            row["last"] = ts
            row["last_kind"] = str(event.get("kind") or "")
        if event.get("kind") == "call_end":
            row["calls"] += 1
            row["total_ms"] += int(event.get("duration_ms") or 0)
            if event.get("ok"):
                row["ok"] += 1
            else:
                row["errors"] += 1
    for row in stats.values():
        row["avg_ms"] = round(row["total_ms"] / row["calls"]) if row["calls"] else 0
        row["last"] = round(row["last"], 3) if row["last"] else 0
    return stats


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):  # quiet polling noise
        return

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return
        if parsed.path == "/health":
            self._send(200, b'{"ok":true}\n', "application/json")
            return
        if parsed.path == "/api/activity":
            params = parse_qs(parsed.query)
            try:
                limit = max(1, min(int(params.get("limit", ["300"])[0]), 2000))
            except ValueError:
                limit = 300
            log_path = self.server.log_path  # type: ignore[attr-defined]
            events = load_events(log_path, limit)
            payload = {
                "log": str(log_path),
                "size": Path(log_path).stat().st_size if Path(log_path).is_file() else 0,
                "generated": round(time.time(), 3),
                "stats": summarize(events),
                "events": events,
            }
            self._send(200, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")
            return
        self._send(404, b'{"error":"not found"}\n', "application/json")


def make_server(host: str, port: int, log_path: str | Path) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.log_path = Path(log_path).expanduser()  # type: ignore[attr-defined]
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local MCP activity dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--log", default=str(DEFAULT_LOG))
    args = parser.parse_args(argv)
    httpd = make_server(args.host, args.port, args.log)
    url = f"http://{args.host}:{httpd.server_address[1]}/"
    print(f"MCP activity dashboard: {url} (log: {Path(args.log).expanduser()})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
