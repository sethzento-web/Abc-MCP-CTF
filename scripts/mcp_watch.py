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
import sqlite3
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

DEFAULT_LOG = Path.home() / ".local/share/opencode/mcp-activity/events.jsonl"
DEFAULT_DB = Path.home() / ".local/share/opencode/opencode.db"
TAIL_BYTES = 4 * 1024 * 1024

try:
    from mcp_proxy import redact as _redact_text
except Exception:  # pragma: no cover - fallback when imported differently
    import re as _re

    def _redact_text(text: str, limit: int = 200) -> str:
        text = _re.sub(r"[A-Za-z0-9_]{2,}\{[^{}\s]{3,}\}", "<FLAG>", text)
        return text[:limit] + (f"...(+{len(text) - limit})" if len(text) > limit else "")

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
header nav a{color:var(--accent);text-decoration:none;margin-right:12px;font-size:.9rem}
header nav a.active{color:var(--text);font-weight:600;text-decoration:underline}
.alerts{display:flex;flex-direction:column;gap:6px;margin-bottom:12px}
.alert{border:1px solid var(--warn);border-radius:6px;padding:7px 10px;background:rgba(210,153,34,.08);font-size:.84rem;color:#f0d58c}
.alert.critical{border-color:var(--err);background:rgba(248,81,73,.10);color:#ffdcd7}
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
  <nav><a class="active" href="/">MCP Activity</a><a href="/agents">Agents &amp; Subagents</a></nav>
  <span class="sub">log: <code id="logpath"></code></span>
  <span id="status">connecting…</span>
</header>
<div class="alerts" id="alerts"></div>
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
  const alerts=data.alerts||[];
  $('#alerts').innerHTML=alerts.slice(0,8).map(a=>{
    const sev=(a.severity||'warning');
    return `<div class="alert ${esc(sev)}"><b>${esc(sev.toUpperCase())}</b> ${esc(a.message||'')}</div>`;
  }).join('')+(alerts.length>8?`<div class="alert">+${alerts.length-8} more alert(s)</div>`:'');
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


AGENTS_PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Agents &amp; Subagents — ctf-skills</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;
--ok:#3fb950;--err:#f85149;--accent:#58a6ff;--warn:#d29922}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.45;padding:18px}
h1{font-size:1.35rem;font-weight:650}
header{display:flex;flex-wrap:wrap;align-items:baseline;gap:14px;margin-bottom:14px}
header .sub{color:var(--muted);font-size:.85rem}
header nav a{color:var(--accent);text-decoration:none;margin-right:12px;font-size:.9rem}
header nav a.active{color:var(--text);font-weight:600;text-decoration:underline}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:14px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:10px 14px;min-width:150px}
.card .v{font-size:1.35rem;font-weight:650}
.card .l{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.04em}
h2{font-size:1.02rem;margin:18px 0 8px}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:8px}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 10px;font-size:13px}
input{min-width:240px}
button{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 12px;cursor:pointer}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden}
th,td{padding:6px 9px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:.78rem;text-transform:uppercase;letter-spacing:.04em}
tr:last-child td{border-bottom:none}
.dot{width:8px;height:8px;border-radius:50%;background:#484f58;display:inline-block}
.dot.live{background:var(--ok);box-shadow:0 0 6px var(--ok)}
.muted{color:var(--muted)} .small{font-size:11px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.tt{font-weight:550}
.sub-ind{color:var(--muted)}
.badge{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;border:1px solid var(--border)}
.ok{color:var(--ok)} .bad{color:var(--err)} .warn{color:var(--warn)}
footer{color:var(--muted);font-size:.78rem;margin-top:14px}
</style></head><body>
<header>
  <h1>Agents &amp; Subagents</h1>
  <nav><a href="/">MCP Activity</a><a class="active" href="/agents">Agents &amp; Subagents</a></nav>
  <span class="sub">db: <code id="dbpath"></code></span>
  <span id="status">connecting…</span>
</header>
<div class="cards" id="cards"></div>
<h2>Sessions <span class="muted small" id="scount"></span></h2>
<div class="toolbar">
  <input id="q" placeholder="filter title, agent, id, model…" autocomplete="off">
  <select id="agent"><option value="">all agents</option></select>
  <button id="clear">clear</button>
</div>
<table><thead><tr>
  <th></th><th>Title / Session</th><th>Agent</th><th>Model</th><th>Msgs</th><th>Tools</th><th>Tokens in/out</th><th>Updated</th>
</tr></thead><tbody id="srows"></tbody></table>
<h2>Recent tool calls <span class="muted small" id="tcount"></span></h2>
<table><thead><tr>
  <th>Time</th><th>Agent</th><th>Tool</th><th>Status</th><th>Session</th><th>Input preview</th>
</tr></thead><tbody id="trows"></tbody></table>
<footer>Reads OpenCode's local SQLite store (read-only); updates every 3 s. Token counts are session cumulative; live = activity in the last 5 minutes.</footer>
<script>
const $=s=>document.querySelector(s);
function esc(x){return String(x??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
function fmtNum(n){n=Number(n||0);if(n>=1e9)return (n/1e9).toFixed(2)+'B';if(n>=1e6)return (n/1e6).toFixed(2)+'M';if(n>=1e3)return (n/1e3).toFixed(1)+'k';return String(n);}
function fmtClock(ms){if(!ms)return '—';const d=new Date(ms);return d.toLocaleTimeString([], {hour12:false});}
function rel(ms){if(!ms)return '—';const s=Math.max(0,Math.round((Date.now()-ms)/1000));if(s<60)return s+'s ago';if(s<3600)return Math.round(s/60)+'m ago';if(s<86400)return Math.round(s/3600)+'h ago';return Math.round(s/86400)+'d ago';}
function statusClass(st){const s=(st||'').toLowerCase();if(s.includes('err')||s.includes('fail')||s.includes('abort'))return 'bad';if(s.includes('run')||s.includes('stream'))return 'warn';if(s.includes('complet')||s.includes('success'))return 'ok';return 'muted';}
let last=null;
function render(data){
  last=data;
  $('#dbpath').textContent=data.db||'';
  const st=data.stats||{};
  $('#cards').innerHTML=[
    ['Sessions', st.sessions||0, `${st.roots||0} leaders · ${st.subagents||0} subagents`],
    ['Active <5m', st.active_5m||0, 'recent activity'],
    ['Messages', fmtNum(st.messages||0), 'in selected sessions'],
    ['Tool calls', fmtNum(st.tool_calls||0), 'all tools'],
    ['Tokens', `${fmtNum(st.tokens_input||0)} / ${fmtNum(st.tokens_output||0)}`, 'input / output'],
  ].map(([l,v,sub])=>`<div class="card"><div class="l">${esc(l)}</div><div class="v">${esc(v)}</div><div class="muted small">${esc(sub)}</div></div>`).join('');
  const sessions=data.sessions||[];
  const agents=[...new Set(sessions.map(s=>s.agent).filter(Boolean))].sort();
  const sel=$('#agent'), cur=sel.value;
  sel.innerHTML='<option value="">all agents</option>'+agents.map(a=>`<option ${a===cur?'selected':''} value="${esc(a)}">${esc(a)}</option>`).join('');
  const q=$('#q').value.trim().toLowerCase();
  const filtered=sessions.filter(s=>{
    if(cur && s.agent!==cur) return false;
    if(!q) return true;
    return (s.title+' '+s.agent+' '+s.id+' '+s.model).toLowerCase().includes(q);
  });
  const byId=Object.fromEntries(filtered.map(s=>[s.id,s]));
  const kids={}, roots=[];
  for(const s of filtered){
    if(s.parent_id && byId[s.parent_id]) (kids[s.parent_id] = kids[s.parent_id]||[]).push(s);
    else roots.push(s);
  }
  const byUpd=(a,b)=>b.updated-a.updated;
  roots.sort(byUpd); Object.values(kids).forEach(k=>k.sort(byUpd));
  const rows=[];
  for(const r of roots){ (function walk(s,depth){rows.push({s,depth}); for(const k of (kids[s.id]||[])) walk(k,depth+1);})(r,0); }
  $('#scount').textContent=`${rows.length} shown / ${sessions.length} loaded`;
  $('#srows').innerHTML=rows.map(({s,depth})=>`<tr>
    <td><span class="dot ${s.live?'live':''}" title="${s.live?'active in last 5m':''}"></span></td>
    <td style="padding-left:${10+14*depth}px">${depth?'<span class="sub-ind">↳ </span>':''}<span class="tt">${esc(s.title)}</span>
      <div class="muted small mono">${esc(s.id)}</div></td>
    <td><span class="badge">${esc(s.agent||'—')}</span></td>
    <td class="mono">${esc(s.model||'')}</td>
    <td>${s.messages||0}</td><td>${s.tools||0}</td>
    <td class="mono">${fmtNum(s.tokens_input)} / ${fmtNum(s.tokens_output)}</td>
    <td title="${esc(fmtClock(s.updated))}">${rel(s.updated)}</td></tr>`).join('')||'<tr><td colspan="8" class="muted">no sessions match</td></tr>';
  const tools=data.recent_tools||[];
  $('#tcount').textContent=`${tools.length} recent`;
  $('#trows').innerHTML=tools.map(t=>`<tr>
    <td title="${esc(fmtClock(t.time))}">${rel(t.time)}</td>
    <td><span class="badge">${esc(t.agent||'—')}</span></td>
    <td class="mono">${esc(t.tool)}</td>
    <td class="${statusClass(t.status)}">${esc(t.status||'—')}</td>
    <td class="small">${esc((t.title||'').slice(0,70))}</td>
    <td class="mono small muted">${esc(t.preview||'')}</td></tr>`).join('')||'<tr><td colspan="6" class="muted">no tool calls</td></tr>';
}
async function poll(){
  try{
    const r=await fetch('/api/agents?days=7&limit=400',{cache:'no-store'});
    const data=await r.json();
    if(data.error){$('#status').textContent='error: '+data.error;return;}
    render(data);
    $('#status').textContent='live · '+new Date().toLocaleTimeString();
  }catch(e){$('#status').textContent='disconnected: '+e;}
}
$('#q').addEventListener('input',()=>last&&render(last));
$('#agent').addEventListener('change',()=>last&&render(last));
$('#clear').addEventListener('click',()=>{$('#q').value='';$('#agent').value='';poll();});
poll(); setInterval(poll,3000);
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


def detect_alerts(events: list[dict], *, repeat_threshold: int = 6,
                  repeat_window_s: float = 300.0, error_threshold: int = 3,
                  pending_after_s: float = 90.0,
                  now: float | None = None) -> list[dict]:
    """Detect likely agent loops, error streaks, and stalled MCP calls.

    Events are the compact records emitted by ``mcp_proxy.py``.  The function
    is intentionally conservative: it flags repeated identical calls within a
    sliding window, repeated consecutive failures of one tool, and calls that
    have started but not ended after ``pending_after_s`` seconds.
    """
    alerts: list[dict] = []
    ordered = sorted(
        ((float(e.get("ts") or 0), i, e) for i, e in enumerate(events)
         if isinstance(e, dict)),
        key=lambda item: (item[0], item[1]),
    )
    calls: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    error_streak: dict[tuple[str, str], int] = defaultdict(int)
    error_alerted: set[tuple[str, str]] = set()
    pending: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    for ts, _idx, event in ordered:
        kind = event.get("kind")
        server = str(event.get("server") or "unknown")
        tool = str(event.get("tool") or event.get("method") or "?")
        key = (server, tool)
        if kind == "call_start":
            signature = (server, tool, str(event.get("args") or ""))
            calls[signature].append(ts)
            pending[key].append(ts)
        elif kind == "call_end":
            if pending[key]:
                pending[key].popleft()
            if event.get("ok"):
                error_streak[key] = 0
                error_alerted.discard(key)
            else:
                error_streak[key] += 1
                if (error_streak[key] >= max(1, error_threshold)
                        and key not in error_alerted):
                    error_alerted.add(key)
                    alerts.append({
                        "type": "repeated_error",
                        "severity": "warning",
                        "server": server,
                        "tool": tool,
                        "count": error_streak[key],
                        "last_ts": ts,
                        "message": (
                            f"{error_streak[key]} consecutive failed calls to "
                            f"{tool} on {server}; inspect the error or change approach"
                        ),
                    })

    threshold = max(1, int(repeat_threshold))
    window = float(repeat_window_s)
    for (server, tool, args), times in calls.items():
        times.sort()
        if window > 0:
            left = 0
            best = 0
            best_end = times[-1] if times else 0.0
            for right, stamp in enumerate(times):
                while stamp - times[left] > window:
                    left += 1
                count = right - left + 1
                if count > best:
                    best = count
                    best_end = stamp
        else:
            best = len(times)
            best_end = times[-1] if times else 0.0
        if best >= threshold:
            severity = "critical" if best >= max(threshold * 3, 20) else "warning"
            alerts.append({
                "type": "repeated_call",
                "severity": severity,
                "server": server,
                "tool": tool,
                "args": _redact_text(args, 120),
                "count": best,
                "window_s": window if window > 0 else None,
                "last_ts": best_end,
                "message": (
                    f"{best} identical calls to {tool} on {server} within "
                    f"{int(window) if window > 0 else 'any'}s; possible loop - pivot or report blocker"
                ),
            })

    now_ts = time.time() if now is None else float(now)
    limit_age = float(pending_after_s)
    if limit_age > 0:
        for (server, tool), starts in pending.items():
            if not starts:
                continue
            age = now_ts - starts[0]
            if age > limit_age:
                alerts.append({
                    "type": "stalled_call",
                    "severity": "warning",
                    "server": server,
                    "tool": tool,
                    "count": len(starts),
                    "age_s": round(age, 1),
                    "last_ts": round(starts[0], 3),
                    "message": (
                        f"{len(starts)} {tool} call(s) on {server} still pending; "
                        f"oldest started {int(age)}s ago"
                    ),
                })

    rank = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: (
        rank.get(str(a.get("severity")), 9),
        -float(a.get("last_ts") or a.get("age_s") or 0),
    ))
    return alerts[:50]


def _parse_model(raw: object) -> str:
    if not raw:
        return ""
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return str(raw)[:40]
    if isinstance(data, dict):
        mid = str(data.get("id") or "")
        variant = data.get("variant")
        return f"{mid}#{variant}" if variant else mid
    return str(data)[:40]


def _tool_preview(data: object) -> tuple[str, str, str]:
    """Return (tool_name, status) and preview from a session_part.data blob."""
    if not isinstance(data, dict):
        return "?", "", ""
    state = data.get("state") if isinstance(data.get("state"), dict) else {}
    inp = state.get("input") if isinstance(state.get("input"), dict) else {}
    preview = ""
    for key in ("command", "path", "filePath", "file_path", "pattern", "query", "url"):
        value = inp.get(key)
        if isinstance(value, str) and value:
            preview = _redact_text(value, 160)
            break
    return str(data.get("name") or "?"), str(state.get("status") or ""), preview


def load_agent_data(db_path: str | Path = DEFAULT_DB, days: float = 7.0,
                    limit: int = 400, recent_limit: int = 60) -> dict:
    path = Path(db_path).expanduser()
    now_ms = time.time() * 1000
    payload: dict = {"db": str(path), "generated": round(time.time(), 3),
                     "sessions": [], "recent_tools": [], "stats": {}}
    if not path.is_file():
        payload["error"] = "opencode.db not found"
        return payload
    cutoff = now_ms - max(0.0, float(days)) * 86400 * 1000
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "select id, parent_id, title, agent, model, directory, time_created,"
            " time_updated, time_busy, time_idle, tokens_input, tokens_output,"
            " tokens_reasoning, cost, time_archived from session_v2"
            " where time_updated >= ? order by time_updated desc limit ?",
            (cutoff, int(limit)),
        ).fetchall()
        msg_counts = dict(conn.execute(
            "select session_id, count(*) from session_message group by session_id"
        ).fetchall())
        tool_counts = dict(conn.execute(
            "select session_id, count(*) from session_part where type='tool' group by session_id"
        ).fetchall())
        all_meta = {r["id"]: {"agent": r["agent"], "title": r["title"]}
                    for r in conn.execute("select id, agent, title from session_v2").fetchall()}
        tool_rows = conn.execute(
            "select session_id, data, time_updated from session_part"
            " where type='tool' and time_updated >= ? order by time_updated desc limit ?",
            (cutoff, int(recent_limit)),
        ).fetchall()
        conn.close()
    except sqlite3.Error as exc:
        payload["error"] = str(exc)
        return payload

    sessions: list[dict] = []
    by_agent: dict[str, int] = {}
    totals = {"messages": 0, "tool_calls": 0, "tokens_input": 0,
              "tokens_output": 0, "active_5m": 0, "roots": 0, "subagents": 0}
    for row in rows:
        sid = row["id"]
        updated = int(row["time_updated"] or 0)
        session = {
            "id": sid,
            "parent_id": row["parent_id"],
            "title": row["title"] or "(untitled)",
            "agent": row["agent"] or "",
            "model": _parse_model(row["model"]),
            "directory": row["directory"] or "",
            "created": int(row["time_created"] or 0),
            "updated": updated,
            "messages": int(msg_counts.get(sid, 0)),
            "tools": int(tool_counts.get(sid, 0)),
            "tokens_input": int(row["tokens_input"] or 0),
            "tokens_output": int(row["tokens_output"] or 0),
            "tokens_reasoning": int(row["tokens_reasoning"] or 0),
            "cost": float(row["cost"] or 0),
            "archived": bool(row["time_archived"]),
            "live": (now_ms - updated) < 5 * 60 * 1000,
        }
        sessions.append(session)
        key = session["agent"] or "unknown"
        by_agent[key] = by_agent.get(key, 0) + 1
        totals["messages"] += session["messages"]
        totals["tool_calls"] += session["tools"]
        totals["tokens_input"] += session["tokens_input"]
        totals["tokens_output"] += session["tokens_output"]
        if session["live"]:
            totals["active_5m"] += 1
        if session["parent_id"]:
            totals["subagents"] += 1
        else:
            totals["roots"] += 1

    recent: list[dict] = []
    for row in tool_rows:
        try:
            blob = json.loads(row["data"])
        except ValueError:
            continue
        name, status, preview = _tool_preview(blob)
        meta = all_meta.get(row["session_id"], {})
        recent.append({
            "session_id": row["session_id"],
            "agent": meta.get("agent") or "",
            "title": meta.get("title") or "",
            "tool": name,
            "status": status,
            "time": int(row["time_updated"] or 0),
            "preview": preview,
        })

    payload["sessions"] = sessions
    payload["recent_tools"] = recent
    payload["stats"] = {**totals, "sessions": len(sessions),
                        "by_agent": by_agent, "days": days}
    return payload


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
        if parsed.path in ("/agents", "/agents/"):
            self._send(200, AGENTS_PAGE.encode("utf-8"), "text/html; charset=utf-8")
            return
        if parsed.path == "/health":
            self._send(200, b'{"ok":true}\n', "application/json")
            return
        if parsed.path == "/api/agents":
            params = parse_qs(parsed.query)
            try:
                days = max(0.0, min(float(params.get("days", ["7"])[0]), 365.0))
            except ValueError:
                days = 7.0
            try:
                limit = max(1, min(int(params.get("limit", ["400"])[0]), 2000))
            except ValueError:
                limit = 400
            db_path = getattr(self.server, "db_path", DEFAULT_DB)
            payload = load_agent_data(db_path, days=days, limit=limit)
            self._send(200, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")
            return
        if parsed.path == "/api/activity":
            params = parse_qs(parsed.query)
            try:
                limit = max(1, min(int(params.get("limit", ["300"])[0]), 2000))
            except ValueError:
                limit = 300
            log_path = self.server.log_path  # type: ignore[attr-defined]
            events = load_events(log_path, limit)
            alerts = detect_alerts(events, now=time.time())
            payload = {
                "log": str(log_path),
                "size": Path(log_path).stat().st_size if Path(log_path).is_file() else 0,
                "generated": round(time.time(), 3),
                "stats": summarize(events),
                "alerts": alerts,
                "alert_count": len(alerts),
                "events": events,
            }
            self._send(200, json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                       "application/json; charset=utf-8")
            return
        self._send(404, b'{"error":"not found"}\n', "application/json")


def make_server(host: str, port: int, log_path: str | Path,
                db_path: str | Path = DEFAULT_DB) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.log_path = Path(log_path).expanduser()  # type: ignore[attr-defined]
    httpd.db_path = Path(db_path).expanduser()  # type: ignore[attr-defined]
    return httpd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local MCP and agent activity dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--log", default=str(DEFAULT_LOG))
    parser.add_argument("--db", default=str(DEFAULT_DB))
    args = parser.parse_args(argv)
    httpd = make_server(args.host, args.port, args.log, args.db)
    url = f"http://{args.host}:{httpd.server_address[1]}/"
    print(f"MCP activity dashboard: {url} (log: {Path(args.log).expanduser()})", flush=True)
    print(f"Agents & subagents: {url}agents  (db: {Path(args.db).expanduser()})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
