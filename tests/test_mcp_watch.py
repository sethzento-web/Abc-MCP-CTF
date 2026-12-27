"""Tests for scripts/mcp_proxy.py and scripts/mcp_watch.py."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import mcp_proxy  # noqa: E402
import mcp_watch  # noqa: E402


FAKE_SERVER = r"""
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {},
                  "serverInfo": {"name": "fake", "version": "0.1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "echo"}, {"name": "flag"}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text":
                  "echo: " + json.dumps(msg["params"].get("arguments", {}))}]}
    else:
        result = {}
    print(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}), flush=True)
"""


def test_proxy_forwards_and_logs_redacted_activity(tmp_path):
    server = tmp_path / "fake_server.py"
    server.write_text(FAKE_SERVER)
    log = tmp_path / "events.jsonl"
    payload = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                               "clientInfo": {"name": "t", "version": "1"}}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "echo",
                               "arguments": {"text": "DUCTF{super_secret}",
                                             "n": 2}}}),
    ]) + "\n"
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS / "mcp_proxy.py"), "--name", "fake",
         "--log", str(log), "--", sys.executable, str(server)],
        input=payload, capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert [r["id"] for r in replies] == [1, 2, 3]
    assert replies[2]["result"]["content"][0]["text"].startswith("echo:")

    events = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    kinds = {e["kind"] for e in events}
    assert {"proxy_start", "reply", "call_start", "call_end", "proxy_exit"} <= kinds
    starts = [e for e in events if e["kind"] == "call_start"]
    assert starts and starts[0]["tool"] == "echo"
    assert "<FLAG>" in starts[0]["args"]
    assert "super_secret" not in json.dumps(events)
    end = next(e for e in events if e["kind"] == "call_end")
    assert end["tool"] == "echo" and end["ok"] is True
    assert end["preview"].startswith("echo:")
    assert "super_secret" not in end["preview"]
    lists = [e for e in events if e["kind"] == "reply" and e["method"] == "tools/list"]
    assert lists and lists[0]["summary"] == "2 tools"
    init = [e for e in events if e["kind"] == "reply" and e["method"] == "initialize"]
    assert init and "fake" in init[0]["summary"]


def test_redaction_and_summaries():
    out = mcp_proxy.redact("take CTF{abc123} and flag{x+y}", 200)
    assert "abc123" not in out and "x+y" not in out
    events = [
        {"ts": 10.0, "server": "s", "kind": "call_end", "ok": True, "duration_ms": 10},
        {"ts": 12.0, "server": "s", "kind": "call_end", "ok": False, "duration_ms": 30},
        {"ts": 13.0, "server": "t", "kind": "proxy_start"},
    ]
    stats = mcp_watch.summarize(events)
    assert stats["s"]["calls"] == 2 and stats["s"]["errors"] == 1
    assert stats["s"]["avg_ms"] == 20 and stats["s"]["last"] == 12.0
    assert stats["t"]["calls"] == 0 and stats["t"]["last"] == 13.0


def test_dashboard_serves_page_and_activity(tmp_path):
    log = tmp_path / "events.jsonl"
    log.write_text("\n".join(json.dumps(e) for e in [
        {"ts": 100.0, "server": "ctftools", "kind": "call_start", "tool": "flag_hunt",
         "args": "{\"path\":\"/tmp/x\"}"},
        {"ts": 100.5, "server": "ctftools", "kind": "call_end", "tool": "flag_hunt",
         "ok": True, "duration_ms": 42, "result_chars": 12, "preview": "found"},
        {"ts": 101.0, "server": "gdb", "kind": "proxy_start", "pid": 7,
         "command": "gdb-mcp"},
    ]) + "\n")
    httpd = mcp_watch.make_server("127.0.0.1", 0, log)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        page = urllib.request.urlopen(base + "/", timeout=10).read().decode()
        assert "MCP Activity" in page and "mcp_proxy" in page
        health = json.loads(urllib.request.urlopen(base + "/health", timeout=10).read())
        assert health["ok"] is True
        data = json.loads(urllib.request.urlopen(base + "/api/activity?limit=10", timeout=10).read())
        assert len(data["events"]) == 3
        assert data["stats"]["ctftools"]["calls"] == 1
        assert data["stats"]["ctftools"]["avg_ms"] == 42
        assert data["stats"]["gdb"]["calls"] == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
