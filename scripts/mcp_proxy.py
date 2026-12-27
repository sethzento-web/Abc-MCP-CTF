#!/usr/bin/env python3
"""Transparent stdio MCP proxy that records JSON-RPC activity to JSONL.

Wraps an MCP server command, forwards stdin/stdout byte-for-byte, and appends
compact activity events (tool calls, durations, tool counts) to
~/.local/share/opencode/mcp-activity/events.jsonl by default.

Usage:
    python3 scripts/mcp_proxy.py --name ctftools -- python3 scripts/ctf_mcp_server.py
    python3 scripts/mcp_proxy.py --name ghidra --log /tmp/ev.jsonl -- <cmd> [args...]

Flag-like strings in logged previews are redacted to <FLAG>; only short
previews of arguments and first text content are stored.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

DEFAULT_LOG = Path.home() / ".local/share/opencode/mcp-activity/events.jsonl"
FLAG_RE = re.compile(r"[A-Za-z0-9_]{2,}\{[^{}\s]{3,}\}")


def redact(text: str, limit: int = 300) -> str:
    text = FLAG_RE.sub("<FLAG>", text)
    if len(text) > limit:
        return text[:limit] + f"...(+{len(text) - limit})"
    return text


class EventLog:
    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)

    def emit(self, event: dict) -> None:
        try:
            line = json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n"
            os.write(self.fd, line.encode("utf-8", "replace"))
        except (OSError, TypeError, ValueError):
            pass


def _preview_result(result: object) -> str:
    if isinstance(result, dict):
        content = result.get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = content[0].get("text")
            if isinstance(text, str):
                return redact(text)
        tools = result.get("tools")
        if isinstance(tools, list):
            return f"{len(tools)} tools"
    return ""


class ActivityParser:
    """Tracks requests/responses by direction and emits activity events."""

    def __init__(self, server: str, log: EventLog):
        self.server = server
        self.log = log
        self._client_pending: dict[str, dict] = {}
        self._server_pending: dict[str, dict] = {}
        self._lock = threading.Lock()

    def feed(self, line: bytes, direction: str) -> None:
        try:
            msg = json.loads(line.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            return
        if not isinstance(msg, dict):
            return
        now = time.time()
        method = msg.get("method")
        if isinstance(method, str):
            msg_id = msg.get("id")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            if method == "tools/call":
                tool = str(params.get("name", "?"))
                raw_args = params.get("arguments", {})
                if isinstance(raw_args, str):
                    args_text = raw_args
                else:
                    try:
                        args_text = json.dumps(raw_args, sort_keys=True, separators=(",", ":"))
                    except (TypeError, ValueError):
                        args_text = str(raw_args)
                self.log.emit({
                    "ts": round(now, 3),
                    "server": self.server,
                    "kind": "call_start",
                    "method": method,
                    "tool": tool,
                    "args": redact(args_text, 240),
                })
            if msg_id is not None and method != "tools/call":
                target = self._client_pending if direction == "in" else self._server_pending
                with self._lock:
                    target[str(msg_id)] = {"method": method, "start": now}
            elif msg_id is not None:
                with self._lock:
                    self._client_pending[str(msg_id)] = {
                        "method": method, "start": now, "tool": str(params.get("name", "?"))
                    }
            return
        if "id" not in msg or ("result" not in msg and "error" not in msg):
            return
        source = self._client_pending if direction == "out" else self._server_pending
        with self._lock:
            pending = source.pop(str(msg.get("id")), None)
        if pending is None:
            return
        duration_ms = round((now - pending["start"]) * 1000)
        method = pending.get("method", "")
        result = msg.get("result")
        if method == "tools/call":
            is_error = "error" in msg or (isinstance(result, dict) and bool(result.get("isError")))
            size = len(json.dumps(result, separators=(",", ":"), ensure_ascii=False)) if result is not None else 0
            self.log.emit({
                "ts": round(now, 3),
                "server": self.server,
                "kind": "call_end",
                "method": method,
                "tool": pending.get("tool", "?"),
                "ok": not is_error,
                "duration_ms": duration_ms,
                "result_chars": size,
                "preview": _preview_result(result),
            })
            return
        summary = ""
        if isinstance(result, dict):
            if method == "tools/list" and isinstance(result.get("tools"), list):
                summary = f"{len(result['tools'])} tools"
            elif method == "initialize" and isinstance(result.get("serverInfo"), dict):
                info = result["serverInfo"]
                summary = f"{info.get('name', '?')} {info.get('version', '')}".strip()
        self.log.emit({
            "ts": round(now, 3),
            "server": self.server,
            "kind": "reply",
            "method": method,
            "ok": "error" not in msg,
            "duration_ms": duration_ms,
            "summary": summary,
        })


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def pump(src_fd: int, dst_fd: int, parser: ActivityParser, direction: str,
         close_dst: "callable | None" = None) -> None:
    buf = b""
    while True:
        try:
            chunk = os.read(src_fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        try:
            _write_all(dst_fd, chunk)
        except (BrokenPipeError, OSError):
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line.strip():
                parser.feed(line, direction)
    if buf.strip():
        parser.feed(buf, direction)
    if close_dst is not None:
        try:
            close_dst()
        except OSError:
            pass


def run_proxy(name: str, log_path: str, command: list[str]) -> int:
    events = EventLog(log_path)
    parser = ActivityParser(name, events)
    events.emit({
        "ts": round(time.time(), 3), "server": name, "kind": "proxy_start",
        "pid": os.getpid(), "command": redact(" ".join(command), 200),
    })
    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def _terminate(signum, _frame):
        try:
            proc.terminate()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _terminate)
    signal.signal(signal.SIGINT, _terminate)
    t_in = threading.Thread(
        target=pump,
        args=(sys.stdin.fileno(), proc.stdin.fileno(), parser, "in", proc.stdin.close),
        daemon=True,
    )
    t_out = threading.Thread(
        target=pump,
        args=(proc.stdout.fileno(), sys.stdout.fileno(), parser, "out"),
        daemon=True,
    )
    t_in.start()
    t_out.start()
    code = proc.wait()
    t_out.join(timeout=2.0)
    events.emit({"ts": round(time.time(), 3), "server": name, "kind": "proxy_exit",
                 "pid": os.getpid(), "returncode": code})
    return code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Logging stdio proxy for an MCP server")
    parser.add_argument("--name", required=True, help="logical server name")
    parser.add_argument("--log", default=str(DEFAULT_LOG), help="JSONL activity log path")
    parser.add_argument("command", nargs=argparse.REMAINDER,
                        help="MCP server command after `--`")
    args = parser.parse_args(argv)
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        parser.error("missing MCP server command (use: -- <command> [args...])")
    return run_proxy(args.name, args.log, command)


if __name__ == "__main__":
    sys.exit(main())
