#!/usr/bin/env python3
"""gdb/pwndbg MCP server: run gdb with pwndbg inside a Docker image over MCP stdio.

Tools: gdb_batch (arbitrary -ex commands, program args, cwd), pwndbg_triage
(start + checksec + vmmap + bins), gdb_version.

The pwndbg image is built from ~/.ctf-tools' Dockerfile recipe (ubuntu 24.04 +
gdb + pwndbg); override with PWNDBG_IMAGE. Paths under /tmp and $HOME are
mounted at the same path inside the container.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

IMAGE = os.environ.get("PWNDBG_IMAGE", "pwndbg-mcp:latest")
HOME = str(Path.home())
MOUNTS = ("/tmp/", HOME + "/")


def _run(cmd: list[str], timeout: int = 180) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timeout after {timeout}s"
    except FileNotFoundError as exc:
        return 127, f"not found: {exc}"
    out = (p.stdout or "").strip()
    err = (p.stderr or "").strip()
    text = out + ("\n[stderr]\n" + err if err else "")
    return p.returncode, re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text).strip()


def _ensure_image() -> str | None:
    rc, _ = _run(["docker", "image", "inspect", IMAGE], timeout=30)
    if rc != 0:
        return f"pwndbg image {IMAGE!r} not built (see tools/gdb_mcp notes)"
    return None


def _gdb_run(binary: str, commands: list[str], args: list[str] | None = None,
             cwd: str | None = None, timeout: int = 180) -> str:
    err = _ensure_image()
    if err:
        return err
    b = str(Path(binary).expanduser().resolve())
    if not Path(b).is_file():
        return f"binary not found: {b}"
    if not any(b.startswith(m) for m in MOUNTS):
        return "binary must be under /tmp or $HOME (these paths are mounted in the container)"
    workdir = str(Path(cwd).expanduser().resolve()) if cwd else str(Path(b).parent)
    if not any(workdir.startswith(m) for m in MOUNTS):
        return "cwd must be under /tmp or $HOME"
    cmd = ["docker", "run", "--rm", "-e", "PWNDBG_NO_AUTOUPDATE=1",
           "-e", "TERM=dumb",
           "-v", "/tmp:/tmp", "-v", f"{HOME}:{HOME}", "-w", workdir, IMAGE,
           "-q", "-batch", "-ex", "set pagination off", "-ex", "set confirm off"]
    for c in commands:
        cmd += ["-ex", c]
    cmd += ["--args", b] + [str(a) for a in (args or [])]
    _rc, text = _run(cmd, timeout=timeout)
    return text[-8000:] if len(text) > 8000 else text


TOOLS = [
    ("gdb_batch", "Run gdb+pwndbg in the Docker image: commands is a list of -ex strings.",
     {"type": "object", "properties": {
         "binary": {"type": "string"},
         "commands": {"type": "array", "items": {"type": "string"}},
         "args": {"type": "array", "items": {"type": "string"}},
         "cwd": {"type": "string"}, "timeout": {"type": "integer"}},
      "required": ["binary", "commands"]},
     lambda a: _gdb_run(a["binary"], a.get("commands", []), a.get("args"), a.get("cwd"),
                        int(a.get("timeout", 180)))),
    ("pwndbg_triage", "Run start + checksec + vmmap + bins for a binary in pwndbg.",
     {"type": "object", "properties": {
         "binary": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}},
         "cwd": {"type": "string"}}, "required": ["binary"]},
     lambda a: _gdb_run(a["binary"], ["start", "checksec", "vmmap", "bins"], a.get("args"), a.get("cwd"))),
    ("gdb_version", "Show gdb and pwndbg versions from the container image.",
     {"type": "object", "properties": {}},
     lambda a: _gdb_run_version()),
]


def _gdb_run_version() -> str:
    err = _ensure_image()
    if err:
        return err
    _rc, v = _run(["docker", "run", "--rm", IMAGE, "--version"], timeout=60)
    _rc2, pv = _run(["docker", "run", "--rm", IMAGE, "-q", "-batch",
                     "-ex", "pi import pwndbg; print('pwndbg', getattr(pwndbg, '__version__', '?'))"], timeout=120)
    return (v.splitlines()[0] if v else "gdb ?") + "\n" + (pv.splitlines()[-1] if pv else "")


def _schemas():
    return [{"name": n, "description": d, "inputSchema": s} for n, d, s, _ in TOOLS]


def _call(name: str, args: dict) -> dict:
    for tname, _d, _s, fn in TOOLS:
        if tname == name:
            try:
                return {"content": [{"type": "text", "text": str(fn(args))}]}
            except Exception as exc:  # noqa: BLE001
                return {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
    return {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True}


def main() -> int:
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            msg = json.loads(raw)
        except Exception:
            continue
        if "id" not in msg:
            continue
        mid = msg["id"]
        method = msg.get("method", "")
        params = msg.get("params") or {}
        if method == "initialize":
            result = {"protocolVersion": params.get("protocolVersion", "2025-06-18"),
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "gdb-pwndbg", "version": "1.0.0"}}
        elif method == "tools/list":
            result = {"tools": _schemas()}
        elif method == "tools/call":
            result = _call(params.get("name", ""), params.get("arguments") or {})
        elif method == "ping":
            result = {}
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid,
                                         "error": {"code": -32601, "message": "method not found"}}) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
