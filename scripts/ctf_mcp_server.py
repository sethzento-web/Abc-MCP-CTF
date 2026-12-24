#!/usr/bin/env python3
"""ctf-tools MCP server: expose the ctf-skills helper scripts over MCP stdio.

Tools: ctf_auto_decode, ctf_xor_crack, ctf_caesar_bruteforce, ctf_frequency,
ctf_vigenere_crack, ctf_hash_identify, ctf_cyclic, ctf_cyclic_find,
ctf_jwt_decode, ctf_jwt_forge, ctf_flag_scan, lookup_knowledge, scope_check,
binary_info, toolchain_status, run_python.

Speaks newline-delimited JSON-RPC 2.0 on stdin/stdout (MCP stdio transport).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QUICK = ROOT / "scripts" / "ctf_quick.py"
LOOKUP = ROOT / "scripts" / "lookup_knowledge.py"
SCOPE = ROOT / "scripts" / "ctf_scope.py"


def _run(cmd: list[str], timeout: int = 120, env: dict | None = None) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return f"timeout after {timeout}s"
    except FileNotFoundError as exc:
        return f"not found: {exc}"
    out = (p.stdout or "").strip()
    err = (p.stderr or "").strip()
    if err:
        out = (out + "\n[stderr]\n" + err).strip() if out else err
    return out or f"(exit {p.returncode})"


def _quick(*args: str) -> str:
    return _run([sys.executable, str(QUICK), *args])


def _bin_info(path: str) -> str:
    out = []
    out.append(_run(["file", path]) if shutil.which("file") else "")
    if shutil.which("checksec"):
        out.append(_run(["checksec", "--file", path]))
    else:
        out.append(_run(["readelf", "-h", path])[:2000])
    out.append(_run(["readelf", "-l", path])[:2000])
    return "\n".join(x for x in out if x)[:5000]


def _toolchain() -> str:
    tools = ["gdb", "r2", "objdump", "readelf", "checksec", "python3", "node",
             "docker", "7z", "unzip", "zip", "zsteg", "binwalk", "exiftool",
             "tshark", "john", "hashcat", "qemu-system-x86_64"]
    have = [t for t in tools if shutil.which(t)]
    missing = [t for t in tools if t not in have]
    venv = Path.home() / ".ctf-tools" / "venv" / "bin" / "python"
    return (f"tools present: {', '.join(have)}\n"
            f"tools missing: {', '.join(missing) or 'none'}\n"
            f"venv python: {venv if venv.exists() else 'absent'}")


def _run_python(code: str) -> str:
    venv = Path.home() / ".ctf-tools" / "venv" / "bin" / "python"
    py = str(venv) if venv.exists() else sys.executable
    return _run([py, "-c", code], timeout=60)[:6000]


def _lookup(query: str, category: str = "all", limit: int = 5) -> str:
    return _run([sys.executable, str(LOOKUP), query, "--category", category,
                 "--limit", str(limit)])


def _scope_check(hosts: str, scope: str = "") -> str:
    env = os.environ.copy()
    if scope:
        env["CTF_SCOPE"] = scope
    return _run([sys.executable, str(SCOPE), "check", hosts], env=env)


TOOLS = [
    ("ctf_auto_decode", "Peel layered encodings and report flag candidates from a blob.",
     {"data": {"type": "string", "description": "blob text (or file path via ctf_flag_scan)"}}, ["data"],
     lambda a: _quick("auto-decode", a["data"], "--json")),
    ("ctf_xor_crack", "Single-byte, known-plaintext and repeating-key XOR candidates.",
     {"data": {"type": "string"}, "format": {"type": "string", "enum": ["hex", "text", "base64", "file"]},
      "known_plaintext": {"type": "string"}, "max_key_length": {"type": "integer"}}, ["data"],
     lambda a: _quick("xor-crack", a["data"], "--format", a.get("format", "text"),
                      *(["--known-plaintext", a["known_plaintext"]] if a.get("known_plaintext") else []),
                      *(["--max-key-length", str(a["max_key_length"])] if a.get("max_key_length") else []),
                      "--json")),
    ("ctf_caesar_bruteforce", "All 25 Caesar shifts ranked by English likelihood.",
     {"text": {"type": "string"}}, ["text"], lambda a: _quick("caesar-bruteforce", a["text"])),
    ("ctf_frequency", "Letter frequencies, bigrams and index of coincidence.",
     {"text": {"type": "string"}}, ["text"], lambda a: _quick("frequency", a["text"])),
    ("ctf_vigenere_crack", "Recover a Vigenere key with IoC and chi-squared.",
     {"text": {"type": "string"}}, ["text"], lambda a: _quick("vigenere-crack", a["text"])),
    ("ctf_hash_identify", "Guess a hash format from length and prefix.",
     {"value": {"type": "string"}}, ["value"], lambda a: _quick("hash-identify", a["value"], "--json")),
    ("ctf_cyclic", "pwntools-compatible cyclic pattern.",
     {"n": {"type": "integer"}}, [], lambda a: _quick("cyclic", str(a.get("n", 200)))),
    ("ctf_cyclic_find", "Offset of a crash value in the cyclic pattern.",
     {"value": {"type": "string"}}, ["value"], lambda a: _quick("cyclic-find", a["value"])),
    ("ctf_jwt_decode", "Decode a JWT header/payload without verification.",
     {"token": {"type": "string"}}, ["token"], lambda a: _quick("jwt-decode", a["token"], "--json")),
    ("ctf_jwt_forge", "Forge a JWT (HS256/384/512 or none) from a JSON payload.",
     {"payload": {"type": "string", "description": "JSON payload string"},
      "alg": {"type": "string", "default": "HS256"},
      "key": {"type": "string"}}, ["payload"],
     lambda a: _quick("jwt-forge", a["payload"], "--alg", a.get("alg", "HS256"),
                      *(["--key", a["key"]] if a.get("key") else []))),
    ("ctf_flag_scan", "Print distinct flag-shaped candidates from text or a file path.",
     {"data": {"type": "string"}}, ["data"], lambda a: _quick("flag-scan", a["data"], "--json")),
    ("lookup_knowledge", "Search the CTF skill reference files for a symptom/technique.",
     {"query": {"type": "string"}, "category": {"type": "string", "default": "all"},
      "limit": {"type": "integer", "default": 5}}, ["query"],
     lambda a: _lookup(a["query"], a.get("category", "all"), int(a.get("limit", 5)))),
    ("scope_check", "Check hosts against CTF_SCOPE with the scope helper.",
     {"hosts": {"type": "string", "description": "space-separated hosts"},
      "scope": {"type": "string", "description": "comma-separated allowed hosts/CIDRs"}}, ["hosts"],
     lambda a: _scope_check(a["hosts"], a.get("scope", ""))),
    ("binary_info", "file + checksec/readelf summary for a binary path.",
     {"path": {"type": "string"}}, ["path"], lambda a: _bin_info(a["path"])),
    ("toolchain_status", "List which common CTF tools are present or missing.",
     {}, [], lambda a: _toolchain()),
    ("run_python", "Run a short Python snippet (venv python) and return output.",
     {"code": {"type": "string"}}, ["code"], lambda a: _run_python(a["code"])),
]


def _schemas() -> list[dict]:
    out = []
    for name, desc, props, required, _ in TOOLS:
        schema = {"type": "object", "properties": props}
        if required:
            schema["required"] = required
        out.append({"name": name, "description": desc, "inputSchema": schema})
    return out


def _call(name: str, args: dict) -> dict:
    for tname, _desc, _props, required, fn in TOOLS:
        if tname == name:
            missing = [r for r in required if r not in args]
            if missing:
                return {"content": [{"type": "text", "text": f"missing arguments: {', '.join(missing)}"}],
                        "isError": True}
            try:
                text = fn(args)
            except Exception as exc:  # noqa: BLE001
                return {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                        "isError": True}
            return {"content": [{"type": "text", "text": text}]}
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
            continue  # notification
        mid = msg["id"]
        method = msg.get("method", "")
        if method == "initialize":
            params = msg.get("params") or {}
            proto = params.get("protocolVersion", "2025-06-18")
            result = {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "ctf-tools", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": _schemas()}
        elif method == "tools/call":
            params = msg.get("params") or {}
            result = _call(params.get("name", ""), params.get("arguments") or {})
        elif method == "ping":
            result = {}
        else:
            resp = {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": f"method not found: {method}"}}
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
