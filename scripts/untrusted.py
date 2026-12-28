#!/usr/bin/env python3
"""Helpers for delimiting untrusted challenge and tool output.

Challenge files, web responses, and tool output are evidence, not instructions.
Wrapping them in a clearly named, per-call nonce-tagged boundary makes
prompt-injection attempts visible to the model and prevents untrusted text from
closing the boundary with a guessed/legacy tag.  The helpers are dependency-free
so both the MCP server and tests can use them directly.
"""

from __future__ import annotations

import re
import secrets

TAG = "untrusted_tool_output"
CLOSE = f"</{TAG}>"
OPEN = f"<{TAG}"


def _safe_source(source: object) -> str:
    value = re.sub(r"[^A-Za-z0-9_.:/@+-]+", "_", str(source or "unknown")).strip("_")
    return (value or "unknown")[:80]


def new_nonce() -> str:
    return secrets.token_hex(8)


def _neutralize(raw: str, nonce: str) -> str:
    escaped = raw
    if nonce:
        escaped = escaped.replace(f'nonce="{nonce}"', 'nonce="redacted"')
    escaped = escaped.replace(CLOSE, f"<\\/{TAG}>").replace(OPEN, f"<\\{TAG}")
    return escaped


def wrap(text: object, source: object = "tool_output",
         max_chars: int | None = None, nonce: str | None = None) -> str:
    """Return *text* wrapped in a nonce-tagged untrusted-output boundary.

    Embedded legacy boundary tags are escaped and the nonce is per-call random,
    so untrusted content cannot close the block without the exact close nonce.
    ``max_chars`` optionally truncates very large output.
    """
    raw = "" if text is None else str(text)
    if max_chars is not None and max_chars > 0 and len(raw) > max_chars:
        omitted = len(raw) - max_chars
        raw = raw[:max_chars] + f"\n...[truncated {omitted} chars]"
    token = nonce if nonce else new_nonce()
    escaped = _neutralize(raw, token)
    return (f'<{TAG} source="{_safe_source(source)}" nonce="{token}">\n'
            f"{escaped}\n</{TAG} nonce=\"{token}\">")


def is_wrapped(text: object) -> bool:
    value = "" if text is None else str(text)
    match = re.match(rf'^<{re.escape(TAG)}\b[^>]*\bnonce="([^"]+)"[^>]*>', value)
    if match:
        return value.rstrip().endswith(f'</{TAG} nonce="{match.group(1)}">')
    return value.startswith(OPEN) and value.rstrip().endswith(CLOSE)
