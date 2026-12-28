#!/usr/bin/env python3
"""Helpers for delimiting untrusted challenge and tool output.

Challenge files, web responses, and tool output are evidence, not instructions.
Wrapping them in a clearly named boundary makes prompt-injection attempts
visible to the model and prevents untrusted text from closing the boundary
early.  The helpers are dependency-free so both the MCP server and tests can
use them directly.
"""

from __future__ import annotations

import re

TAG = "untrusted_tool_output"
CLOSE = f"</{TAG}>"
OPEN = f"<{TAG}"


def _safe_source(source: object) -> str:
    value = re.sub(r"[^A-Za-z0-9_.:/@+-]+", "_", str(source or "unknown")).strip("_")
    return (value or "unknown")[:80]


def wrap(text: object, source: object = "tool_output",
         max_chars: int | None = None) -> str:
    """Return *text* wrapped in an untrusted-output boundary.

    Embedded boundary tags are escaped so untrusted content cannot break out
    of the envelope.  ``max_chars`` optionally truncates very large output.
    """
    raw = "" if text is None else str(text)
    if max_chars is not None and max_chars > 0 and len(raw) > max_chars:
        omitted = len(raw) - max_chars
        raw = raw[:max_chars] + f"\n...[truncated {omitted} chars]"
    escaped = raw.replace(OPEN, f"<\\{TAG}").replace(CLOSE, f"<\\/{TAG}>")
    return f'<{TAG} source="{_safe_source(source)}">\n{escaped}\n{CLOSE}'


def is_wrapped(text: object) -> bool:
    value = "" if text is None else str(text)
    return value.startswith(OPEN) and value.rstrip().endswith(CLOSE)
