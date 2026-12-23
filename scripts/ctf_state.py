#!/usr/bin/env python3
"""Durable challenge state for multi-stage CTF work (stdlib only).

Maintains <dir>/STATE.md (human-readable), <dir>/evidence.jsonl (append-only
ledger), and <dir>/state.json (machine state).

Usage (from the repository root):
    python3 scripts/ctf_state.py init --dir solve --mode FAST
    python3 scripts/ctf_state.py observe --dir solve --source README.md --text "..."
    python3 scripts/ctf_state.py candidate --dir solve --value '<CANDIDATE>' --origin static
    python3 scripts/ctf_state.py verify --dir solve --candidate C1 --method checker --result "accepted"
    python3 scripts/ctf_state.py route --dir solve --id R1 --state live --note "..."
    python3 scripts/ctf_state.py status --dir solve
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROUTE_STATES = ("untested", "live", "blocked", "dead")
MODES = ("FAST", "EXPERT")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def state_path(directory: Path) -> Path:
    return directory / "state.json"


def load_state(directory: Path) -> dict:
    path = state_path(directory)
    if not path.exists():
        raise ValueError(
            f"state not initialized at {directory}; run init first"
        )
    return json.loads(path.read_text(encoding="utf-8"))


def render_state(state: dict) -> str:
    lines = [
        "# Challenge state",
        "",
        f"- Mode: {state['mode']}",
        f"- Objective: {state.get('objective') or '(not set)'}",
        f"- Updated: {state['updated']}",
        "",
        "## Observations",
    ]
    observations = state.get("observations", [])
    if observations:
        for item in observations:
            lines.append(
                f"- {item['ts']} [source={item['source']}; "
                f"trust={item['trust']}] {item['text']}"
            )
    else:
        lines.append("- (none)")
    lines += ["", "## Candidates"]
    candidates = state.get("candidates", [])
    if candidates:
        for item in candidates:
            status = "verified" if item["verified"] else "unverified"
            if item.get("checks"):
                check = item["checks"][-1]
                status += f" ({check['method']}: {check['result']})"
            lines.append(
                f"- {item['id']} `{item['value']}` "
                f"origin={item['origin']} {status}"
            )
    else:
        lines.append("- (none)")
    lines += ["", "## Routes"]
    routes = state.get("routes", [])
    if routes:
        for item in routes:
            title = f" {item['title']}" if item.get("title") else ""
            note = f" -- {item['note']}" if item.get("note") else ""
            lines.append(f"- {item['id']} [{item['state']}]{title}{note}")
    else:
        lines.append("- (none)")
    lines.append("")
    return "\n".join(lines)


def save(directory: Path, state: dict) -> None:
    state["updated"] = utc_now()
    state_path(directory).write_text(
        json.dumps(state, indent=2) + "\n", encoding="utf-8"
    )
    (directory / "STATE.md").write_text(render_state(state), encoding="utf-8")


def ledger(directory: Path, kind: str, payload: dict) -> None:
    record = {"ts": utc_now(), "kind": kind, **payload}
    with (directory / "evidence.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def cmd_init(args) -> None:
    if state_path(args.dir).exists():
        raise ValueError(f"state already exists at {args.dir}")
    args.dir.mkdir(parents=True, exist_ok=True)
    stamp = utc_now()
    state = {
        "mode": args.mode,
        "objective": args.objective or "",
        "created": stamp,
        "updated": stamp,
        "next_candidate": 1,
        "observations": [],
        "candidates": [],
        "routes": [],
    }
    (args.dir / "evidence.jsonl").touch()
    save(args.dir, state)
    ledger(args.dir, "init", {"mode": args.mode})
    print(f"initialized {args.dir}/STATE.md")


def cmd_observe(args) -> None:
    state = load_state(args.dir)
    record = {
        "ts": utc_now(),
        "source": args.source,
        "trust": args.trust,
        "text": args.text,
    }
    state["observations"].append(record)
    ledger(args.dir, "observe", record)
    save(args.dir, state)
    print(f"observation recorded ({len(state['observations'])} total)")


def cmd_candidate(args) -> None:
    state = load_state(args.dir)
    identifier = f"C{state['next_candidate']}"
    state["next_candidate"] += 1
    item = {
        "id": identifier,
        "value": args.value,
        "origin": args.origin,
        "verified": False,
        "checks": [],
    }
    state["candidates"].append(item)
    ledger(args.dir, "candidate", {
        "id": identifier, "value": args.value, "origin": args.origin,
    })
    save(args.dir, state)
    print(identifier)


def cmd_verify(args) -> None:
    state = load_state(args.dir)
    for item in state["candidates"]:
        if item["id"] == args.candidate:
            item["checks"].append({
                "ts": utc_now(), "method": args.method, "result": args.result,
            })
            item["verified"] = True
            ledger(args.dir, "verify", {
                "id": item["id"], "method": args.method, "result": args.result,
            })
            save(args.dir, state)
            print(f"{item['id']} verified ({args.method}: {args.result})")
            return
    raise ValueError(f"candidate {args.candidate} not found")


def cmd_route(args) -> None:
    state = load_state(args.dir)
    for item in state["routes"]:
        if item["id"] == args.id:
            if args.state is not None:
                item["state"] = args.state
            if args.title is not None:
                item["title"] = args.title
            if args.note is not None:
                item["note"] = args.note
            break
    else:
        item = {
            "id": args.id,
            "state": args.state or "untested",
            "title": args.title or "",
            "note": args.note or "",
        }
        state["routes"].append(item)
    ledger(args.dir, "route", {
        "id": item["id"], "state": item["state"],
        "title": item.get("title", ""), "note": item.get("note", ""),
    })
    save(args.dir, state)
    print(f"{item['id']} [{item['state']}]")


def cmd_status(args) -> None:
    load_state(args.dir)
    print((args.dir / "STATE.md").read_text(encoding="utf-8"), end="")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def add_dir(subparser):
        subparser.add_argument("--dir", type=Path, default=Path("solve"))

    p = sub.add_parser("init", help="create STATE.md and evidence.jsonl")
    add_dir(p)
    p.add_argument("--mode", choices=MODES, default="FAST")
    p.add_argument("--objective", default="")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("observe", help="record a fact/observation")
    add_dir(p)
    p.add_argument("--source", required=True)
    p.add_argument("--text", required=True)
    p.add_argument("--trust", choices=("untrusted", "trusted"), default="untrusted")
    p.set_defaults(func=cmd_observe)

    p = sub.add_parser("candidate", help="record an unverified candidate answer")
    add_dir(p)
    p.add_argument("--value", required=True)
    p.add_argument("--origin", default="static")
    p.set_defaults(func=cmd_candidate)

    p = sub.add_parser("verify", help="mark a candidate verified with evidence")
    add_dir(p)
    p.add_argument("--candidate", required=True)
    p.add_argument("--method", required=True)
    p.add_argument("--result", required=True)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("route", help="add or update a hypothesis route")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.add_argument("--state", choices=ROUTE_STATES)
    p.add_argument("--title")
    p.add_argument("--note")
    p.set_defaults(func=cmd_route)

    p = sub.add_parser("status", help="print STATE.md")
    add_dir(p)
    p.set_defaults(func=cmd_status)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ctf_state: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
