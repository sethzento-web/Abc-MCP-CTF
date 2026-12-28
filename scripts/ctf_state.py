#!/usr/bin/env python3
"""Durable challenge state and findings graph for multi-stage CTF work (stdlib only).

Maintains <dir>/STATE.md (human-readable), <dir>/evidence.jsonl (append-only
ledger) and <dir>/state.json (machine state). Every command takes --dir
(default "solve").

Existing core commands:
    init --mode FAST|EXPERT [--objective TEXT]
    observe --source SRC --text TEXT [--trust untrusted|trusted]
    candidate --value VALUE [--origin static]
    verify --candidate C1 --method METHOD --result RESULT
    route --id R1 [--state untested|live|blocked|dead] [--class C] [--title T] [--note N]
    routes [--state dead]      list hypothesis routes (dead = disproven, do not retry)
    packet [--max-bytes N]     compact hand-off packet for a subagent
    snapshot [--out FILE]      write a compact rehydration snapshot (compact-state.md)
    status

Engagement graph commands:
    goal add --text T | goal met --id G1 [--evidence E1 ...] [--force] | goal list
    intent add --text T [--goal G1] [--depends-on I1,I2] | intent start --id I1 [--owner NAME] [--force]
    intent done|cancel|release --id I1 [--note N] | intent list
    fact add --text T [--intent I1] [--evidence E1 ...] | fact list
    hint add --text T | hint ack --id H1 | hint list
    constraint add --kind allow|deny --text T | constraint list
    asset add --kind host|service|endpoint|other --text T | asset list | asset untested
    coverage add --asset A1 --risk R --result finding|no_issue_found|skipped [--note N] [--evidence E1]
    coverage list | coverage gaps
    finding add --title T --severity info|low|medium|high|critical [--evidence E1 ...]
    finding dismiss --id FD1 [--note N] | finding bind --id FD1 --evidence E1 | finding list
    evidence add --kind KIND (--text T | --path FILE) [--note N]
    evidence list | evidence get --id E1
    capture --cmd "COMMAND" [--timeout 120] [--finding FD1]
    change add --text T | change restore --id T1 | change list
    changes [--ack]          what changed since the last acknowledgement
    export --file FILE       | import --file FILE [--force]
    report [--out FILE]      Markdown report from findings, goals, coverage, evidence

Use --json where available for machine-readable output. Scope stays governed by
the engagement policy and scripts/ctf_scope.py.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

MODES = ("FAST", "EXPERT")
ROUTE_STATES = ("untested", "live", "blocked", "dead")
SEVERITIES = ("info", "low", "medium", "high", "critical")
CONSTRAINT_KINDS = ("allow", "deny")
ASSET_KINDS = ("host", "service", "endpoint", "other")
COVERAGE_RESULTS = ("finding", "no_issue_found", "skipped")
NEXT_KEYS = ("candidate", "goal", "intent", "fact", "hint", "constraint",
             "asset", "coverage", "finding", "evidence", "change", "secret")
LISTS = ("observations", "candidates", "routes", "goals", "intents", "facts",
         "hints", "constraints", "assets", "coverage", "findings", "evidence",
         "target_changes", "secrets")


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def state_path(directory: Path) -> Path:
    return directory / "state.json"


def normalize(state: dict) -> dict:
    state.setdefault("version", 2)
    state.setdefault("mode", "FAST")
    state.setdefault("objective", "")
    stamp = utc_now()
    state.setdefault("created", stamp)
    state.setdefault("updated", stamp)
    state.setdefault("seq", 0)
    state.setdefault("last_seen_seq", state.get("seq", 0))
    nxt = state.setdefault("next", {})
    if "next_candidate" in state:
        nxt.setdefault("candidate", state.pop("next_candidate"))
    for key in NEXT_KEYS:
        nxt.setdefault(key, 1)
    for name in LISTS:
        state.setdefault(name, [])
    return state


def load_state(directory: Path) -> dict:
    path = state_path(directory)
    if not path.exists():
        raise ValueError(f"state not initialized at {directory}; run init first")
    return normalize(json.loads(path.read_text(encoding="utf-8")))


def new_id(state: dict, key: str, prefix: str) -> str:
    number = state["next"].get(key, 1)
    state["next"][key] = number + 1
    return f"{prefix}{number}"


def touch(state: dict) -> int:
    state["seq"] = state.get("seq", 0) + 1
    return state["seq"]


def ledger(directory: Path, kind: str, payload: dict) -> None:
    record = {"ts": utc_now(), "kind": kind, **payload}
    with (directory / "evidence.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def _intent_line(item: dict) -> str:
    owner = f" owner={item['owner']}" if item.get("owner") else ""
    deps = (f" deps={','.join(item['depends_on'])}"
            if item.get("depends_on") else "")
    note = f" -- {item['note']}" if item.get("note") else ""
    return f"- {item['id']} [{item['status']}{owner}{deps}] {item['text']}{note}"


def _goal_proof_suffix(item: dict) -> str:
    proof = item.get("proof") or {}
    if not proof:
        return ""
    forced = "; forced" if proof.get("forced") else ""
    return f"; proof={proof.get('strength', 'none')}{forced}"


def _fact_line(item: dict) -> str:
    refs = []
    if item.get("intent"):
        refs.append(f"intent={item['intent']}")
    if item.get("evidence"):
        refs.append("evidence=" + ",".join(item["evidence"]))
    extra = f" ({'; '.join(refs)})" if refs else ""
    return f"- {item['id']} {item['text']}{extra}"


def render_state(state: dict) -> str:
    lines = [
        "# Challenge state",
        "",
        f"- Mode: {state['mode']}",
        f"- Objective: {state.get('objective') or '(not set)'}",
        f"- Updated: {state['updated']}",
        "",
    ]

    def section(title: str, items: list, formatter) -> None:
        lines.append(f"## {title}")
        if items:
            lines.extend(formatter(item) for item in items)
        else:
            lines.append("- (none)")
        lines.append("")

    section("Goals", state["goals"],
            lambda g: f"- {g['id']} [{g['status']}{_goal_proof_suffix(g)}] {g['text']}"
                      + (f" (evidence: {', '.join(g['evidence'])})"
                         if g.get("evidence") else ""))
    section("Intents", state["intents"], _intent_line)
    section("Facts", state["facts"], _fact_line)
    section("Secrets", state["secrets"],
            lambda s: f"- {s['id']} [{s['kind']}] `{s['value'][:120]}`"
                      + (f" source={s['source']}" if s.get("source") else "")
                      + (f" -- {s['note']}" if s.get("note") else ""))
    section("Hints", state["hints"],
            lambda h: f"- {h['id']} [{'acked' if h['acked'] else 'unacked'}] {h['text']}")
    section("Constraints", state["constraints"],
            lambda c: f"- {c['id']} [{c['kind']}] {c['text']}")
    section("Assets", state["assets"],
            lambda a: f"- {a['id']} [{a['kind']}] {a['text']}")
    section("Coverage", state["coverage"],
            lambda v: f"- {v['id']} asset={v.get('asset', '')} "
                      f"risk={v['risk']} result={v['result']}"
                      + (f" -- {v['note']}" if v.get("note") else ""))
    section("Findings", state["findings"],
            lambda f: f"- {f['id']} [{f['severity']}; {f['status']}] {f['title']}"
                      + (f" (evidence: {', '.join(f['evidence'])})"
                         if f.get("evidence") else ""))
    section("Evidence", state["evidence"],
            lambda e: f"- {e['id']} [{e['kind']}] "
                      f"{e.get('path') or (e.get('text') or '')[:120]}")
    section("Target changes", state["target_changes"],
            lambda t: f"- {t['id']} [{'restored' if t['restored'] else 'unrestored'}] "
                      f"{t['text']}")
    section("Observations", state["observations"],
            lambda o: f"- {o['ts']} [source={o['source']}; trust={o['trust']}] "
                      f"{o['text']}")
    section("Candidates", state["candidates"],
            lambda c: f"- {c['id']} `{c['value']}` origin={c['origin']} "
                      f"{'verified' if c['verified'] else 'unverified'}"
                      + (f" ({c['checks'][-1]['method']}: "
                         f"{c['checks'][-1]['result']})"
                         if c.get("checks") else ""))
    section("Routes", state["routes"],
            lambda r: f"- {r['id']} [{r['state']}]"
                      + (f" <{r['cls']}>" if r.get("cls") else "")
                      + (f" {r['title']}" if r.get("title") else "")
                      + (f" -- {r['note']}" if r.get("note") else ""))
    return "\n".join(lines)


def save(directory: Path, state: dict) -> None:
    state["updated"] = utc_now()
    state_path(directory).write_text(
        json.dumps(state, indent=2) + "\n", encoding="utf-8"
    )
    (directory / "STATE.md").write_text(render_state(state), encoding="utf-8")


def find_item(state: dict, collection: str, identifier: str, label: str) -> dict:
    for item in state[collection]:
        if item["id"] == identifier:
            return item
    raise ValueError(f"{label} {identifier} not found")


def require_evidence(state: dict, identifiers: list[str]) -> None:
    for identifier in identifiers or []:
        find_item(state, "evidence", identifier, "evidence")


STRONG_EVIDENCE_KINDS = {"poc_output", "artifact", "screenshot", "capture",
                         "file", "response", "trace"}


def _norm_direction(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", (text or "").lower()))


def _classify_proof(state: dict, refs: list[str]) -> tuple[str, list[dict]]:
    """Classify goal proof refs as strong (artifact/finding/verified candidate) or weak.

    Mirrors ARTEX's proof-state rule: a goal cannot close on a claim alone, and a
    note-only reference is recorded as weak proof instead of silently accepted.
    """
    details: list[dict] = []
    strong = False
    for ref in refs:
        entry = None
        kind = ""
        for collection, label in (("evidence", "evidence"),
                                  ("findings", "finding"),
                                  ("candidates", "candidate")):
            entry = next((item for item in state[collection]
                          if item["id"] == ref), None)
            if entry is not None:
                kind = label
                break
        if entry is None:
            raise ValueError(
                f"proof ref {ref} not found in evidence/findings/candidates")
        if kind == "evidence":
            durable = bool(entry.get("path")) or entry.get("kind") in STRONG_EVIDENCE_KINDS
            strength = "strong" if durable else "weak"
        elif kind == "finding":
            durable = bool(entry.get("evidence"))
            strength = "strong" if durable else "weak"
        else:
            if not entry.get("verified"):
                raise ValueError(
                    f"candidate {ref} is not verified; verify it before using as goal proof")
            durable = True
            strength = "strong"
        strong = strong or durable
        details.append({"ref": ref, "kind": kind, "strength": strength})
    if not refs:
        return "none", details
    return ("strong" if strong else "weak"), details


# --------------------------------------------------------------------------- core commands

def cmd_init(args) -> None:
    if state_path(args.dir).exists():
        raise ValueError(f"state already exists at {args.dir}")
    args.dir.mkdir(parents=True, exist_ok=True)
    stamp = utc_now()
    state = normalize({
        "mode": args.mode,
        "objective": args.objective or "",
        "created": stamp,
        "updated": stamp,
    })
    (args.dir / "evidence.jsonl").touch()
    save(args.dir, state)
    ledger(args.dir, "init", {"mode": args.mode})
    print(f"initialized {args.dir}/STATE.md")


def cmd_observe(args) -> None:
    state = load_state(args.dir)
    record = {
        "ts": utc_now(), "source": args.source, "trust": args.trust,
        "text": args.text, "seq": touch(state),
    }
    state["observations"].append(record)
    ledger(args.dir, "observe", record)
    save(args.dir, state)
    print(f"observation recorded ({len(state['observations'])} total)")


def cmd_candidate(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "candidate", "C")
    item = {
        "id": identifier, "value": args.value, "origin": args.origin,
        "verified": False, "checks": [],
        "created": utc_now(), "seq": touch(state),
    }
    state["candidates"].append(item)
    ledger(args.dir, "candidate", {
        "id": identifier, "value": args.value, "origin": args.origin,
    })
    save(args.dir, state)
    print(identifier)


def cmd_verify(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "candidates", args.candidate, "candidate")
    item["checks"].append({
        "ts": utc_now(), "method": args.method, "result": args.result,
    })
    item["verified"] = True
    item["seq"] = touch(state)
    ledger(args.dir, "verify", {
        "id": item["id"], "method": args.method, "result": args.result,
    })
    save(args.dir, state)
    print(f"{item['id']} verified ({args.method}: {args.result})")


def cmd_route(args) -> None:
    state = load_state(args.dir)
    force = bool(getattr(args, "force", False))
    existing = next((r for r in state["routes"] if r["id"] == args.id), None)
    if existing is None:
        label = (args.title or args.note or "").strip()
        norm = _norm_direction(label)
        if norm and not force:
            for other in state["routes"]:
                if other.get("state") == "dead":
                    continue
                other_norm = _norm_direction(other.get("title") or other.get("note") or "")
                if other_norm == norm:
                    raise ValueError(
                        f"duplicate open route {other['id']} ({label!r}); "
                        "update that route or pass --force")
        if args.state == "dead":
            reason = (args.note or args.title or "").strip()
            if not reason and not force:
                raise ValueError(
                    "marking a route dead requires --note (close reason) or --force")
        item = {
            "id": args.id, "state": args.state or "untested",
            "title": args.title or "", "note": args.note or "",
            "cls": getattr(args, "cls", None) or "",
            "created": utc_now(), "seq": touch(state),
        }
        if args.state == "dead":
            item["close_reason"] = (args.note or args.title or "").strip()
        state["routes"].append(item)
    else:
        item = existing
        prev = item.get("state")
        new_state = args.state if args.state is not None else prev
        if prev == "dead" and new_state != "dead":
            if not (args.note or "").strip() and not force:
                raise ValueError(
                    f"reopening dead route {item['id']} requires --note with new "
                    "evidence/reason (or --force)")
            item["reopen_reason"] = (args.note or "").strip()
        if new_state == "dead" and prev != "dead":
            reason = (args.note or args.title or item.get("title") or "").strip()
            if not reason and not force:
                raise ValueError(
                    "marking a route dead requires --note (close reason) or --force")
            item["close_reason"] = reason
        if args.state is not None:
            item["state"] = args.state
        if args.title is not None:
            item["title"] = args.title
        if args.note is not None:
            item["note"] = args.note
        if getattr(args, "cls", None) is not None:
            item["cls"] = args.cls
        item["seq"] = touch(state)
    ledger(args.dir, "route", {
        "id": item["id"], "state": item["state"],
        "title": item.get("title", ""), "note": item.get("note", ""),
        "cls": item.get("cls", ""),
    })
    save(args.dir, state)
    print(f"{item['id']} [{item['state']}]")


def cmd_routes(args) -> None:
    state = load_state(args.dir)
    items = state["routes"]
    state_filter = getattr(args, "state_filter", None)
    if state_filter:
        items = [r for r in items if r["state"] == state_filter]
    if getattr(args, "json", False):
        print(json.dumps(items, indent=2))
        return
    if not items:
        print("no routes")
        return
    for r in items:
        line = f"- {r['id']} [{r['state']}]"
        if r.get("cls"):
            line += f" <{r['cls']}>"
        if r.get("title"):
            line += f" {r['title']}"
        if r.get("note"):
            line += f" -- {r['note']}"
        print(line)


def _packet_text(state: dict, max_bytes: int = 4000) -> str:
    lines = [
        "# CTF packet",
        "",
        f"- mode: {state['mode']}",
        f"- objective: {state.get('objective') or '(not set)'}",
        "",
    ]

    def block(title: str, items: list, fmt, limit: int = 12) -> None:
        lines.append(f"## {title}")
        if items:
            for item in items[:limit]:
                lines.append(f"- {fmt(item)}")
            if len(items) > limit:
                lines.append(f"- ... {len(items) - limit} more")
        else:
            lines.append("- (none)")
        lines.append("")

    block("Constraints", state["constraints"],
          lambda c: f"[{c['kind']}] {c['text']}")
    dead = [r for r in state["routes"] if r["state"] == "dead"]
    block("Dead routes (do not retry)", dead,
          lambda r: f"{r['id']}" + (f" <{r['cls']}>" if r.get("cls") else "")
          + (f" {r['title']}" if r.get("title") else "")
          + (f" -- {r['note']}" if r.get("note") else ""))
    live = [r for r in state["routes"] if r["state"] != "dead"]
    block("Open routes", live,
          lambda r: f"{r['id']} [{r['state']}]"
          + (f" <{r['cls']}>" if r.get("cls") else "")
          + (f" {r['title']}" if r.get("title") else ""))
    block("Frontier (test next)", _frontier(state, 3),
          lambda r: f"{r['id']} [{r['state']}]"
          + (f" <{r['cls']}>" if r.get("cls") else "")
          + (f" {r['title']}" if r.get("title") else ""))
    block("Open goals", [g for g in state["goals"] if g["status"] != "met"],
          lambda g: f"{g['id']} {g['text']}")
    block("Intents", [i for i in state["intents"]
                      if i["status"] in ("open", "running")],
          lambda i: f"{i['id']} [{i['status']}] {i['text']}"
          + (f" deps={','.join(i['depends_on'])}" if i.get("depends_on") else ""))
    block("Facts", state["facts"][-12:],
          lambda f: f"{f['id']} {f['text']}"
          + (f" (evidence {','.join(f.get('evidence', []))})"
             if f.get("evidence") else ""))
    block("Secrets", state["secrets"][-12:],
          lambda s: f"{s['id']} [{s['kind']}] {s['value']}"
          + (f" -- {s['note']}" if s.get("note") else ""))
    block("Unacked hints", [h for h in state["hints"] if not h["acked"]],
          lambda h: f"{h['id']} {h['text']}")
    block("Findings", state["findings"],
          lambda f: f"{f['id']} [{f['severity']}; {f['status']}] {f['title']}")
    block("Candidates", state["candidates"][-12:],
          lambda c: f"{c['id']} `{c['value']}` "
          f"{'verified' if c['verified'] else 'unverified'}")
    block("Evidence", state["evidence"][-12:],
          lambda e: f"{e['id']} [{e['kind']}] "
          f"{e.get('path') or (e.get('text') or '')[:80]}")
    text = "\n".join(lines).rstrip() + "\n"
    if len(text.encode()) > max_bytes:
        text = text.encode()[:max_bytes].decode("utf-8", "ignore").rstrip() + "\n... [truncated]\n"
    return text


def cmd_packet(args) -> None:
    state = load_state(args.dir)
    if getattr(args, "json", False):
        payload = {
            "mode": state["mode"], "objective": state.get("objective", ""),
            "constraints": state["constraints"],
            "dead_routes": [r for r in state["routes"] if r["state"] == "dead"],
            "routes": state["routes"],
            "goals": state["goals"], "intents": state["intents"],
            "facts": state["facts"],
            "hints": [h for h in state["hints"] if not h["acked"]],
            "findings": state["findings"], "candidates": state["candidates"],
            "evidence": state["evidence"],
            "secrets": state["secrets"],
            "frontier": _frontier(state, 5),
        }
        print(json.dumps(payload, indent=1)[: max(2000, getattr(args, "max_bytes", 4000))])
        return
    print(_packet_text(state, getattr(args, "max_bytes", 4000)), end="")


def cmd_snapshot(args) -> None:
    state = load_state(args.dir)
    out = args.out or (args.dir / "compact-state.md")
    text = _packet_text(state, getattr(args, "max_bytes", 4000))
    text += f"\nfull state: {args.dir / 'STATE.md'}\nledger: {args.dir / 'evidence.jsonl'}\n"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"snapshot {out}")


def cmd_status(args) -> None:
    load_state(args.dir)
    print((args.dir / "STATE.md").read_text(encoding="utf-8"), end="")


# --------------------------------------------------------------------------- goals / intents

def cmd_goal_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "goal", "G")
    state["goals"].append({
        "id": identifier, "text": args.text, "status": "open", "evidence": [],
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "goal_add", {"id": identifier, "text": args.text})
    save(args.dir, state)
    print(identifier)


def cmd_goal_met(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "goals", args.id, "goal")
    refs = list(dict.fromkeys(args.evidence or []))
    force = bool(getattr(args, "force", False))
    strength, details = _classify_proof(state, refs)
    if not refs and not force:
        raise ValueError(
            "goal met requires at least one proof ref (--evidence from "
            "evidence/findings/candidates) or --force")
    if refs and strength != "strong" and not force:
        summary = ", ".join(f"{d['ref']}={d['kind']}:{d['strength']}"
                            for d in details)
        raise ValueError(
            f"goal proof is weak ({summary}); bind a path/poc_output/screenshot "
            "evidence or a finding with evidence, verify a candidate, or use --force")
    item["status"] = "met"
    for identifier in refs:
        if identifier not in item["evidence"]:
            item["evidence"].append(identifier)
    item["proof"] = {
        "refs": list(item["evidence"]), "strength": strength,
        "details": details, "forced": bool(force and not refs),
    }
    item["seq"] = touch(state)
    ledger(args.dir, "goal_met", {"id": item["id"], "evidence": refs,
                                  "proof": strength, "forced": bool(force and not refs)})
    save(args.dir, state)
    print(f"{item['id']} met (proof={strength})")


def cmd_goal_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["goals"],
                lambda g: f"{g['id']} [{g['status']}] {g['text']}")


def cmd_intent_add(args) -> None:
    state = load_state(args.dir)
    if args.goal:
        find_item(state, "goals", args.goal, "goal")
    raw_deps: list[str] = []
    for entry in getattr(args, "depends_on", None) or []:
        raw_deps.extend(part.strip() for part in str(entry).split(",") if part.strip())
    depends_on = list(dict.fromkeys(raw_deps))
    for dep in depends_on:
        find_item(state, "intents", dep, "intent")
    identifier = new_id(state, "intent", "I")
    state["intents"].append({
        "id": identifier, "text": args.text, "status": "open", "owner": "",
        "note": "", "goal": args.goal or "", "depends_on": depends_on,
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "intent_add", {"id": identifier, "text": args.text,
                                    "depends_on": depends_on})
    save(args.dir, state)
    print(identifier)


def _intent_update(args, status: str, owner: str | None = None) -> None:
    state = load_state(args.dir)
    item = find_item(state, "intents", args.id, "intent")
    if item["status"] in ("done", "cancelled") and status not in ("open",):
        raise ValueError(f"intent {item['id']} is {item['status']}")
    item["status"] = status
    if owner is not None:
        item["owner"] = owner
    if getattr(args, "note", None) is not None:
        item["note"] = args.note or ""
    item["seq"] = touch(state)
    ledger(args.dir, "intent_" + status,
           {"id": item["id"], "owner": item.get("owner", ""),
            "note": item.get("note", "")})
    save(args.dir, state)
    print(f"{item['id']} [{item['status']}]")


def cmd_intent_start(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "intents", args.id, "intent")
    blocked = []
    for dep in item.get("depends_on", []):
        dep_item = next((other for other in state["intents"]
                         if other["id"] == dep), None)
        if dep_item is None or dep_item["status"] != "done":
            blocked.append(f"{dep}:{dep_item['status'] if dep_item else 'missing'}")
    if blocked and not getattr(args, "force", False):
        raise ValueError(
            f"intent {item['id']} blocked by prerequisites ({', '.join(blocked)}); "
            "finish them or use --force")
    _intent_update(args, "running", owner=args.owner or "")


def cmd_intent_done(args) -> None:
    _intent_update(args, "done")


def cmd_intent_cancel(args) -> None:
    _intent_update(args, "cancelled")


def cmd_intent_release(args) -> None:
    _intent_update(args, "open", owner="")


def cmd_intent_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["intents"],
                lambda i: _intent_line(i).lstrip("- "))


# --------------------------------------------------------------------------- facts / hints / constraints

def cmd_fact_add(args) -> None:
    state = load_state(args.dir)
    if args.intent:
        find_item(state, "intents", args.intent, "intent")
    require_evidence(state, args.evidence)
    identifier = new_id(state, "fact", "F")
    state["facts"].append({
        "id": identifier, "text": args.text, "intent": args.intent or "",
        "evidence": list(args.evidence or []),
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "fact_add", {"id": identifier, "text": args.text,
                                   "intent": args.intent or ""})
    save(args.dir, state)
    print(identifier)


def cmd_fact_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["facts"], lambda f: _fact_line(f).lstrip("- "))


def cmd_secret_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "secret", "S")
    state["secrets"].append({
        "id": identifier, "value": args.value, "kind": args.kind or "other",
        "source": args.source or "", "note": args.note or "",
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "secret_add", {
        "id": identifier, "kind": args.kind or "other", "source": args.source or "",
    })
    save(args.dir, state)
    print(identifier)


def cmd_secret_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["secrets"],
                lambda s: f"{s['id']} [{s['kind']}] {s['value']}"
                + (f" -- {s['note']}" if s.get("note") else ""))


ROUTE_WEIGHTS = {"untested": 3.0, "live": 2.0, "blocked": 1.0}


def _frontier(state: dict, top: int = 5) -> list[dict]:
    """Rank open routes as the next hypotheses to test (untested > live > blocked)."""
    rows = []
    for route in state["routes"]:
        weight = ROUTE_WEIGHTS.get(route.get("state", ""), 0.0)
        if weight <= 0:
            continue
        score = weight
        if route.get("note"):
            score += 0.25
        if route.get("cls"):
            score += 0.25
        rows.append((score, route.get("seq", 0), route))
    rows.sort(key=lambda t: (-t[0], -t[1]))
    out = []
    for score, _, route in rows[:max(1, int(top))]:
        out.append({
            "id": route["id"], "state": route["state"],
            "cls": route.get("cls", ""), "title": route.get("title", ""),
            "note": route.get("note", ""), "score": round(score, 2),
        })
    return out


def cmd_frontier(args) -> None:
    state = load_state(args.dir)
    rows = _frontier(state, getattr(args, "top", 5))
    if getattr(args, "json", False):
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print("no open routes (all dead or none recorded)")
        return
    for index, row in enumerate(rows, 1):
        line = f"{index}. {row['id']} [{row['state']}]"
        if row["cls"]:
            line += f" <{row['cls']}>"
        if row["title"]:
            line += f" {row['title']}"
        if row["note"]:
            line += f" -- {row['note']}"
        print(line)


def cmd_hint_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "hint", "H")
    state["hints"].append({
        "id": identifier, "text": args.text, "acked": False,
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "hint_add", {"id": identifier, "text": args.text})
    save(args.dir, state)
    print(identifier)


def cmd_hint_ack(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "hints", args.id, "hint")
    item["acked"] = True
    item["seq"] = touch(state)
    ledger(args.dir, "hint_ack", {"id": item["id"]})
    save(args.dir, state)
    print(f"{item['id']} acked")


def cmd_hint_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["hints"],
                lambda h: f"{h['id']} [{'acked' if h['acked'] else 'unacked'}] {h['text']}")


def cmd_constraint_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "constraint", "K")
    state["constraints"].append({
        "id": identifier, "kind": args.kind, "text": args.text,
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "constraint_add", {"id": identifier, "kind": args.kind,
                                         "text": args.text})
    save(args.dir, state)
    print(identifier)


def cmd_constraint_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["constraints"],
                lambda c: f"{c['id']} [{c['kind']}] {c['text']}")


# --------------------------------------------------------------------------- assets / coverage

def cmd_asset_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "asset", "A")
    state["assets"].append({
        "id": identifier, "kind": args.kind, "text": args.text,
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "asset_add", {"id": identifier, "kind": args.kind,
                                    "text": args.text})
    save(args.dir, state)
    print(identifier)


def cmd_asset_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["assets"],
                lambda a: f"{a['id']} [{a['kind']}] {a['text']}")


def cmd_asset_untested(args) -> None:
    state = load_state(args.dir)
    covered = {item.get("asset") for item in state["coverage"]}
    untested = [asset for asset in state["assets"] if asset["id"] not in covered]
    _print_list(args, untested,
                lambda a: f"{a['id']} [{a['kind']}] {a['text']}")


def cmd_coverage_add(args) -> None:
    state = load_state(args.dir)
    if args.asset:
        find_item(state, "assets", args.asset, "asset")
    evidence = list(dict.fromkeys(getattr(args, "evidence", None) or []))
    require_evidence(state, evidence)
    identifier = new_id(state, "coverage", "V")
    note = args.note or ""
    state["coverage"].append({
        "id": identifier, "asset": args.asset or "", "risk": args.risk,
        "result": args.result, "note": note, "evidence": evidence,
        "proven": bool(evidence or note.strip()),
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "coverage_add", {
        "id": identifier, "asset": args.asset or "", "risk": args.risk,
        "result": args.result, "evidence": evidence,
        "proven": bool(evidence or note.strip()),
    })
    save(args.dir, state)
    print(identifier)


def cmd_coverage_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["coverage"],
                lambda v: f"{v['id']} asset={v.get('asset', '')} "
                          f"risk={v['risk']} result={v['result']}")


def cmd_coverage_gaps(args) -> None:
    state = load_state(args.dir)
    covered = {item.get("asset") for item in state["coverage"]}
    gaps = {
        "untested_assets": [
            a["id"] for a in state["assets"] if a["id"] not in covered
        ],
        "unmet_goals": [
            g["id"] for g in state["goals"] if g["status"] != "met"
        ],
        "open_intents": [
            i["id"] for i in state["intents"] if i["status"] in ("open", "running")
        ],
        "unverified_candidates": [
            c["id"] for c in state["candidates"] if not c["verified"]
        ],
        "unrestored_changes": [
            t["id"] for t in state["target_changes"] if not t["restored"]
        ],
        "unproven_no_issue": [
            v["id"] for v in state["coverage"]
            if v["result"] == "no_issue_found"
            and not (v.get("note") or v.get("evidence"))
        ],
        "findings_without_evidence": [
            f["id"] for f in state["findings"] if not f.get("evidence")
        ],
        "weak_goals": [
            g["id"] for g in state["goals"]
            if g["status"] == "met"
            and (g.get("proof") or {}).get("strength") != "strong"
        ],
    }
    if args.json:
        print(json.dumps(gaps, indent=2))
    else:
        for key, values in gaps.items():
            print(f"{key}: {', '.join(values) if values else '(none)'}")


# --------------------------------------------------------------------------- findings / evidence

def cmd_finding_add(args) -> None:
    state = load_state(args.dir)
    require_evidence(state, args.evidence)
    identifier = new_id(state, "finding", "FD")
    state["findings"].append({
        "id": identifier, "title": args.title, "severity": args.severity,
        "status": "open", "evidence": list(args.evidence or []),
        "note": args.note or "", "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "finding_add", {
        "id": identifier, "title": args.title, "severity": args.severity,
    })
    save(args.dir, state)
    print(identifier)


def cmd_finding_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["findings"],
                lambda f: f"{f['id']} [{f['severity']}; {f['status']}] {f['title']}"
                          + (f" evidence={','.join(f['evidence'])}"
                             if f.get("evidence") else ""))


def cmd_finding_dismiss(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "findings", args.id, "finding")
    item["status"] = "dismissed"
    if args.note is not None:
        item["note"] = args.note
    item["seq"] = touch(state)
    ledger(args.dir, "finding_dismiss", {"id": item["id"], "note": args.note or ""})
    save(args.dir, state)
    print(f"{item['id']} dismissed")


def cmd_finding_bind(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "findings", args.id, "finding")
    require_evidence(state, [args.evidence])
    if args.evidence not in item["evidence"]:
        item["evidence"].append(args.evidence)
    item["seq"] = touch(state)
    ledger(args.dir, "finding_bind", {"id": item["id"], "evidence": args.evidence})
    save(args.dir, state)
    print(f"{item['id']} evidence {args.evidence} bound")


def cmd_evidence_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "evidence", "E")
    item = {
        "id": identifier, "kind": args.kind, "path": args.path or "",
        "text": args.text or "", "note": args.note or "",
        "created": utc_now(), "seq": touch(state),
    }
    state["evidence"].append(item)
    ledger(args.dir, "evidence_add", {"id": identifier, "kind": args.kind,
                                       "path": item["path"]})
    save(args.dir, state)
    print(identifier)


def cmd_evidence_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["evidence"],
                lambda e: f"{e['id']} [{e['kind']}] "
                          f"{e.get('path') or (e.get('text') or '')[:120]}")


def cmd_evidence_get(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "evidence", args.id, "evidence")
    if args.json:
        print(json.dumps(item, indent=2))
    elif item.get("path"):
        print(item["path"])
    else:
        print(item.get("text", ""))
        if item.get("note"):
            print(f"note: {item['note']}", file=sys.stderr)


def cmd_capture(args) -> None:
    state = load_state(args.dir)
    if args.finding:
        find_item(state, "findings", args.finding, "finding")
    try:
        proc = subprocess.run(
            args.cmd, shell=True, capture_output=True, text=True,
            errors="replace", timeout=args.timeout,
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        exit_code = proc.returncode
    except subprocess.TimeoutExpired as exc:
        output = str(exc.stdout or "")
        exit_code = None
    identifier = new_id(state, "evidence", "E")
    folder = args.dir / "evidence"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{identifier}.txt"
    path.write_text(output, encoding="utf-8")
    item = {
        "id": identifier, "kind": "poc_output", "path": str(path),
        "text": "", "note": f"exit={exit_code}",
        "created": utc_now(), "seq": touch(state),
    }
    state["evidence"].append(item)
    if args.finding:
        finding = find_item(state, "findings", args.finding, "finding")
        if identifier not in finding["evidence"]:
            finding["evidence"].append(identifier)
        finding["seq"] = touch(state)
    ledger(args.dir, "capture", {"id": identifier, "cmd": args.cmd,
                                  "exit_code": exit_code})
    save(args.dir, state)
    print(f"{identifier} {path}")


# --------------------------------------------------------------------------- changes / export / report

def cmd_change_add(args) -> None:
    state = load_state(args.dir)
    identifier = new_id(state, "change", "T")
    state["target_changes"].append({
        "id": identifier, "text": args.text, "restored": False,
        "created": utc_now(), "seq": touch(state),
    })
    ledger(args.dir, "change_add", {"id": identifier, "text": args.text})
    save(args.dir, state)
    print(identifier)


def cmd_change_restore(args) -> None:
    state = load_state(args.dir)
    item = find_item(state, "target_changes", args.id, "change")
    item["restored"] = True
    item["seq"] = touch(state)
    ledger(args.dir, "change_restore", {"id": item["id"]})
    save(args.dir, state)
    print(f"{item['id']} restored")


def cmd_change_list(args) -> None:
    state = load_state(args.dir)
    _print_list(args, state["target_changes"],
                lambda t: f"{t['id']} [{'restored' if t['restored'] else 'unrestored'}] "
                          f"{t['text']}")


def cmd_changes(args) -> None:
    state = load_state(args.dir)
    cutoff = state.get("last_seen_seq", 0)
    changed = []
    for collection in ("goals", "intents", "facts", "hints", "constraints",
                       "assets", "coverage", "findings", "evidence",
                       "target_changes"):
        for item in state[collection]:
            if item.get("seq", 0) > cutoff:
                changed.append((collection, item))
    changed.sort(key=lambda pair: pair[1].get("seq", 0))
    if args.json:
        print(json.dumps(
            [{"kind": kind, **item} for kind, item in changed], indent=2
        ))
    else:
        if not changed:
            print("no changes")
        for kind, item in changed:
            label = item.get("text") or item.get("title") or item.get("id")
            print(f"- {kind} {item['id']}: {label} (seq={item.get('seq')})")
    if args.ack:
        state["last_seen_seq"] = state.get("seq", 0)
        save(args.dir, state)


def cmd_export(args) -> None:
    state = load_state(args.dir)
    args.file.parent.mkdir(parents=True, exist_ok=True)
    args.file.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(f"exported {args.file}")


def cmd_import(args) -> None:
    if state_path(args.dir).exists() and not args.force:
        raise ValueError(f"state already exists at {args.dir}; use --force")
    data = json.loads(args.file.read_text(encoding="utf-8"))
    state = normalize(data)
    args.dir.mkdir(parents=True, exist_ok=True)
    if not (args.dir / "evidence.jsonl").exists():
        (args.dir / "evidence.jsonl").touch()
    save(args.dir, state)
    ledger(args.dir, "import", {"file": str(args.file)})
    print(f"imported {args.file} -> {args.dir}")


def cmd_report(args) -> None:
    state = load_state(args.dir)
    lines = [
        "# Challenge report",
        "",
        f"- Mode: {state['mode']}",
        f"- Objective: {state.get('objective') or '(not set)'}",
        f"- Updated: {state['updated']}",
        "",
    ]

    def add(title: str, items: list, formatter) -> None:
        lines.append(f"## {title}")
        if items:
            lines.extend(formatter(item) for item in items)
        else:
            lines.append("- (none)")
        lines.append("")

    add("Goals", state["goals"],
        lambda g: f"- {g['id']} [{g['status']}{_goal_proof_suffix(g)}] {g['text']}")
    add("Findings", state["findings"],
        lambda f: f"- {f['id']} [{f['severity']}; {f['status']}] {f['title']}"
                  + (f" (evidence: {', '.join(f['evidence'])})"
                     if f.get("evidence") else ""))
    add("Coverage", state["coverage"],
        lambda v: f"- {v['id']} asset={v.get('asset', '')} risk={v['risk']} "
                  f"result={v['result']}")
    add("Assets", state["assets"],
        lambda a: f"- {a['id']} [{a['kind']}] {a['text']}")
    add("Evidence", state["evidence"],
        lambda e: f"- {e['id']} [{e['kind']}] "
                  f"{e.get('path') or (e.get('text') or '')[:200]}")
    add("Candidates", state["candidates"],
        lambda c: f"- {c['id']} `{c['value']}` origin={c['origin']} "
                  f"{'verified' if c['verified'] else 'unverified'}")
    text = "\n".join(lines).rstrip() + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text, end="")


# --------------------------------------------------------------------------- CLI

def _print_list(args, items: list, formatter) -> None:
    if getattr(args, "json", False):
        print(json.dumps(items, indent=2))
        return
    if not items:
        print("(none)")
        return
    for item in items:
        print(formatter(item))


def add_dir(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--dir", type=Path, default=Path("solve"))
    subparser.add_argument("--json", action="store_true")


def add_group(sub, name: str):
    return sub.add_parser(name).add_subparsers(dest="action", required=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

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
    p.add_argument("--class", dest="cls", help="attack class label (e.g. rsa_wiener)")
    p.add_argument("--title")
    p.add_argument("--note")
    p.add_argument("--force", action="store_true",
                   help="bypass duplicate/reopen/close-reason guards")
    p.set_defaults(func=cmd_route)

    p = sub.add_parser("routes", help="list hypothesis routes (optional --state filter)")
    add_dir(p)
    p.add_argument("--state", dest="state_filter", choices=ROUTE_STATES)
    p.set_defaults(func=cmd_routes)

    p = sub.add_parser("frontier", help="rank the next routes/hypotheses to test")
    add_dir(p)
    p.add_argument("--top", type=int, default=5)
    p.set_defaults(func=cmd_frontier)

    p = sub.add_parser("packet", help="compact hand-off packet for a subagent")
    add_dir(p)
    p.add_argument("--max-bytes", type=int, default=4000)
    p.set_defaults(func=cmd_packet)

    p = sub.add_parser("snapshot", help="write a compact rehydration snapshot")
    add_dir(p)
    p.add_argument("--out", type=Path)
    p.add_argument("--max-bytes", type=int, default=4000)
    p.set_defaults(func=cmd_snapshot)

    p = sub.add_parser("status", help="print STATE.md")
    add_dir(p)
    p.set_defaults(func=cmd_status)

    g = add_group(sub, "goal")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_goal_add)
    p = g.add_parser("met")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.add_argument("--evidence", action="append", default=[],
                   help="proof refs: evidence/finding IDs (or a verified candidate ID)")
    p.add_argument("--force", action="store_true",
                   help="mark met without strong proof (recorded as forced)")
    p.set_defaults(func=cmd_goal_met)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_goal_list)

    g = add_group(sub, "intent")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--text", required=True)
    p.add_argument("--goal")
    p.add_argument("--depends-on", action="append", default=[],
                   help="intent id(s) that must be done first (repeat or comma-separated)")
    p.set_defaults(func=cmd_intent_add)
    p = g.add_parser("start")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.add_argument("--owner")
    p.add_argument("--force", action="store_true",
                   help="start even when prerequisites are not done")
    p.set_defaults(func=cmd_intent_start)
    for name, func in (("done", cmd_intent_done), ("cancel", cmd_intent_cancel),
                       ("release", cmd_intent_release)):
        p = g.add_parser(name)
        add_dir(p)
        p.add_argument("--id", required=True)
        p.add_argument("--note")
        p.set_defaults(func=func)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_intent_list)

    g = add_group(sub, "fact")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--text", required=True)
    p.add_argument("--intent")
    p.add_argument("--evidence", action="append", default=[])
    p.set_defaults(func=cmd_fact_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_fact_list)

    g = add_group(sub, "secret")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--value", required=True)
    p.add_argument("--kind", default="other")
    p.add_argument("--source", default="")
    p.add_argument("--note", default="")
    p.set_defaults(func=cmd_secret_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_secret_list)

    g = add_group(sub, "hint")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_hint_add)
    p = g.add_parser("ack")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_hint_ack)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_hint_list)

    g = add_group(sub, "constraint")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--kind", choices=CONSTRAINT_KINDS, required=True)
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_constraint_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_constraint_list)

    g = add_group(sub, "asset")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--kind", choices=ASSET_KINDS, default="other")
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_asset_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_asset_list)
    p = g.add_parser("untested")
    add_dir(p)
    p.set_defaults(func=cmd_asset_untested)

    g = add_group(sub, "coverage")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--asset")
    p.add_argument("--risk", required=True)
    p.add_argument("--result", choices=COVERAGE_RESULTS, required=True)
    p.add_argument("--note")
    p.add_argument("--evidence", action="append", default=[],
                   help="evidence id(s) backing this coverage entry")
    p.set_defaults(func=cmd_coverage_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_coverage_list)
    p = g.add_parser("gaps")
    add_dir(p)
    p.set_defaults(func=cmd_coverage_gaps)

    g = add_group(sub, "finding")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--title", required=True)
    p.add_argument("--severity", choices=SEVERITIES, default="info")
    p.add_argument("--evidence", action="append", default=[])
    p.add_argument("--note")
    p.set_defaults(func=cmd_finding_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_finding_list)
    p = g.add_parser("dismiss")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.add_argument("--note")
    p.set_defaults(func=cmd_finding_dismiss)
    p = g.add_parser("bind")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.add_argument("--evidence", required=True)
    p.set_defaults(func=cmd_finding_bind)

    g = add_group(sub, "evidence")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--kind", default="note")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--text")
    source.add_argument("--path")
    p.add_argument("--note")
    p.set_defaults(func=cmd_evidence_add)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_evidence_list)
    p = g.add_parser("get")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_evidence_get)

    p = sub.add_parser("capture", help="run a command and save its output as evidence")
    add_dir(p)
    p.add_argument("--cmd", required=True)
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--finding")
    p.set_defaults(func=cmd_capture)

    g = add_group(sub, "change")
    p = g.add_parser("add")
    add_dir(p)
    p.add_argument("--text", required=True)
    p.set_defaults(func=cmd_change_add)
    p = g.add_parser("restore")
    add_dir(p)
    p.add_argument("--id", required=True)
    p.set_defaults(func=cmd_change_restore)
    p = g.add_parser("list")
    add_dir(p)
    p.set_defaults(func=cmd_change_list)

    p = sub.add_parser("changes", help="what changed since the last acknowledgement")
    add_dir(p)
    p.add_argument("--ack", action="store_true")
    p.set_defaults(func=cmd_changes)

    p = sub.add_parser("export", help="write state.json to a file")
    add_dir(p)
    p.add_argument("--file", type=Path, required=True)
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("import", help="load state.json from a file")
    add_dir(p)
    p.add_argument("--file", type=Path, required=True)
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_import)

    p = sub.add_parser("report", help="generate a Markdown report")
    add_dir(p)
    p.add_argument("--out", type=Path)
    p.set_defaults(func=cmd_report)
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
