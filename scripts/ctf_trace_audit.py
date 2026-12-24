#!/usr/bin/env python3
"""Trace audit: turn a solve directory into an evidence-grounded solve profile.

Reads <dir>/state.json and <dir>/evidence.jsonl (written by scripts/ctf_state.py)
and reports the evidence counts, route states, verified candidates, findings,
coverage, goals and warnings. Usage: python3 scripts/ctf_trace_audit.py --dir solve
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def _load(directory: Path):
    state_path = directory / "state.json"
    ledger_path = directory / "evidence.jsonl"
    if not state_path.is_file():
        raise SystemExit(f"ctf_trace_audit: missing {state_path}")
    state = json.loads(state_path.read_text())
    events = []
    if ledger_path.is_file():
        for line in ledger_path.read_text().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                events.append({"kind": "unparsed"})
    return state, events


def audit(directory: Path) -> dict:
    state, events = _load(directory)
    evidence = state.get("evidence") or []
    routes = state.get("routes") or []
    candidates = state.get("candidates") or []
    findings = state.get("findings") or []
    coverage = state.get("coverage") or []
    goals = state.get("goals") or []
    intents = state.get("intents") or []

    route_states = Counter(r.get("state", "?") for r in routes)
    verified = [c for c in candidates if c.get("verified")]
    accepted = [c for c in verified if any(
        str(ch.get("result", "")).lower() in ("accepted", "match", "true", "ok", "verified")
        for ch in (c.get("checks") or []))]
    findings_open = [f for f in findings if f.get("status", "open") == "open"]
    gaps = [c for c in coverage if str(c.get("result", "")) == "gap"]
    goals_met = [g for g in goals if g.get("met") or g.get("status") == "met"]

    warnings = []
    if not evidence and not events:
        warnings.append("no evidence recorded")
    if accepted and not evidence:
        warnings.append("candidate verified without supporting evidence entries")
    if any(r.get("state") == "live" for r in routes) and not evidence:
        warnings.append("live route without evidence")
    if not goals and state.get("mode") == "EXPERT":
        warnings.append("EXPERT mode with no goals recorded")
    if state.get("hints") and not any(h.get("acked") for h in state.get("hints") or []):
        warnings.append("unacknowledged hints present")

    return {
        "dir": str(directory),
        "mode": state.get("mode"),
        "objective": state.get("objective", ""),
        "events": len(events),
        "event_kinds": dict(Counter(e.get("kind", "?") for e in events)),
        "evidence_count": len(evidence),
        "evidence_kinds": dict(Counter(e.get("kind", "?") for e in evidence)),
        "routes": {"total": len(routes), "by_state": dict(route_states),
                   "titles": [f"{r.get('id')}:{r.get('title') or '-'} ({r.get('state')})" for r in routes[:12]]},
        "candidates": {"total": len(candidates), "verified": len(verified), "accepted": len(accepted),
                       "items": [{"id": c.get("id"), "origin": c.get("origin"),
                                  "verified": bool(c.get("verified")),
                                  "value": str(c.get("value", ""))[:80]} for c in candidates[:10]]},
        "findings": {"total": len(findings), "open": len(findings_open),
                     "severities": dict(Counter(f.get("severity", "?") for f in findings))},
        "coverage": {"total": len(coverage), "gaps": len(gaps)},
        "goals": {"total": len(goals), "met": len(goals_met)},
        "intents": {"total": len(intents),
                    "states": dict(Counter(i.get("state", "?") for i in intents))},
        "verified_flag": bool(accepted),
        "warnings": warnings,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dir", default="solve", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    profile = audit(args.dir)
    if args.json:
        print(json.dumps(profile, indent=2))
        return 0
    print(f"trace audit: {profile['dir']}  mode={profile['mode']}  verified_flag={profile['verified_flag']}")
    if profile["objective"]:
        print(f"objective: {profile['objective']}")
    print(f"events={profile['events']} {profile['event_kinds']}")
    print(f"evidence={profile['evidence_count']} {profile['evidence_kinds']}")
    print(f"routes={profile['routes']['total']} {profile['routes']['by_state']}")
    c = profile["candidates"]
    print(f"candidates={c['total']} verified={c['verified']} accepted={c['accepted']}")
    for item in c["items"]:
        print(f"  - {item['id']} origin={item['origin']} verified={item['verified']} value={item['value']}")
    f = profile["findings"]
    print(f"findings={f['total']} open={f['open']} severities={f['severities']}")
    print(f"coverage={profile['coverage']['total']} gaps={profile['coverage']['gaps']}  "
          f"goals={profile['goals']['met']}/{profile['goals']['total']}  intents={profile['intents']['states']}")
    for w in profile["warnings"]:
        print(f"WARNING: {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
