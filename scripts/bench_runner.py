#!/usr/bin/env python3
"""Run a solver command over local challenge directories and report a solve rate.

Each challenge is a subdirectory containing `flag.sha256` (the hex SHA-256 of
the exact expected flag string). The solver command runs with the challenge
directory as its working directory; every flag-shaped match in its output is
hashed and compared with the oracle.

Usage (from the repository root):
    python3 scripts/bench_runner.py --challenges <DIR> --solver "<CMD>"
    python3 scripts/bench_runner.py --challenges <DIR> --solver "<CMD>" --json --out report.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_FLAG_REGEX = r"[A-Za-z0-9_]{2,}\{[^{}\s]+\}"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def challenge_dirs(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir())


def run_case(challenge: Path, solver: str, timeout: float,
             flag_regex: re.Pattern) -> dict:
    oracle_path = challenge / "flag.sha256"
    if not oracle_path.is_file():
        return {
            "id": challenge.name,
            "skipped": True,
            "reason": "missing flag.sha256",
            "solved": False,
        }
    oracle = oracle_path.read_text(encoding="utf-8").strip().lower()
    folded_oracle = ""
    meta_path = challenge / "flag.meta.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            meta = {}
        if isinstance(meta, dict) and meta.get("case_insensitive"):
            folded = str(meta.get("sha256_folded", "")).strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", folded):
                folded_oracle = folded
    env = os.environ.copy()
    env["CTF_CHALLENGE_DIR"] = str(challenge.resolve())
    start = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            solver,
            cwd=challenge,
            shell=True,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=env,
        )
        exit_code = proc.returncode
        output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = None
        stdout = exc.stdout or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        output = stdout
    duration = round(time.monotonic() - start, 2)
    candidates = flag_regex.findall(output)
    solved = any(
        sha256(candidate) == oracle
        or (folded_oracle and sha256(candidate.casefold()) == folded_oracle)
        for candidate in candidates
    )
    return {
        "id": challenge.name,
        "skipped": False,
        "solved": solved,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_s": duration,
        "candidate_count": len(candidates),
    }


def run_benchmark(root: Path, solver: str, timeout: float,
                  flag_regex: re.Pattern) -> dict:
    results = [
        run_case(challenge, solver, timeout, flag_regex)
        for challenge in challenge_dirs(root)
    ]
    tested = [r for r in results if not r.get("skipped")]
    solved = sum(1 for r in tested if r["solved"])
    total = len(tested)
    return {
        "challenges_root": str(root),
        "solver": solver,
        "results": results,
        "total": total,
        "solved": solved,
        "solve_rate": round(solved / total, 4) if total else 0.0,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--challenges", type=Path, required=True)
    parser.add_argument("--solver", required=True)
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--flag-regex", default=DEFAULT_FLAG_REGEX)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fail-under", type=float, default=0.0,
                        help="exit 1 if solve_rate is below this fraction")
    args = parser.parse_args(argv)
    if not args.challenges.is_dir():
        print(f"bench_runner: not a directory: {args.challenges}", file=sys.stderr)
        return 2
    flag_regex = re.compile(args.flag_regex)
    report = run_benchmark(args.challenges, args.solver, args.timeout, flag_regex)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{'challenge':24s} {'solved':>7s} {'seconds':>8s}")
        for row in report["results"]:
            if row.get("skipped"):
                print(f"{row['id']:24s}  skipped ({row.get('reason', '')})")
            else:
                mark = "yes" if row["solved"] else "no"
                print(f"{row['id']:24s} {mark:>7s} {row['duration_s']:8.2f}")
        print(
            f"\n{report['solved']}/{report['total']} solved "
            f"({report['solve_rate'] * 100:.1f}%)"
        )
    if report["total"] and report["solve_rate"] < args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
