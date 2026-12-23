#!/usr/bin/env python3
"""Report the approximate context cost of the skill corpus (stdlib only).

Usage (from the repository root):
    python3 scripts/token_audit.py
    python3 scripts/token_audit.py --json
    python3 scripts/token_audit.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_MD_BUDGET_BYTES = 64 * 1024


def estimate_tokens(size_bytes: int) -> int:
    return (size_bytes + 3) // 4


def audit(root: Path) -> dict:
    rows = []
    for skill_md in sorted(root.glob("*/SKILL.md")):
        directory = skill_md.parent
        files = sorted(p for p in directory.rglob("*.md") if p.is_file())
        refs = [p for p in files if p != skill_md]
        skill_bytes = skill_md.stat().st_size
        ref_bytes = sum(p.stat().st_size for p in refs)
        rows.append({
            "skill": directory.name,
            "skill_md_bytes": skill_bytes,
            "skill_md_lines": len(
                skill_md.read_text(encoding="utf-8", errors="replace").splitlines()
            ),
            "skill_md_tokens_est": estimate_tokens(skill_bytes),
            "ref_files": len(refs),
            "ref_bytes": ref_bytes,
            "ref_tokens_est": estimate_tokens(ref_bytes),
            "total_bytes": skill_bytes + ref_bytes,
        })
    rows.sort(key=lambda row: row["skill"])
    totals = {
        "skills": len(rows),
        "skill_md_bytes": sum(row["skill_md_bytes"] for row in rows),
        "ref_bytes": sum(row["ref_bytes"] for row in rows),
        "total_bytes": sum(row["total_bytes"] for row in rows),
    }
    totals["skill_md_tokens_est"] = estimate_tokens(totals["skill_md_bytes"])
    totals["ref_tokens_est"] = estimate_tokens(totals["ref_bytes"])
    totals["total_tokens_est"] = estimate_tokens(totals["total_bytes"])
    largest = []
    for skill_md in sorted(root.glob("*/SKILL.md")):
        for path in skill_md.parent.rglob("*.md"):
            if path.is_file() and path != skill_md:
                largest.append((path.stat().st_size, path.relative_to(root).as_posix()))
    largest.sort(reverse=True)
    return {
        "skills": rows,
        "totals": totals,
        "largest_reference_files": [
            {"file": name, "bytes": size} for size, name in largest[:5]
        ],
        "skill_md_budget_bytes": SKILL_MD_BUDGET_BYTES,
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if any SKILL.md exceeds the byte budget")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    report = audit(args.root)
    violations = [
        row for row in report["skills"]
        if row["skill_md_bytes"] > report["skill_md_budget_bytes"]
    ]
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{'skill':16s} {'SKILL.md':>9s} {'tokens~':>8s} "
              f"{'references':>10s} {'tokens~':>8s}")
        for row in report["skills"]:
            print(
                f"{row['skill']:16s} {row['skill_md_bytes']:9d} "
                f"{row['skill_md_tokens_est']:8d} {row['ref_bytes']:10d} "
                f"{row['ref_tokens_est']:8d}"
            )
        totals = report["totals"]
        print(
            f"{'TOTAL':16s} {totals['skill_md_bytes']:9d} "
            f"{totals['skill_md_tokens_est']:8d} {totals['ref_bytes']:10d} "
            f"{totals['ref_tokens_est']:8d}"
        )
        print("\nlargest reference files:")
        for item in report["largest_reference_files"]:
            print(f"  {item['bytes']:7d}  {item['file']}")
        print(
            f"\nSKILL.md budget: {report['skill_md_budget_bytes']} bytes "
            f"({len(violations)} violation(s))"
        )
    if args.check and violations:
        for row in violations:
            print(
                f"token_audit: {row['skill']}/SKILL.md is "
                f"{row['skill_md_bytes']} bytes (budget "
                f"{report['skill_md_budget_bytes']})",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
