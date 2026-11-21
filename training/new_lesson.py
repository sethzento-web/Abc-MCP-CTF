#!/usr/bin/env python3
"""Create a post-lab lesson note from the reusable template."""

from __future__ import annotations

import argparse
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LESSONS = ROOT / "training" / "lessons"
TEMPLATE = LESSONS / "TEMPLATE.md"


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    slug = slug[:60].rstrip("-")
    if not slug:
        raise ValueError("title must contain at least one letter or digit")
    return slug


def create_lesson(
    root: Path,
    skill: str,
    title: str,
    source: str,
    lesson_date: str | None = None,
) -> Path:
    skill_dir = root / skill
    if not (skill_dir / "SKILL.md").is_file():
        raise ValueError(f"unknown skill: {skill}")
    template = root / "training" / "lessons" / "TEMPLATE.md"
    if not template.is_file():
        raise ValueError(f"missing template: {template}")
    lesson_date = lesson_date or date.today().isoformat()
    try:
        date.fromisoformat(lesson_date)
    except ValueError as exc:
        raise ValueError("date must use YYYY-MM-DD") from exc

    body = template.read_text(encoding="utf-8")
    for placeholder, value in {
        "{{TITLE}}": title,
        "{{DATE}}": lesson_date,
        "{{SKILL}}": skill,
        "{{SOURCE}}": source,
    }.items():
        body = body.replace(placeholder, value)
    if "{{" in body:
        raise ValueError("unresolved placeholder in lesson template")

    target = root / "training" / "lessons" / (
        f"{lesson_date}-{skill}-{slugify(title)}.md"
    )
    if target.exists():
        raise FileExistsError(f"lesson already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body, encoding="utf-8")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill", help="skill ID, e.g. ctf-web")
    parser.add_argument("--title", help="short technique title")
    parser.add_argument("--source", default="unspecified", help="lab, event, or writeup")
    parser.add_argument("--date", default=None, help="YYYY-MM-DD; defaults to today")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--list", action="store_true", help="list existing lessons")
    args = parser.parse_args()
    lessons_dir = args.root / "training" / "lessons"
    if args.list:
        for path in sorted(lessons_dir.glob("*.md")):
            if path.name not in {"TEMPLATE.md", "README.md"}:
                print(path.relative_to(args.root))
        return
    if not args.skill or not args.title:
        parser.error("--skill and --title are required unless --list is used")
    try:
        target = create_lesson(
            args.root.resolve(), args.skill, args.title, args.source, args.date
        )
    except (ValueError, FileExistsError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    print(target)


if __name__ == "__main__":
    main()
