#!/usr/bin/env python3
"""Append bounded, redacted learning updates and commit exactly one path."""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
CATEGORIES = {
    "ctf-web", "ctf-pwn", "ctf-crypto", "ctf-forensics", "ctf-reverse",
    "ctf-malware", "ctf-osint", "ctf-misc", "ctf-ai-ml", "ctf-pentest",
}
RULES = "## Learned rules (agent-maintained)"
EVIDENCE = {"accepted_submission", "executed_payload", "observed_output"}
PLACEHOLDER = r"<[A-Z][A-Z0-9_]*>"
KEYS = (
    r"password|passwd|pwd|username|user|api[ _-]?key|access[ _-]?token|"
    r"refresh[ _-]?token|client[ _-]?secret|secret|token|session(?:id)?|"
    r"cookie|authorization"
)
INPUT_FIELDS = {
    "lesson": {
        "title", "date", "challenge_type", "obstacle", "failed", "worked",
        "status", "evidence_kind", "evidence", "general_rule",
    },
    "use": {"id", "date", "task", "evidence_kind", "evidence"},
    "rule": {"id", "text"},
}


LESSON_LINE_LIMIT = 250  # max active lines per category lessons.md (promoted anchor stubs excluded)
RULE_LINE_LIMIT = 60  # max lines in a SKILL.md Learned rules section
PROMOTION_USE_THRESHOLD = 2  # dated helpful-use records that prove reuse


def reject_sensitive(text: str) -> None:
    """Conservative pattern gate; not proof of absence of unknown secrets."""
    for _ in range(3):
        text = html.unescape(unquote(text))
    patterns = {
        "flag-like string": (
            r"(?i)(?<![\w\\])(?:"
            r"(?:flag|[a-z0-9_-]*ctf|htb|thm|eno)\{[^{}\r\n]*\}"
            r"|[a-z][a-z0-9_-]*\{(?=[a-z0-9_!@#$%^&*+=./?-]*[a-z_])"
            r"[a-z0-9_!@#$%^&*+=./?-]+\})"
        ),
        "IPv4 address": r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
        "32-character hex token": r"(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])",
        ".htb hostname": (
            r"(?i)(?<![\w.-])"
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+htb"
            r"(?![\w-]|\.[\w-])"
        ),
        "credential": (
            r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|"
            r"\bgh[pousr]_[A-Za-z0-9]{20,}|"
            r"\bgithub_pat_[A-Za-z0-9_]{20,}|"
            r"\bsk-[A-Za-z0-9_-]{20,}|"
            r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|"
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        ),
    }
    for label, pattern in patterns.items():
        if re.search(pattern, text):
            raise ValueError(
                f"redaction check failed: {label}; use placeholders"
            )
    candidates = re.findall(
        r"(?<!\w)(?:[0-9a-fA-F]*:){2,}[0-9a-fA-F:.]*(?:%[\w.-]+)?",
        text,
    )
    for candidate in candidates:
        try:
            ipaddress.ip_address(candidate.split("%")[0].rstrip("."))
        except ValueError:
            continue
        raise ValueError("redaction check failed: IPv6 address; use placeholders")
    text = re.sub(
        r"(?i)\bauthorization\s*:\s*(?:bearer|basic)\s+"
        + PLACEHOLDER + r"(?=$|[\s\"'])",
        "",
        text,
    )
    pairs = re.findall(
        r"(?i)\b(?:" + KEYS
        + r")\b[\"']?\s*[:=]\s*[\"']?([^\s\"'`;,}&]+)",
        text,
    )
    options = re.findall(
        r"(?i)(?:--(?:" + KEYS + r")|-u)(?:\s+|=)[\"']?([^\s\"']+)",
        text,
    )
    userinfo = re.findall(
        r"[A-Za-z][A-Za-z0-9+.-]*://([^/\s]+)@", text
    )
    for value in pairs + options + userinfo:
        if not re.fullmatch(
            PLACEHOLDER + r"(?::" + PLACEHOLDER + r")?", value
        ):
            raise ValueError(
                "redaction check failed: credential pattern; use placeholders"
            )


def git(root: Path, *args: str) -> str:
    env = os.environ.copy()
    for name in (
        "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        env.pop(name, None)
    result = subprocess.run(
        [
            "git", "--no-optional-locks", "--literal-pathspecs",
            "-C", str(root), *args,
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(f"git {args[0]} failed; stop and ask")
    return result.stdout


def clean_head(root: Path) -> str:
    top = git(root, "rev-parse", "--show-toplevel").strip()
    if Path(top).resolve() != root:
        raise RuntimeError("source must be the repository root")
    if git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise RuntimeError("uncommitted changes exist; stop and ask")
    return git(root, "rev-parse", "HEAD").strip()


def safe_path(root: Path, relative: str) -> Path:
    path = root
    for part in Path(relative).parts:
        if part in {"..", "."}:
            raise ValueError("unsafe learning path")
        path /= part
        if path.is_symlink():
            raise ValueError("symlink in learning path")
    if not path.resolve().is_relative_to(root):
        raise ValueError("learning path escapes source")
    return path


def replace_text(path: Path, text: str) -> None:
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
    fd, name = tempfile.mkstemp(prefix=".learning-", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
        temporary.chmod(mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def commit_update(
    root: Path, relative: str, old: str | None, new: str, message: str
) -> str:
    head = clean_head(root)
    path = safe_path(root, relative)
    current = path.read_text(encoding="utf-8") if path.exists() else None
    if current != old:
        raise RuntimeError("learning file changed during preparation; stop and ask")
    parent_created = not path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        replace_text(path, new)
        git(root, "add", "--", relative)
        state = git(
            root, "status", "--porcelain=v1", "-z", "--untracked-files=all"
        )
        if state not in {f"A  {relative}\0", f"M  {relative}\0"}:
            raise RuntimeError("unexpected pending changes; stop and ask")
        if git(root, "rev-parse", "HEAD").strip() != head:
            raise RuntimeError("HEAD changed; stop and ask")
        git(root, "commit", "--only", "-m", message, "--", relative)
    except Exception:
        if git(root, "rev-parse", "HEAD").strip() != head:
            raise RuntimeError(
                "HEAD advanced during failure; preserve state and ask"
            ) from None
        if not path.exists() or path.read_text(encoding="utf-8") != new:
            raise RuntimeError(
                "learning file changed during failure; preserve state and ask"
            ) from None
        staged = git(
            root, "diff", "--cached", "--name-only", "--", relative
        )
        if staged and git(root, "show", f":{relative}") != new:
            raise RuntimeError(
                "staged learning content changed; preserve state and ask"
            ) from None
        git(root, "reset", "--quiet", "HEAD", "--", relative)
        if old is None:
            path.unlink()
            if parent_created:
                try:
                    path.parent.rmdir()
                except OSError:
                    pass
        else:
            replace_text(path, old)
        raise
    commit = git(root, "rev-parse", "HEAD").strip()
    paths = git(
        root, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"
    ).splitlines()
    if git(root, "rev-parse", "HEAD^").strip() != head or paths != [relative]:
        raise RuntimeError(
            "commit isolation verification failed; preserve state and ask"
        )
    if git(root, "status", "--porcelain=v1", "--untracked-files=all"):
        raise RuntimeError(
            "commit saved but concurrent changes remain; stop and ask"
        )
    return commit


def value(data: dict, name: str, single: bool = False) -> str:
    text = data.get(name, "")
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"missing text field: {name}")
    text = text.strip()
    if single and ("\n" in text or "\r" in text):
        raise ValueError(f"field must fit on one line: {name}")
    return text


def checked_date(data: dict) -> str:
    text = data.get("date", date.today().isoformat())
    if date.fromisoformat(text).isoformat() != text:
        raise ValueError("date must use YYYY-MM-DD")
    return text


def rules_section(text: str) -> str:
    if text.count(RULES) != 1:
        raise ValueError("approved Learned rules section is required")
    section = text[text.index(RULES):]
    if re.search(r"^## ", section[len(RULES):], re.M):
        raise ValueError("Learned rules must be the last section")
    return section


def active_lesson_lines(text: str) -> int:
    """Count lesson lines outside promoted anchor stubs.

    A promoted entry keeps its heading, evidence line, helpful-use field, and
    `- Promoted to:` link; its detail lives in a reference file, so the stub
    does not consume the inbox line budget.
    """
    total = 0
    block: list[str] = []
    for line in text.splitlines():
        if line.startswith("## ") and block:
            if not any(x.startswith("- Promoted to:") for x in block):
                total += len(block)
            block = [line]
        else:
            block.append(line)
    if block and not any(x.startswith("- Promoted to:") for x in block):
        total += len(block)
    return total


def helpful_use_count(entry: str) -> int:
    """Count dated helpful-use records inside a lesson entry."""
    return len(re.findall(r"^  - \d{4}-\d{2}-\d{2} \|", entry, re.M))


def promotion_candidates(root: Path) -> list[tuple[str, str, int]]:
    """Unpromoted lessons at or above the helpful-use promotion threshold."""
    candidates: list[tuple[str, str, int]] = []
    for path in sorted((root / "training/lessons").glob("*/lessons.md")):
        skill = path.parent.name
        text = path.read_text(encoding="utf-8")
        matches = list(re.finditer(r"^## ([a-z0-9-]+) - .+$", text, re.M))
        for index, match in enumerate(matches):
            end = (
                matches[index + 1].start()
                if index + 1 < len(matches) else len(text)
            )
            entry = text[match.start():end]
            if "- Promoted to:" in entry:
                continue
            uses = helpful_use_count(entry)
            if uses >= PROMOTION_USE_THRESHOLD:
                candidates.append((skill, match.group(1), uses))
    return candidates


def entry_bounds(text: str, identifier: str) -> tuple[int, int, str]:
    entries = list(re.finditer(r"^## ([a-z0-9-]+) - (.+)$", text, re.M))
    for index, match in enumerate(entries):
        if match[1] == identifier:
            end = (
                entries[index + 1].start()
                if index + 1 < len(entries) else len(text)
            )
            return match.start(), end, match[2]
    raise ValueError("supporting lesson not found")


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    slug = slug[:60].rstrip("-")
    if not slug:
        raise ValueError("title must contain at least one letter or digit")
    return slug


def apply_learning(root: Path, skill: str, action: str, data: dict) -> str:
    root = root.resolve()
    if skill not in CATEGORIES or action not in INPUT_FIELDS:
        raise ValueError("unknown category or action")
    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise ValueError("input must be a JSON object of text fields")
    if set(data) - INPUT_FIELDS[action]:
        raise ValueError("unsupported input fields")
    for text in data.values():
        reject_sensitive(text)
    clean_head(root)
    relative = f"training/lessons/{skill}/lessons.md"
    lesson_path = safe_path(root, relative)
    skill_path = safe_path(root, f"{skill}/SKILL.md")
    old = (
        lesson_path.read_text(encoding="utf-8")
        if lesson_path.exists() else None
    )
    lessons = old or f"# {skill} lessons\n"
    skill_text = skill_path.read_text(encoding="utf-8")
    if not lessons.endswith("\n") or not skill_text.endswith("\n"):
        raise ValueError("missing final newline; request an approved correction")
    section = rules_section(skill_text)
    if active_lesson_lines(lessons) > LESSON_LINE_LIMIT or len(section.splitlines()) > RULE_LINE_LIMIT:
        raise ValueError("learning limit exceeded; propose consolidation")
    if action == "lesson":
        title = value(data, "title", single=True)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}", title):
            raise ValueError("title must be short plain text")
        stamp = checked_date(data)
        identifier = f"{skill}-{stamp}-{slugify(title)}"
        if re.search(
            r"^## " + re.escape(identifier) + r" - ", lessons, re.M
        ):
            raise ValueError(
                "lesson ID already exists; review instead of duplicating"
            )
        status = value(data, "status", single=True)
        kind = data.get("evidence_kind", "")
        if status not in {"verified", "unverified"} or (
            status == "verified" and kind not in EVIDENCE
        ):
            raise ValueError("verified requires an allowed hard-evidence kind")
        fields = {
            "ID": identifier,
            "TITLE": title,
            "DATE": stamp,
            "TYPE": value(data, "challenge_type"),
            "OBSTACLE": value(data, "obstacle"),
            "FAILED": value(data, "failed"),
            "WORKED": value(data, "worked"),
            "VERIFICATION": (
                f"{status}; {kind or 'none'}: {value(data, 'evidence')}"
            ),
            "RULE": value(data, "general_rule"),
        }
        template = safe_path(
            root, "training/lessons/TEMPLATE.md"
        ).read_text(encoding="utf-8")
        entry = re.sub(
            r"\{\{([A-Z_]+)\}\}",
            lambda m: fields[m[1]].replace("\n", "\n  "),
            template,
        )
        reject_sensitive(entry)
        new = lessons + "\n" + entry
        message = f"lesson: {skill} {title}"
    else:
        identifier = value(data, "id", single=True)
        start, end, title = entry_bounds(lessons, identifier)
        entry = lessons[start:end]
        if action == "use":
            kind = value(data, "evidence_kind", single=True)
            if kind not in EVIDENCE:
                raise ValueError("helpful use requires a hard-evidence kind")
            line = (
                f"  - {checked_date(data)} | {value(data, 'task', True)} | "
                f"{kind}: {value(data, 'evidence', True)}\n"
            )
            if line in entry:
                raise ValueError("helpful use already recorded")
            uses = re.search(
                r"^- Confirmed helpful uses:\n(?:  - .*\n)*", entry, re.M
            )
            if uses is None:
                # Shortened promoted entries may omit the field; add it at the
                # end of the entry so reuse can still be recorded.
                body = entry.rstrip("\n")
                separator = "\n" if end < len(lessons) else ""
                new = (
                    lessons[:start]
                    + body
                    + "\n- Confirmed helpful uses:\n"
                    + line
                    + separator
                    + lessons[end:]
                )
            else:
                position = start + uses.end()
                new = lessons[:position] + line + lessons[position:]
            message = f"lesson: {skill} reuse {identifier}"
        else:
            if not re.search(
                r"^- Evidence / verification status: verified; "
                r"(accepted_submission|executed_payload|observed_output): \S",
                entry,
                re.M,
            ):
                raise ValueError("supporting lesson is not verified")
            rule = value(data, "text", single=True)
            corpus = [
                p.read_text(encoding="utf-8")
                for p in root.glob("*/SKILL.md")
            ]
            for path in (root / "training/lessons").glob("*/lessons.md"):
                corpus.append(
                    lessons[:start] + lessons[end:]
                    if path == lesson_path
                    else path.read_text(encoding="utf-8")
                )
            if any(rule.casefold() in text.casefold() for text in corpus):
                raise ValueError(
                    "rule text already covered; semantic review is also required"
                )
            heading = f"{identifier} - {title}"
            anchor = re.sub(
                r"[^\w\s-]", "", heading.lower()
            ).replace(" ", "-")
            link = f"../training/lessons/{skill}/lessons.md#{anchor}"
            if link in section:
                raise ValueError("supporting lesson already has a learned rule")
            line = f"- {rule} [Evidence]({link})\n"
            new = skill_text + line
            if len(rules_section(new).splitlines()) > RULE_LINE_LIMIT:
                raise ValueError(
                    "rule limit would be exceeded; propose consolidation"
                )
            relative, old = f"{skill}/SKILL.md", skill_text
            message = f"rule: {skill} {title}"
        reject_sensitive(line)
    if action != "rule" and active_lesson_lines(new) > LESSON_LINE_LIMIT:
        raise ValueError("lesson limit would be exceeded; propose consolidation")
    return commit_update(root, relative, old, new, message)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skill", choices=sorted(CATEGORIES))
    parser.add_argument(
        "--action", choices=("lesson", "use", "rule"), default="lesson"
    )
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--candidates", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.list:
        for path in sorted(
            (args.root / "training/lessons").glob("*/lessons.md")
        ):
            print(path.relative_to(args.root))
        return
    if args.candidates:
        for skill, identifier, uses in promotion_candidates(args.root):
            print(f"{skill}\t{identifier}\tuses={uses}")
        return
    if not args.skill:
        parser.error("--skill is required; provide a JSON object on stdin")
    try:
        commit = apply_learning(
            args.root, args.skill, args.action, json.load(sys.stdin)
        )
    except (ValueError, KeyError, RuntimeError, OSError) as exc:
        print(f"learning update stopped: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
    print(f"committed {commit}")


if __name__ == "__main__":
    main()
