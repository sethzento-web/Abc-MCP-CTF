#!/usr/bin/env python3
"""Install the canonical CTF skills into OpenCode's global skills directory.

The source tree stays editable. This script stages a clean runtime copy,
records hashes, backs up the previous installed copy, and swaps it in.
Only skill directories plus runtime documentation/training are installed;
tests, evals, Git metadata, caches, and downloaded payloads are excluded.
Dry-run hashes the eligible source files without creating staging or backups.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DEST = Path.home() / ".config" / "opencode" / "skills" / "ctf-library"
BACKUP_ROOT = Path.home() / ".local" / "share" / "opencode" / "skill-backups"
STAGING_ROOT = Path.home() / ".local" / "share" / "opencode" / "skill-staging"
RUNTIME_FILES = ("COMPETITION.md", "README.md", "LICENSE")
RUNTIME_DIRS = ("training",)
IGNORE = shutil.ignore_patterns(
    ".git",
    ".github",
    ".opencode",
    "__pycache__",
    ".pytest_cache",
    "tests",
    "evals",
    "node_modules",
    "out",
    ".work",
    "payloads",
)


def skill_dirs(root: Path) -> list[Path]:
    return sorted(path.parent for path in root.glob("*/SKILL.md"))


def _symlinks(root: Path) -> list[Path]:
    """Return symlinks in installable paths (ignored directories are skipped)."""
    found: list[Path] = []

    def walk(directory: Path) -> None:
        entries = sorted(directory.iterdir())
        ignored = IGNORE(str(directory), [path.name for path in entries])
        for path in entries:
            if path.name in ignored:
                continue
            if path.is_symlink():
                found.append(path)
            elif path.is_dir():
                walk(path)

    walk(root)
    return found


def check_source(root: Path) -> list[Path]:
    skills = skill_dirs(root)
    if len(skills) != 14:
        raise ValueError(f"expected 14 skill directories, found {len(skills)}")
    names = [path.name for path in skills]
    if len(set(names)) != len(names):
        raise ValueError("duplicate skill directory names")
    if _symlinks(root):
        raise ValueError("source tree contains symlinks; refusing to install")
    for name in ("COMPETITION.md", "training/README.md"):
        if not (root / name).is_file():
            raise ValueError(f"missing runtime file: {name}")
    return skills


def file_hashes(root: Path) -> dict[str, str]:
    hashes = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != "INSTALL-MANIFEST.json":
            hashes[path.relative_to(root).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    return hashes


def runtime_hashes(source: Path, skills: list[Path]) -> dict[str, str]:
    """Predict staged contents using the same copy filters, without writing."""
    hashes = {}

    def add(path: Path) -> None:
        if path.name != "INSTALL-MANIFEST.json":
            hashes[path.relative_to(source).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()

    def walk(directory: Path) -> None:
        entries = sorted(directory.iterdir())
        ignored = IGNORE(str(directory), [path.name for path in entries])
        for path in entries:
            if path.name in ignored:
                continue
            if path.is_dir():
                walk(path)
            elif path.is_file():
                add(path)

    for skill in skills:
        walk(skill)
    for name in RUNTIME_FILES:
        add(source / name)
    for name in RUNTIME_DIRS:
        walk(source / name)
    return dict(sorted(hashes.items()))


def install(source: Path, destination: Path, dry_run: bool = False) -> dict:
    skills = check_source(source)
    destination = destination.expanduser()
    if destination.is_symlink():
        raise ValueError("destination is a symlink; refusing to replace it")
    destination = destination.resolve()
    if destination == source or source in destination.parents:
        raise ValueError("destination must be outside the source tree")
    if destination.name != "ctf-library":
        raise ValueError("destination directory must be named ctf-library")
    if destination.parent.name != "skills" or destination.parent.parent.name != "opencode":
        raise ValueError("destination must be under ~/.config/opencode/skills")
    if dry_run:
        expected = runtime_hashes(source, skills)
        changed = (
            not destination.is_dir()
            or file_hashes(destination) != expected
        )
        preview = {
            "source": str(source),
            "destination": str(destination),
            "skills": [path.name for path in skills],
            "files": expected,
            "changed": changed,
            "dry_run": True,
        }
        print(json.dumps({
            key: preview[key]
            for key in ("destination", "skills", "changed", "dry_run")
        }, indent=2))
        return preview

    STAGING_ROOT.mkdir(parents=True, exist_ok=True)
    staging = STAGING_ROOT / f"ctf-library-{os.getpid()}-{int(time.time())}"
    if staging.exists():
        raise RuntimeError(f"staging path already exists: {staging}")
    staging.mkdir()

    try:
        for skill in skills:
            shutil.copytree(skill, staging / skill.name, ignore=IGNORE)
        for name in RUNTIME_FILES:
            shutil.copy2(source / name, staging / name)
        for name in RUNTIME_DIRS:
            shutil.copytree(source / name, staging / name, ignore=IGNORE)

        installed_skills = skill_dirs(staging)
        if [path.name for path in installed_skills] != [path.name for path in skills]:
            raise RuntimeError("installed skill IDs differ from source")
        if any(path.is_symlink() for path in staging.rglob("*")):
            raise RuntimeError("staged tree contains a symlink")

        changed = True
        if destination.is_dir():
            changed = file_hashes(destination) != file_hashes(staging)
        manifest = {
            "source": str(source),
            "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "changed": changed,
            "skills": [path.name for path in skills],
            "files": file_hashes(staging),
        }
        (staging / "INSTALL-MANIFEST.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        manifest["files"]["INSTALL-MANIFEST.json"] = hashlib.sha256(
            (staging / "INSTALL-MANIFEST.json").read_bytes()
        ).hexdigest()

        backup = None
        if destination.exists():
            BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
            backup = BACKUP_ROOT / f"ctf-library-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
            if backup.exists():
                backup = backup.with_name(backup.name + f"-{os.getpid()}")
            shutil.copytree(destination, backup)
            shutil.rmtree(destination)

        try:
            shutil.move(str(staging), str(destination))
        except Exception:
            if backup is not None and not destination.exists():
                shutil.copytree(backup, destination)
            raise

        print(json.dumps({
            "destination": str(destination),
            "skills": manifest["skills"],
            "changed": changed,
            "backup": str(backup) if backup else None,
        }, indent=2))
        return manifest
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=ROOT)
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        install(args.source.resolve(), args.dest, dry_run=args.dry_run)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
