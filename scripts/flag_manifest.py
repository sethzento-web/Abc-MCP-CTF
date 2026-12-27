#!/usr/bin/env python3
"""Derive flag oracles from CTF challenge manifests.

The script handles the manifest shapes seen in the wild:

- Google CTF ``metadata.yaml`` with a top-level ``flag`` string.
- DUCTF ``challenge.yaml`` with a ``flags`` list whose entries are either
  strings or dicts such as
  ``{"type": "static", "content": "DUCTF{...}", "data": "case_insensitive"}``.

Flag content is never printed by default.  ``--write-oracle`` writes
``flag.sha256`` plus ``flag.meta.json`` (length, hashes, case rule) next to the
manifest or into an explicit output directory.  ``--check`` verifies a
candidate with the manifest's case rule.

Usage (from the repository root):
    python3 scripts/flag_manifest.py path/to/challenge.yaml
    python3 scripts/flag_manifest.py path/to/challenge.yaml --write-oracle OUT_DIR
    python3 scripts/flag_manifest.py path/to/challenge.yaml --check 'DUCTF{...}'
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

MANIFEST_NAMES = (
    "challenge.yaml",
    "challenge.yml",
    "metadata.yaml",
    "metadata.yml",
    "challenge.json",
    "metadata.json",
)
CASE_INSENSITIVE_DATA = {
    "case_insensitive",
    "case-insensitive",
    "ignore_case",
    "ignore-case",
}


@dataclass(frozen=True)
class FlagSpec:
    content: str
    kind: str = "static"
    case_insensitive: bool = False


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _spec_from_entry(entry: object) -> FlagSpec | None:
    if isinstance(entry, str):
        content = entry.strip()
        return FlagSpec(content) if content else None
    if isinstance(entry, dict):
        content = None
        for key in ("content", "flag", "value", "pattern"):
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                content = value.strip()
                break
        if content is None:
            return None
        data = str(entry.get("data", "")).strip().lower()
        case_insensitive = (
            entry.get("case_insensitive") is True
            or data in CASE_INSENSITIVE_DATA
        )
        kind = str(entry.get("type") or "static").strip().lower()
        return FlagSpec(content, kind or "static", case_insensitive)
    return None


def extract_flag_specs(manifest: object) -> list[FlagSpec]:
    """Return deduplicated FlagSpec entries from a parsed manifest."""
    if not isinstance(manifest, dict):
        return []
    raw: list[object] = []
    if "flag" in manifest:
        raw.append(manifest["flag"])
    if "flags" in manifest:
        flags = manifest["flags"]
        raw.extend(flags if isinstance(flags, list) else [flags])

    specs: list[FlagSpec] = []
    seen: set[tuple[str, str, bool]] = set()

    def add(entry: object) -> None:
        if isinstance(entry, list):
            for item in entry:
                add(item)
            return
        spec = _spec_from_entry(entry)
        if spec is None:
            return
        key = (spec.content, spec.kind, spec.case_insensitive)
        if key not in seen:
            seen.add(key)
            specs.append(spec)

    for item in raw:
        add(item)
    return specs


def load_manifest(path: str | Path) -> object:
    text = Path(path).expanduser().read_text(encoding="utf-8", errors="replace")
    try:
        import yaml  # type: ignore
    except ImportError:  # pragma: no cover - environment dependent
        yaml = None
    if yaml is not None:
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:  # pragma: no cover
        raise RuntimeError("PyYAML is not installed and the manifest is not JSON") from exc


def find_manifest(path: str | Path) -> Path:
    p = Path(path).expanduser()
    if p.is_file():
        return p
    if p.is_dir():
        for name in MANIFEST_NAMES:
            candidate = p / name
            if candidate.is_file():
                return candidate
    raise FileNotFoundError(f"no challenge manifest found at {path}")


def oracle_metadata(spec: FlagSpec) -> dict:
    meta = {
        "length": len(spec.content),
        "sha256": sha256_hex(spec.content),
        "kind": spec.kind,
        "case_insensitive": spec.case_insensitive,
    }
    if spec.case_insensitive:
        meta["sha256_folded"] = sha256_hex(spec.content.casefold())
    return meta


def check_candidate(spec: FlagSpec, candidate: str) -> bool:
    if spec.kind != "static":
        raise ValueError(f"cannot check a non-static flag kind: {spec.kind}")
    value = candidate.strip()
    if spec.case_insensitive:
        return value.casefold() == spec.content.casefold()
    return value == spec.content


def static_specs(specs: list[FlagSpec]) -> list[FlagSpec]:
    return [spec for spec in specs if spec.kind == "static"]


def write_oracle(manifest_path: str | Path, out_dir: str | Path | None = None,
                 index: int = 0) -> dict:
    manifest_file = Path(manifest_path).expanduser()
    specs = static_specs(extract_flag_specs(load_manifest(manifest_file)))
    if len(specs) <= index:
        raise ValueError(f"no static flag at index {index} in {manifest_file}")
    spec = specs[index]
    meta = oracle_metadata(spec)
    target = Path(out_dir).expanduser() if out_dir else manifest_file.parent
    target.mkdir(parents=True, exist_ok=True)
    (target / "flag.sha256").write_text(meta["sha256"] + "\n", encoding="utf-8")
    (target / "flag.meta.json").write_text(json.dumps(meta, indent=2) + "\n",
                                          encoding="utf-8")
    return meta


def _summaries(specs: list[FlagSpec]) -> list[dict]:
    rows = []
    for idx, spec in enumerate(specs):
        row = {"index": idx}
        row.update(oracle_metadata(spec))
        rows.append(row)
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Parse flag metadata from a CTF manifest")
    parser.add_argument("path", nargs="?", help="manifest file or challenge directory")
    parser.add_argument("--manifest", dest="manifest", help="manifest file or challenge directory")
    parser.add_argument("--write-oracle", nargs="?", const="", metavar="OUT_DIR",
                        help="write flag.sha256 and flag.meta.json (default: manifest directory)")
    parser.add_argument("--index", type=int, default=0,
                        help="which static flag to use for --write-oracle/--check")
    parser.add_argument("--check", metavar="CANDIDATE",
                        help="check a candidate against the manifest's case rule")
    args = parser.parse_args(argv)

    target = args.manifest or args.path
    if not target:
        parser.error("provide a manifest path or challenge directory")
    try:
        manifest_path = find_manifest(target)
        specs = extract_flag_specs(load_manifest(manifest_path))
    except (OSError, RuntimeError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    if not specs:
        print(json.dumps({"error": "no flags found in manifest", "manifest": str(manifest_path)}))
        return 2

    if args.write_oracle is not None:
        try:
            meta = write_oracle(manifest_path, args.write_oracle or None, args.index)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}))
            return 2
        print(json.dumps({"wrote": str(Path(args.write_oracle or manifest_path.parent)),
                          "manifest": str(manifest_path), **meta}, indent=2))
        return 0

    if args.check is not None:
        static = static_specs(specs)
        if len(static) <= args.index:
            print(json.dumps({"error": f"no static flag at index {args.index}"}))
            return 2
        spec = static[args.index]
        matched = check_candidate(spec, args.check)
        print(json.dumps({
            "match": matched,
            "candidate_len": len(args.check.strip()),
            "expected_len": len(spec.content),
            "case_insensitive": spec.case_insensitive,
        }, indent=2))
        return 0 if matched else 1

    print(json.dumps({"manifest": str(manifest_path), "flags": _summaries(specs)}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
