#!/usr/bin/env python3
"""Symptom-based lookup over the CTF skill reference files and verified lessons.

Usage (from the repository root):
    python3 scripts/lookup_knowledge.py "coppersmith unknown divisor" --category ctf-crypto
    python3 scripts/lookup_knowledge.py "jwt none algorithm" --limit 5 --json
    python3 scripts/lookup_knowledge.py "bcrypt truncation" --scope lessons
    # --scope all (default) searches reference docs and training/lessons

Prints the best matching sections with file paths and heading anchors so only
those sections need to be opened, instead of loading a whole skill reference.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
WORD = re.compile(r"[a-z0-9_]+")
STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "for",
    "from", "how", "in", "is", "it", "of", "on", "or", "that", "the", "this",
    "to", "use", "using", "what", "when", "where", "which", "with",
}


def slug(text: str) -> str:
    value = text.lower().strip()
    value = re.sub(r"[*`~]", "", value)
    value = re.sub(r"<[^>]+>", "", value)
    value = re.sub(r"[^\w\s-]", "", value)
    return value.replace(" ", "-")


def query_terms(query: str) -> list[str]:
    return [t for t in WORD.findall(query.lower()) if len(t) >= 2 and t not in STOPWORDS]


def iter_sections(path: Path):
    """Yield (heading, line_number, body) chunks split at markdown headings."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    title = path.stem
    line_no = 1
    body: list[str] = []
    in_fence = False
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            body.append(line)
            continue
        match = None if in_fence else HEADING.match(line)
        if match:
            if body or title != path.stem:
                yield title, line_no, "\n".join(body)
            title = match.group(2).strip()
            line_no = number
            body = []
        else:
            body.append(line)
    if body or title != path.stem:
        yield title, line_no, "\n".join(body)


def score_section(heading: str, body: str, terms: list[str], query: str,
                  weights: dict[str, float], head_low: str | None = None,
                  body_low: str | None = None):
    head = heading.lower() if head_low is None else head_low
    text = body.lower() if body_low is None else body_low
    score = 0.0
    snippet = ""
    for term in terms:
        weight = weights[term]
        if term in head:
            score += 12.0 * weight
        count = text.count(term)
        if count:
            score += min(count, 10) * weight
    phrase = query.strip().lower()
    if phrase and phrase in (head + "\n" + text):
        score += 5.0
    if score == 0:
        return 0.0, ""
    for line in body.splitlines():
        low = line.lower()
        if any(term in low for term in terms):
            snippet = line.strip()
            break
    if not snippet:
        snippet = heading
    if len(snippet) > 160:
        snippet = snippet[:157].rstrip() + "..."
    return score, snippet


_CORPUS_CACHE: dict = {}


def _corpus_stamp(root: Path, category: str, scope: str) -> tuple[int, int]:
    count = 0
    newest = 0
    if scope in ("all", "refs"):
        for directory in root.glob("ctf-*"):
            if not (directory / "SKILL.md").is_file():
                continue
            if category and category != "all" and directory.name != category:
                continue
            for path in directory.rglob("*.md"):
                try:
                    st = path.stat()
                except OSError:
                    continue
                count += 1
                newest = max(newest, st.st_mtime_ns)
    if scope in ("all", "lessons"):
        for directory in (root / "training" / "lessons").glob("ctf-*"):
            path = directory / "lessons.md"
            if not path.is_file():
                continue
            if category and category != "all" and directory.name != category:
                continue
            try:
                st = path.stat()
            except OSError:
                continue
            count += 1
            newest = max(newest, st.st_mtime_ns)
    return count, newest


def build_corpus(root: Path, category: str = "all", scope: str = "all") -> list:
    """Build (and cache per process) the searchable section corpus."""
    key = (str(root), category or "all", scope)
    stamp = _corpus_stamp(root, category or "all", scope)
    cached = _CORPUS_CACHE.get(key)
    if cached is not None and cached[0] == stamp:
        return cached[1]
    corpus: list = []
    if scope in ("all", "refs"):
        directories = sorted(
            p for p in root.glob("ctf-*") if (p / "SKILL.md").is_file()
        )
        if category and category != "all":
            directories = [p for p in directories if p.name == category]
        for directory in directories:
            for path in sorted(directory.rglob("*.md")):
                if not path.is_file():
                    continue
                rel = path.relative_to(root).as_posix()
                for heading, line_no, body in iter_sections(path):
                    corpus.append((directory.name, rel, heading, line_no, body, "ref",
                                   heading.lower(), body.lower()))
    if scope in ("all", "lessons"):
        lesson_dirs = sorted(
            p for p in (root / "training" / "lessons").glob("ctf-*")
            if (p / "lessons.md").is_file()
        )
        if category and category != "all":
            lesson_dirs = [p for p in lesson_dirs if p.name == category]
        for directory in lesson_dirs:
            path = directory / "lessons.md"
            rel = path.relative_to(root).as_posix()
            for heading, line_no, body in iter_sections(path):
                corpus.append((directory.name, rel, heading, line_no, body, "lesson",
                               heading.lower(), body.lower()))
    _CORPUS_CACHE[key] = (stamp, corpus)
    return corpus


def _search_corpus(corpus: list, root: Path, query: str, limit: int) -> list[dict]:
    terms = query_terms(query)
    if not terms:
        return []
    weights = {}
    for term in terms:
        df = sum(
            1 for _, _, _, _, _, _, heading_low, body_low in corpus
            if term in heading_low or term in body_low
        )
        weights[term] = 1.0 + math.log((1 + len(corpus)) / (1 + df))
    hits: list[dict] = []
    for (dirname, rel, heading, line_no, body, source,
         heading_low, body_low) in corpus:
        score, snippet = score_section(
            heading, body, terms, query, weights,
            head_low=heading_low, body_low=body_low,
        )
        if score <= 0:
            continue
        verified = bool(re.search(r"verification status:\s*verified", body))
        if source == "lesson" and verified:
            score *= 1.1
        hit = {
            "score": round(score, 1),
            "category": dirname,
            "source": source,
            "file": rel,
            "line": line_no,
            "heading": heading,
            "anchor": slug(heading),
            "snippet": snippet,
        }
        if source == "lesson":
            hit["verified"] = verified
            hit["lesson_id"] = heading.split(" - ", 1)[0].strip()
        hits.append(hit)
    hits.sort(key=lambda h: (-h["score"], h["file"], h["line"]))
    return hits[:limit]


def search_many(root: Path, queries: list[str], category: str = "all",
                limit: int = 5, scope: str = "all") -> list[list[dict]]:
    """Run several queries against one shared corpus build."""
    corpus = build_corpus(root, category, scope)
    return [_search_corpus(corpus, root, query, limit) for query in queries]


def search(root: Path, query: str, category: str = "all", limit: int = 5,
           scope: str = "all") -> list[dict]:
    results = search_many(root, [query], category, limit, scope)
    return results[0] if results else []


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--category", default="all",
                        help="ctf-* skill name, or 'all' (default)")
    parser.add_argument("--scope", choices=("all", "refs", "lessons"), default="all",
                        help="search references, verified lessons, or both (default all)")
    parser.add_argument("--limit", type=int, default=5)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.category != "all" and not (args.root / args.category / "SKILL.md").is_file():
        print(f"lookup_knowledge: unknown category {args.category!r}", file=sys.stderr)
        return 2
    hits = search(args.root, args.query, args.category, max(1, args.limit), args.scope)
    if args.json:
        print(json.dumps(hits, indent=2))
        return 0
    if not hits:
        print("no matches")
        return 0
    for index, hit in enumerate(hits, 1):
        print(
            f"{index}. score={hit['score']} [{hit.get('source', 'ref')}] "
            f"{hit['file']}#{hit['anchor']} line={hit['line']}"
        )
        print(f"   {hit['heading']}")
        print(f"   {hit['snippet']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
