#!/usr/bin/env python3
"""Automatic knowledge briefing for a challenge before/while triaging it.

Extracts observable features from a free-text description and optional
challenge path (file extensions, artifact kinds), suggests categories, and
returns ranked:
  * matching lessons (verified first),
  * promoted reference sections (so promotion stubs stay visible),
  * matching Learned rules from SKILL.md files.

Usage:
    python3 scripts/knowledge_brief.py --query "audio answering machine" --path /tmp/ctf/beepbeep
    python3 scripts/knowledge_brief.py --query "jwt none algorithm" --json
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

EXT_HINTS = {
    ".wav": "audio wav tone frequency bursts",
    ".mp3": "audio wav tone frequency",
    ".flac": "audio",
    ".pcap": "pcap network capture traffic",
    ".pcapng": "pcap network capture traffic",
    ".png": "image png stego lsb",
    ".jpg": "image jpeg stego",
    ".jpeg": "image jpeg stego",
    ".gif": "image gif",
    ".bmp": "image bmp",
    ".apk": "android apk reverse dex",
    ".dex": "android dex",
    ".elf": "binary elf reverse",
    ".exe": "windows pe reverse",
    ".dll": "windows pe dll reverse",
    ".py": "python script",
    ".sage": "sage math",
    ".rs": "rust source",
    ".go": "go source",
    ".zip": "archive zip",
    ".7z": "archive 7z",
    ".tar": "archive tar",
    ".gz": "gzip archive",
    ".xlsx": "xlsx office macro",
    ".xlsm": "xlsm office macro vba",
    ".docx": "docx office document",
    ".msg": "outlook msg email",
    ".eml": "email eml",
    ".lnk": "lnk shortcut windows",
    ".evtx": "evtx windows event log",
    ".dmp": "memory dump windows crash",
    ".raw": "disk image raw",
    ".vhd": "disk image vhd",
    ".e01": "disk image e01",
    ".sqlite": "sqlite database",
    ".db": "sqlite database",
    ".pem": "certificate rsa",
    ".crt": "certificate x509",
    ".pdf": "pdf document",
    ".html": "web html javascript",
    ".htm": "web html javascript",
    ".js": "javascript web",
    ".php": "php web",
    ".yaml": "yaml config",
    ".yml": "yaml config",
    ".json": "json config",
    ".so": "shared library binary",
    ".c": "source code",
    ".cpp": "source code",
}

EXT_CATEGORIES = {
    ".pcap": ["ctf-forensics"],
    ".pcapng": ["ctf-forensics"],
    ".wav": ["ctf-forensics", "ctf-misc"],
    ".mp3": ["ctf-forensics", "ctf-misc"],
    ".png": ["ctf-forensics"],
    ".jpg": ["ctf-forensics"],
    ".jpeg": ["ctf-forensics"],
    ".gif": ["ctf-forensics"],
    ".bmp": ["ctf-forensics"],
    ".apk": ["ctf-reverse"],
    ".dex": ["ctf-reverse"],
    ".exe": ["ctf-reverse"],
    ".dll": ["ctf-reverse"],
    ".elf": ["ctf-reverse", "ctf-pwn"],
    ".so": ["ctf-reverse", "ctf-pwn"],
    ".xlsx": ["ctf-forensics"],
    ".xlsm": ["ctf-forensics"],
    ".docx": ["ctf-forensics"],
    ".msg": ["ctf-forensics"],
    ".lnk": ["ctf-forensics"],
    ".evtx": ["ctf-forensics"],
    ".dmp": ["ctf-forensics"],
    ".raw": ["ctf-forensics"],
    ".vhd": ["ctf-forensics"],
    ".e01": ["ctf-forensics"],
    ".php": ["ctf-web"],
    ".html": ["ctf-web"],
    ".js": ["ctf-web"],
    ".sage": ["ctf-crypto"],
    ".sqlite": ["ctf-web"],
    ".db": ["ctf-web"],
}

CATEGORY_KEYWORDS = {
    "ctf-web": [
        "xss", "csrf", "ssrf", "sql", "sqlite", "jwt", "oauth", "cookie", "cors",
        "ssti", "lfi", "rfi", "upload", "http", "browser", "html", "web", "graphql",
        "saml", "prototype", "bot", "referer", "csp", "jsonp", "open redirect",
    ],
    "ctf-crypto": [
        "rsa", "aes", "cipher", "ciphertext", "encrypt", "decrypt", "prime", "modulus",
        "ecc", "lattice", "hash", "signature", "nonce", "lfsr", "gcm", "padding oracle",
        "oracle", "chacha", "elliptic", "curve", "dh",
    ],
    "ctf-reverse": [
        "reverse", "binary", "apk", "android", "vm", "bytecode", "decompile", "elf",
        "disassemble", "assembly", "checker", "crackme", "firmware", "wasm", "rom",
    ],
    "ctf-forensics": [
        "pcap", "memory dump", "disk image", "registry", "event log", "stego",
        "steganography", "audio", "image", "forensic", "lnk", "xlsm", "macro",
        "evtx", "timeline", "deleted", "filesystem", "wav", "pdf",
    ],
    "ctf-pwn": [
        "overflow", "rop", "shellcode", "heap", "format string", "seccomp", "kernel",
        "libc", "use-after-free", "uaf", "vulnerable service", "sandbox escape",
    ],
    "ctf-misc": [
        "jail", "sandbox", "encoding", "qr", "esolang", "constraint", "game", "signal",
        "rf", "sdr", "morse", "puzzle", "grid",
    ],
    "ctf-malware": [
        "malware", "c2", "beacon", "powershell", "obfuscated", "packed", "yara",
        "sandbox evasion", "ransomware", "exploit",
    ],
    "ctf-osint": [
        "osint", "social media", "geolocation", "username", "public records",
        "dns records", "wayback", "person lookup",
    ],
    "ctf-ai-ml": [
        "llm", "model", "prompt", "weights", "classifier", "adversarial", "embedding",
        "mcp", "agent", "rag", "jailbreak",
    ],
    "ctf-pentest": [
        "active directory", "domain", "foothold", "privilege escalation", "lateral",
        "kerberos", "smb", "ldap", "box", "windows escalation", "ctf room",
    ],
}

SYNONYMS = {
    "wav": ["audio", "tone", "frequency", "burst"],
    "audio": ["wav", "tone", "frequency"],
    "pcap": ["network", "traffic", "pcapng", "stream"],
    "pcapng": ["pcap", "network", "traffic"],
    "apk": ["android", "dex", "mobile"],
    "android": ["apk", "dex"],
    "jwt": ["token", "jws", "json web token"],
    "xss": ["script", "stored", "reflected", "dom"],
    "csrf": ["cross-site", "login", "request"],
    "ssrf": ["server-side", "url", "fetch"],
    "sql": ["sqli", "injection", "database"],
    "rsa": ["modulus", "prime", "factor", "public key"],
    "aes": ["cipher", "encrypt", "gcm", "cbc"],
    "cipher": ["encrypt", "crypto", "aes"],
    "stego": ["steganography", "lsb", "hidden"],
    "forensic": ["forensics", "image", "disk", "memory"],
    "pwn": ["overflow", "rop", "heap", "shellcode"],
    "jail": ["sandbox", "escape", "python", "bash"],
    "bot": ["admin", "reviewer", "report", "crawler"],
    "admin": ["bot", "privileged", "auth"],
    "cache": ["cache-control", "max-age", "cached"],
    "dns": ["domain", "record", "subdomain"],
    "zip": ["archive", "extract", "7z"],
    "image": ["stego", "png", "lsb"],
    "kernel": ["exploit", "module", "bpf"],
    "llm": ["prompt", "model", "token", "agent"],
    "prompt": ["injection", "llm", "jailbreak"],
    "mcp": ["tool", "agent", "json-rpc"],
    "office": ["xlsx", "docx", "macro", "vba"],
    "macro": ["vba", "xlsm", "office"],
    "lnk": ["shortcut", "windows"],
    "memory": ["dump", "forensic", "process"],
}

OBSERVABLE_PATTERNS = [
    (r"cache[- ]control|max-age", "cache control max-age cached profile"),
    (r"admin bot|reviewer|report (?:a )?link|report.*url", "admin bot xss csrf report link"),
    (r"localstorage", "browser localstorage xss"),
    (r"file://|local file", "file scheme ssrf"),
    (r"\bseccomp\b", "seccomp sandbox exploit"),
    (r"json web token|\bjwt\b", "jwt token signature"),
    (r"answer(?:ing)? machine|audio|beep", "audio tone frequency bursts"),
    (r"packet capture|\bpcap|\bnetwork traffic", "pcap network traffic stream"),
    (r"veryhidden|xlsm|vba macro", "xlsm vba macro veryhidden"),
    (r"memory dump|crash dump|\.dmp\b", "memory dump volatility"),
]

STOPWORDS = {
    "the", "and", "for", "with", "this", "that", "from", "your", "you", "have",
    "has", "was", "were", "are", "can", "will", "not", "but", "its", "it's",
    "into", "they", "their", "them", "then", "than", "when", "where", "which",
    "what", "about", "after", "before", "over", "under", "just", "some", "any",
    "our", "you'll", "need", "find", "get", "flag", "format", "challenge",
    "is", "an", "of", "own", "only", "open", "does", "did", "been", "being",
    "also", "there", "here", "these", "those", "such", "each", "more", "most",
    "very", "much", "make", "made", "give", "given", "want", "wants", "one",
    "two", "new", "old", "all", "out", "off", "via", "per", "solve", "please",
    "answer", "question", "below", "above", "other", "another", "same",
}
SHORT_TECH = {"xss", "sql", "jwt", "rsa", "aes", "api", "bot", "pe", "elf", "exe",
              "apk", "zip", "pdf", "png", "jpg", "wav", "gif", "7z", "vm", "js",
              "go", "db", "lnk", "mcp", "llm", "qr", "c2", "dns", "elf"}


def _load_lookup():
    here = Path(__file__).resolve().parent
    path = here / "lookup_knowledge.py"
    spec = importlib.util.spec_from_file_location("lookup_knowledge_mod", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def extract_features(query: str, path: str | Path | None = None) -> dict:
    text = str(query or "")
    exts: list[str] = []
    names: list[str] = []
    if path:
        p = Path(path).expanduser()
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if any(part in (".git", "__pycache__", "node_modules") for part in child.parts):
                    continue
                suffix = child.suffix.lower()
                if suffix:
                    exts.append(suffix)
                names.append(child.name.lower())
                if len(names) >= 200:
                    break
        elif p.is_file():
            if p.suffix:
                exts.append(p.suffix.lower())
            names.append(p.name.lower())
    ext_counts: dict[str, int] = {}
    for ext in exts:
        ext_counts[ext] = ext_counts.get(ext, 0) + 1
    ordered_exts = sorted(ext_counts, key=lambda e: (-ext_counts[e], e))

    blob = text.lower() + " " + " ".join(names)

    def has_word(word: str) -> bool:
        pattern = r"(?<![a-z0-9])" + re.escape(word) + r"(?![a-z0-9])"
        return re.search(pattern, blob) is not None

    scores: dict[str, int] = {}
    for cat, words in CATEGORY_KEYWORDS.items():
        score = sum(1 for w in words if has_word(w))
        score += sum(2 for ext in ordered_exts if cat in EXT_CATEGORIES.get(ext, []))
        if score:
            scores[cat] = score
    cats = sorted(scores, key=lambda c: (-scores[c], c))[:4]

    keywords = []
    for token in re.findall(r"[a-zA-Z][a-zA-Z0-9_+#-]{1,}", text.lower()):
        if token in STOPWORDS or token in keywords:
            continue
        if len(token) < 3 and token not in SHORT_TECH:
            continue
        keywords.append(token)
        if len(keywords) >= 12:
            break
    hint_queries: list[str] = []
    for ext in ordered_exts[:6]:
        hint = EXT_HINTS.get(ext)
        if hint and hint not in hint_queries:
            hint_queries.append(hint)
    synonym_terms: list[str] = []
    for kw in keywords:
        for term in SYNONYMS.get(kw, []):
            if term not in synonym_terms and term not in keywords:
                synonym_terms.append(term)
    text_low = text.lower()
    observables: list[str] = []
    for pattern, hint in OBSERVABLE_PATTERNS:
        if re.search(pattern, text_low) and hint not in observables:
            observables.append(hint)
    return {
        "extensions": ordered_exts[:15],
        "categories": cats,
        "keywords": keywords,
        "synonyms": synonym_terms[:12],
        "observables": observables[:6],
        "hints": hint_queries,
    }


def _learned_rules(root: Path) -> list[dict]:
    rules: list[dict] = []
    for skill in sorted(root.glob("ctf-*/SKILL.md")):
        try:
            text = skill.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        match = re.search(r"## Learned rules \(agent-maintained\)\n(.*?)(?=\n## |\Z)",
                          text, re.S)
        if not match:
            continue
        for line in match.group(1).splitlines():
            stripped = line.strip()
            if stripped.startswith("- "):
                rules.append({"category": skill.parent.name, "rule": stripped[2:].strip()})
    return rules


def _score_rules(rules: list[dict], terms: list[str], limit: int = 5) -> list[dict]:
    scored = []
    for rule in rules:
        low = rule["rule"].lower()
        score = sum(1 for term in terms if term in low)
        if score:
            scored.append({**rule, "score": score})
    scored.sort(key=lambda r: (-r["score"], r["category"]))
    return scored[:limit]


def _merge_hits(existing: dict, hits: list[dict]) -> None:
    for hit in hits:
        key = (hit.get("source"), hit.get("file"), hit.get("line"))
        current = existing.get(key)
        if current is None or hit.get("score", 0) > current.get("score", 0):
            existing[key] = hit


def build_brief(query: str = "", path: str | Path | None = None,
                category: str = "all", limit: int = 6) -> dict:
    lookup = _load_lookup()
    features = extract_features(query, path)
    queries: list[str] = []
    if query.strip():
        queries.append(query.strip())
        if features["keywords"]:
            queries.append(" ".join(features["keywords"][:10]))
        if features.get("synonyms"):
            queries.append(" ".join(features["synonyms"][:10]))
    queries.extend(features["hints"])
    queries.extend(features.get("observables", []))
    if not queries:
        queries = [" ".join(features["keywords"][:10])] if features["keywords"] else []
    queries = list(dict.fromkeys(q for q in queries if q.strip()))[:8]

    merged: dict = {}
    for hits in lookup.search_many(ROOT, queries, category=category,
                                   limit=max(limit * 2, 6), scope="all"):
        for hit in hits:
            _merge_hits(merged, [hit])
    hits = sorted(merged.values(), key=lambda h: (-h.get("score", 0), h.get("file", ""),
                                                  h.get("line", 0)))
    lessons = [h for h in hits if h.get("source") == "lesson"]
    references = [h for h in hits
                  if h.get("source") == "ref" and not str(h.get("file", "")).endswith("SKILL.md")]
    rules = _score_rules(_learned_rules(ROOT), features["keywords"], limit=5)
    return {
        "query": query,
        "path": str(path) if path else "",
        "features": features,
        "queries": queries[:6],
        "lessons": lessons[:limit],
        "references": references[:limit],
        "rules": rules,
    }


def format_brief(brief: dict) -> str:
    lines = ["# Knowledge brief"]
    feats = brief.get("features", {})
    if feats.get("categories"):
        lines.append("suggested categories: " + ", ".join(feats["categories"]))
    if feats.get("extensions"):
        lines.append("artifact hints: " + ", ".join(feats["extensions"][:10]))
    if feats.get("observables"):
        lines.append("observable hints: " + "; ".join(feats["observables"][:4]))
    lines.append("")
    lines.append("## Lessons (verified first)")
    if brief.get("lessons"):
        for hit in brief["lessons"]:
            verified = "verified" if hit.get("verified") else "unverified"
            lines.append(f"- [{hit.get('score')}] {hit.get('lesson_id', hit.get('heading'))} "
                         f"({hit.get('category')}, {verified})")
            lines.append(f"  {hit.get('file')}#{hit.get('anchor')} — {hit.get('snippet', '')}")
    else:
        lines.append("- none matched")
    lines.append("")
    lines.append("## Reference sections")
    if brief.get("references"):
        for hit in brief["references"]:
            lines.append(f"- [{hit.get('score')}] {hit.get('heading')} ({hit.get('category')})")
            lines.append(f"  {hit.get('file')}#{hit.get('anchor')} — {hit.get('snippet', '')}")
    else:
        lines.append("- none matched")
    lines.append("")
    lines.append("## Learned rules")
    if brief.get("rules"):
        for rule in brief["rules"]:
            lines.append(f"- [{rule.get('category')}] {rule.get('rule')[:280]}")
    else:
        lines.append("- none matched")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Automatic CTF knowledge briefing")
    parser.add_argument("--query", default="", help="challenge description / symptom text")
    parser.add_argument("--path", default="", help="challenge directory or artifact path")
    parser.add_argument("--category", default="all")
    parser.add_argument("--limit", type=int, default=6)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if args.category != "all" and not (ROOT / args.category / "SKILL.md").is_file():
        print(f"knowledge_brief: unknown category {args.category!r}", file=sys.stderr)
        return 2
    brief = build_brief(args.query, args.path or None, args.category, max(1, args.limit))
    if args.json:
        print(json.dumps(brief, indent=2))
    else:
        print(format_brief(brief))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
