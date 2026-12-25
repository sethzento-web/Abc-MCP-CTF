#!/usr/bin/env python3
"""One-shot deterministic helpers for first-look CTF operations.

Subcommands:
    auto-decode DATA      peel layered encodings; report chains and flag candidates
    xor-crack DATA        single-byte, known-plaintext and repeating-key XOR candidates
    caesar-bruteforce T   all 25 shifts ranked by English likelihood
    frequency T           letter frequencies, bigrams and index of coincidence
    vigenere-crack T      recover a Vigenere key with IoC and chi-squared
    hash-identify H       guess a hash format from its length and prefix
    cyclic [N]            pwntools-compatible cyclic pattern (default 200)
    cyclic-find VALUE     offset of a crash value in the cyclic pattern
    jwt-decode TOKEN      decode a JWT header and payload (no verification)
    jwt-forge             build a token from a JSON payload (HS256/384/512 or none)
    flag-scan DATA|FILE   print distinct flag-shaped candidates
    flag-assemble SRC     join split flag fragments (comment prefix, JS/b64/hex/escape suffix)
    lcg-truncated OUTS    recover LCG states from truncated high-bit outputs (HNP + LLL)
    lfsr-bm BITS          Berlekamp-Massey GF(2) recurrence + next-bit prediction
    subset-sum TARGET V   meet-in-the-middle subset sum
    vm-solve PROG.json    solve a tiny stack-VM checker program with z3

`flag-assemble` takes text, a file, or a directory. It collects unterminated
prefix fragments (`flag{part1`) and closing fragments (`part2}`), decoding
base64/hex/escape tokens while searching, and joins opener->closer pairs into
candidate flags with the location and decoding provenance of both halves.

`auto-decode` also peels JS/Unicode/C escapes (`\\uXXXX`, `\\xNN`), quoted-
printable, and zero-width-character bitstreams in addition to the classic
encodings.

Use `--json` for machine-readable output. The flag regex defaults to
`[A-Za-z0-9_\\-]{2,32}\\{[^{}\\s]{1,256}\\}` and can be overridden with
CTF_FLAG_REGEX. Helpers narrow a lead; they never replace verification against
the challenge checker.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import html
import itertools
import json
import math
import os
import quopri
import re
import sys
import urllib.parse
import zlib
from collections import Counter
from pathlib import Path

DEFAULT_FLAG_REGEX = r"[A-Za-z0-9_\-]{2,32}\{[^{}\s]{1,256}\}"
PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9", ".-.-.-": ".", "--..--": ",", "..--..": "?",
    "-.-.--": "!", "-....-": "-", "-..-.": "/", ".--.-.": "@", "-.--.": "(",
    "-.--.-": ")", "..--.-": "_", "---...": ":", "-...-": "=", ".-.-.": "+",
    ".----.": "'", ".-..-.": '"',
}

ENGLISH_FREQ = {
    "a": 8.167, "b": 1.492, "c": 2.782, "d": 4.253, "e": 12.702, "f": 2.228,
    "g": 2.015, "h": 6.094, "i": 6.966, "j": 0.153, "k": 0.772, "l": 4.025,
    "m": 2.406, "n": 6.749, "o": 7.507, "p": 1.929, "q": 0.095, "r": 5.987,
    "s": 6.327, "t": 9.056, "u": 2.758, "v": 0.978, "w": 2.360, "x": 0.150,
    "y": 1.974, "z": 0.074,
}


def flag_regex() -> re.Pattern:
    return re.compile(os.environ.get("CTF_FLAG_REGEX", DEFAULT_FLAG_REGEX))


def find_flags(text: str | bytes) -> list[str]:
    if isinstance(text, bytes):
        text = text.decode("latin-1")
    found: list[str] = []
    for match in flag_regex().finditer(text):
        if match.group(0) not in found:
            found.append(match.group(0))
    return found


def looks_like_flag(flags: list[str]) -> bool:
    """The default regex matches any word{...}; trust only flag-like prefixes unless
    the caller set CTF_FLAG_REGEX for the event."""
    if os.environ.get("CTF_FLAG_REGEX"):
        return bool(flags)
    return any(re.match(r"(?i)\w*(flag|ctf|key)", f) for f in flags)


def clip(text: str, limit: int = 400) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for x in data if x in PRINTABLE) / len(data)


def to_text(data: bytes) -> str:
    return data.decode("utf-8", errors="backslashreplace")


# --------------------------------------------------------------------------- decoders

def _strict_b64(s: str) -> bytes:
    t = re.sub(r"\s+", "", s)
    if len(t) < 4 or not re.fullmatch(r"[A-Za-z0-9+/\-_]+={0,2}", t):
        raise ValueError
    t = t.replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(t + "=" * (-len(t) % 4), validate=True)


def _strict_b32(s: str) -> bytes:
    t = re.sub(r"\s+", "", s).upper()
    if len(t) < 8 or not re.fullmatch(r"[A-Z2-7]+=*", t):
        raise ValueError
    t = t.rstrip("=")
    return base64.b32decode(t + "=" * (-len(t) % 8))


def _strict_hex(s: str) -> bytes:
    t = re.sub(r"0[xX]|\\x|[\s:,]", "", s)
    if len(t) < 2 or len(t) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", t):
        raise ValueError
    return bytes.fromhex(t)


def _strict_binary(s: str) -> bytes:
    t = re.sub(r"\s+", "", s)
    if len(t) < 8 or len(t) % 8 or not re.fullmatch(r"[01]+", t):
        raise ValueError
    return bytes(int(t[i : i + 8], 2) for i in range(0, len(t), 8))


def _strict_decimal(s: str) -> bytes:
    parts = re.split(r"[\s,]+", s.strip())
    if len(parts) < 2 or not all(p.isdigit() and int(p) < 256 for p in parts):
        raise ValueError
    return bytes(int(p) for p in parts)


def _strict_octal(s: str) -> bytes:
    parts = re.split(r"[\s,]+", s.strip())
    if len(parts) < 2 or not all(
        re.fullmatch(r"[0-7]{1,3}", p) and int(p, 8) < 256 for p in parts
    ):
        raise ValueError
    return bytes(int(p, 8) for p in parts)


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + body


def _strict_b58(s: str) -> bytes:
    t = s.strip()
    if len(t) < 4 or not all(c in B58 for c in t):
        raise ValueError
    return _b58decode(t)


def _strict_b85(s: str) -> bytes:
    t = s.strip()
    if len(t) < 5:
        raise ValueError
    return base64.b85decode(t)


def _strict_a85(s: str) -> bytes:
    t = s.strip()
    if len(t) < 5:
        raise ValueError
    return base64.a85decode(t, adobe=t.startswith("<~"))


def _strict_url(s: str) -> bytes:
    if not re.search(r"%[0-9a-fA-F]{2}", s):
        raise ValueError
    return urllib.parse.unquote_to_bytes(s)


def _strict_html(s: str) -> bytes:
    if not re.search(r"&(#\d+|#x[0-9a-fA-F]+|[a-z]+);", s):
        raise ValueError
    return html.unescape(s).encode("utf-8")


def _strict_morse(s: str) -> bytes:
    t = s.strip()
    if not re.fullmatch(r"[.\-/\s|]+", t) or not re.search(r"[.\-]", t):
        raise ValueError
    words = re.split(r"\s*[/|]\s*|\s{3,}", t)
    return " ".join(
        "".join(MORSE[c] for c in word.split()) for word in words
    ).encode("utf-8")


def _strict_zlib(s: str) -> bytes:
    return zlib.decompress(s.encode("latin-1"))


def _strict_gzip(s: str) -> bytes:
    return gzip.decompress(s.encode("latin-1"))


_ESC_RE = re.compile(
    r"\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}|\\u\{[0-9a-fA-F]{1,6}\}|\\x[0-9a-fA-F]{2}"
)

_ZW_BITS = {"\u200b": "0", "\u200c": "1", "\u2060": "0", "\ufeff": "1"}


def _strict_escapes(s: str) -> bytes:
    """Decode JS/Unicode/C escapes: \\uXXXX, \\u{XXXX}, \\UXXXXXXXX, \\xNN."""
    if not _ESC_RE.search(s):
        raise ValueError
    out = []
    pos = 0
    for m in _ESC_RE.finditer(s):
        out.append(s[pos:m.start()])
        tok = m.group(0)
        cp = int(tok[3:-1] if tok.startswith("\\u{") else tok[2:], 16)
        if cp > 0x10FFFF:
            raise ValueError
        out.append(chr(cp))
        pos = m.end()
    out.append(s[pos:])
    text = "".join(out)
    if any(0xD800 <= ord(c) <= 0xDFFF for c in text):
        text = text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    text = text.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        return text.encode("utf-8")


def _zero_width_bytes(s: str, invert: bool = False) -> bytes:
    bits = "".join(_ZW_BITS[ch] for ch in s if ch in _ZW_BITS)
    if invert:
        bits = bits.translate(str.maketrans("01", "10"))
    if len(bits) < 8:
        raise ValueError
    bits = bits[: len(bits) // 8 * 8]
    return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def _strict_zero_width(s: str) -> bytes:
    return _zero_width_bytes(s)


def _strict_zero_width_inv(s: str) -> bytes:
    return _zero_width_bytes(s, invert=True)


def _strict_qp(s: str) -> bytes:
    if not re.search(r"=[0-9A-Fa-f]{2}", s):
        raise ValueError
    return quopri.decodestring(s.encode("latin-1"))


DECODERS = {
    "base64": _strict_b64,
    "base32": _strict_b32,
    "hex": _strict_hex,
    "binary": _strict_binary,
    "decimal": _strict_decimal,
    "octal": _strict_octal,
    "base58": _strict_b58,
    "base85": _strict_b85,
    "ascii85": _strict_a85,
    "url": _strict_url,
    "html_entities": _strict_html,
    "morse": _strict_morse,
    "zlib": _strict_zlib,
    "gzip": _strict_gzip,
    "escapes": _strict_escapes,
    "quoted_printable": _strict_qp,
    "zero_width": _strict_zero_width,
    "zero_width_inv": _strict_zero_width_inv,
}


def caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def rot47(text: str) -> str:
    return "".join(
        chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in text
    )


def atbash(text: str) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr(219 - ord(ch)))
        elif "A" <= ch <= "Z":
            out.append(chr(155 - ord(ch)))
        else:
            out.append(ch)
    return "".join(out)


def auto_decode(data: str, max_depth: int = 8) -> list[dict]:
    """Breadth-first layered decoding; letter substitutions are kept only on a flag hit."""
    start = data.strip()
    seen = {start}
    results: list[dict] = []
    frontier = [(start, [])]
    for _ in range(max_depth):
        nxt = []
        for text, chain in frontier:
            for name, fn in DECODERS.items():
                try:
                    raw = fn(text)
                except Exception:
                    continue
                if not raw or len(raw) > 200_000:
                    continue
                decoded = raw.decode("latin-1")
                if decoded in seen:
                    continue
                seen.add(decoded)
                flags = find_flags(decoded)
                if printable_ratio(raw) >= 0.85 or flags:
                    results.append({
                        "chain": chain + [name],
                        "output": decoded,
                        "length": len(raw),
                        "flags": flags,
                    })
                nxt.append((decoded, chain + [name]))
        frontier = nxt[:60]
        if not frontier:
            break
    seeds = [(start, [])] + [(r["output"], r["chain"]) for r in results[:200]]
    for text, chain in seeds:
        candidates = [("rot47", rot47(text)), ("atbash", atbash(text)),
                      ("reverse", text[::-1])]
        candidates += [(f"rot:{k}", caesar(text, k)) for k in range(1, 26)]
        for name, out in candidates:
            flags = find_flags(out)
            if flags and looks_like_flag(flags) and out not in seen:
                seen.add(out)
                results.append({
                    "chain": chain + [name], "output": out,
                    "length": len(out), "flags": flags,
                })
    results.sort(key=lambda r: (not looks_like_flag(r["flags"]), len(r["chain"])))
    return results


# --------------------------------------------------------------------------- scoring/ciphers

def english_score(data: bytes) -> float:
    score = 0.0
    for x in data:
        ch = chr(x).lower()
        if ch in ENGLISH_FREQ:
            score += ENGLISH_FREQ[ch]
        elif ch == " ":
            score += 13
        elif x not in (0x09, 0x0A, 0x0D) and not 0x20 <= x < 0x7F:
            score -= 20
    return score / max(1, len(data))


def chi_squared(letters: str) -> float:
    n = len(letters)
    if not n:
        return float("inf")
    counts = Counter(letters)
    return sum(
        (counts.get(ch, 0) - n * freq / 100) ** 2 / (n * freq / 100)
        for ch, freq in ENGLISH_FREQ.items()
    )


def caesar_bruteforce(text: str) -> list[dict]:
    rows = []
    for shift in range(1, 26):
        out = caesar(text, shift)
        rows.append({
            "shift": shift,
            "output": clip(out, 500),
            "flags": find_flags(out),
            "score": round(english_score(out.encode("latin-1", "replace")), 2),
        })
    rows.sort(key=lambda row: (not row["flags"], -row["score"]))
    return rows


def frequency_analysis(text: str) -> dict:
    letters = [c for c in text.lower() if c.isascii() and c.isalpha()]
    n = len(letters)
    counts = Counter(letters)
    bigrams = Counter("".join(letters[i : i + 2]) for i in range(n - 1))
    ioc = (
        sum(v * (v - 1) for v in counts.values()) / (n * (n - 1)) if n > 1 else 0.0
    )
    return {
        "letters": n,
        "letter_frequency": [
            (ch, round(v / n * 100, 2)) for ch, v in counts.most_common()
        ] if n else [],
        "top_bigrams": bigrams.most_common(15),
        "index_of_coincidence": round(ioc, 4),
        "hint": "IoC near 0.066 suggests monoalphabetic (Caesar/substitution); "
                "near 0.038 suggests polyalphabetic (Vigenere) or random data. "
                "English order: etaoinshrdlcumwfgypbvkjxqz.",
    }


def vigenere(text: str, key: str, decrypt: bool = True) -> str:
    shifts = [ord(c) - 97 for c in key.lower() if c.isalpha()]
    if not shifts:
        raise ValueError("key must contain letters")
    out, index = [], 0
    for ch in text:
        if ch.isascii() and ch.isalpha():
            shift = shifts[index % len(shifts)] * (-1 if decrypt else 1)
            out.append(caesar(ch, shift))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_crack(text: str, max_key_length: int = 20) -> list[dict]:
    letters = "".join(c for c in text.lower() if c.isascii() and c.isalpha())
    if len(letters) < 10:
        raise ValueError("need more ciphertext letters")

    def ioc(s: str) -> float:
        n = len(s)
        if n < 2:
            return 0.0
        return sum(v * (v - 1) for v in Counter(s).values()) / (n * (n - 1))

    limit = max(1, min(max_key_length, len(letters) // 15))
    scored = []
    for length in range(1, limit + 1):
        cols = [letters[i::length] for i in range(length)]
        scored.append((sum(ioc(c) for c in cols) / length, length))
    best = max(score for score, _ in scored)
    cut = max(0.045, best * 0.78)
    lengths = sorted({l for score, l in scored if score >= cut})[:6]
    candidates: dict[str, dict] = {}
    for length in lengths:
        key = ""
        for col in (letters[i::length] for i in range(length)):
            shift = min(range(26), key=lambda k: chi_squared(caesar(col, -k)))
            key += chr(97 + shift)
        period = next(
            p for p in range(1, len(key) + 1)
            if key == (key[:p] * len(key))[: len(key)]
        )
        key = key[:period]
        if key in candidates:
            continue
        plain = vigenere(text, key)
        candidates[key] = {
            "key": key,
            "key_length": len(key),
            "chi_squared": round(
                chi_squared("".join(c for c in plain.lower()
                                    if c.isascii() and c.isalpha())), 1
            ),
            "plaintext": clip(plain, 600),
            "flags": find_flags(plain),
        }
    return list(candidates.values())


# --------------------------------------------------------------------------- XOR

def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def _load_bytes(value: str, fmt: str) -> bytes:
    if fmt == "text":
        return value.encode()
    if fmt == "hex":
        clean = re.sub(r"0[xX]|\\x|[^0-9a-fA-F]", "", value)
        return bytes.fromhex(clean)
    if fmt in ("base64", "b64"):
        return _strict_b64(value)
    if fmt == "file":
        return Path(value).read_bytes()
    raise ValueError(f"unknown format {fmt!r}")


def xor_crack(data: bytes, known_plaintext: str = "",
              max_key_length: int = 40) -> dict:
    out: dict = {"single_byte": []}
    ranked = sorted(range(256), key=lambda k: -english_score(xor_bytes(data, bytes([k]))))
    for key in ranked[:5]:
        plain = xor_bytes(data, bytes([key]))
        out["single_byte"].append({
            "key": f"0x{key:02x}",
            "plaintext": clip(to_text(plain), 300),
            "flags": find_flags(plain),
        })
    if known_plaintext:
        kp = known_plaintext.encode()
        found = []
        if len(kp) <= len(data):
            for offset in range(0, min(len(data) - len(kp), 4096) + 1):
                window = data[offset : offset + len(kp)]
                stream = bytes(a ^ b for a, b in zip(window, kp))
                period = len(stream)
                for p in range(1, len(stream) + 1):
                    if all(stream[i] == stream[i % p] for i in range(len(stream))):
                        period = p
                        break
                key = bytes(stream[(i - offset) % period] for i in range(period))
                plain = xor_bytes(data, key)
                if printable_ratio(plain) > 0.9 or find_flags(plain):
                    found.append({
                        "offset": offset,
                        "key_hex": key.hex(),
                        "plaintext": clip(to_text(plain), 300),
                        "flags": find_flags(plain),
                    })
                if len(found) >= 5:
                    break
        out["known_plaintext"] = found or "no readable candidate"
    if len(data) >= 8:
        def distance(size: int) -> float:
            blocks = [
                data[i * size : (i + 1) * size]
                for i in range(min(8, len(data) // size))
            ]
            pairs = [
                (blocks[i], blocks[j])
                for i in range(len(blocks)) for j in range(i + 1, len(blocks))
            ]
            if not pairs:
                return float("inf")
            total = sum(
                bin(x ^ y).count("1") for p, q in pairs for x, y in zip(p, q)
            )
            return total / len(pairs) / size

        sizes = sorted(
            range(2, min(max_key_length, len(data) // 2) + 1), key=distance
        )[:4]
        repeats = []
        for size in sizes:
            key = bytes(
                min(range(256),
                    key=lambda k, col=data[i::size]: -english_score(xor_bytes(col, bytes([k]))))
                for i in range(size)
            )
            plain = xor_bytes(data, key)
            repeats.append({
                "key_length": size,
                "key_hex": key.hex(),
                "plaintext": clip(to_text(plain), 400),
                "flags": find_flags(plain),
                "score": round(english_score(plain), 2),
            })
        out["repeating_key"] = sorted(
            repeats, key=lambda r: (not r["flags"], -r["score"])
        )
    return out


# --------------------------------------------------------------------------- hashes

HASH_PATTERNS = [
    (r"^\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}$", "bcrypt (hashcat 3200)"),
    (r"^\$1\$", "md5crypt (hashcat 500)"),
    (r"^\$5\$", "sha256crypt (hashcat 7400)"),
    (r"^\$6\$", "sha512crypt (hashcat 1800)"),
    (r"^\$apr1\$", "Apache apr1 MD5 (hashcat 1600)"),
    (r"^\$argon2", "Argon2"),
    (r"^\$y\$", "yescrypt"),
    (r"^\$P\$|^\$H\$", "phpass / WordPress (hashcat 400)"),
    (r"^[a-f0-9]{32}:[a-f0-9]{32}$", "LM:NTLM pair"),
    (r"^\{SHA\}", "LDAP SHA1 base64"),
    (r"^\*[A-F0-9]{40}$", "MySQL5 (hashcat 300)"),
]
HEX_LENGTHS = {
    8: ["CRC32", "Adler32"],
    16: ["MySQL323", "half MD5"],
    32: ["MD5 (hashcat 0)", "NTLM (hashcat 1000)", "MD4", "LM"],
    40: ["SHA1 (hashcat 100)", "RIPEMD-160", "MySQL5 (without *)"],
    56: ["SHA224", "SHA3-224"],
    64: ["SHA256 (hashcat 1400)", "SHA3-256", "BLAKE2s"],
    96: ["SHA384", "SHA3-384"],
    128: ["SHA512 (hashcat 1700)", "SHA3-512", "BLAKE2b", "Whirlpool"],
}


def hash_identify(value: str) -> dict:
    h = value.strip()
    guesses = [name for pattern, name in HASH_PATTERNS if re.search(pattern, h)]
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", h) and len(h) % 4 == 0 and ":" not in h:
        pass
    if re.fullmatch(r"[a-fA-F0-9]+", h):
        guesses += HEX_LENGTHS.get(len(h), [f"unknown {len(h)}-hex-char hash"])
    return {"hash": h, "length": len(h), "candidates": guesses or ["unknown format"]}


# --------------------------------------------------------------------------- pwn helpers

def _de_bruijn(alphabet: str, n: int):
    k = len(alphabet)
    a = [0] * (k * n)

    def db(t: int, p: int):
        if t > n:
            if n % p == 0:
                for j in range(1, p + 1):
                    yield alphabet[a[j]]
        else:
            a[t] = a[t - p]
            yield from db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                a[t] = j
                yield from db(t + 1, t)

    yield from db(1, 1)


def cyclic(length: int = 200, width: int = 4) -> str:
    return "".join(
        itertools.islice(_de_bruijn("abcdefghijklmnopqrstuvwxyz", width), length)
    )


def cyclic_find(value: str, width: int = 4) -> int | None:
    text = value.strip()
    if text.lower().startswith("0x"):
        number = int(text, 16)
        size = 8 if number > 0xFFFFFFFF else 4
        needle = number.to_bytes(size, "little")[:width].decode("latin-1")
    else:
        needle = text[:width]
    pattern = "".join(_de_bruijn("abcdefghijklmnopqrstuvwxyz", width))
    return pattern.find(needle) if pattern.find(needle) >= 0 else None


# --------------------------------------------------------------------------- JWT

HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt_decode(token: str) -> dict:
    parts = token.strip().split(".")
    if len(parts) < 2:
        raise ValueError("not a JWT")
    header = json.loads(_b64url_decode(parts[0]))
    payload = json.loads(_b64url_decode(parts[1]))
    alg = str(header.get("alg", ""))
    hints = []
    if alg in HMAC_ALGS:
        hints.append("HMAC-signed: test weak secrets (hashcat 16500 / jwt_tool), then forge.")
    if alg.upper() == "NONE" or len(parts) < 3 or not parts[2]:
        hints.append("Unsigned token: try a forged payload.")
    if alg.startswith(("RS", "ES", "PS")):
        hints.append("Asymmetric: try alg=none or HS/RS confusion with the public key.")
    for key in ("kid", "jku", "x5u", "jwk"):
        if key in header:
            hints.append(f"Header has {key!r}: check for injection.")
    return {
        "header": header,
        "payload": payload,
        "signature_hex": (
            _b64url_decode(parts[2]).hex() if len(parts) > 2 and parts[2] else ""
        ),
        "hints": hints,
        "flags": find_flags(json.dumps(payload)),
    }


def jwt_forge(payload: dict, alg: str = "HS256", secret: str = "",
              header_extra: dict | None = None) -> dict:
    header = {"alg": alg, "typ": "JWT", **(header_extra or {})}
    signing_input = (
        _b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    if alg.lower() == "none":
        return {"token": signing_input + ".", "variants": [signing_input + ".", signing_input]}
    if alg not in HMAC_ALGS:
        raise ValueError("supported algorithms: none, HS256, HS384, HS512")
    signature = hmac.new(secret.encode(), signing_input.encode(), HMAC_ALGS[alg]).digest()
    return {"token": signing_input + "." + _b64url(signature)}


# --------------------------------------------------------------------------- lattice / PRNG / constraint solvers

MASK64 = (1 << 64) - 1


def _to_int(value) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    s = str(value).strip()
    try:
        return int(s, 0)
    except ValueError:
        return int(s, 10)


def parse_int_list(text) -> list[int]:
    """Parse comma/space separated ints (decimal or 0x hex) or a list of values."""
    if isinstance(text, (list, tuple)):
        return [_to_int(v) for v in text]
    parts = [p for p in re.split(r"[\s,]+", str(text).strip()) if p]
    return [_to_int(p) for p in parts]


def _lll_reduce(basis: list[list[int]], delta: tuple[int, int] = (3, 4)) -> list[list[int]]:
    """LLL-reduce integer row vectors with exact Fraction Gram-Schmidt.

    Intended for the small lattices (dimension <= ~24) used by the truncated-LCG
    hidden-number attack; dependency-free and deterministic.
    """
    from fractions import Fraction
    B = [[int(x) for x in row] for row in basis]
    n = len(B)
    if n <= 1:
        return B
    dim = len(B[0])
    delta_f = Fraction(delta[0], delta[1])

    def gram_schmidt():
        ortho: list[list[Fraction]] = []
        mu = [[Fraction(0)] * n for _ in range(n)]
        norms = [Fraction(0)] * n
        for i in range(n):
            v = [Fraction(x) for x in B[i]]
            for j in range(i):
                if norms[j] == 0:
                    continue
                mu[i][j] = sum(Fraction(B[i][k]) * ortho[j][k] for k in range(dim)) / norms[j]
                v = [v[k] - mu[i][j] * ortho[j][k] for k in range(dim)]
            ortho.append(v)
            norms[i] = sum(x * x for x in v)
        return ortho, mu, norms

    ortho, mu, norms = gram_schmidt()
    k = 1
    while k < n:
        for j in range(k - 1, -1, -1):
            q = round(mu[k][j])
            if q:
                B[k] = [B[k][t] - q * B[j][t] for t in range(dim)]
                ortho, mu, norms = gram_schmidt()
        if norms[k] >= (delta_f - mu[k][k - 1] ** 2) * norms[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            ortho, mu, norms = gram_schmidt()
            k = max(k - 1, 1)
    return B


def lcg_truncated_solve(outputs, modulus, a, c=0, shift=None, kept_bits=None) -> dict:
    """Recover LCG states from truncated high-bit outputs (HNP + LLL).

    Model: x_{i+1} = a*x_i + c (mod m), observed y_i = x_i >> shift.
    Unknown low parts e_i in [0, 2^shift) satisfy e_{i+1} = a*e_i + d_i (mod m),
    so e_i = a^i*e_0 + b_i and (a^i*e_0 + b_i) mod m must be small for every i.
    That hidden-number problem is solved on the lattice spanned by m*e_i plus
    the recurrence row and the constant row (Kannan embedding, last coordinate
    identifies the solution vector).
    """
    m = _to_int(modulus)
    if m <= 1:
        return {"solved": False, "error": "modulus must be > 1"}
    a = _to_int(a) % m
    c = _to_int(c) % m
    ys = [_to_int(v) for v in outputs]
    if shift is None:
        if kept_bits is None:
            return {"solved": False,
                    "error": "provide shift (unknown low bits per output) or kept_bits"}
        shift = m.bit_length() - _to_int(kept_bits)
    shift = _to_int(shift)
    if shift <= 0:
        return {"solved": False,
                "error": "shift must be > 0; use lcg_recover for full outputs"}
    if len(ys) < 3:
        return {"solved": False, "error": "need at least 3 truncated outputs"}
    B = 1 << shift
    if B >= m:
        return {"solved": False,
                "error": "2**shift >= modulus; the unknown low part is too wide"}
    if any(y < 0 or (y << shift) >= m for y in ys):
        return {"solved": False,
                "error": "an output shifted by `shift` is >= modulus; wrong shift or modulus"}
    d = len(ys)
    alpha = [1 % m]
    beta = [0]
    for i in range(d - 1):
        di = (a * (ys[i] << shift) + c - (ys[i + 1] << shift)) % m
        alpha.append((a * alpha[-1]) % m)
        beta.append((a * beta[-1] + di) % m)
    basis: list[list[int]] = []
    for i in range(d):
        row = [0] * (d + 2)
        row[i] = m
        basis.append(row)
    basis.append(alpha + [1, 0])
    basis.append(beta + [0, 1])
    reduced = _lll_reduce(basis)
    solutions = []
    seen_e0: set[int] = set()
    for row in reduced:
        if abs(row[-1]) != 1:
            continue
        sign = 1 if row[-1] == 1 else -1
        e0 = row[d] * sign
        if e0 in seen_e0 or not (0 <= e0 < B):
            continue
        seen_e0.add(e0)
        es = [(alpha[i] * e0 + beta[i]) % m for i in range(d)]
        if any(e >= B for e in es):
            continue
        states = [(ys[i] << shift) + es[i] for i in range(d)]
        if any(s >= m for s in states):
            continue
        if all((a * states[i] + c) % m == states[i + 1] for i in range(d - 1)):
            solutions.append({"e0": e0, "residuals": es, "states": states})
    if not solutions:
        return {"solved": False,
                "error": "LLL found no consistent state; add outputs, verify shift/a/c, "
                         "or try a nearby shift",
                "lattice_dimension": d + 2}
    states = solutions[0]["states"]
    nxt = (a * states[-1] + c) % m
    return {
        "solved": True,
        "states": states,
        "residuals": solutions[0]["residuals"],
        "next_state": nxt,
        "next_truncated": nxt >> shift,
        "candidates": len(solutions),
    }


def _parse_bits(text) -> list[int]:
    s = str(text).strip()
    compact = re.sub(r"[\s,]+", "", s)
    if compact and re.fullmatch(r"[01]+", compact):
        return [int(ch) for ch in compact]
    return [v & 1 for v in parse_int_list(text)]


def _berlekamp_massey(seq: list[int]) -> tuple[int, list[int]]:
    C = [1]
    B = [1]
    L = 0
    m = 1
    for i in range(len(seq)):
        d = seq[i] & 1
        for j in range(1, L + 1):
            if j < len(C):
                d ^= C[j] & seq[i - j]
        if d == 0:
            m += 1
            continue
        T = C[:]
        need = len(B) + m
        if len(C) < need:
            C += [0] * (need - len(C))
        for j in range(len(B)):
            C[j + m] ^= B[j]
        if 2 * L <= i:
            L = i + 1 - L
            B = T
            m = 1
        else:
            m += 1
    C = (C + [0] * (L + 1))[: L + 1]
    return L, C


def lfsr_berlekamp_massey(bits, count: int = 16) -> dict:
    """Recover the shortest GF(2) linear recurrence with Berlekamp-Massey and
    predict the next `count` bits."""
    seq = _parse_bits(bits)
    if len(seq) < 2:
        return {"error": "need at least 2 bits"}
    L, C = _berlekamp_massey(seq)
    fits = True
    for i in range(L, len(seq)):
        v = 0
        for j in range(1, L + 1):
            v ^= C[j] & seq[i - j]
        if v != (seq[i] & 1):
            fits = False
            break
    work = seq[:]
    out = []
    for _ in range(max(0, int(count))):
        nxt = 0
        for j in range(1, L + 1):
            nxt ^= C[j] & work[-j]
        work.append(nxt)
        out.append(nxt)
    return {
        "length": L,
        "connection_poly": C,
        "recurrence": "s[n] = XOR_{j=1..L} C[j] & s[n-j]  (GF(2))",
        "next_bits": "".join(str(b) for b in out),
        "input_bits": len(seq),
        "fits_sequence": fits,
    }


def subset_sum_mitm(values, target, max_items: int = 40) -> dict:
    """Meet-in-the-middle subset sum: find a subset of `values` summing to `target`."""
    vals = parse_int_list(values) if isinstance(values, str) else [_to_int(v) for v in values]
    target = _to_int(target)
    n = len(vals)
    if n == 0:
        return {"solved": False, "error": "no values"}
    if n > max_items:
        return {"solved": False, "error": f"too many values ({n} > max_items={max_items})"}
    mid = n // 2
    left, right = vals[:mid], vals[mid:]

    def build(arr: list[int]) -> dict[int, int]:
        sums: dict[int, int] = {0: 0}
        for i, v in enumerate(arr):
            bit = 1 << i
            for s, mask in list(sums.items()):
                ns = s + v
                if ns not in sums:
                    sums[ns] = mask | bit
        return sums

    nl = build(left)
    nr = build(right)
    for s, ml in nl.items():
        mr = nr.get(target - s)
        if mr is not None:
            indices = [i for i in range(mid) if (ml >> i) & 1]
            indices += [mid + i for i in range(n - mid) if (mr >> i) & 1]
            chosen = [vals[i] for i in indices]
            return {"solved": True, "target": target, "subset": chosen,
                    "indices": indices, "sum": sum(chosen)}
    return {"solved": False, "target": target, "items": n,
            "note": "no subset matched within the search space"}


def _norm_vm_program(program):
    if isinstance(program, (str, Path)):
        text = str(program)
        try:
            p = Path(text).expanduser()
            if p.is_file():
                text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return None, f"invalid VM program JSON: {exc}"
    else:
        data = program
    if isinstance(data, dict):
        data = data.get("program") or data.get("code") or data.get("ops")
    if not isinstance(data, list):
        return None, "VM program must be a JSON list of instructions"
    prog = []
    for item in data:
        if isinstance(item, (list, tuple)) and item:
            op = str(item[0]).lower()
            args = list(item[1:])
            if op in ("push", "jz", "jnz", "in") and args:
                try:
                    args[0] = _to_int(args[0])
                except Exception:
                    return None, f"instruction {item!r}: numeric argument required"
            prog.append([op, *args])
        elif isinstance(item, str):
            prog.append([item.lower()])
        else:
            return None, f"bad instruction: {item!r}"
    return prog, ""


def _vm_binop(op, a, b, z3):
    if isinstance(a, bool):
        a = int(a)
    if isinstance(b, bool):
        b = int(b)
    if isinstance(a, int) and isinstance(b, int):
        if op == "add":
            return (a + b) & MASK64
        if op == "sub":
            return (a - b) & MASK64
        if op == "mul":
            return (a * b) & MASK64
        if op == "xor":
            return (a ^ b) & MASK64
        if op == "and":
            return (a & b) & MASK64
        if op == "or":
            return (a | b) & MASK64
        if op == "mod":
            return (a % b) if b else 0
        if op == "shl":
            return (a << (b & 63)) & MASK64
        if op == "shr":
            return (a & MASK64) >> (b & 63)

    def bv(x):
        if isinstance(x, bool):
            return z3.BitVecVal(int(x), 64)
        if isinstance(x, int):
            return z3.BitVecVal(x & MASK64, 64)
        if z3.is_bool(x):
            return z3.If(x, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
        return x

    A, Bv = bv(a), bv(b)
    if op == "add":
        return A + Bv
    if op == "sub":
        return A - Bv
    if op == "mul":
        return A * Bv
    if op == "xor":
        return A ^ Bv
    if op == "and":
        return A & Bv
    if op == "or":
        return A | Bv
    if op == "mod":
        return z3.URem(A, Bv)
    if op == "shl":
        return A << (Bv & z3.BitVecVal(63, 64))
    if op == "shr":
        return z3.LShR(A, Bv & z3.BitVecVal(63, 64))
    raise ValueError(f"unsupported op {op}")


def _vm_cmp(op, a, b, z3):
    if isinstance(a, bool):
        a = int(a)
    if isinstance(b, bool):
        b = int(b)
    if isinstance(a, int) and isinstance(b, int):
        if op == "eq":
            return a == b
        if op == "ne":
            return a != b
        if op == "lt":
            return a < b
        if op == "gt":
            return a > b
        if op == "le":
            return a <= b
        if op == "ge":
            return a >= b

    def bv(x):
        if isinstance(x, bool):
            return z3.BitVecVal(int(x), 64)
        if isinstance(x, int):
            return z3.BitVecVal(x & MASK64, 64)
        if z3.is_bool(x):
            return z3.If(x, z3.BitVecVal(1, 64), z3.BitVecVal(0, 64))
        return x

    A, Bv = bv(a), bv(b)
    if op == "eq":
        return A == Bv
    if op == "ne":
        return A != Bv
    if op == "lt":
        return z3.ULT(A, Bv)
    if op == "gt":
        return z3.UGT(A, Bv)
    if op == "le":
        return z3.ULE(A, Bv)
    if op == "ge":
        return z3.UGE(A, Bv)
    raise ValueError(f"unsupported compare {op}")


def _vm_concrete(program: list, data: bytes, max_steps: int = 200000) -> bool:
    stack: list = []
    pc = 0
    in_idx = 0
    steps = 0
    n = len(data)
    while steps < max_steps and 0 <= pc < len(program):
        ins = program[pc]
        op, args = ins[0], ins[1:]
        steps += 1
        if op == "push":
            stack.append(_to_int(args[0]) & MASK64)
        elif op == "in":
            idx = _to_int(args[0]) if args else in_idx
            if not args:
                in_idx += 1
            if not (0 <= idx < n):
                return False
            stack.append(data[idx])
        elif op == "dup":
            if not stack:
                return False
            stack.append(stack[-1])
        elif op == "swap":
            if len(stack) < 2:
                return False
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif op == "drop":
            if stack:
                stack.pop()
        elif op == "over":
            if len(stack) < 2:
                return False
            stack.append(stack[-2])
        elif op in ("add", "sub", "mul", "xor", "and", "or", "mod", "shl", "shr"):
            if len(stack) < 2:
                return False
            b = stack.pop()
            a = stack.pop()
            stack.append(_vm_binop(op, a, b, None))
        elif op == "neg":
            if not stack:
                return False
            stack.append((-int(stack.pop())) & MASK64)
        elif op == "not":
            if not stack:
                return False
            stack.append((~int(stack.pop())) & MASK64)
        elif op in ("eq", "ne", "lt", "gt", "le", "ge"):
            if len(stack) < 2:
                return False
            b = stack.pop()
            a = stack.pop()
            stack.append(_vm_cmp(op, a, b, None))
        elif op in ("jz", "jnz"):
            if not stack:
                return False
            cond = stack.pop()
            zero = (not cond) if isinstance(cond, bool) else ((int(cond) & MASK64) == 0)
            target = _to_int(args[0])
            pc = target if zero == (op == "jz") else pc + 1
            continue
        elif op == "accept":
            return True
        elif op in ("reject", "halt"):
            return False
        else:
            return False
        pc += 1
    return False


def vm_symbolic_solve(program, input_len: int, printable: bool = True,
                      prefix: str = "", max_paths: int = 256,
                      max_steps: int = 50000) -> dict:
    """Solve a tiny stack-VM bytecode checker with z3 (symbolic execution).

    Instruction format (JSON list of lists); stack values are unsigned 64-bit:
      ["push", n]            push constant
      ["in"] / ["in", i]     push next / indexed input byte (8-bit)
      ["dup"] ["swap"] ["drop"] ["over"]
      ["add","sub","mul","xor","and","or","mod","shl","shr","neg","not"]
      ["eq","ne","lt","gt","le","ge"]   push 1/0 (Bool while symbolic)
      ["jz", addr] ["jnz", addr]        pop condition, jump/fallthrough
      ["accept"] ["reject"] ["halt"]
    Branches on symbolic conditions fork with path constraints; accepting paths
    are solved and the model is re-checked with a concrete interpreter.
    """
    try:
        import z3
    except Exception:
        return {"solved": False, "error": "z3 not installed (pip install z3-solver)"}
    prog, err = _norm_vm_program(program)
    if prog is None:
        return {"solved": False, "error": err}
    input_len = int(input_len)
    if not (1 <= input_len <= 4096):
        return {"solved": False, "error": "input_len must be 1..4096"}
    chars = [z3.BitVec(f"c{i}", 8) for i in range(input_len)]
    base = []
    for c in chars:
        if printable:
            base.append(z3.UGE(c, z3.BitVecVal(32, 8)))
            base.append(z3.ULE(c, z3.BitVecVal(126, 8)))
        else:
            base.append(z3.ULE(c, z3.BitVecVal(255, 8)))
    for i, ch in enumerate(prefix[:input_len]):
        base.append(chars[i] == ord(ch))

    def sym(idx: int):
        return z3.ZeroExt(56, chars[idx])

    accept_cons: list[list] = []
    work = [{"pc": 0, "stack": [], "constraints": list(base), "in_idx": 0}]
    explored = 0
    while work and explored < max_paths and len(accept_cons) < 8:
        st = work.pop()
        explored += 1
        pc = st["pc"]
        stack = list(st["stack"])
        cons = list(st["constraints"])
        in_idx = st["in_idx"]
        steps = 0
        while steps < max_steps and 0 <= pc < len(prog):
            ins = prog[pc]
            op, args = ins[0], ins[1:]
            steps += 1
            if op == "push":
                stack.append(_to_int(args[0]) & MASK64)
            elif op == "in":
                idx = _to_int(args[0]) if args else in_idx
                if not args:
                    in_idx += 1
                if not (0 <= idx < input_len):
                    break
                stack.append(sym(idx))
            elif op == "dup":
                if not stack:
                    break
                stack.append(stack[-1])
            elif op == "swap":
                if len(stack) < 2:
                    break
                stack[-1], stack[-2] = stack[-2], stack[-1]
            elif op == "drop":
                if stack:
                    stack.pop()
            elif op == "over":
                if len(stack) < 2:
                    break
                stack.append(stack[-2])
            elif op in ("add", "sub", "mul", "xor", "and", "or", "mod", "shl", "shr"):
                if len(stack) < 2:
                    break
                b = stack.pop()
                a = stack.pop()
                stack.append(_vm_binop(op, a, b, z3))
            elif op == "neg":
                if not stack:
                    break
                stack.append(_vm_binop("sub", 0, stack.pop(), z3))
            elif op == "not":
                if not stack:
                    break
                stack.append(_vm_binop("xor", stack.pop(), MASK64, z3))
            elif op in ("eq", "ne", "lt", "gt", "le", "ge"):
                if len(stack) < 2:
                    break
                b = stack.pop()
                a = stack.pop()
                stack.append(_vm_cmp(op, a, b, z3))
            elif op in ("jz", "jnz"):
                if not stack:
                    break
                cond = stack.pop()
                target = _to_int(args[0])
                jump_zero = (op == "jz")
                if isinstance(cond, bool):
                    pc = target if ((not cond) == jump_zero) else pc + 1
                    continue
                if isinstance(cond, int):
                    pc = target if (((cond & MASK64) == 0) == jump_zero) else pc + 1
                    continue
                if z3.is_bool(cond):
                    jump_cond = z3.Not(cond) if jump_zero else cond
                    fall_cond = cond if jump_zero else z3.Not(cond)
                else:
                    zero_bv = z3.BitVecVal(0, 64)
                    jump_cond = (cond == zero_bv) if jump_zero else (cond != zero_bv)
                    fall_cond = (cond != zero_bv) if jump_zero else (cond == zero_bv)
                work.append({"pc": target, "stack": list(stack),
                             "constraints": cons + [jump_cond], "in_idx": in_idx})
                cons = cons + [fall_cond]
                pc += 1
                continue
            elif op == "accept":
                accept_cons.append(cons)
                break
            elif op in ("reject", "halt"):
                break
            else:
                break
            pc += 1

    if not accept_cons:
        return {"solved": False, "paths_explored": explored,
                "error": "no accepting path reached (check input_len, program, path/step limits)"}
    for cons in accept_cons:
        solver = z3.Solver()
        solver.add(*cons)
        if solver.check() != z3.sat:
            continue
        model = solver.model()
        data = bytearray()
        for c in chars:
            data.append(model.eval(c, model_completion=True).as_long() & 0xFF)
        payload = bytes(data)
        if not _vm_concrete(prog, payload):
            continue
        return {"solved": True, "input": payload.decode("latin-1"),
                "bytes": list(payload), "paths_explored": explored,
                "accept_paths": len(accept_cons)}
    return {"solved": False, "paths_explored": explored,
            "accept_paths": len(accept_cons),
            "error": "accepting paths were unsatisfiable or the model failed the concrete re-check"}


# --------------------------------------------------------------------------- CLI

# --------------------------------------------------------------------------- split flag assembly

_FRAG_OPEN_RE = re.compile(r"(?<![A-Za-z0-9_\-])([A-Za-z0-9_\-]{2,32})\{([^{}\s]{0,200})")
_FRAG_CLOSE_RE = re.compile(r"([^{}\s]{1,200})\}")
_FRAG_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_\-])[A-Za-z0-9+/_\-]{8,2000}={0,2}(?![A-Za-z0-9+/_\-=])")
_FRAG_HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{8,2000}(?![0-9a-fA-F])")


def _fragment_sources(text: str):
    """Yield (text, decoded_from, anchor_offset) views: the raw text, escape-
    decoded text, and decoded base64/hex tokens that contain a brace fragment.
    anchor_offset is the token's start in the original text (0 for whole-text
    views) so fragment positions stay comparable during pairing."""
    yield text, "", 0
    if _ESC_RE.search(text):
        try:
            dec = _strict_escapes(text).decode("latin-1")
            if dec != text:
                yield dec, "escapes", 0
        except Exception:
            pass
    budget = 0
    for rx, kind in ((_FRAG_B64_RE, "base64"), (_FRAG_HEX_RE, "hex")):
        for m in rx.finditer(text):
            if budget >= 80:
                break
            tok = m.group(0)
            if len(tok) > 2000:
                continue
            budget += 1
            try:
                raw = _strict_b64(tok) if kind == "base64" else bytes.fromhex(tok)
            except Exception:
                continue
            if not raw or len(raw) > 20000:
                continue
            txt = raw.decode("latin-1")
            if "{" in txt or "}" in txt:
                yield txt, kind, m.start()


def _collect_fragments(text: str, where: str, order: int):
    opens, closes = [], []
    for src, decoded_from, anchor in _fragment_sources(text):
        for m in _FRAG_OPEN_RE.finditer(src):
            if m.end() < len(src) and src[m.end()] == "}":
                continue  # complete flag, handled by find_flags/flag-scan
            opens.append({"prefix": m.group(1), "body": m.group(2),
                          "where": where, "order": order,
                          "offset": anchor + m.start(),
                          "decoded_from": decoded_from})
        for m in _FRAG_CLOSE_RE.finditer(src):
            seg = src[max(0, m.start() - 80):m.start()]
            if re.search(r"[A-Za-z0-9_\-]{2,32}\{$", seg):
                continue  # closing brace of a complete flag
            closes.append({"body": m.group(1), "where": where, "order": order,
                           "offset": anchor + m.start(),
                           "decoded_from": decoded_from})
    return opens, closes


def assemble_flag_fragments(sources, prefer_prefix: str = "") -> list[dict]:
    """Join split flag fragments from (where, text) sources or a single string.

    Handles the common patterns: an unterminated prefix in an HTML/JS comment
    joined to a suffix in a nearby line or constant, a suffix hidden in a
    base64/hex token, escapes, or a second file. Returns candidate flags with
    each half's location and decoding provenance.
    """
    if isinstance(sources, str):
        sources = [("input", sources)]
    pat = flag_regex()
    opens, closes = [], []
    for order, item in enumerate(sources):
        where, text = item if isinstance(item, tuple) else ("input", item)
        o, c = _collect_fragments(text, where, order)
        opens.extend(o)
        closes.extend(c)
    if not opens or not closes:
        return []

    def pos(it: dict) -> tuple[int, int]:
        return (it["order"], it["offset"])

    opens.sort(key=pos)
    closes.sort(key=pos)
    rows: dict[str, dict] = {}
    for op in opens[:80]:
        considered = 0
        for cl in closes:
            if pos(cl) <= pos(op):
                continue
            same = cl["order"] == op["order"]
            if not same and considered >= 8:
                break
            considered += 1
            cand = f"{op['prefix']}{{{op['body']}{cl['body']}}}"
            if len(cand) > 300 or not pat.fullmatch(cand):
                continue
            score = 1
            if looks_like_flag([cand]):
                score += 3
            if prefer_prefix and cand.startswith(prefer_prefix):
                score += 2
            if same:
                score += 2
                dist = cl["offset"] - op["offset"]
                if dist <= 1000:
                    score += 1
                if dist <= 200:
                    score += 1
            prev = rows.get(cand)
            if prev is not None and prev["score"] >= score:
                continue
            rows[cand] = {
                "candidate": cand, "score": score, "prefix": op["prefix"],
                "parts": [
                    {"body": op["body"], "where": op["where"], "offset": op["offset"],
                     "decoded_from": op["decoded_from"] or "raw"},
                    {"body": cl["body"], "where": cl["where"], "offset": cl["offset"],
                     "decoded_from": cl["decoded_from"] or "raw"},
                ],
            }
    return sorted(rows.values(), key=lambda r: (-r["score"], r["candidate"]))


def load_text_sources(arg: str, max_files: int = 200) -> list[tuple[str, str]]:
    """Resolve a CLI argument into (where, text) sources: directory, file, or literal."""
    try:
        p = Path(arg).expanduser()
        if p.is_dir():
            out: list[tuple[str, str]] = []
            for f in sorted(p.rglob("*")):
                if len(out) >= max_files:
                    break
                if not f.is_file():
                    continue
                try:
                    if f.stat().st_size > 2_000_000:
                        continue
                    out.append((str(f.relative_to(p)), f.read_text(errors="replace")))
                except OSError:
                    continue
            return out
        if p.is_file():
            return [(p.name, p.read_text(errors="replace"))]
    except OSError:
        pass
    return [("input", arg)]


def _print(rows, as_json: bool) -> None:
    """Print a dict/list result as JSON or a compact text rendering."""
    if as_json:
        print(json.dumps(rows, indent=2))
        return
    if isinstance(rows, list):
        for index, row in enumerate(rows, 1):
            if isinstance(row, dict) and "chain" in row:
                print(f"{index}. {' -> '.join(row['chain'])}")
                print(f"   {clip(row['output'], 200)}")
                if row["flags"]:
                    print(f"   flags: {row['flags']}")
            else:
                print(f"{index}. {row}")
        return
    if isinstance(rows, dict):
        for key, value in rows.items():
            print(f"{key}: {clip(str(value), 500)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("auto-decode")
    p.add_argument("data", help="blob text, or '-' for stdin")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("xor-crack")
    p.add_argument("data")
    p.add_argument("--format", choices=("hex", "text", "base64", "file"), default="hex")
    p.add_argument("--known-plaintext", default="")
    p.add_argument("--max-key-length", type=int, default=40)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("caesar-bruteforce")
    p.add_argument("text")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("frequency")
    p.add_argument("text")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("vigenere-crack")
    p.add_argument("text")
    p.add_argument("--max-key-length", type=int, default=20)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("hash-identify")
    p.add_argument("value")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("cyclic")
    p.add_argument("length", nargs="?", type=int, default=200)
    p.add_argument("--width", type=int, default=4)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("cyclic-find")
    p.add_argument("value")
    p.add_argument("--width", type=int, default=4)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("jwt-decode")
    p.add_argument("token")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("jwt-forge")
    p.add_argument("--payload", required=True, help="JSON payload object or '-' for stdin")
    p.add_argument("--alg", default="HS256", choices=("HS256", "HS384", "HS512", "none"))
    p.add_argument("--secret", default="")
    p.add_argument("--header", default="", help="optional JSON header extras")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("flag-scan")
    p.add_argument("data", help="text or path to a file")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("flag-assemble")
    p.add_argument("data", help="text, path to a file, or directory")
    p.add_argument("--prefix", default="", help="preferred flag prefix (e.g. flag{)")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("lcg-truncated")
    p.add_argument("outputs", help="comma/space separated truncated outputs")
    p.add_argument("--modulus", required=True)
    p.add_argument("--a", required=True)
    p.add_argument("--c", default="0")
    p.add_argument("--shift", type=int, default=None, help="unknown low bits per output")
    p.add_argument("--kept-bits", type=int, default=None,
                   help="known high bits (shift = modulus.bit_length() - kept_bits)")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("lfsr-bm")
    p.add_argument("bits", help="0/1 bitstring or comma-separated integers (LSB used)")
    p.add_argument("--count", type=int, default=16)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("subset-sum")
    p.add_argument("target")
    p.add_argument("values", help="comma/space separated integers")
    p.add_argument("--max-items", type=int, default=40)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("vm-solve")
    p.add_argument("program", help="VM program JSON file or JSON text")
    p.add_argument("--length", type=int, required=True, help="input byte length")
    p.add_argument("--prefix", default="")
    p.add_argument("--no-printable", action="store_true")
    p.add_argument("--json", action="store_true")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "auto-decode":
            data = sys.stdin.read() if args.data == "-" else args.data
            _print(auto_decode(data), args.json)
        elif args.command == "xor-crack":
            data = _load_bytes(args.data, args.format)
            _print(xor_crack(data, args.known_plaintext, args.max_key_length), args.json)
        elif args.command == "caesar-bruteforce":
            _print(caesar_bruteforce(args.text), args.json)
        elif args.command == "frequency":
            _print(frequency_analysis(args.text), args.json)
        elif args.command == "vigenere-crack":
            _print(vigenere_crack(args.text, args.max_key_length), args.json)
        elif args.command == "hash-identify":
            _print(hash_identify(args.value), args.json)
        elif args.command == "cyclic":
            pattern = cyclic(args.length, args.width)
            if args.json:
                print(json.dumps({"pattern": pattern}, indent=2))
            else:
                print(pattern)
        elif args.command == "cyclic-find":
            offset = cyclic_find(args.value, args.width)
            if args.json:
                print(json.dumps({"value": args.value, "width": args.width, "offset": offset}))
            else:
                print(offset if offset is not None else "not found")
        elif args.command == "jwt-decode":
            _print(jwt_decode(args.token), args.json)
        elif args.command == "jwt-forge":
            payload_text = sys.stdin.read() if args.payload == "-" else args.payload
            payload = json.loads(payload_text)
            header = json.loads(args.header) if args.header else None
            result = jwt_forge(payload, args.alg, args.secret, header)
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(result["token"])
        elif args.command == "flag-scan":
            path = Path(args.data)
            data = path.read_text(errors="replace") if path.is_file() else args.data
            flags = find_flags(data)
            if args.json:
                print(json.dumps({"flags": flags}, indent=2))
            else:
                print("\n".join(flags) if flags else "no flag-shaped matches")
        elif args.command == "flag-assemble":
            rows = assemble_flag_fragments(load_text_sources(args.data), args.prefix)
            if args.json:
                print(json.dumps(rows, indent=2))
            else:
                for row in rows:
                    parts = " + ".join(
                        f"{p['body']!r}@{p['where']}:{p['offset']}"
                        + (f"[{p['decoded_from']}]" if p["decoded_from"] != "raw" else "")
                        for p in row["parts"])
                    print(f"{row['candidate']}  (score {row['score']}; {parts})")
                if not rows:
                    print("no assembled flag fragments")
        elif args.command == "lcg-truncated":
            _print(lcg_truncated_solve(parse_int_list(args.outputs), args.modulus,
                                       args.a, args.c, shift=args.shift,
                                       kept_bits=args.kept_bits), args.json)
        elif args.command == "lfsr-bm":
            _print(lfsr_berlekamp_massey(args.bits, args.count), args.json)
        elif args.command == "subset-sum":
            _print(subset_sum_mitm(parse_int_list(args.values), args.target,
                                   args.max_items), args.json)
        elif args.command == "vm-solve":
            _print(vm_symbolic_solve(args.program, args.length,
                                     printable=not args.no_printable,
                                     prefix=args.prefix), args.json)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ctf_quick: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
