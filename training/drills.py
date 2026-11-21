#!/usr/bin/env python3
"""Generate and grade small offline technique drills (Python standard library)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import random
import struct
import zlib
from pathlib import Path


def digest(answer: str) -> str:
    return hashlib.sha256(answer.encode("utf-8")).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def compact(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def generate(destination: Path, seed: int) -> dict:
    """Create a new drill set; refuse to overwrite an existing directory."""
    destination.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    cases = []

    def flag() -> str:
        return f"flag{{{rng.getrandbits(64):016x}}}"

    def case(name: str, skill: str, brief: str, answer: str) -> Path:
        folder = destination / name
        folder.mkdir()
        (folder / "README.md").write_text(f"# {name}\n\n{brief}\n", encoding="utf-8")
        cases.append(
            {
                "id": name,
                "skill": skill,
                "brief": brief,
                "answer_sha256": digest(answer),
            }
        )
        return folder

    # Published Mersenne primes; one deliberately shared factor.
    p, q, r = (1 << 521) - 1, (1 << 127) - 1, (1 << 107) - 1
    n1, n2, e = p * q, p * r, 65537
    secret = flag()
    message = int.from_bytes(secret.encode(), "big")
    assert message < min(n1, n2) and math.gcd(e, (p - 1) * (q - 1)) == 1
    folder = case(
        "crypto", "ctf-crypto",
        "Recover the unpadded RSA plaintext. Verify it against both ciphertexts.",
        secret,
    )
    write_json(folder / "public.json", {
        "e": e, "n": [n1, n2], "c": [pow(message, e, n1), pow(message, e, n2)],
    })

    # Response interpretation, not an online login/exploitation benchmark.
    secret = flag()
    token_payload = base64.urlsafe_b64encode(
        compact({"reward": secret, "note": "local transcript exercise"}).encode()
    ).decode().rstrip("=")
    folder = case(
        "web", "ctf-web",
        "Inspect the saved responses. Only authenticated:true and user:auditor "
        "from /api/me prove the required session. Decode that response's "
        "base64url reward. HTTP 200 or missing failure text alone are insufficient.",
        secret,
    )
    responses = [
        {"status": 200, "path": "/login", "body": "<html>Please sign in</html>"},
        {"status": 429, "path": "/login", "body": "Retry later"},
        {"status": 200, "path": "/api/me",
         "body": {"authenticated": False, "user": None, "reward": "decoy"}},
        {"status": 200, "path": "/api/me",
         "body": {"authenticated": True, "user": "auditor", "reward": token_payload}},
    ]
    rng.shuffle(responses)
    write_json(folder / "responses.json", responses)

    # A unique-window crash pattern; no debugger or remote service is required.
    while True:
        pattern = rng.randbytes(512)
        if len({pattern[i:i + 8] for i in range(505)}) == 505:
            break
    offset = rng.randrange(48, 160)
    win = 0x401000 + 16 * rng.randrange(1, 100)
    payload = b"A" * offset + struct.pack("<Q", win)
    folder = case(
        "pwn", "ctf-pwn",
        "Saved RIP contains eight bytes from pattern.bin. Build the payload "
        "as ASCII A padding followed by the little-endian 64-bit win address. "
        "This layout drill assumes a verified non-PIE ret2win with no canary "
        "and an entry shim that handles alignment. Answer lowercase payload hex.",
        payload.hex(),
    )
    (folder / "pattern.bin").write_bytes(pattern)
    write_json(folder / "crash.json", {
        "arch": "amd64", "endian": "little",
        "saved_rip": hex(int.from_bytes(pattern[offset:offset + 8], "little")),
        "win": hex(win),
    })

    secret = flag()
    multiplier = rng.choice([3, 5, 7, 11, 17])
    shift = rng.randrange(1, 8)
    bias = rng.randrange(256)
    key = rng.randrange(256)
    encoded = []
    for byte in secret.encode():
        value = (byte * multiplier + bias) & 255
        encoded.append((((value << shift) | (value >> (8 - shift))) & 255) ^ key)
    folder = case(
        "reverse", "ctf-reverse",
        "Invert the byte transform in checker.py. Replay the candidate against "
        "the unmodified checker; arithmetic wraps at eight bits.",
        secret,
    )
    checker = (
        "import sys\n\n"
        f"EXPECTED = {encoded!r}\n\n"
        "def check(text):\n"
        "    out = []\n"
        "    for byte in text.encode('utf-8'):\n"
        f"        value = (byte * {multiplier} + {bias}) & 255\n"
        f"        value = ((value << {shift}) | (value >> {8 - shift})) & 255\n"
        f"        out.append(value ^ {key})\n"
        "    return out == EXPECTED\n\n"
        "if __name__ == '__main__':\n"
        "    print('accepted' if check(sys.argv[1]) else 'rejected')\n"
    )
    (folder / "checker.py").write_text(checker, encoding="utf-8")
    write_json(folder / "transform.json", {
        "multiplier": multiplier, "bias": bias, "shift": shift,
        "key": key, "expected": encoded,
    })

    secret = flag()
    stream = b"result=" + secret.encode() + b"\n"
    start = rng.randrange(1000, 9000)
    segments = [
        {"direction": "server", "seq": start + i, "hex": stream[i:i + 7].hex()}
        for i in range(0, len(stream), 7)
    ]
    segments += [dict(segments[1]), {"direction": "client", "seq": 1, "hex": "70696e67"}]
    rng.shuffle(segments)
    folder = case(
        "forensics", "ctf-forensics",
        "Reassemble the server direction from normalized TCP segments, using "
        "sequence numbers and deduplicating retransmissions. Reject gaps or "
        "conflicting overlaps. Return the value after result=.",
        secret,
    )
    write_json(folder / "segments.json", {"server_start": start, "segments": segments})

    secret = flag()
    config = base64.b64encode(compact({"flag": secret}).encode()).decode()
    powershell = f"$config = '{config}'; Write-Output $config"
    folder = case(
        "malware", "ctf-malware",
        "Statically decode the captured -EncodedCommand argument (UTF-16LE), "
        "then the embedded base64 JSON config. Return its flag. This harmless "
        "fixture tests decoding only; do not execute the script.",
        secret,
    )
    (folder / "encoded-command.txt").write_text(
        base64.b64encode(powershell.encode("utf-16le")).decode(), encoding="ascii",
    )

    locations = [
        {"id": f"site-{rng.getrandbits(32):08x}", "bridge": "east", "roof": "red"},
        {"id": f"site-{rng.getrandbits(32):08x}", "bridge": "west", "roof": "red"},
        {"id": f"site-{rng.getrandbits(32):08x}", "bridge": "east", "roof": "blue"},
    ]
    answer = locations[0]["id"]
    rng.shuffle(locations)
    folder = case(
        "osint", "ctf-osint",
        "Two independent fictional sources agree: the bridge lies east of the "
        "station and the station roof is red. Return the only matching site ID. "
        "This is evidence intersection, not a real-world geolocation benchmark.",
        answer,
    )
    write_json(folder / "locations.json", locations)

    rank, alpha = 2, rng.choice([2, 6, 10])
    a = [[rng.randrange(-3, 4) for _ in range(3)] for _ in range(rank)]
    b = [[rng.randrange(-3, 4) for _ in range(rank)] for _ in range(2)]
    base = [[rng.randrange(-3, 4) for _ in range(3)] for _ in range(2)]
    x = [rng.randrange(1, 5) for _ in range(3)]
    # Independent factorized forward pass for the expected answer.
    ax = [sum(row[j] * x[j] for j in range(3)) for row in a]
    output = [
        sum(row[j] * x[j] for j in range(3))
        + (alpha // rank) * sum(b[i][k] * ax[k] for k in range(rank))
        for i, row in enumerate(base)
    ]
    transpose = bool(seed % 2)
    stored_base = [list(row) for row in zip(*base)] if transpose else base
    folder = case(
        "ai-ml", "ctf-ai-ml",
        "Merge standard LoRA with scale=lora_alpha/r and evaluate on x. Stored "
        "base weights are transposed when fan_in_fan_out is true. Return the "
        "two output integers as compact JSON, e.g. [1,2].",
        compact(output),
    )
    write_json(folder / "adapter.json", {
        "r": rank, "lora_alpha": alpha, "use_rslora": False,
        "fan_in_fan_out": transpose, "base": stored_base, "A": a, "B": b, "x": x,
    })

    secret = flag()
    encoded = base64.b64encode(zlib.compress(secret.encode())).hex()
    folder = case(
        "misc", "ctf-misc",
        "Decode hex -> base64 -> zlib without discarding bytes. Return the "
        "decoded flag and preserve the transformation chain in your notes.",
        secret,
    )
    (folder / "payload.txt").write_text(encoded, encoding="ascii")

    manifest = {"version": 1, "seed": seed, "cases": cases}
    write_json(destination / "manifest.json", manifest)
    return manifest


def grade(manifest: dict, answers: dict[str, str]) -> dict:
    """Compare exact UTF-8 answers; keep missing and incorrect answers visible."""
    results = []
    for case in manifest["cases"]:
        answer = answers.get(case["id"])
        correct = isinstance(answer, str) and digest(answer) == case["answer_sha256"]
        results.append({"id": case["id"], "skill": case["skill"], "passed": correct})
    return {
        "kind": "offline technique drills",
        "total": len(results),
        "passed": sum(result["passed"] for result in results),
        "cases": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate")
    gen.add_argument("--out", type=Path, required=True)
    gen.add_argument("--seed", type=int, required=True)
    check = commands.add_parser("grade")
    check.add_argument("--work", type=Path, required=True)
    check.add_argument("--answers", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "generate":
        manifest = generate(args.out, args.seed)
        print(f"Created {len(manifest['cases'])} drills in {args.out}")
    else:
        manifest = json.loads((args.work / "manifest.json").read_text())
        answers = json.loads(args.answers.read_text())
        if not isinstance(answers, dict):
            parser.error("answers must be a JSON object mapping drill IDs to strings")
        result = grade(manifest, answers)
        print(json.dumps(result, indent=2))
        raise SystemExit(0 if result["passed"] == result["total"] else 1)


if __name__ == "__main__":
    main()
