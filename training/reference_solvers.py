#!/usr/bin/env python3
"""Local reference solutions. Read only after attempting a practice set."""

from __future__ import annotations

import argparse
import base64
import json
import math
import re
import struct
import zlib
from pathlib import Path


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def solve_crypto(folder: Path) -> str:
    data = read_json(folder / "public.json")
    n, other = data["n"]
    p = math.gcd(n, other)
    if not 1 < p < n or p == other:
        raise ValueError("expected a proper shared factor")
    q = n // p
    d = pow(data["e"], -1, (p - 1) * (q - 1))
    m = pow(data["c"][0], d, n)
    if any(pow(m, data["e"], modulus) != c for modulus, c in zip(data["n"], data["c"])):
        raise ValueError("plaintext does not verify against both ciphertexts")
    return m.to_bytes((m.bit_length() + 7) // 8, "big").decode()


def solve_web(folder: Path) -> str:
    valid = []
    for response in read_json(folder / "responses.json"):
        body = response["body"]
        if (
            response["status"] == 200
            and response["path"] == "/api/me"
            and isinstance(body, dict)
            and body.get("authenticated") is True
            and body.get("user") == "auditor"
        ):
            valid.append(body["reward"])
    if len(valid) != 1:
        raise ValueError("need exactly one verified authenticated response")
    value = valid[0]
    decoded = base64.b64decode(
        value + "=" * (-len(value) % 4), altchars=b"-_", validate=True,
    )
    return json.loads(decoded)["reward"]


def solve_pwn(folder: Path) -> str:
    crash = read_json(folder / "crash.json")
    pattern = (folder / "pattern.bin").read_bytes()
    needle = int(crash["saved_rip"], 16).to_bytes(8, "little")
    offsets = [i for i in range(len(pattern) - 7) if pattern[i:i + 8] == needle]
    if len(offsets) != 1:
        raise ValueError("crash pattern is missing or ambiguous")
    return (b"A" * offsets[0] + struct.pack("<Q", int(crash["win"], 16))).hex()


def solve_reverse(folder: Path) -> str:
    data = read_json(folder / "transform.json")
    inverse = pow(data["multiplier"], -1, 256)
    shift = data["shift"]
    plain = []
    for byte in data["expected"]:
        value = byte ^ data["key"]
        value = ((value >> shift) | (value << (8 - shift))) & 255
        plain.append(((value - data["bias"]) * inverse) & 255)
    return bytes(plain).decode()


def solve_forensics(folder: Path) -> str:
    data = read_json(folder / "segments.json")
    recovered = {}
    for segment in data["segments"]:
        if segment["direction"] != "server":
            continue
        for i, byte in enumerate(bytes.fromhex(segment["hex"])):
            position = segment["seq"] + i
            if position in recovered and recovered[position] != byte:
                raise ValueError("conflicting overlap")
            recovered[position] = byte
    start = data["server_start"]
    if not recovered or min(recovered) != start:
        raise ValueError("missing stream start")
    positions = range(start, max(recovered) + 1)
    if any(position not in recovered for position in positions):
        raise ValueError("stream gap")
    stream = bytes(recovered[position] for position in positions)
    match = re.fullmatch(rb"result=(flag\{[0-9a-f]{16}\})\n", stream)
    if not match:
        raise ValueError("unexpected application framing")
    return match[1].decode()


def solve_malware(folder: Path) -> str:
    encoded = (folder / "encoded-command.txt").read_text(encoding="ascii")
    script = base64.b64decode(encoded, validate=True).decode("utf-16le")
    match = re.search(r"\$config = '([A-Za-z0-9+/=]+)'", script)
    if not match:
        raise ValueError("config assignment not found")
    return json.loads(base64.b64decode(match[1], validate=True))["flag"]


def solve_osint(folder: Path) -> str:
    matches = [
        row["id"] for row in read_json(folder / "locations.json")
        if row["bridge"] == "east" and row["roof"] == "red"
    ]
    if len(matches) != 1:
        raise ValueError("evidence does not identify a unique site")
    return matches[0]


def solve_ai_ml(folder: Path) -> str:
    data = read_json(folder / "adapter.json")
    if data["use_rslora"]:
        raise ValueError("this drill uses standard LoRA")
    base = data["base"]
    if data["fan_in_fan_out"]:
        base = [list(row) for row in zip(*base)]
    scale = data["lora_alpha"] / data["r"]
    merged = [
        [
            base[i][j] + scale * sum(
                data["B"][i][k] * data["A"][k][j] for k in range(data["r"])
            )
            for j in range(len(data["x"]))
        ]
        for i in range(len(base))
    ]
    output = [sum(v * x for v, x in zip(row, data["x"])) for row in merged]
    if any(not value.is_integer() for value in output):
        raise ValueError("expected integer outputs for this fixture")
    return json.dumps([int(value) for value in output], separators=(",", ":"))


def solve_misc(folder: Path) -> str:
    data = bytes.fromhex((folder / "payload.txt").read_text(encoding="ascii"))
    return zlib.decompress(base64.b64decode(data, validate=True)).decode()


SOLVERS = {
    "crypto": solve_crypto, "web": solve_web, "pwn": solve_pwn,
    "reverse": solve_reverse, "forensics": solve_forensics,
    "malware": solve_malware, "osint": solve_osint,
    "ai-ml": solve_ai_ml, "misc": solve_misc,
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    answers = {name: solve(args.work / name) for name, solve in SOLVERS.items()}
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(answers, output, indent=2)
        output.write("\n")
    print(f"Solved {len(answers)} reference paths; answers saved to {args.out}")


if __name__ == "__main__":
    main()
