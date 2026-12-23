"""Tests for scripts/ctf_quick.py."""

import base64
import json
import subprocess
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ctf_quick.py"


def run(*args, stdin=None, env=None):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
    )


class TestAutoDecode(unittest.TestCase):
    def test_peels_hex_then_base64_layers(self):
        plain = "the quick brown fox jumps"
        layered = base64.b64encode(plain.encode()).decode().encode().hex()
        result = run("auto-decode", layered, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = json.loads(result.stdout)
        self.assertTrue(any(row["output"] == plain for row in rows))

    def test_reports_flag_inside_compressed_layer(self):
        blob = base64.b64encode(zlib.compress(b"flag{quick_decode_ok}")).decode()
        result = run("auto-decode", blob, "--json")
        rows = json.loads(result.stdout)
        self.assertTrue(any("flag{quick_decode_ok}" in row["flags"] for row in rows))


class TestXorCrack(unittest.TestCase):
    def test_single_byte_key(self):
        plain = b"the quick brown fox jumps over the lazy dog flag{one_byte}"
        cipher = bytes(b ^ 0x5A for b in plain)
        result = run("xor-crack", cipher.hex(), "--format", "hex", "--json")
        data = json.loads(result.stdout)
        keys = [row["key"] for row in data["single_byte"]]
        self.assertIn("0x5a", keys)

    def test_known_plaintext_derives_key(self):
        plain = b"flag{known_plaintext_key} the rest of the message"
        key = b"KEY"
        cipher = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
        result = run(
            "xor-crack", cipher.hex(), "--format", "hex",
            "--known-plaintext", "flag{", "--json",
        )
        data = json.loads(result.stdout)
        self.assertTrue(
            any(row["key_hex"] == key.hex() for row in data["known_plaintext"]),
            data["known_plaintext"],
        )


class TestClassical(unittest.TestCase):
    def test_caesar_bruteforce_finds_shift(self):
        plain = "the quick brown fox jumps over the lazy dog"
        cipher = caesar(plain, 7)
        result = run("caesar-bruteforce", cipher, "--json")
        rows = json.loads(result.stdout)
        self.assertTrue(any(row["output"].startswith("the quick") for row in rows))

    def test_frequency_has_ioc(self):
        result = run("frequency", "hello world " * 10, "--json")
        data = json.loads(result.stdout)
        self.assertGreater(data["letters"], 10)
        self.assertIn("index_of_coincidence", data)

    def test_vigenere_crack_recovers_key(self):
        plain = (
            "It was the best of times it was the worst of times it was the age of wisdom "
            "it was the age of foolishness it was the epoch of belief it was the epoch of "
            "incredulity it was the season of light it was the season of darkness "
        ) * 2
        key = "lemon"
        cipher = vigenere_encrypt(plain, key)
        result = run("vigenere-crack", cipher, "--json")
        rows = json.loads(result.stdout)
        self.assertTrue(any(row["key"] == key for row in rows), rows)


class TestHashesAndPwn(unittest.TestCase):
    def test_hash_identify_hex_and_crypt(self):
        result = run("hash-identify", "d41d8cd98f00b204e9800998ecf8427e", "--json")
        candidates = json.loads(result.stdout)["candidates"]
        self.assertTrue(any("MD5" in name for name in candidates))
        result = run("hash-identify", "$6$salt$abcdefghijklmnopqrstuv", "--json")
        candidates = json.loads(result.stdout)["candidates"]
        self.assertTrue(any("sha512crypt" in name for name in candidates))

    def test_cyclic_and_cyclic_find_roundtrip(self):
        pattern = json.loads(run("cyclic", "120", "--json").stdout)["pattern"]
        self.assertEqual(len(pattern), 120)
        value = int.from_bytes(pattern[40:44].encode(), "little")
        found = run("cyclic-find", hex(value), "--json")
        self.assertEqual(json.loads(found.stdout)["offset"], 40)


class TestJwt(unittest.TestCase):
    def test_forge_and_decode(self):
        forged = run(
            "jwt-forge", "--payload", '{"user": "admin"}',
            "--alg", "HS256", "--secret", "s3cr3t", "--json",
        )
        token = json.loads(forged.stdout)["token"]
        decoded = run("jwt-decode", token, "--json")
        data = json.loads(decoded.stdout)
        self.assertEqual(data["payload"]["user"], "admin")
        self.assertEqual(data["header"]["alg"], "HS256")

    def test_forge_none_is_unsigned(self):
        forged = run("jwt-forge", "--payload", '{"admin": true}', "--alg", "none", "--json")
        token = json.loads(forged.stdout)["token"]
        self.assertTrue(token.endswith("."))


class TestFlagScan(unittest.TestCase):
    def test_default_flag_scan(self):
        result = run("flag-scan", "noise flag{quick_scan_ok} more", "--json")
        self.assertEqual(json.loads(result.stdout)["flags"], ["flag{quick_scan_ok}"])


def caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        else:
            out.append(ch)
    return "".join(out)


def vigenere_encrypt(text: str, key: str) -> str:
    shifts = [ord(c) - 97 for c in key.lower()]
    out, index = [], 0
    for ch in text:
        if ch.isalpha():
            out.append(caesar(ch, shifts[index % len(shifts)]))
            index += 1
        else:
            out.append(ch)
    return "".join(out)


if __name__ == "__main__":
    unittest.main()
