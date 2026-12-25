"""Tests for scripts/ctf_quick.py."""

import base64
import json
import subprocess
import sys
import tempfile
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


class TestEscapedFlagDecoders(unittest.TestCase):
    def test_decodes_js_unicode_and_hex_escapes(self):
        for blob, expected in (
            (r"\u0066\u006c\u0061\u0067{unicode_escape_ok}", "flag{unicode_escape_ok}"),
            (r"\x66\x6c\x61\x67{hex_escape_ok}", "flag{hex_escape_ok}"),
        ):
            result = run("auto-decode", blob, "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = json.loads(result.stdout)
            self.assertTrue(any(expected in row["flags"] for row in rows), rows)

    def test_decodes_zero_width_bitstream(self):
        bits = "".join(f"{b:08b}" for b in b"flag{zero_width_ok}")
        cover = "note" + "".join("\u200b" if c == "0" else "\u200c" for c in bits) + "end"
        result = run("auto-decode", cover, "--json")
        rows = json.loads(result.stdout)
        self.assertTrue(any("flag{zero_width_ok}" in row["flags"] for row in rows), rows)


class TestFlagAssemble(unittest.TestCase):
    def test_assembles_comment_plus_base64_suffix(self):
        suffix = base64.b64encode(b"part_two}").decode()
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.html"
            page.write_text('// <!-- flag{part_one_\nconst hidden = "' + suffix + '";\n')
            result = run("flag-assemble", str(page), "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = json.loads(result.stdout)
            self.assertEqual(rows[0]["candidate"], "flag{part_one_part_two}")
            self.assertEqual(rows[0]["parts"][1]["decoded_from"], "base64")

    def test_assembles_plain_hex_and_directory(self):
        result = run("flag-assemble", "flag{alpha_ omega}", "--json")
        self.assertEqual(json.loads(result.stdout)[0]["candidate"], "flag{alpha_omega}")
        result = run("flag-assemble", "flag{start_" + " " + b"hex_half}".hex(), "--json")
        self.assertEqual(json.loads(result.stdout)[0]["candidate"], "flag{start_hex_half}")
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.txt").write_text("note: flag{first_half_")
            (d / "b.txt").write_text("second_half}")
            rows = json.loads(run("flag-assemble", str(d), "--json").stdout)
            self.assertEqual(rows[0]["candidate"], "flag{first_half_second_half}")

    def test_complete_flags_are_not_split(self):
        result = run("flag-assemble", "flag{complete_only} end", "--json")
        self.assertEqual(json.loads(result.stdout), [])


class TestLcgTruncated(unittest.TestCase):
    def _make(self, shift=8, n=8):
        m = 1 << 24
        a, c = 1103515245 % m, 12345
        x = 0x123456 % m
        states = []
        for _ in range(n):
            states.append(x)
            x = (a * x + c) % m
        return m, a, c, shift, states, [s >> shift for s in states], x

    def test_recovers_states_and_predicts(self):
        m, a, c, shift, states, ys, nxt = self._make()
        result = run("lcg-truncated", ",".join(map(str, ys)), "--modulus", str(m),
                     "--a", str(a), "--c", str(c), "--shift", str(shift), "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = json.loads(result.stdout)
        self.assertTrue(out["solved"], out)
        self.assertEqual(out["states"], states)
        self.assertEqual(out["next_state"], nxt)

    def test_kept_bits_alias_and_shift_zero_error(self):
        m, a, c, shift, states, ys, nxt = self._make()
        result = run("lcg-truncated", " ".join(map(str, ys)), "--modulus", hex(m),
                     "--a", hex(a), "--c", hex(c),
                     "--kept-bits", str(m.bit_length() - shift), "--json")
        out = json.loads(result.stdout)
        self.assertTrue(out["solved"], out)
        bad = run("lcg-truncated", "1,2,3", "--modulus", str(m), "--a", str(a),
                  "--shift", "0", "--json")
        self.assertFalse(json.loads(bad.stdout)["solved"])


class TestLfsrAndSubsetSum(unittest.TestCase):
    def test_lfsr_berlekamp_massey(self):
        bits = [1, 0, 1, 1]
        while len(bits) < 24:
            bits.append(bits[-1] ^ bits[-4])
        given = "".join(map(str, bits[:20]))
        result = run("lfsr-bm", given, "--count", "4", "--json")
        out = json.loads(result.stdout)
        self.assertEqual(out["length"], 4)
        self.assertEqual(out["connection_poly"], [1, 1, 0, 0, 1])
        self.assertEqual(out["next_bits"], "".join(map(str, bits[20:24])))

    def test_subset_sum_mitm(self):
        out = json.loads(run("subset-sum", "9", "3,34,4,12,5,2", "--json").stdout)
        self.assertTrue(out["solved"])
        self.assertEqual(out["sum"], 9)
        none = json.loads(run("subset-sum", "100", "1,2,3", "--json").stdout)
        self.assertFalse(none["solved"])


class TestVmSolve(unittest.TestCase):
    @staticmethod
    def _z3_available():
        try:
            import z3  # noqa: F401
            return True
        except Exception:
            return False

    def test_checks_loop_program(self):
        if not self._z3_available():
            self.skipTest("z3 not installed")
        target = "flag{vm}"
        reject = len(target) * 4 + 1
        ops = []
        for ch in target:
            ops += [["in"], ["push", ord(ch)], ["eq"], ["jz", reject]]
        ops += [["accept"], ["reject"]]
        with tempfile.TemporaryDirectory() as tmp:
            prog = Path(tmp) / "prog.json"
            prog.write_text(json.dumps(ops))
            result = run("vm-solve", str(prog), "--length", str(len(target)),
                         "--prefix", "flag{", "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            out = json.loads(result.stdout)
            self.assertTrue(out["solved"], out)
            self.assertEqual(out["input"], target)

    def test_arithmetic_constraint_program(self):
        if not self._z3_available():
            self.skipTest("z3 not installed")
        ops = [["in"], ["in"], ["xor"], ["push", 42], ["eq"], ["jz", 6],
               ["accept"], ["reject"]]
        result = run("vm-solve", json.dumps(ops), "--length", "2", "--json")
        out = json.loads(result.stdout)
        self.assertTrue(out["solved"], out)
        self.assertEqual(out["bytes"][0] ^ out["bytes"][1], 42)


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
