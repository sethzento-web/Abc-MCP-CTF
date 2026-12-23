"""Tests for scripts/ctf_scope.py."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ctf_scope.py"


def run(*args, env=None):
    full = dict(os.environ)
    full.pop("CTF_SCOPE", None)
    if env:
        full.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        env=full,
    )


class TestScope(unittest.TestCase):
    def test_in_scope_hosts(self):
        scope = "*.ctf.example.edu,10.10.0.0/16,box.local"
        result = run(
            "check", "box.local", "sub.ctf.example.edu", "10.10.4.2", "--scope", scope
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_out_of_scope_host(self):
        result = run("check", "evil.example.com", "--scope", "*.ctf.example.edu")
        self.assertEqual(result.returncode, 1)
        self.assertIn("OUT OF SCOPE", result.stdout)

    def test_unset_scope_returns_two(self):
        result = run("check", "example.com")
        self.assertEqual(result.returncode, 2)
        self.assertIn("CTF_SCOPE", result.stderr)

    def test_env_scope_is_used(self):
        result = run("check", "nested.target.lab", env={"CTF_SCOPE": "*.target.lab"})
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
