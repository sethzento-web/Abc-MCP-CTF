"""Tests for the retrieval and token-audit helper scripts."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOOKUP = ROOT / "scripts" / "lookup_knowledge.py"
TOKEN_AUDIT = ROOT / "scripts" / "token_audit.py"


def run(script, *args):
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


class TestLookupKnowledge(unittest.TestCase):
    def test_category_json_lookup_returns_relevant_section(self):
        result = run(
            LOOKUP, "coppersmith unknown divisor",
            "--category", "ctf-crypto", "--limit", "4", "--json",
            "--scope", "refs",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        hits = json.loads(result.stdout)
        self.assertTrue(hits)
        self.assertTrue(
            any(
                "coppersmith" in (h["heading"] + " " + h["snippet"]).lower()
                for h in hits
            )
        )
        self.assertTrue(all(h["file"].startswith("ctf-crypto/") for h in hits))
        self.assertTrue(
            all(h["anchor"] and h["file"].endswith(".md") for h in hits)
        )
        self.assertTrue(all(h["source"] == "ref" for h in hits))

    def test_lessons_scope_finds_verified_lesson(self):
        result = run(
            LOOKUP, "postviewer scf preview salt leak", "--scope", "lessons",
            "--limit", "3", "--json",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        hits = json.loads(result.stdout)
        self.assertTrue(hits)
        top = hits[0]
        self.assertEqual(top["source"], "lesson")
        self.assertTrue(top["file"].startswith("training/lessons/ctf-"))
        self.assertTrue(top["verified"])
        self.assertTrue(top["lesson_id"].startswith("ctf-web-"))
        self.assertIn("postviewer", top["heading"].lower())

    def test_default_scope_includes_both_sources(self):
        result = run(LOOKUP, "bcrypt 72 byte truncation", "--limit", "10", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        sources = {h["source"] for h in json.loads(result.stdout)}
        self.assertIn("lesson", sources)

    def test_refs_scope_has_no_lessons(self):
        result = run(
            LOOKUP, "postviewer scf preview salt leak", "--scope", "refs",
            "--limit", "5", "--json",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        hits = json.loads(result.stdout)
        self.assertTrue(all(h["source"] == "ref" for h in hits))
        self.assertTrue(all(not h["file"].startswith("training/") for h in hits))

    def test_text_lookup_prints_file_and_anchor(self):
        result = run(
            LOOKUP, "jwt none algorithm", "--category", "ctf-web", "--limit", "2"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ctf-web/", result.stdout)
        self.assertIn("#", result.stdout)
        self.assertLessEqual(result.stdout.count("score="), 2)

    def test_unknown_category_is_rejected(self):
        result = run(LOOKUP, "jwt", "--category", "ctf-nope")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown category", result.stderr)


class TestTokenAudit(unittest.TestCase):
    def test_json_report_has_all_skills_and_totals(self):
        result = run(TOKEN_AUDIT, "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        names = {row["skill"] for row in report["skills"]}
        self.assertIn("ctf-web", names)
        self.assertIn("solve-challenge", names)
        self.assertEqual(len(names), 14)
        row = next(r for r in report["skills"] if r["skill"] == "ctf-web")
        self.assertGreater(row["skill_md_bytes"], 0)
        self.assertGreater(row["ref_bytes"], 0)
        self.assertIn("skill_md_budget_bytes", report)
        self.assertIn("largest_reference_files", report)

    def test_check_passes_on_current_corpus(self):
        result = run(TOKEN_AUDIT, "--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
