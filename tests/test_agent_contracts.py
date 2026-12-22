"""Validate the CTF agent prompts that orchestrate the skills.

These checks are static and free. They guard the operating contract the
leader relies on: every specialist declares its skill, a fast-triage ladder,
and the structured return block; the leader declares the dispatch packet,
parallel/sequential dispatch, and the same return contract.
"""

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGENTS_DIR = REPO_ROOT / ".opencode" / "agents"

SPECIALISTS = {
    "ctf-ai-ml",
    "ctf-crypto",
    "ctf-forensics",
    "ctf-malware",
    "ctf-misc",
    "ctf-osint",
    "ctf-pentest",
    "ctf-pwn",
    "ctf-reverse",
    "ctf-web",
}

SUPPORT_AGENTS = {"ctf-similar-search"}
ALL_SUBAGENTS = SPECIALISTS | SUPPORT_AGENTS


def _read(name: str) -> str:
    return (AGENTS_DIR / f"{name}.md").read_text(encoding="utf-8")


def _frontmatter(text: str) -> str:
    match = re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL)
    return match.group(1) if match else ""


def _permission_entries(frontmatter: str) -> list[tuple[str, str, str]]:
    return re.findall(
        r"- action: (\S+)\n\s+resource: (\S+)\n\s+effect: (\S+)", frontmatter
    )


class TestAgentContracts(unittest.TestCase):
    def test_agent_files_exist(self):
        expected = ALL_SUBAGENTS | {"ctf-leader"}
        actual = {path.stem for path in AGENTS_DIR.glob("*.md")}
        self.assertEqual(actual, expected)

    def test_specialists_are_subagents(self):
        for name in sorted(ALL_SUBAGENTS):
            with self.subTest(agent=name):
                self.assertIn("mode: subagent", _frontmatter(_read(name)))

    def test_leader_is_primary(self):
        self.assertIn("mode: primary", _frontmatter(_read("ctf-leader")))

    def test_no_duplicate_permission_entries(self):
        for name in sorted(ALL_SUBAGENTS | {"ctf-leader"}):
            entries = _permission_entries(_frontmatter(_read(name)))
            with self.subTest(agent=name):
                self.assertTrue(entries, f"{name} declares no permissions")
                self.assertEqual(
                    len(entries), len(set(entries)), f"duplicate permission in {name}"
                )

    def test_specialists_declare_contract(self):
        for name in sorted(ALL_SUBAGENTS):
            text = _read(name)
            with self.subTest(agent=name, section="contract"):
                self.assertIn("## Operating contract", text)
                self.assertIn("## Fast triage ladder", text)
                self.assertIn("Return contract", text)
                self.assertIn("**Lessons**", text)
                self.assertIn("**Escalation**", text)
            with self.subTest(agent=name, skill=name):
                self.assertIn(f'skill(id="{name}")', text)
            with self.subTest(agent=name, return_fields=True):
                for field in (
                    "STATUS:",
                    "FLAG:",
                    "EVIDENCE:",
                    "ARTIFACTS:",
                    "NEXT:",
                    "LESSONS:",
                ):
                    self.assertIn(field, text)

    def test_leader_declares_orchestration(self):
        text = _read("ctf-leader")
        for needle in (
            "## Step 1: Fast triage",
            "## Step 2: Dispatch",
            "Dispatch rules",
            "**Parallel**",
            "**Sequential**",
            "## Return contract",
            "STATUS:",
            "FLAG:",
            "EVIDENCE:",
            "ARTIFACTS:",
            "NEXT:",
            "LESSONS:",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)
        for name in sorted(SPECIALISTS):
            with self.subTest(agent=name):
                self.assertIn(f"`{name}`", text)

    def test_category_skills_have_fast_triage(self):
        for name in sorted(SPECIALISTS):
            skill = REPO_ROOT / name / "SKILL.md"
            with self.subTest(skill=name):
                self.assertIn(
                    "## Fast triage (first 60 seconds)",
                    skill.read_text(encoding="utf-8"),
                )

    def test_hard_mode_contract(self):
        competition = (REPO_ROOT / "COMPETITION.md").read_text(encoding="utf-8")
        self.assertIn("## Hard challenges", competition)
        for name in sorted(SPECIALISTS):
            with self.subTest(agent=name):
                text = _read(name)
                self.assertIn("Hard challenges", text)
                self.assertIn("COMPETITION.md#hard-challenges", text)
        leader = _read("ctf-leader")
        for needle in (
            "## Hard challenges",
            "case file",
            "second opinion",
            "**Decompose**",
            "Research gate",
            "`ctf-similar-search`",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, leader)

    def test_category_skills_link_hard_mode(self):
        for name in sorted(SPECIALISTS):
            skill = REPO_ROOT / name / "SKILL.md"
            with self.subTest(skill=name):
                self.assertIn(
                    "COMPETITION.md#hard-challenges",
                    skill.read_text(encoding="utf-8"),
                )
        solve_challenge = (REPO_ROOT / "solve-challenge" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("COMPETITION.md#hard-challenges", solve_challenge)

    def test_learning_loop_contract(self):
        competition = (REPO_ROOT / "COMPETITION.md").read_text(encoding="utf-8")
        self.assertIn("## Learning loop", competition)
        leader = _read("ctf-leader")
        for needle in (
            "## Step 4: Retro",
            "ctf-learning",
            "new_lesson.py",
            "lessons added=N",
            "LESSONS:",
            "verified",
            "unverified",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, leader)
        for name in sorted(ALL_SUBAGENTS):
            with self.subTest(agent=name):
                text = _read(name)
                self.assertIn("LESSONS:", text)
                self.assertIn("training/lessons/", text)
                self.assertIn("grep", text)

    def test_category_skills_link_learning_loop(self):
        for name in sorted(SPECIALISTS):
            skill = REPO_ROOT / name / "SKILL.md"
            with self.subTest(skill=name):
                self.assertIn(
                    "COMPETITION.md#learning-loop",
                    skill.read_text(encoding="utf-8"),
                )
        solve_challenge = (REPO_ROOT / "solve-challenge" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("COMPETITION.md#learning-loop", solve_challenge)


if __name__ == "__main__":
    unittest.main()
