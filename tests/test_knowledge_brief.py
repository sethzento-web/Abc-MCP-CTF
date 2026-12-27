"""Tests for scripts/knowledge_brief.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import knowledge_brief as KB  # noqa: E402


def test_extract_features_audio_and_categories(tmp_path):
    (tmp_path / "beep.wav").write_bytes(b"RIFF....WAVE")
    (tmp_path / "notes.md").write_text("challenge notes")
    feats = KB.extract_features("audio from the answering machine, mainframe", tmp_path)
    assert ".wav" in feats["extensions"]
    assert "ctf-forensics" in feats["categories"]
    assert "ctf-misc" in feats["categories"]
    assert any("wav" in hint for hint in feats["hints"])
    assert "the" not in feats["keywords"]


def test_build_brief_hits_tone_burst_lesson_and_filters_skill_md():
    brief = KB.build_brief("audio wav tone frequency bursts monologue", limit=5)
    ids = [h.get("lesson_id", "") for h in brief["lessons"]]
    assert any("fixed-grid-pure-tone-bursts" in i for i in ids), ids
    assert brief["queries"]
    assert all(
        not str(h.get("file", "")).endswith("SKILL.md")
        for h in brief["references"]
    )


def test_build_brief_finds_promoted_cached_profile_reference():
    query = ("A social app where the admin's API key is the treasure. "
             "You only have an account of your own, but the admin bot will "
             "open the link you report.")
    brief = KB.build_brief(query, limit=10)
    assert "ctf-web" in brief["features"]["categories"]
    headings = [h.get("heading", "") for h in brief["references"]]
    assert any("Cached profile leak" in h for h in headings), headings[:8]


def test_cli_json_and_text_modes():
    script = str(SCRIPTS / "knowledge_brief.py")
    r = subprocess.run([sys.executable, script, "--query", "audio tone bursts", "--json"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    data = json.loads(r.stdout)
    assert "lessons" in data and "references" in data and "rules" in data
    text = subprocess.run([sys.executable, script, "--query", "jwt none algorithm"],
                          capture_output=True, text=True, timeout=60)
    assert text.returncode == 0, text.stderr
    assert "# Knowledge brief" in text.stdout
