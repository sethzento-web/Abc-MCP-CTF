"""Lesson notes are generated from the template and refuse overwrite."""

import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_lessons():
    spec = importlib.util.spec_from_file_location(
        "ctf_lessons", ROOT / "training/new_lesson.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lesson_root(tmp_path):
    root = tmp_path / "repo"
    skill = root / "ctf-web"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: ctf-web\n---\n")
    lessons = root / "training" / "lessons"
    lessons.mkdir(parents=True)
    shutil.copy2(
        ROOT / "training/lessons/TEMPLATE.md", lessons / "TEMPLATE.md"
    )
    return root


def test_lesson_is_created_with_metadata(lesson_root):
    lessons = load_lessons()
    path = lessons.create_lesson(
        lesson_root, "ctf-web", "JWT Header Confusion", "Lab 1", "2026-11-20"
    )
    text = path.read_text()
    assert path.name == "2026-11-20-ctf-web-jwt-header-confusion.md"
    assert "**Skill:** `ctf-web`" in text
    assert "Lab 1" in text
    assert "{{" not in text
    assert "## Verification" in text


def test_duplicate_lesson_is_rejected(lesson_root):
    lessons = load_lessons()
    lessons.create_lesson(lesson_root, "ctf-web", "Duplicate", "Lab", "2026-11-20")
    with pytest.raises(FileExistsError):
        lessons.create_lesson(
            lesson_root, "ctf-web", "Duplicate", "Lab", "2026-11-20"
        )


def test_unknown_skill_is_rejected(lesson_root):
    lessons = load_lessons()
    with pytest.raises(ValueError, match="unknown skill"):
        lessons.create_lesson(
            lesson_root, "ctf-nope", "Example", "Lab", "2026-11-20"
        )


def test_list_works_without_skill_or_title(lesson_root, monkeypatch, capsys):
    lessons = load_lessons()
    lessons.create_lesson(lesson_root, "ctf-web", "Listed", "Lab", "2026-11-20")
    monkeypatch.setattr(
        sys, "argv", ["new_lesson.py", "--root", str(lesson_root), "--list"]
    )
    lessons.main()
    assert "2026-11-20-ctf-web-listed.md" in capsys.readouterr().out
