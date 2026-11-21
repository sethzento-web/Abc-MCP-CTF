"""The installer copies only runtime skill content and preserves a backup."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_installer():
    path = ROOT / "scripts/sync_skills.py"
    spec = importlib.util.spec_from_file_location("ctf_sync", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "COMPETITION.md").write_text("playbook\n")
    (source / "README.md").write_text("readme\n")
    (source / "LICENSE").write_text("MIT\n")
    (source / "training").mkdir()
    (source / "training/README.md").write_text("training\n")
    (source / "tests").mkdir()
    (source / "tests/secret").write_text("not installed\n")
    for index in range(13):
        skill = source / f"ctf-test-{index:02d}"
        skill.mkdir()
        (skill / "SKILL.md").write_text(
            f"---\nname: ctf-test-{index:02d}\ndescription: test\n---\n"
        )
        (skill / "technique.md").write_text("technique\n")
    destination = tmp_path / "opencode" / "skills" / "ctf-library"
    destination.parent.mkdir(parents=True)
    installer = load_installer()
    monkeypatch.setattr(installer, "STAGING_ROOT", tmp_path / "staging")
    monkeypatch.setattr(installer, "BACKUP_ROOT", tmp_path / "backups")
    return installer, source, destination


def test_install_copies_runtime_content_only(fixture):
    installer, source, destination = fixture
    manifest = installer.install(source, destination)
    assert len(manifest["skills"]) == 13
    assert (destination / "COMPETITION.md").is_file()
    assert (destination / "training/README.md").is_file()
    assert (destination / "INSTALL-MANIFEST.json").is_file()
    assert not (destination / "tests").exists()
    assert "ctf-test-00" in (destination / "ctf-test-00/SKILL.md").read_text()
    assert destination.parent.name == "skills"


def test_second_install_is_unchanged_and_backs_up(fixture):
    installer, source, destination = fixture
    installer.install(source, destination)
    manifest = installer.install(source, destination)
    assert manifest["changed"] is False
    backups = list((destination.parent.parent.parent / "backups").glob("ctf-library-*"))
    assert len(backups) == 1
    assert (backups[0] / "INSTALL-MANIFEST.json").is_file()


def test_install_refuses_wrong_skill_count(fixture):
    installer, source, destination = fixture
    (source / "ctf-test-00/SKILL.md").unlink()
    with pytest.raises(ValueError, match="expected 13"):
        installer.install(source, destination)


def test_install_refuses_symlink(fixture):
    installer, source, destination = fixture
    (source / "link").symlink_to(source / "README.md")
    with pytest.raises(ValueError, match="symlink"):
        installer.install(source, destination)
