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
    for index in range(14):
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
    assert len(manifest["skills"]) == 14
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
    with pytest.raises(ValueError, match="expected 14"):
        installer.install(source, destination)


def test_install_refuses_symlink(fixture):
    installer, source, destination = fixture
    (source / "link").symlink_to(source / "README.md")
    with pytest.raises(ValueError, match="symlink"):
        installer.install(source, destination)


def snapshot(root):
    return {
        path.relative_to(root).as_posix(): (
            path.stat().st_mtime_ns,
            path.read_bytes() if path.is_file() else None,
        )
        for path in sorted(root.rglob("*"))
    }


@pytest.mark.parametrize("installed", [False, True])
def test_dry_run_performs_no_filesystem_writes(
    fixture, monkeypatch, installed
):
    installer, source, destination = fixture
    if installed:
        installer.install(source, destination)
    root = source.parent
    before = snapshot(root)

    def forbidden(*args, **kwargs):
        raise AssertionError("dry-run attempted a filesystem write")

    with monkeypatch.context() as guard:
        for name in ("mkdir", "write_text", "write_bytes", "unlink", "rename"):
            guard.setattr(Path, name, forbidden)
        for name in ("copytree", "copy2", "move", "rmtree"):
            guard.setattr(installer.shutil, name, forbidden)
        preview = installer.install(source, destination, dry_run=True)
    assert preview["dry_run"] is True
    assert preview["changed"] is (not installed)
    assert snapshot(root) == before


def test_canonical_source_contains_pentest_inventory():
    installer = load_installer()
    names = [path.name for path in installer.check_source(ROOT)]
    assert "ctf-pentest" in names
    assert len(names) == 14


def test_dry_run_uses_the_installers_runtime_filter(fixture):
    installer, source, destination = fixture
    installer.install(source, destination)
    (source / "tests/secret").write_text("changed excluded fixture\n")
    ignored = source / "ctf-test-00/__pycache__"
    ignored.mkdir()
    (ignored / "cache.pyc").write_bytes(b"excluded")
    assert installer.install(
        source, destination, dry_run=True
    )["changed"] is False
    (source / "ctf-test-00/technique.md").write_text("updated technique\n")
    preview = installer.install(source, destination, dry_run=True)
    assert preview["changed"] is True
    actual = installer.install(source, destination)
    actual_files = {
        name: digest
        for name, digest in actual["files"].items()
        if name != "INSTALL-MANIFEST.json"
    }
    assert preview["files"] == actual_files


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("target_exists", [False, True])
def test_destination_symlink_is_rejected_before_resolution(
    fixture, dry_run, target_exists
):
    installer, source, destination = fixture
    target = (
        source.parent / "redirected" / "opencode" / "skills" / "ctf-library"
    )
    marker = target / "user-content.txt"
    if target_exists:
        target.mkdir(parents=True)
        marker.write_text("preserve destination content\n")
    destination.symlink_to(target, target_is_directory=True)

    with pytest.raises(ValueError, match="destination is a symlink"):
        installer.install(source, destination, dry_run=dry_run)

    assert destination.is_symlink()
    assert destination.readlink() == target
    assert target.exists() is target_exists
    if target_exists:
        assert list(target.iterdir()) == [marker]
        assert marker.read_text() == "preserve destination content\n"
    assert not installer.STAGING_ROOT.exists()
    assert not installer.BACKUP_ROOT.exists()
