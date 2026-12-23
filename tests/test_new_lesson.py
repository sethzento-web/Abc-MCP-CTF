"""Learning writes reject sensitive input and produce isolated commits."""

import ast
import importlib.util
import io
import json
import re
import shutil
import subprocess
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
    module = load_lessons()
    root = tmp_path / "repo"
    root.mkdir()
    paths = []
    for category in sorted(module.CATEGORIES):
        skill = root / category
        skill.mkdir()
        relative = f"{category}/SKILL.md"
        (root / relative).write_text(
            f"---\nname: {category}\ndescription: fixture\n---\n\n"
            f"# Fixture\n\n{module.RULES}\n\n"
        )
        paths.append(relative)
    lessons = root / "training" / "lessons"
    lessons.mkdir(parents=True)
    shutil.copy2(
        ROOT / "training/lessons/TEMPLATE.md", lessons / "TEMPLATE.md"
    )
    paths.append("training/lessons/TEMPLATE.md")
    (root / "unrelated.txt").write_text("original\n")
    paths.append("unrelated.txt")
    module.git(root, "init", "-q")
    module.git(root, "config", "user.name", "Learning tests")
    module.git(root, "config", "user.email", "tests@example.invalid")
    module.git(root, "config", "commit.gpgsign", "false")
    module.git(root, "add", "--", *paths)
    module.git(root, "commit", "-m", "test fixture baseline")
    return module, root


def lesson_data(**changes):
    data = {
        "title": "Protected response check",
        "date": "2026-11-20",
        "challenge_type": "web authentication; synthetic test fixture",
        "obstacle": "Success and failure both returned the same status",
        "failed": "Status-only classification; cause confirmed by response text",
        "worked": "curl --silent <TARGET>",
        "status": "verified",
        "evidence_kind": "observed_output",
        "evidence": "Synthetic fixture returned the protected-page marker",
        "general_rule": "Require protected-response evidence for login success",
    }
    data.update(changes)
    return data


def lesson_id():
    return "ctf-web-2026-11-20-protected-response-check"


def changed_paths(module, root):
    return module.git(
        root, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"
    ).splitlines()


def test_lazy_lesson_creation_commits_only_its_path(lesson_root):
    module, root = lesson_root
    relative = "training/lessons/ctf-web/lessons.md"
    assert not (root / relative).exists()
    commit = module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    text = (root / relative).read_text()
    assert f"## {lesson_id()} - " in text
    assert "verified; observed_output:" in text
    assert changed_paths(module, root) == [relative]
    assert module.git(root, "rev-parse", "HEAD").strip() == commit
    assert module.git(root, "log", "-1", "--format=%s").strip() == (
        "lesson: ctf-web Protected response check"
    )
    assert not module.git(root, "status", "--porcelain=v1")


def test_duplicate_id_does_not_write_or_commit(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    head = module.git(root, "rev-parse", "HEAD")
    path = root / "training/lessons/ctf-web/lessons.md"
    before = path.read_bytes()
    with pytest.raises(ValueError, match="already exists"):
        module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    assert path.read_bytes() == before
    assert module.git(root, "rev-parse", "HEAD") == head


@pytest.mark.parametrize(
    "bad",
    [
        "flag{12345}",
        "ctf{123456}",
        "htb{123456}",
        "thm{123456}",
        "FLAG{12345}",
        "CTF{123456}",
        "HTB{123456}",
        "THM{123456}",
        "HTB{a1b2c3d4}",
        "THM{some_text_here}",
        "CTF" + "{synthetic}",
        "custom_event" + "{synthetic}",
        "192.0.2.10",
        "[2001:db8::10]",
        "::ffff:192.0.2.10",
        "password=not-a-real-secret",
        'api_key: "not-a-real-secret"',
        "Authorization: Bearer not-a-real-secret",
        "Authorization: Bearer <TOKEN>unexpected-suffix",
        "curl -u example:synthetic",
        "https://example:synthetic@example.invalid/",
        "password%3Dnot-a-real-secret",
        "192%2E0%2E2%2E10",
        "AKIA" + "A" * 16,
        "-----BEGIN PRIVATE KEY-----",
        "0123456789abcdef0123456789abcdef",
        "0123456789ABCDEF0123456789ABCDEF",
        "Observed 0123456789abcdef0123456789abcdef in the response.",
        "printf '%s' 0123456789abcdef0123456789abcdef",
        "12345678901234567890123456789012",
        "root_0123456789abcdef0123456789abcdef",
        "0x0123456789abcdef0123456789abcdef",
        "target.htb",
        "TARGET.HTB",
        "api.dev.target.htb",
        "curl https://target.htb:443/login",
        "Observed target.htb.",
    ],
)
def test_sensitive_inputs_are_rejected_before_writing(lesson_root, bad):
    module, root = lesson_root
    head = module.git(root, "rev-parse", "HEAD")
    with pytest.raises(ValueError, match="redaction check failed"):
        module.apply_learning(
            root, "ctf-web", "lesson", lesson_data(worked=bad)
        )
    assert not (root / "training/lessons/ctf-web").exists()
    assert module.git(root, "rev-parse", "HEAD") == head
    assert not module.git(root, "status", "--porcelain=v1")


def test_placeholders_and_template_payload_survive(lesson_root):
    module, root = lesson_root
    command = (
        "curl <TARGET> -H 'Authorization: Bearer <TOKEN>' "
        "-d 'username=<USER>&password=<PASSWORD>'"
    )
    module.apply_learning(
        root, "ctf-web", "lesson",
        lesson_data(worked=command, obstacle="Observed expression {{7*7}}"),
    )
    text = (root / "training/lessons/ctf-web/lessons.md").read_text()
    assert command in text
    assert "{{7*7}}" in text


@pytest.mark.parametrize("state", ["unstaged", "staged", "untracked"])
def test_unrelated_changes_block_without_touching_index(lesson_root, state):
    module, root = lesson_root
    path = root / ("new.txt" if state == "untracked" else "unrelated.txt")
    path.write_text("user work\n")
    if state == "staged":
        module.git(root, "add", "--", "unrelated.txt")
    before = module.git(
        root, "status", "--porcelain=v1", "--untracked-files=all"
    )
    staged = module.git(root, "diff", "--cached", "--binary")
    head = module.git(root, "rev-parse", "HEAD")
    with pytest.raises(RuntimeError, match="uncommitted changes"):
        module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    assert module.git(
        root, "status", "--porcelain=v1", "--untracked-files=all"
    ) == before
    assert module.git(root, "diff", "--cached", "--binary") == staged
    assert module.git(root, "rev-parse", "HEAD") == head
    assert path.read_text() == "user work\n"
    assert not (root / "training/lessons/ctf-web").exists()


def test_dirty_target_is_not_bundled_into_rule_commit(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    path = root / "ctf-web/SKILL.md"
    original = path.read_text()
    path.write_text(original.replace("description: fixture", "description: user work"))
    before = path.read_bytes()
    with pytest.raises(RuntimeError, match="uncommitted changes"):
        module.apply_learning(
            root, "ctf-web", "rule",
            {"id": lesson_id(), "text": lesson_data()["general_rule"]},
        )
    assert path.read_bytes() == before
    assert not module.git(root, "diff", "--cached", "--name-only")


def test_commit_failure_restores_own_new_file(lesson_root, monkeypatch):
    module, root = lesson_root
    original_git = module.git
    head = original_git(root, "rev-parse", "HEAD")

    def fail_commit(repository, *args):
        if args[0] == "commit":
            raise RuntimeError("simulated commit failure")
        return original_git(repository, *args)

    monkeypatch.setattr(module, "git", fail_commit)
    with pytest.raises(RuntimeError, match="simulated commit failure"):
        module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    assert not (root / "training/lessons/ctf-web/lessons.md").exists()
    assert original_git(root, "rev-parse", "HEAD") == head
    assert not original_git(root, "status", "--porcelain=v1")


def test_concurrent_unrelated_staging_is_preserved(lesson_root, monkeypatch):
    module, root = lesson_root
    original_git = module.git
    head = original_git(root, "rev-parse", "HEAD")
    injected = False

    def inject_change(repository, *args):
        nonlocal injected
        result = original_git(repository, *args)
        if args[0] == "add" and not injected:
            injected = True
            (root / "unrelated.txt").write_text("concurrent user work\n")
            original_git(root, "add", "--", "unrelated.txt")
        return result

    monkeypatch.setattr(module, "git", inject_change)
    with pytest.raises(RuntimeError, match="unexpected pending changes"):
        module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    assert not (root / "training/lessons/ctf-web/lessons.md").exists()
    assert original_git(root, "rev-parse", "HEAD") == head
    assert original_git(
        root, "diff", "--cached", "--name-only"
    ).splitlines() == ["unrelated.txt"]
    assert (root / "unrelated.txt").read_text() == "concurrent user work\n"


def test_lesson_use_and_rule_are_three_separate_commits(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    path = root / "training/lessons/ctf-web/lessons.md"
    original_entry = path.read_text()
    use = {
        "id": lesson_id(),
        "date": "2026-11-21",
        "task": "synthetic fixture B",
        "evidence_kind": "observed_output",
        "evidence": "Protected marker distinguished the successful response",
    }
    module.apply_learning(root, "ctf-web", "use", use)
    assert changed_paths(module, root) == [
        "training/lessons/ctf-web/lessons.md"
    ]
    assert path.read_text().startswith(original_entry)
    skill = root / "ctf-web/SKILL.md"
    before = skill.read_text()
    module.apply_learning(
        root, "ctf-web", "rule",
        {"id": lesson_id(), "text": lesson_data()["general_rule"]},
    )
    after = skill.read_text()
    assert after.startswith(before)
    assert len(after[len(before):].splitlines()) == 1
    assert f"lessons.md#{lesson_id()}" in after
    assert changed_paths(module, root) == ["ctf-web/SKILL.md"]
    assert module.git(root, "rev-list", "--count", "HEAD").strip() == "4"
    assert not module.git(root, "status", "--porcelain=v1")


def test_use_adds_missing_helpful_use_field_on_promoted_entry(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    module.apply_learning(
        root, "ctf-web", "lesson",
        lesson_data(title="Second lesson", general_rule="Second rule"),
    )
    path = root / "training/lessons/ctf-web/lessons.md"
    text = path.read_text()
    text = text.replace(
        "- Confirmed helpful uses:\n",
        "- Promoted to: [example](../ctf-web/SKILL.md)\n",
        1,
    )
    path.write_text(text)
    module.git(root, "add", "--", "training/lessons/ctf-web/lessons.md")
    module.git(root, "commit", "-m", "fixture promotion")
    use = {
        "id": lesson_id(),
        "date": "2026-11-21",
        "task": "synthetic fixture B",
        "evidence_kind": "observed_output",
        "evidence": "Protected marker distinguished the successful response",
    }
    module.apply_learning(root, "ctf-web", "use", use)
    after = path.read_text()
    assert (
        "- Promoted to: [example](../ctf-web/SKILL.md)\n"
        "- Confirmed helpful uses:\n"
    ) in after
    assert "  - 2026-11-21 | synthetic fixture B | observed_output:" in after
    assert "\n\n## ctf-web-2026-11-20-second-lesson - Second lesson\n" in after
    assert after.count("## ctf-web-") == 2
    assert changed_paths(module, root) == ["training/lessons/ctf-web/lessons.md"]
    assert not module.git(root, "status", "--porcelain=v1")


def test_unverified_lesson_cannot_be_promoted(lesson_root):
    module, root = lesson_root
    module.apply_learning(
        root, "ctf-web", "lesson",
        lesson_data(status="unverified", evidence_kind=""),
    )
    with pytest.raises(ValueError, match="not verified"):
        module.apply_learning(
            root, "ctf-web", "rule",
            {"id": lesson_id(), "text": lesson_data()["general_rule"]},
        )
    assert not module.git(root, "status", "--porcelain=v1")


def test_verified_requires_evidence_kind(lesson_root):
    module, root = lesson_root
    with pytest.raises(ValueError, match="hard-evidence kind"):
        module.apply_learning(
            root, "ctf-web", "lesson", lesson_data(evidence_kind="")
        )
    assert not (root / "training/lessons/ctf-web").exists()


def test_other_lesson_blocks_duplicate_rule(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    module.apply_learning(
        root, "ctf-web", "lesson",
        lesson_data(title="Other supporting context"),
    )
    with pytest.raises(ValueError, match="already covered"):
        module.apply_learning(
            root, "ctf-web", "rule",
            {"id": lesson_id(), "text": lesson_data()["general_rule"]},
        )


@pytest.mark.parametrize("target", ["lessons", "rules"])
def test_limits_stop_before_writing(lesson_root, target):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    if target == "lessons":
        relative = "training/lessons/ctf-web/lessons.md"
        path = root / relative
        text = path.read_text()
        path.write_text(text + "\n" * (250 - len(text.splitlines())))
    else:
        relative = "ctf-web/SKILL.md"
        path = root / relative
        text = path.read_text()
        count = len(module.rules_section(text).splitlines())
        path.write_text(text + "- Existing fixture rule\n" * (60 - count))
    module.git(root, "add", "--", relative)
    module.git(root, "commit", "-m", "test fixture at limit")
    before = path.read_bytes()
    head = module.git(root, "rev-parse", "HEAD")
    action = "lesson" if target == "lessons" else "rule"
    data = (
        lesson_data(title="Another observation")
        if target == "lessons"
        else {"id": lesson_id(), "text": lesson_data()["general_rule"]}
    )
    with pytest.raises(ValueError, match="limit would be exceeded"):
        module.apply_learning(root, "ctf-web", action, data)
    assert path.read_bytes() == before
    assert module.git(root, "rev-parse", "HEAD") == head


def test_promoted_anchor_stubs_do_not_count_toward_lesson_limit(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    path = root / "training/lessons/ctf-web/lessons.md"
    text = path.read_text()
    text = text.replace(
        "- Confirmed helpful uses:\n",
        "- Promoted to: [example](../ctf-web/SKILL.md)\n",
        1,
    )
    stub = (
        "## ctf-web-2026-11-20-stub-{n} - Stub {n}\n"
        "- Evidence / verification status: verified; observed_output: fixture\n"
        "- Promoted to: [stub](../ctf-web/SKILL.md)\n"
        "\n"
    )
    text += "".join(stub.format(n=n) for n in range(80))
    path.write_text(text)
    module.git(root, "add", "--", "training/lessons/ctf-web/lessons.md")
    module.git(root, "commit", "-m", "fixture promoted stubs")
    assert len(path.read_text().splitlines()) > module.LESSON_LINE_LIMIT
    module.apply_learning(
        root, "ctf-web", "lesson", lesson_data(title="Another observation")
    )
    assert "Another observation" in path.read_text()
    assert changed_paths(module, root) == ["training/lessons/ctf-web/lessons.md"]
    assert not module.git(root, "status", "--porcelain=v1")


def test_unknown_category_is_rejected(lesson_root):
    module, root = lesson_root
    with pytest.raises(ValueError, match="unknown category"):
        module.apply_learning(root, "../AGENTS.md", "lesson", lesson_data())


def pentest_lesson_id():
    return "ctf-pentest-2026-11-20-protected-response-check"


def test_categories_include_pentest_exactly():
    module = load_lessons()
    assert module.CATEGORIES == {
        "ctf-web", "ctf-pwn", "ctf-crypto", "ctf-forensics", "ctf-reverse",
        "ctf-malware", "ctf-osint", "ctf-misc", "ctf-ai-ml", "ctf-pentest",
    }


def test_pentest_lesson_use_and_rule_are_isolated_commits(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-pentest", "lesson", lesson_data())
    path = root / "training/lessons/ctf-pentest/lessons.md"
    original = path.read_text()
    assert changed_paths(module, root) == [
        "training/lessons/ctf-pentest/lessons.md"
    ]
    use = {
        "id": pentest_lesson_id(),
        "date": "2026-11-21",
        "task": "synthetic pentest fixture",
        "evidence_kind": "observed_output",
        "evidence": "Effective identity changed after the documented transition",
    }
    module.apply_learning(root, "ctf-pentest", "use", use)
    assert changed_paths(module, root) == [
        "training/lessons/ctf-pentest/lessons.md"
    ]
    assert path.read_text().startswith(original)
    skill = root / "ctf-pentest/SKILL.md"
    before = skill.read_text()
    module.apply_learning(
        root, "ctf-pentest", "rule",
        {"id": pentest_lesson_id(), "text": lesson_data()["general_rule"]},
    )
    after = skill.read_text()
    assert after.startswith(before)
    assert len(after[len(before):].splitlines()) == 1
    assert f"lessons.md#{pentest_lesson_id()}" in after
    assert changed_paths(module, root) == ["ctf-pentest/SKILL.md"]
    assert module.git(root, "rev-list", "--count", "HEAD").strip() == "4"
    assert not module.git(root, "status", "--porcelain=v1")


@pytest.mark.parametrize(
    "bad",
    [
        "password=not-a-real-secret",
        "192.0.2.10",
        "0123456789abcdef0123456789abcdef",
    ],
    ids=["credential", "ip-address", "hex-token"],
)
def test_pentest_sensitive_input_is_rejected_before_writing(lesson_root, bad):
    module, root = lesson_root
    with pytest.raises(ValueError, match="redaction check failed"):
        module.apply_learning(
            root, "ctf-pentest", "lesson", lesson_data(worked=bad)
        )
    assert not (root / "training/lessons/ctf-pentest").exists()


def test_pentest_unverified_lesson_cannot_be_promoted(lesson_root):
    module, root = lesson_root
    module.apply_learning(
        root, "ctf-pentest", "lesson",
        lesson_data(status="unverified", evidence_kind=""),
    )
    with pytest.raises(ValueError, match="not verified"):
        module.apply_learning(
            root, "ctf-pentest", "rule",
            {"id": pentest_lesson_id(), "text": lesson_data()["general_rule"]},
        )
    assert not module.git(root, "status", "--porcelain=v1")


def test_pentest_real_skill_accepts_one_line_rule(lesson_root):
    module, root = lesson_root
    skill = root / "ctf-pentest/SKILL.md"
    shutil.copy2(ROOT / "ctf-pentest/SKILL.md", skill)
    module.git(root, "add", "--", "ctf-pentest/SKILL.md")
    module.git(root, "commit", "-m", "test fixture: real pentest skill")
    module.apply_learning(root, "ctf-pentest", "lesson", lesson_data())
    before = skill.read_text()
    module.apply_learning(
        root, "ctf-pentest", "rule",
        {"id": pentest_lesson_id(), "text": lesson_data()["general_rule"]},
    )
    after = skill.read_text()
    assert after.startswith(before)
    assert len(after[len(before):].splitlines()) == 1
    assert f"lessons.md#{pentest_lesson_id()}" in after


def test_redaction_error_does_not_echo_input(lesson_root, monkeypatch, capsys):
    module, root = lesson_root
    secret = "not-a-real-secret"
    monkeypatch.setattr(
        sys, "argv",
        ["new_lesson.py", "--root", str(root), "--skill", "ctf-web"],
    )
    monkeypatch.setattr(
        sys, "stdin",
        io.StringIO(json.dumps(lesson_data(worked=f"password={secret}"))),
    )
    with pytest.raises(SystemExit):
        module.main()
    captured = capsys.readouterr()
    assert secret not in captured.out + captured.err
    assert "redaction check failed" in captured.err


def test_promotion_candidates_after_two_helpful_uses(lesson_root):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    use = {
        "id": lesson_id(),
        "date": "2026-11-21",
        "task": "synthetic fixture B",
        "evidence_kind": "observed_output",
        "evidence": "Protected marker distinguished the successful response",
    }
    module.apply_learning(root, "ctf-web", "use", use)
    assert module.promotion_candidates(root) == []
    module.apply_learning(
        root, "ctf-web", "use",
        {**use, "date": "2026-11-22", "task": "synthetic fixture C"},
    )
    assert module.promotion_candidates(root) == [
        ("ctf-web", lesson_id(), module.PROMOTION_USE_THRESHOLD)
    ]
    path = root / "training/lessons/ctf-web/lessons.md"
    path.write_text(
        path.read_text().replace(
            "- Confirmed helpful uses:\n",
            "- Promoted to: [example](../ctf-web/SKILL.md)\n",
            1,
        )
    )
    assert module.promotion_candidates(root) == []


def test_candidates_cli_lists_promotion_candidates(lesson_root, monkeypatch, capsys):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    use = {
        "id": lesson_id(),
        "date": "2026-11-21",
        "task": "synthetic fixture B",
        "evidence_kind": "observed_output",
        "evidence": "Protected marker distinguished the successful response",
    }
    module.apply_learning(root, "ctf-web", "use", use)
    module.apply_learning(
        root, "ctf-web", "use",
        {**use, "date": "2026-11-22", "task": "synthetic fixture C"},
    )
    monkeypatch.setattr(
        sys, "argv", ["new_lesson.py", "--root", str(root), "--candidates"]
    )
    module.main()
    assert lesson_id() in capsys.readouterr().out


def test_list_works_without_skill_or_title(lesson_root, monkeypatch, capsys):
    module, root = lesson_root
    module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    monkeypatch.setattr(
        sys, "argv", ["new_lesson.py", "--root", str(root), "--list"]
    )
    head = module.git(root, "rev-parse", "HEAD")
    module.main()
    assert "training/lessons/ctf-web/lessons.md" in capsys.readouterr().out
    assert module.git(root, "rev-parse", "HEAD") == head
    assert not module.git(root, "status", "--porcelain=v1")


@pytest.mark.parametrize(
    "content",
    [
        '{"a":1}',
        "${jndi:<PAYLOAD>}",
        "{{7*7}}",
        "a{color:red}",
        "a{1,3}",
        "a{3}",
        r"\d{2}",
        "<HASH>",
        "12345678-1234-1234-1234-123456789abc",
        "0123456789abcdef0123456789abcdef01234567",
        "0123456789abcdef" * 4,
        "https://example.invalid/",
        "target.htb.example.invalid",
    ],
    ids=[
        "json", "jndi", "jinja", "css", "regex-range", "regex-count", "regex-escape",
        "hash-placeholder", "hyphenated-uuid", "git-sha40", "sha256-64", "public-host",
        "htb-not-final-suffix",
    ],
)
def test_legitimate_payload_syntax_is_accepted(content):
    module = load_lessons()
    module.reject_sensitive(content)


@pytest.mark.parametrize(
    ("relative", "protected_relative"),
    [
        ("ctf-web/SKILL.md", "AGENTS.md"),
        (
            "training/lessons/ctf-web/lessons.md",
            ".opencode/commands/consolidate-lessons.md",
        ),
    ],
    ids=["rules-to-agents", "lessons-to-command"],
)
def test_learning_path_cannot_follow_symlink_to_behavior_file(
    lesson_root, relative, protected_relative
):
    module, root = lesson_root
    protected = root / protected_relative
    protected.parent.mkdir(parents=True, exist_ok=True)
    protected.write_text("user-owned fixture behavior\n")
    target = root / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    target.symlink_to(protected)
    module.git(root, "add", "--", relative, protected_relative)
    module.git(root, "commit", "-m", "test fixture: protected symlink")
    head = module.git(root, "rev-parse", "HEAD")
    before = protected.read_bytes()
    with pytest.raises(ValueError, match="symlink in learning path"):
        module.apply_learning(root, "ctf-web", "lesson", lesson_data())
    assert protected.read_bytes() == before
    assert target.is_symlink()
    assert module.git(root, "rev-parse", "HEAD") == head
    assert not module.git(root, "status", "--porcelain=v1")


CATEGORY_HEADING = "## Learned rules (agent-maintained)"


def test_unknown_prefix_numeric_body_is_documented_gap():
    """This documents the known unknown-prefix numeric-only body gap."""
    module = load_lessons()
    module.reject_sensitive("abc{12345}")


def test_category_skills_end_with_one_learned_rules_section():
    module = load_lessons()
    for category in sorted(module.CATEGORIES):
        text = (ROOT / category / "SKILL.md").read_text()
        assert text.endswith("\n"), category
        assert text.count(CATEGORY_HEADING) == 1, category
        lines = text.splitlines()
        index = lines.index(CATEGORY_HEADING)
        assert index > 0 and lines[index - 1] == "", category
        fenced = False
        for line in lines[:index]:
            if line.strip().startswith("```"):
                fenced = not fenced
        assert not fenced, category
        assert not any(line.startswith("## ") for line in lines[index + 1:]), category


def test_template_placeholders_match_writer_fields():
    template = (ROOT / "training/lessons/TEMPLATE.md").read_text()
    placeholders = re.findall(r"\{\{([A-Z_]+)\}\}", template)
    tree = ast.parse((ROOT / "training/new_lesson.py").read_text())
    fields = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if not any(
            isinstance(target, ast.Name) and target.id == "fields"
            for target in node.targets
        ):
            continue
        if isinstance(node.value, ast.Dict):
            fields = [
                key.value
                for key in node.value.keys
                if isinstance(key, ast.Constant)
            ]
    assert fields is not None
    assert placeholders == fields


def test_agents_md_is_bounded():
    lines = (ROOT / "AGENTS.md").read_text().splitlines()
    assert len(lines) <= 60


def test_engagement_policy_exists_is_bounded_and_referenced():
    relative = "training/ENGAGEMENT.md"
    policy = ROOT / relative
    assert policy.is_file()
    assert len(policy.read_text().splitlines()) <= 30
    assert relative in (ROOT / "AGENTS.md").read_text()


def test_importing_writer_does_not_change_git_status(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    writer = root / "training/new_lesson.py"
    writer.parent.mkdir(parents=True)
    shutil.copy2(ROOT / "training/new_lesson.py", writer)

    def git(*args):
        result = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), *args],
            capture_output=True, text=True, check=True,
        )
        return result.stdout

    git("init", "-q")
    git("config", "--local", "user.name", "Learning tests")
    git("config", "--local", "user.email", "tests@example.invalid")
    git("config", "--local", "commit.gpgsign", "false")
    git("add", "--", "training/new_lesson.py")
    git("commit", "-m", "test fixture baseline")

    def status():
        return git("status", "--porcelain", "--untracked-files=all")

    before = status()
    assert before == ""
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    for index in range(2):
        spec = importlib.util.spec_from_file_location(
            f"ctf_lessons_import_probe_{index}",
            writer,
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.reject_sensitive("benign example text")
    assert status() == before
