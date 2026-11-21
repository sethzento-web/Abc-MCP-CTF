"""End-to-end drills with separate generators, solvers, and negative controls."""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


drills = load_module("ctf_drills", ROOT / "training/drills.py")
solvers = load_module("ctf_solvers", ROOT / "training/reference_solvers.py")
search = load_module("ctf_search", ROOT / "ctf-similar-search/search.py")


@pytest.fixture
def work(tmp_path):
    folder = tmp_path / "practice"
    drills.generate(folder, seed=7)
    return folder


@pytest.mark.parametrize("seed", [3, 42, 2026])
@pytest.mark.parametrize("name", sorted(solvers.SOLVERS))
def test_generated_challenge_recovery(tmp_path, seed, name):
    folder = tmp_path / "practice"
    manifest = drills.generate(folder, seed)
    answer = solvers.SOLVERS[name](folder / name)
    result = drills.grade(manifest, {name: answer})
    assert result["passed"] == 1
    assert next(row for row in result["cases"] if row["id"] == name)["passed"]
    if name == "reverse":
        check = subprocess.run(
            [sys.executable, str(folder / name / "checker.py"), answer],
            capture_output=True, text=True, check=True, timeout=5,
        )
        assert check.stdout.strip() == "accepted"


def test_missing_wrong_and_non_string_answers_fail(work):
    manifest = json.loads((work / "manifest.json").read_text())
    result = drills.grade(manifest, {"crypto": "flag{wrong}", "pwn": 123})
    assert result["passed"] == 0
    assert result["total"] == 9


def test_existing_practice_is_not_overwritten(work):
    before = (work / "manifest.json").read_bytes()
    with pytest.raises(FileExistsError):
        drills.generate(work, 8)
    assert (work / "manifest.json").read_bytes() == before


def test_forensics_rejects_conflicting_retransmission(work):
    path = work / "forensics/segments.json"
    data = json.loads(path.read_text())
    data["segments"].append({
        "direction": "server", "seq": data["server_start"], "hex": "ff",
    })
    drills.write_json(path, data)
    with pytest.raises(ValueError, match="conflicting"):
        solvers.solve_forensics(path.parent)


def test_forensics_rejects_missing_segment(work):
    path = work / "forensics/segments.json"
    data = json.loads(path.read_text())
    missing_seq = data["server_start"] + 14
    data["segments"] = [s for s in data["segments"] if s["seq"] != missing_seq]
    drills.write_json(path, data)
    with pytest.raises(ValueError, match="gap"):
        solvers.solve_forensics(path.parent)


def test_web_rejects_200_login_page_and_429(work):
    path = work / "web/responses.json"
    rows = [
        row for row in json.loads(path.read_text())
        if not isinstance(row["body"], dict) or not row["body"].get("authenticated")
    ]
    drills.write_json(path, rows)
    with pytest.raises(ValueError, match="authenticated"):
        solvers.solve_web(path.parent)


def test_osint_rejects_ambiguous_location(work):
    path = work / "osint/locations.json"
    rows = json.loads(path.read_text())
    rows.append({"id": "other-site", "bridge": "east", "roof": "red"})
    drills.write_json(path, rows)
    with pytest.raises(ValueError, match="unique"):
        solvers.solve_osint(path.parent)


def test_pwn_rejects_absent_crash_pattern(work):
    path = work / "pwn/pattern.bin"
    path.write_bytes(b"\0" * 512)
    with pytest.raises(ValueError, match="missing"):
        solvers.solve_pwn(path.parent)


def test_crypto_rejects_inconsistent_ciphertext(work):
    path = work / "crypto/public.json"
    data = json.loads(path.read_text())
    data["c"][1] ^= 1
    drills.write_json(path, data)
    with pytest.raises(ValueError, match="verify"):
        solvers.solve_crypto(path.parent)


def test_search_preserves_full_event_and_year():
    query = "Example CTF 2026 unusual challenge name writeup"
    with (
        patch.object(search, "TAVILY_API_KEY", "test-only"),
        patch.object(sys, "argv", ["search.py", "search", query]),
        patch.object(search, "tavily_search", return_value={"results": []}) as request,
    ):
        search.main()
    request.assert_called_once_with(query, max_results=10)


def test_search_failure_is_nonzero():
    with (
        patch.object(search, "TAVILY_API_KEY", "test-only"),
        patch.object(sys, "argv", ["search.py", "search", "example"]),
        patch.object(search, "tavily_search", return_value=None),
        pytest.raises(SystemExit) as failure,
    ):
        search.main()
    assert failure.value.code == 1


def test_search_extraction_keeps_content_under_the_caps(capsys):
    content = "a" * 1200 + " important tail evidence"
    with (
        patch.object(search, "TAVILY_API_KEY", "test-only"),
        patch.object(sys, "argv", ["search.py", "extract", "https://example.com"]),
        patch.object(search, "tavily_extract", return_value={
            "results": [{"url": "https://example.com", "raw_content": content}],
        }),
    ):
        search.main()
    output = capsys.readouterr().out
    assert content in output
    assert "[truncated" not in output
    assert "[not shown" not in output


def test_search_extraction_caps_each_item(capsys):
    content = "b" * 9000 + " per-item tail"
    with (
        patch.object(search, "TAVILY_API_KEY", "test-only"),
        patch.object(sys, "argv", ["search.py", "extract", "https://example.com"]),
        patch.object(search, "tavily_extract", return_value={
            "results": [{"url": "https://example.com", "raw_content": content}],
        }),
    ):
        search.main()
    output = capsys.readouterr().out
    assert content[:8000] in output
    assert "per-item tail" not in output
    assert (
        "[truncated at 8000 characters; remainder not shown; "
        "fetch the page directly with a fetch tool or curl]" in output
    )


def test_search_extraction_caps_total_output_and_keeps_remaining_urls(capsys):
    first = "c" * 6000 + " first-tail-marker"
    second = "d" * 9000 + " second-tail-marker"
    third = "e" * 5000 + " third-tail-marker"
    fourth = "f" * 5000 + " fourth-tail-marker"
    results = [
        {"url": f"https://example.com/{name}", "raw_content": content}
        for name, content in (
            ("one", first), ("two", second), ("three", third), ("four", fourth)
        )
    ]
    with (
        patch.object(search, "TAVILY_API_KEY", "test-only"),
        patch.object(sys, "argv", ["search.py", "extract", "https://example.com"]),
        patch.object(search, "tavily_extract", return_value={"results": results}),
    ):
        search.main()
    output = capsys.readouterr().out
    assert "https://example.com/one" in output
    assert first in output
    assert second[:8000] in output
    assert "second-tail-marker" not in output
    assert (
        "[truncated at 8000 characters; remainder not shown; "
        "fetch the page directly with a fetch tool or curl]" in output
    )
    assert third[:1000] in output
    assert "third-tail-marker" not in output
    assert (
        "[truncated at the 16000-character total content cap; remainder not shown; "
        "fetch the page directly with a fetch tool or curl]" in output
    )
    assert "https://example.com/four" in output
    assert "fourth-tail-marker" not in output
    assert (
        "Content: [not shown; 16000-character total content cap reached; "
        "fetch the page directly with a fetch tool or curl]" in output
    )


def test_search_extraction_does_not_write_files(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    content = "g" * 9000
    with (
        patch.object(search, "TAVILY_API_KEY", "test-only"),
        patch.object(sys, "argv", ["search.py", "extract", "https://example.com"]),
        patch.object(search, "tavily_extract", return_value={
            "results": [{"url": "https://example.com", "raw_content": content}],
        }),
    ):
        search.main()
    capsys.readouterr()
    assert list(tmp_path.iterdir()) == []
