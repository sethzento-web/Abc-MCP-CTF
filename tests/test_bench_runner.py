"""Tests for scripts/bench_runner.py."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "bench_runner.py"


def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()


def test_bench_runner_reports_solve_rate(tmp_path):
    challenges = tmp_path / "challenges"
    for name, flag in (("one", "flag{alpha}"), ("two", "flag{beta}")):
        directory = challenges / name
        directory.mkdir(parents=True)
        (directory / "flag.sha256").write_text(sha256(flag) + "\n")
        (directory / "README.txt").write_text("solve me\n")
    solver = (
        "python3 -c \"import os;print('flag{alpha}' "
        "if os.path.basename(os.getcwd())=='one' else 'nope')\""
    )
    report_path = tmp_path / "report.json"
    result = subprocess.run(
        [
            sys.executable, str(SCRIPT),
            "--challenges", str(challenges),
            "--solver", solver,
            "--out", str(report_path),
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    report = json.loads(report_path.read_text())
    assert report["total"] == 2
    assert report["solved"] == 1
    assert report["solve_rate"] == 0.5
    assert [row["solved"] for row in report["results"]] == [True, False]
    assert json.loads(result.stdout)["solved"] == 1


def test_bench_runner_fail_under(tmp_path):
    challenges = tmp_path / "challenges"
    (challenges / "one").mkdir(parents=True)
    (challenges / "one" / "flag.sha256").write_text(sha256("flag{alpha}") + "\n")
    result = subprocess.run(
        [
            sys.executable, str(SCRIPT),
            "--challenges", str(challenges),
            "--solver", "echo nope",
            "--fail-under", "0.5",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1


def test_bench_runner_honors_case_insensitive_meta(tmp_path):
    challenges = tmp_path / "challenges"
    directory = challenges / "ci"
    directory.mkdir(parents=True)
    flag = "flag{CaseSensitive}"
    folded = flag.casefold()
    (directory / "flag.sha256").write_text(sha256(flag) + "\n")
    (directory / "flag.meta.json").write_text(json.dumps({
        "length": len(flag),
        "sha256": sha256(flag),
        "case_insensitive": True,
        "sha256_folded": sha256(folded),
    }))
    solver = "python3 -c \"print('FLAG{CASESENSITIVE}')\""
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--challenges", str(challenges),
         "--solver", solver, "--json"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["solved"] == 1

    # Without the sidecar the case-sensitive oracle rejects the variant.
    plain = tmp_path / "plain" / "ci"
    plain.mkdir(parents=True)
    (plain / "flag.sha256").write_text(sha256(flag) + "\n")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--challenges", str(tmp_path / "plain"),
         "--solver", solver, "--json"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["solved"] == 0
