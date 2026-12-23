"""Tests for scripts/ctf_state.py."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ctf_state.py"


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
    )


def test_state_lifecycle(tmp_path):
    state_dir = tmp_path / "solve"

    init = run("init", "--dir", str(state_dir), "--mode", "EXPERT")
    assert init.returncode == 0, init.stderr
    assert (state_dir / "STATE.md").is_file()
    assert (state_dir / "evidence.jsonl").is_file()
    assert "Mode: EXPERT" in (state_dir / "STATE.md").read_text()

    observe = run(
        "observe", "--dir", str(state_dir),
        "--source", "README.md", "--text", "service on port 9000",
    )
    assert observe.returncode == 0, observe.stderr
    assert "service on port 9000" in (state_dir / "STATE.md").read_text()

    candidate = run(
        "candidate", "--dir", str(state_dir),
        "--value", "flag{candidate}", "--origin", "static",
    )
    assert candidate.returncode == 0, candidate.stderr
    assert candidate.stdout.strip() == "C1"

    route = run(
        "route", "--dir", str(state_dir),
        "--id", "R1", "--state", "live", "--note", "web login",
    )
    assert route.returncode == 0, route.stderr
    assert "[live]" in (state_dir / "STATE.md").read_text()

    verify = run(
        "verify", "--dir", str(state_dir), "--candidate", "C1",
        "--method", "checker", "--result", "accepted",
    )
    assert verify.returncode == 0, verify.stderr
    state = json.loads((state_dir / "state.json").read_text())
    assert state["candidates"][0]["verified"] is True

    status = run("status", "--dir", str(state_dir))
    assert status.returncode == 0, status.stderr
    assert "C1" in status.stdout
    assert "verified" in status.stdout

    kinds = [
        json.loads(line)["kind"]
        for line in (state_dir / "evidence.jsonl").read_text().splitlines()
    ]
    assert {"observe", "candidate", "verify", "route"} <= set(kinds)


def test_state_requires_init(tmp_path):
    result = run("status", "--dir", str(tmp_path / "missing"))
    assert result.returncode == 1
    assert "not initialized" in result.stderr
