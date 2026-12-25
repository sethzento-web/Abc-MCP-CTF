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


def test_packet_routes_class_and_snapshot(tmp_path):
    solve = tmp_path / "solve"
    assert run("init", "--dir", str(solve), "--mode", "EXPERT",
               "--objective", "web box").returncode == 0
    assert run("constraint", "add", "--dir", str(solve), "--kind", "deny",
               "--text", "no destructive payloads").returncode == 0
    r = run("route", "--dir", str(solve), "--id", "R1", "--state", "dead",
            "--class", "ssrf", "--title", "SSRF via url fetch",
            "--note", "urlopen blocks file scheme")
    assert r.returncode == 0, r.stderr
    assert run("route", "--dir", str(solve), "--id", "R2", "--state", "live",
               "--class", "ssti", "--title", "SSTI in template").returncode == 0
    state = json.loads((solve / "state.json").read_text())
    assert state["routes"][0].get("cls") == "ssrf"
    filtered = run("routes", "--dir", str(solve), "--state", "dead", "--json")
    assert filtered.returncode == 0, filtered.stderr
    items = json.loads(filtered.stdout)
    assert len(items) == 1 and items[0]["id"] == "R1" and items[0]["cls"] == "ssrf"
    packet = run("packet", "--dir", str(solve))
    assert packet.returncode == 0, packet.stderr
    assert "Dead routes" in packet.stdout and "ssrf" in packet.stdout
    assert "no destructive payloads" in packet.stdout
    assert "R2" in packet.stdout
    pj = run("packet", "--dir", str(solve), "--json")
    assert pj.returncode == 0, pj.stderr
    payload = json.loads(pj.stdout)
    assert payload["dead_routes"][0]["id"] == "R1"
    snap = run("snapshot", "--dir", str(solve))
    assert snap.returncode == 0, snap.stderr
    snap_path = solve / "compact-state.md"
    assert snap_path.is_file()
    assert "Dead routes" in snap_path.read_text()


def test_engagement_graph_workflow(tmp_path):
    solve = tmp_path / "solve"
    assert run("init", "--dir", str(solve), "--mode", "EXPERT",
               "--objective", "web box").returncode == 0

    assert run("evidence", "add", "--dir", str(solve), "--kind", "screenshot",
               "--path", "shots/login.png").returncode == 0
    capture = run("capture", "--dir", str(solve), "--cmd", "echo POC_OUTPUT_MARKER")
    assert capture.returncode == 0, capture.stderr
    capture_id = capture.stdout.split()[0]
    assert capture_id.startswith("E")

    goal = run("goal", "add", "--dir", str(solve), "--text", "get the admin flag")
    goal_id = goal.stdout.strip()
    assert goal_id == "G1"
    intent = run("intent", "add", "--dir", str(solve), "--text",
                 "test idor on /api/users", "--goal", goal_id)
    intent_id = intent.stdout.strip()
    assert intent_id == "I1"
    assert run("intent", "start", "--dir", str(solve), "--id", intent_id,
               "--owner", "alice").returncode == 0
    state = json.loads((solve / "state.json").read_text())
    assert state["intents"][0]["status"] == "running"
    assert state["intents"][0]["owner"] == "alice"
    assert run("intent", "done", "--dir", str(solve), "--id", intent_id,
               "--note", "found").returncode == 0

    fact = run("fact", "add", "--dir", str(solve), "--text",
               "user 5 returns admin data", "--intent", intent_id,
               "--evidence", "E1")
    assert fact.returncode == 0
    assert fact.stdout.strip() == "F1"

    hint = run("hint", "add", "--dir", str(solve), "--text", "check user id param")
    assert run("hint", "ack", "--dir", str(solve), "--id",
               hint.stdout.strip()).returncode == 0
    assert run("constraint", "add", "--dir", str(solve), "--kind", "deny",
               "--text", "no denial of service").returncode == 0

    asset = run("asset", "add", "--dir", str(solve), "--kind", "endpoint",
                "--text", "/api/users")
    assert asset.stdout.strip() == "A1"
    assert run("asset", "add", "--dir", str(solve), "--kind", "host",
               "--text", "app.local").returncode == 0
    assert run("coverage", "add", "--dir", str(solve), "--asset", "A1",
               "--risk", "idor", "--result", "finding").returncode == 0
    untested = run("asset", "untested", "--dir", str(solve), "--json")
    assert [item["id"] for item in json.loads(untested.stdout)] == ["A2"]
    gaps = json.loads(run("coverage", "gaps", "--dir", str(solve), "--json").stdout)
    assert gaps["untested_assets"] == ["A2"]
    assert gaps["unmet_goals"] == ["G1"]

    finding = run("finding", "add", "--dir", str(solve), "--title",
                  "IDOR on users", "--severity", "high", "--evidence", "E1")
    finding_id = finding.stdout.strip()
    assert finding_id == "FD1"
    assert run("finding", "bind", "--dir", str(solve), "--id", finding_id,
               "--evidence", capture_id).returncode == 0
    assert run("goal", "met", "--dir", str(solve), "--id", goal_id,
               "--evidence", finding_id).returncode == 0

    change = run("change", "add", "--dir", str(solve), "--text",
                 "created user testadmin")
    assert run("change", "restore", "--dir", str(solve), "--id",
               change.stdout.strip()).returncode == 0

    changes = run("changes", "--dir", str(solve), "--json", "--ack")
    items = json.loads(changes.stdout)
    assert any(item["id"] == finding_id for item in items)
    assert json.loads(run("changes", "--dir", str(solve), "--json").stdout) == []

    report_path = tmp_path / "report.md"
    assert run("report", "--dir", str(solve), "--out", str(report_path)).returncode == 0
    report = report_path.read_text()
    assert "IDOR on users" in report
    assert goal_id in report

    export = run("export", "--dir", str(solve), "--file", str(tmp_path / "dump.json"))
    assert export.returncode == 0
    imported = tmp_path / "solve2"
    assert run("import", "--dir", str(imported), "--file",
               str(tmp_path / "dump.json")).returncode == 0
    assert (imported / "STATE.md").exists()
    assert run("import", "--dir", str(imported), "--file",
               str(tmp_path / "dump.json")).returncode == 1
    assert run("import", "--dir", str(imported), "--file",
               str(tmp_path / "dump.json"), "--force").returncode == 0


def test_secret_tracking_and_frontier(tmp_path):
    solve = tmp_path / "solve"
    assert run("init", "--dir", str(solve), "--mode", "FAST", "--objective", "x").returncode == 0
    assert run("route", "--dir", str(solve), "--id", "R1", "--title", "lsb",
               "--state", "untested").returncode == 0
    assert run("route", "--dir", str(solve), "--id", "R2", "--title", "pcap",
               "--state", "live").returncode == 0
    assert run("route", "--dir", str(solve), "--id", "R3", "--title", "dead end",
               "--state", "dead").returncode == 0
    sec = run("secret", "add", "--dir", str(solve), "--value", "hunter2",
              "--kind", "password", "--source", "R2")
    assert sec.returncode == 0 and sec.stdout.strip() == "S1"
    listing = json.loads(run("secret", "list", "--dir", str(solve), "--json").stdout)
    assert listing[0]["value"] == "hunter2"
    frontier = json.loads(run("frontier", "--dir", str(solve), "--json").stdout)
    assert [row["id"] for row in frontier] == ["R1", "R2"]
    packet = run("packet", "--dir", str(solve)).stdout
    assert "hunter2" in packet and "Frontier" in packet
