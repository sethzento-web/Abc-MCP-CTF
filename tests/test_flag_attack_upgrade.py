"""Tests for attack plans and exploit-output flag extraction/verification."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "ctf_mcp_server_flag_attack", ROOT / "scripts" / "ctf_mcp_server.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def test_attack_plan_all_categories_reference_real_tools():
    known = {tool[0] for tool in M.TOOLS}
    for category in ("web", "ctf-pwn", "crypto", "reverse", "forensics",
                     "misc", "pentest", "ai-ml", "unknown-category"):
        plan = json.loads(M._attack_plan(category))
        assert plan["phases"], category
        assert plan["flag_capture"]["extract"].startswith("flag_from_output(")
        assert "flag_hash_check" in plan["flag_capture"]["verify"]
        assert plan["next"].startswith("start phase")
        for step in plan["phases"]:
            assert step["phase"] and step["method"] and step["success"]
            missing = [t for t in step["tools"] if t not in known]
            assert not missing, (category, missing)
    assert json.loads(M._attack_plan("ctf-web"))["category"] == "web"


def test_attack_plan_detects_oracle_and_passes_state_dir():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        oracle = root / "flag.sha256"
        oracle.write_text("0" * 64 + "\n")
        state = root / "solve"
        plan = json.loads(M._attack_plan("web", "steal admin cookie", str(root),
                                         str(state)))
        assert plan["category"] == "web"
        assert plan["oracle"] == str(oracle)
        assert str(oracle) in plan["oracle_files"]
        assert str(oracle) in plan["flag_capture"]["extract"]
        assert str(state) in plan["flag_capture"]["verify"]
        assert plan["objective"] == "steal admin cookie"


def test_flag_from_output_ranks_and_verifies_hash_match():
    candidate = "flag{output_candidate_777}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        oracle = root / "flag.sha256"
        oracle.write_text(hashlib.sha256(candidate.encode()).hexdigest() + "\n")
        state = root / "solve"
        M._ctf_state("init", "--dir", str(state), "--mode", "FAST",
                     "--objective", "x")
        text = (f"decoy flag{{decoy_one}} not the flag\n"
                f"printf: flag{{placeholder}}\n"
                f"actual result: {candidate}\n")
        out = json.loads(M._flag_from_output(text=text, oracle=str(oracle),
                                             state_dir=str(state)))
        assert out["oracle_checked"] is True
        assert out["verified"] is True
        assert out["verified_candidate"] == candidate
        top = out["candidates"][0]
        assert top["flag"] == candidate and top["oracle_match"] is True
        assert top["matched_variant"] in ("raw", "stripped")
        assert "state_recorded" in top
        st = json.loads((state / "state.json").read_text())
        assert st["candidates"][0]["value"] == candidate
        assert st["candidates"][0]["verified"] is True
        decoy = next(c for c in out["candidates"] if c["flag"] == "flag{decoy_one}")
        assert decoy["decoy_context"] is True and decoy["score"] < top["score"]
        ph = next(c for c in out["candidates"] if c["flag"] == "flag{placeholder}")
        assert ph["placeholder"] is True


def test_flag_from_output_decodes_embedded_and_file_sources():
    b64_flag = "flag{b64_output_888}"
    esc_flag = "flag{escape_output_999}"
    file_flag = "flag{file_output_555}"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        artifact = root / "exploit.out"
        artifact.write_bytes(
            base64.b64encode(b64_flag.encode()) + b" tail\n" + file_flag.encode())
        text = r"\u0066\u006c\u0061\u0067{escape_output_999} done"
        out = json.loads(M._flag_from_output(text=text, files=[str(artifact)]))
        flags = {c["flag"] for c in out["candidates"]}
        assert b64_flag in flags
        assert esc_flag in flags
        assert file_flag in flags
        assert out["verified"] is False and out["verified_candidate"] is None
        assert "no oracle supplied" in out["next"]


def test_flag_from_output_mismatch_does_not_verify_and_empty_errors():
    with tempfile.TemporaryDirectory() as tmp:
        oracle = Path(tmp) / "flag.sha256"
        oracle.write_text(hashlib.sha256(b"flag{the_real_one}").hexdigest() + "\n")
        out = json.loads(M._flag_from_output(
            text="flag{not_the_real_one}", oracle=str(oracle)))
        assert out["oracle_checked"] is True
        assert out["verified"] is False
        assert out["verified_candidate"] is None
        assert "no candidate matched the oracle" in out["next"]
        empty = json.loads(M._flag_from_output())
        assert "error" in empty and empty["candidates"] == []


def test_flag_hash_check_reports_verified_flag():
    candidate = "flag{verified_flag_field}"
    h = hashlib.sha256(candidate.encode()).hexdigest()
    out = json.loads(M._flag_hash_check(candidate, expected_sha256=h))
    assert out["match"] is True and out["verified"] is True
    miss = json.loads(M._flag_hash_check("flag{nope}", expected_sha256=h))
    assert miss["match"] is False and miss["verified"] is False


def test_dispatch_packet_includes_attack_method_and_oracle_capture():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        oracle = root / "flag.sha256"
        oracle.write_text("0" * 64 + "\n")
        pkt = M._dispatch_packet("ctf-pwn", "Exploit the overflow", str(root),
                                 "", "", 2)
        assert "Attack method (pwn):" in pkt
        assert "Attack method" in pkt and "flag_from_output" in pkt
        assert str(oracle) in pkt
        assert "capture" in pkt.lower()
        assert "Return: STATUS" in pkt and "Untrusted data boundary" in pkt
        # When category is generic, the suggested category drives the plan.
        web_root = root / "web"
        web_root.mkdir()
        (web_root / "index.php").write_text("<?php echo 'xss'; ?>")
        pkt2 = M._dispatch_packet("all", "Solve web xss", str(web_root), "", "", 2)
        assert "Attack method (web):" in pkt2


def test_challenge_triage_exposes_attack_phases():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.py").write_text("import socket\n")
        (root / "README.md").write_text("web http xss challenge\n")
        (root / "flag.sha256").write_text("0" * 64 + "\n")
        out = json.loads(M._challenge_triage(str(root)))
        assert out["attack_category"]
        assert out["attack_phases"]
        assert any("attack_plan" in step for step in out["next"])
        assert any("flag_from_output" in step for step in out["next"])


def test_profiles_expose_and_wrap_new_flag_tools():
    with mock.patch.dict(os.environ, {"CTF_TOOLS_PROFILE": "web",
                                      "CTF_UNTRUSTED_WRAP": "1"}):
        names = {row["name"] for row in M._schemas()}
        assert {"attack_plan", "flag_from_output"} <= names
        raw = M._call("flag_from_output", {"text": "flag{profile_wrap_123}"})
        text = raw["content"][0]["text"]
        assert text.startswith('<untrusted_tool_output source="ctftools/flag_from_output" nonce="')
        plan = M._call("attack_plan", {"category": "web"})
        assert not plan["content"][0]["text"].startswith("<untrusted_tool_output")
        assert "Attack method" not in plan["content"][0]["text"]
        assert json.loads(plan["content"][0]["text"])["category"] == "web"
    with mock.patch.dict(os.environ, {"CTF_TOOLS_PROFILE": "core"}):
        names = {row["name"] for row in M._schemas()}
        assert "attack_plan" in names and "flag_from_output" in names
