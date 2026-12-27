"""Tests for scripts/flag_manifest.py (manifest flag/oracle parsing)."""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "flag_manifest.py"
sys.path.insert(0, str(ROOT / "scripts"))

import flag_manifest as FM  # noqa: E402


def sha256(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def test_extract_dict_flags_and_case_rule():
    manifest = {
        "flags": [
            {"type": "static", "content": "DUCTF{example_flag}",
             "data": "case_insensitive"},
            "DUCTF{plain_string_flag}",
            {"type": "static", "content": "DUCTF{example_flag}",
             "data": "case_insensitive"},
        ]
    }
    specs = FM.extract_flag_specs(manifest)
    assert [s.content for s in specs] == [
        "DUCTF{example_flag}",
        "DUCTF{plain_string_flag}",
    ]
    assert specs[0].case_insensitive is True
    assert specs[1].case_insensitive is False
    assert specs[0].kind == "static"


def test_oracle_uses_content_not_stringified_dict(tmp_path):
    manifest = tmp_path / "challenge.yaml"
    manifest.write_text(
        "version: '0.1'\n"
        "flags:\n"
        "  - type: static\n"
        "    content: DUCTF{dict_flag_value}\n"
        "    data: case_insensitive\n"
    )
    out = tmp_path / "out"
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(manifest), "--write-oracle", str(out)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "DUCTF{dict_flag_value}" not in result.stdout
    assert (out / "flag.sha256").read_text().strip() == sha256("DUCTF{dict_flag_value}")
    # The old bug hashed str(dict), which was much longer and never matched.
    assert (out / "flag.sha256").read_text().strip() != sha256(
        str({"type": "static", "content": "DUCTF{dict_flag_value}",
             "data": "case_insensitive"})
    )
    meta = json.loads((out / "flag.meta.json").read_text())
    assert meta["length"] == len("DUCTF{dict_flag_value}")
    assert meta["case_insensitive"] is True
    assert meta["sha256_folded"] == sha256("ductf{dict_flag_value}")


def test_check_cli_case_insensitive(tmp_path):
    manifest = tmp_path / "challenge.yaml"
    manifest.write_text(
        '{"flags": [{"type": "static", "content": "DUCTF{CaseFl4g}", '
        '"data": "case_insensitive"}]}\n'
    )
    ok = subprocess.run(
        [sys.executable, str(SCRIPT), str(manifest), "--check", "ductf{casefl4g}"],
        capture_output=True, text=True,
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["match"] is True
    bad = subprocess.run(
        [sys.executable, str(SCRIPT), str(manifest), "--check", "DUCTF{wrong}"],
        capture_output=True, text=True,
    )
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["match"] is False


def test_gctf_metadata_flag_and_directory_lookup(tmp_path):
    (tmp_path / "metadata.yaml").write_text(
        "name: demo\nflag: CTF{plain_gctf_flag}\n"
    )
    assert FM.find_manifest(tmp_path) == tmp_path / "metadata.yaml"
    specs = FM.extract_flag_specs(FM.load_manifest(tmp_path / "metadata.yaml"))
    assert [s.content for s in specs] == ["CTF{plain_gctf_flag}"]
    assert specs[0].case_insensitive is False
    cli = subprocess.run(
        [sys.executable, str(SCRIPT), str(tmp_path)],
        capture_output=True, text=True,
    )
    assert cli.returncode == 0, cli.stderr
    payload = json.loads(cli.stdout)
    assert payload["flags"][0]["sha256"] == sha256("CTF{plain_gctf_flag}")
    assert "CTF{plain_gctf_flag}" not in cli.stdout


def test_non_static_flags_are_not_used_as_oracle(tmp_path):
    manifest = tmp_path / "challenge.yaml"
    manifest.write_text(
        "flags:\n"
        "  - type: regex\n"
        "    content: 'DUCTF\\{[a-f0-9]{10}\\}'\n"
        "  - type: static\n"
        "    content: DUCTF{static_one}\n"
    )
    specs = FM.extract_flag_specs(FM.load_manifest(manifest))
    static = FM.static_specs(specs)
    assert [s.content for s in static] == ["DUCTF{static_one}"]
    meta = FM.write_oracle(manifest, tmp_path / "oracle")
    assert meta["sha256"] == sha256("DUCTF{static_one}")
