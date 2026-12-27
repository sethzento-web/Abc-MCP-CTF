"""Tests for ctftools v10 helpers: endpoints, app inspection, fingerprints, race, flag scoring."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import plistlib
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("ctf_mcp_server_tested", ROOT / "scripts" / "ctf_mcp_server.py")
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class TestExtractEndpoints(unittest.TestCase):
    def test_scans_sources_and_masks_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            secret = "AKIA" + "ABCDEFGH12345678"
            (d / "app.py").write_text(
                '@app.post("/api/login")\n'
                'API = "https://api.example.com/v1/users"\n'
                'Authorization = "Bearer x"\n'
                'cipher = AES.new(key, AES.MODE_CBC, iv)\n'
                f'AWS = "{secret}"\n'
            )
            (d / "client.js").write_text(
                'fetch("/api/orders"); const u = "https://internal.example.net/debug";\n'
            )
            out = json.loads(M._extract_endpoints(str(d)))
            urls = [x["value"] for x in out["urls"]]
            self.assertIn("https://api.example.com/v1/users", urls)
            self.assertIn("https://internal.example.net/debug", urls)
            routes = [x["value"] for x in out["routes"]]
            apis = [x["value"] for x in out["api_paths"]]
            self.assertTrue("/api/login" in routes or "/api/login" in apis)
            self.assertTrue(any("redacted" in x["value"] for x in out["secrets"]))
            self.assertNotIn(secret, json.dumps(out))
            self.assertTrue(any(x["value"] == "Authorization" for x in out["markers"]["auth"]))
            self.assertTrue(any(x["value"] == "AES" for x in out["markers"]["crypto"]))
            full = json.loads(M._extract_endpoints(str(d), show_secrets=True))
            self.assertTrue(any(secret in x["value"] for x in full["secrets"]))


class TestAppInspect(unittest.TestCase):
    def test_ipa_info_plist_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "demo.ipa"
            plist = {
                "CFBundleIdentifier": "com.example.demo",
                "CFBundleName": "Demo",
                "CFBundleShortVersionString": "1.2",
                "CFBundleVersion": "7",
                "CFBundleExecutable": "Demo",
                "MinimumOSVersion": "15.0",
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoauth"]}],
                "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
            }
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
                z.writestr("Payload/Demo.app/Demo", b"binary")
                z.writestr("Payload/Demo.app/Frameworks/Foo.framework/Foo", b"binary")
            out = json.loads(M._app_inspect(str(path)))
            self.assertEqual(out["platform"], "ios")
            self.assertEqual(out["info"]["bundle_id"], "com.example.demo")
            self.assertEqual(out["info"]["url_schemes"], ["demoauth"])
            self.assertTrue(out["info"]["ats_allows_arbitrary_loads"])
            self.assertEqual(out["frameworks"], ["Foo.framework"])

    def test_apk_archive_facts_even_without_manifest_decode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "demo.apk"
            with zipfile.ZipFile(path, "w") as z:
                z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00not-a-real-axml")
                z.writestr("classes.dex", b"dex\n035\x00")
                z.writestr("lib/arm64-v8a/libfoo.so", b"elf")
            out = json.loads(M._app_inspect(str(path)))
            self.assertEqual(out["platform"], "android")
            self.assertEqual(out["dex_files"], 1)
            self.assertEqual(out["native_abis"], ["arm64-v8a"])

    def test_pe_dotnet_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            buf = bytearray(0x400)
            buf[0:2] = b"MZ"
            buf[0x3c:0x40] = (0x80).to_bytes(4, "little")
            buf[0x80:0x84] = b"PE\x00\x00"
            buf[0x84:0x86] = (0x8664).to_bytes(2, "little")
            buf[0x86:0x88] = (1).to_bytes(2, "little")
            buf[0x98:0x9a] = (0x20b).to_bytes(2, "little")
            clr = 0x98 + 112 + 14 * 8
            buf[clr:clr + 4] = (1).to_bytes(4, "little")
            buf[clr + 4:clr + 8] = (72).to_bytes(4, "little")
            path.write_bytes(buf)
            out = json.loads(M._app_inspect(str(path)))
            self.assertEqual(out["kind"], "pe")
            self.assertTrue(out["dotnet"])
            self.assertEqual(out["machine"], "x86-64")


class TestTriageFingerprints(unittest.TestCase):
    def test_binary_fingerprints_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            sample.write_bytes(
                b"\x7fELF" + b"\x00" * 64
                + b"Go build ID: \"abc\" .gopclntab "
                + b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1 "
                + b"PyInstaller MEI\x0c\x0b\x0a\x0b\x0e UPX!"
            )
            out = M._triage_file(str(sample))
            self.assertIn("Go binary", out)
            self.assertIn("Node.js SEA", out)
            self.assertIn("PyInstaller bundle", out)
            self.assertIn("UPX packed", out)


class TestHttpRace(unittest.TestCase):
    def test_synchronized_requests_reach_server_concurrently(self):
        lock = threading.Lock()
        state = {"hits": 0, "active": 0, "max_active": 0}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                with lock:
                    state["hits"] += 1
                    state["active"] += 1
                    state["max_active"] = max(state["max_active"], state["active"])
                time.sleep(0.15)
                with lock:
                    state["active"] -= 1
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old_scope = os.environ.pop("CTF_SCOPE", None)
        try:
            out = M._http_race(f"http://127.0.0.1:{server.server_address[1]}/race",
                               count=6, body="x=1")
            payload = json.loads(out[out.index("{"):])
            self.assertEqual(payload["status_counts"], {"200": 6})
            self.assertEqual(state["hits"], 6)
            self.assertGreaterEqual(state["max_active"], 2)
        finally:
            if old_scope is not None:
                os.environ["CTF_SCOPE"] = old_scope
            server.shutdown()
            server.server_close()


class TestVerifyFlagScoring(unittest.TestCase):
    def test_evidence_and_placeholder_scoring(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = Path(tmp) / "good.txt"
            good.write_text("flag{real_candidate_value}\n")
            result = json.loads(M._verify_flag("flag{real_candidate_value}", [str(good)]))
            self.assertEqual(result["status"], "strong_candidate")
            self.assertGreaterEqual(result["confidence"], 70)
            self.assertFalse(result["placeholder"])

            ph = json.loads(M._verify_flag("flag{placeholder}", [str(good)]))
            self.assertEqual(ph["status"], "placeholder")
            self.assertLessEqual(ph["confidence"], 10)

            decoy = Path(tmp) / "decoy.txt"
            decoy.write_text("decoy flag{real_candidate_value} not the flag\n")
            dec = json.loads(M._verify_flag("flag{real_candidate_value}", [str(decoy)]))
            self.assertNotEqual(dec["status"], "strong_candidate")
            self.assertLess(dec["confidence"], result["confidence"])

    def test_evidence_details_hash_and_notes_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            art = Path(tmp) / "artifact.bin"
            art.write_bytes(b"\x00\x01flag{provenance_candidate}\x02")
            out = json.loads(M._verify_flag("flag{provenance_candidate}", [str(art)]))
            detail = out["evidence_details"][0]
            self.assertEqual(detail["kind"], "artifact")
            self.assertTrue(detail["found"])
            self.assertEqual(detail["sha256"], hashlib.sha256(art.read_bytes()).hexdigest())
            self.assertEqual(detail["size"], art.stat().st_size)
            self.assertEqual(detail["offset"], art.read_bytes().find(b"flag{provenance_candidate}"))
            self.assertEqual(out["status"], "strong_candidate")

            notes = Path(tmp) / "report.md"
            notes.write_text("I decoded flag{provenance_candidate} from the blob\n")
            out_notes = json.loads(M._verify_flag("flag{provenance_candidate}", [str(notes)]))
            self.assertEqual(out_notes["evidence_details"][0]["kind"], "notes")
            self.assertNotEqual(out_notes["status"], "strong_candidate")
            self.assertTrue(any("description-only" in r for r in out_notes["reasons"]))


class TestFlagHunt(unittest.TestCase):
    def _build_tree(self, tmp: Path) -> None:
        (tmp / "note.txt").write_text("answer: flag{txt_candidate_123}\n")
        (tmp / "blob.bin").write_bytes(b"\x00\x01flag{bin_candidate_456}\x00\xff")
        with zipfile.ZipFile(tmp / "pack.zip", "w") as z:
            z.writestr("inner.txt", "flag{zip_candidate_789}")
        enc = base64.b64encode(b"flag{b64_candidate_abc}").decode()
        (tmp / "enc.txt").write_text("token " + enc + " end")
        (tmp / "wide.bin").write_bytes("flag{utf16_candidate_def}".encode("utf-16-le"))
        (tmp / "ph.txt").write_text("flag{placeholder}\n")

    def test_hunts_text_binary_archives_and_decodings(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            self._build_tree(d)
            out = json.loads(M._flag_hunt(str(d)))
            flags = {c["flag"] for c in out["candidates"]}
            self.assertIn("flag{txt_candidate_123}", flags)
            self.assertIn("flag{bin_candidate_456}", flags)
            self.assertIn("flag{zip_candidate_789}", flags)
            self.assertIn("flag{b64_candidate_abc}", flags)
            self.assertIn("flag{utf16_candidate_def}", flags)
            self.assertIn("flag{placeholder}", flags)
            ph = next(c for c in out["candidates"] if c["flag"] == "flag{placeholder}")
            self.assertTrue(ph["placeholder"])
            good = next(c for c in out["candidates"] if c["flag"] == "flag{txt_candidate_123}")
            self.assertFalse(good["placeholder"])
            self.assertGreater(good["score"], ph["score"])
            self.assertTrue(any("note.txt" in w for w in good["where"]))
            b64 = next(c for c in out["candidates"] if c["flag"] == "flag{b64_candidate_abc}")
            self.assertIn("base64", b64.get("decoded_from", []))

    def test_custom_regex(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.txt").write_text("prefix CTF{custom_one} suffix\n")
            (d / "b.txt").write_text("plain flag{other_value}\n")
            out = json.loads(M._flag_hunt(str(d), regex=r"CTF\{[^}\s]+\}"))
            flags = {c["flag"] for c in out["candidates"]}
            self.assertEqual(flags, {"CTF{custom_one}"})

    def test_prefix_and_decoy_ranking(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.txt").write_text("result: DUCTF{prefix_hit_123}\n")
            (d / "b.txt").write_text("other: DUCTF{second_candidate}\n")
            (d / "c.txt").write_text("decoy DUCTF{decoy_one} not the flag\n")
            (d / "e.txt").write_text("flag{test}\n")
            out = json.loads(M._flag_hunt(str(d), prefix="DUCTF{"))
            first = out["candidates"][0]
            self.assertTrue(first["prefix_match"])
            decoy = next(c for c in out["candidates"] if "decoy_one" in c["flag"])
            self.assertTrue(decoy["context_decoy"])
            self.assertLess(decoy["score"], first["score"])
            test_rec = next(c for c in out["candidates"]
                            if c["flag"] == "flag{test}")
            self.assertTrue(test_rec["placeholder"])
            self.assertIn("next", out)

    def test_git_history_finds_deleted_flag(self):
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "notes.txt").write_text("the secret is flag{deleted_git_blob}\n")
            git = ["git", "-C", str(repo)]
            subprocess.run(git + ["init", "-q"], check=True)
            subprocess.run(git + ["add", "notes.txt"], check=True)
            subprocess.run(git + ["-c", "user.email=t@t", "-c", "user.name=t",
                                  "commit", "-qm", "add"], check=True)
            (repo / "notes.txt").write_text("cleaned up\n")
            subprocess.run(git + ["add", "notes.txt"], check=True)
            subprocess.run(git + ["-c", "user.email=t@t", "-c", "user.name=t",
                                  "commit", "-qm", "cleanup"], check=True)
            work = json.loads(M._flag_hunt(str(repo)))
            self.assertNotIn("flag{deleted_git_blob}",
                             {c["flag"] for c in work["candidates"]})
            hist = json.loads(M._flag_hunt(str(repo), git_history=True))
            self.assertIn("flag{deleted_git_blob}",
                          {c["flag"] for c in hist["candidates"]})

    def test_hunts_escapes_multilayer_and_decoded_archives(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "esc.txt").write_text(r"\u0066\u006c\u0061\u0067{escape_candidate_111}")
            inner = base64.b64encode(b"flag{nested_b64_candidate_222}").decode()
            (d / "nested.txt").write_text("blob: " + base64.b64encode(inner.encode()).decode() + " end")
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w") as z:
                z.writestr("hidden.txt", "flag{nested_zip_candidate_333}")
            (d / "zipb64.txt").write_text("packed: " + base64.b64encode(zbuf.getvalue()).decode())
            with zipfile.ZipFile(d / "deep.zip", "w") as z:
                z.writestr("inner.txt", base64.b64encode(b"flag{zip_deep_candidate_444}").decode())
            out = json.loads(M._flag_hunt(str(d)))
            flags = {c["flag"] for c in out["candidates"]}
            self.assertIn("flag{escape_candidate_111}", flags)
            self.assertIn("flag{nested_b64_candidate_222}", flags)
            self.assertIn("flag{nested_zip_candidate_333}", flags)
            self.assertIn("flag{zip_deep_candidate_444}", flags)


class TestFlagAssembleTool(unittest.TestCase):
    def test_assemble_wrapper_finds_split_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.html"
            page.write_text('<!-- flag{alpha_\n<script>const x="'
                            + base64.b64encode(b"omega}").decode() + '";</script>\n')
            out = json.loads(M._flag_assemble(str(page)))
            cands = {c["candidate"] for c in out["candidates"]}
            self.assertIn("flag{alpha_omega}", cands)

    def test_steghide_sweep_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "x.jpg"
            junk.write_bytes(b"not an image")
            out = M._steghide_cmd("sweep", str(junk), hint_text="password hint")
            if shutil.which("steghide"):
                parsed = json.loads(out)
                self.assertFalse(parsed["found"])
            else:
                self.assertIn("not installed", out)


class TestFlagHashCheck(unittest.TestCase):
    def test_hash_match_variants_and_mismatch(self):
        candidate = "flag{hash_candidate_xyz}"
        h = hashlib.sha256(candidate.encode()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            oracle = Path(tmp) / "flag.sha256"
            oracle.write_text(h + "\n")
            out = json.loads(M._flag_hash_check(candidate, oracle=str(oracle)))
            self.assertTrue(out["match"])
            self.assertEqual(out["matched_variant"], "raw")
            self.assertEqual(out["expected_hash_count"], 1)
            # padded candidate matches via the stripped variant
            out_pad = json.loads(M._flag_hash_check("  " + candidate + "  ", oracle=str(oracle)))
            self.assertTrue(out_pad["match"])
            self.assertEqual(out_pad["matched_variant"], "stripped")
            # trailing newline candidate still matches via a stripped variant
            out2 = json.loads(M._flag_hash_check(candidate + "\n", oracle=str(oracle)))
            self.assertTrue(out2["match"])
            self.assertEqual(out2["matched_variant"], "stripped")
            # mismatch
            out3 = json.loads(M._flag_hash_check("flag{wrong_value}", oracle=str(oracle)))
            self.assertFalse(out3["match"])
            self.assertIsNone(out3["matched_variant"])
            # direct hash input (no file)
            out4 = json.loads(M._flag_hash_check(candidate, expected_sha256=h))
            self.assertTrue(out4["match"])
            # hex string passed as oracle argument
            out5 = json.loads(M._flag_hash_check(candidate, oracle=h))
            self.assertTrue(out5["match"])
            # optional ctf_state recording
            state_dir = Path(tmp) / "solve"
            M._ctf_state("init", "--dir", str(state_dir))
            out6 = json.loads(M._flag_hash_check(candidate, expected_sha256=h,
                                                 state_dir=str(state_dir)))
            self.assertTrue(out6["match"])
            self.assertIn("state_recorded", out6)
            st = json.loads((state_dir / "state.json").read_text())
            self.assertTrue(st["candidates"][0]["verified"])
            self.assertEqual(st["candidates"][0]["value"], candidate)

    def test_hash_match_case_insensitive_meta(self):
        candidate = "flag{MixedCaseValue}"
        h = hashlib.sha256(candidate.encode()).hexdigest()
        folded_h = hashlib.sha256(candidate.casefold().encode()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            oracle = Path(tmp) / "flag.sha256"
            oracle.write_text(h + "\n")
            meta = Path(tmp) / "flag.meta.json"
            meta.write_text(json.dumps({
                "length": len(candidate),
                "sha256": h,
                "case_insensitive": True,
                "sha256_folded": folded_h,
            }))
            out = json.loads(M._flag_hash_check("FLAG{mixedcasevalue}", oracle=str(oracle)))
            self.assertTrue(out["match"])
            self.assertEqual(out["matched_variant"], "raw_casefold")
            self.assertTrue(out["case_insensitive"])
            out2 = json.loads(M._flag_hash_check("FLAG{other}", oracle=str(oracle)))
            self.assertFalse(out2["match"])


class TestChallengeTriage(unittest.TestCase):
    def test_bundle_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "README.md").write_text("Find the flag. Format: DUCTF{...}\n")
            (d / "note.txt").write_text("candidate: DUCTF{triage_candidate}\n")
            (d / "flag.sha256").write_text("0" * 64 + "\n")
            (d / "docker-compose.yml").write_text(
                "services:\n  web:\n    build: .\n  db:\n    image: redis\n")
            out = json.loads(M._challenge_triage(str(d)))
            self.assertEqual(out["file_count"], 4)
            self.assertIn("flag.sha256", out["oracle_files"])
            self.assertIn("docker-compose.yml", out["compose_or_docker"])
            self.assertIn("web", out["services"])
            self.assertIn("DUCTF{", out["flag_hint"])
            self.assertTrue(out["flag_hunt_preview"].get("candidates"))
            self.assertTrue(out["next"])
            kinds = out["kinds"]
            self.assertEqual(kinds.get("markdown"), 1)


class TestStateTools(unittest.TestCase):
    def test_state_mcp_wrappers(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "solve"
            init = M._ctf_state("init", "--dir", str(d), "--mode", "FAST",
                                "--objective", "hard web")
            self.assertIn("initialized", init.lower())
            self.assertIn("E1", M._state_evidence(str(d), kind="note",
                                                 text="saw a hint"))
            cap = M._state_capture(str(d), "echo CAP_MARKER")
            self.assertTrue(cap.startswith("E2"))
            self.assertEqual(
                M._state_route(str(d), "R1", "dead", "SSRF", "blocked scheme",
                               "ssrf").strip(),
                "R1 [dead]")
            routes = json.loads(M._state_routes(str(d), "dead"))
            self.assertEqual(routes[0]["cls"], "ssrf")
            cid = M._state_candidate(str(d), "flag{cand_1}").strip()
            self.assertTrue(cid.startswith("C"))
            self.assertIn("verified",
                          M._state_verify(str(d), cid, "unit", "accepted"))
            self.assertEqual(M._state_fact(str(d), "server is nginx").strip(), "F1")
            self.assertIn("snapshot", M._state_snapshot(str(d)))
            packet = M._state_packet(str(d))
            self.assertIn("Dead routes", packet)
            self.assertIn("ssrf", packet)
            pj = json.loads(M._state_packet(str(d), as_json=True))
            self.assertEqual(pj["dead_routes"][0]["id"], "R1")
            self.assertEqual(pj["facts"][0]["text"], "server is nginx")

    def test_state_secret_and_frontier(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "solve"
            M._ctf_state("init", "--dir", str(d), "--mode", "FAST", "--objective", "x")
            self.assertEqual(
                M._state_route(str(d), "R1", "untested", "try lsb", "", "stego").strip(),
                "R1 [untested]")
            self.assertEqual(
                M._state_route(str(d), "R2", "live", "pcap", "", "forensics").strip(),
                "R2 [live]")
            self.assertEqual(
                M._state_route(str(d), "R3", "dead", "dead end").strip(), "R3 [dead]")
            self.assertEqual(
                M._state_secret(str(d), "s3cr3t", "password", "R2", "from xmp").strip(), "S1")
            frontier = json.loads(M._state_frontier(str(d), 3))
            self.assertEqual([r["id"] for r in frontier], ["R1", "R2"])
            self.assertIn("s3cr3t", M._state_packet(str(d)))
            pj = json.loads(M._state_packet(str(d), as_json=True))
            self.assertEqual(pj["secrets"][0]["value"], "s3cr3t")
            self.assertEqual(pj["frontier"][0]["id"], "R1")


class TestSolverTools(unittest.TestCase):
    def test_lcg_truncated_lfsr_subset_vm(self):
        m = 1 << 24
        a, c = 1103515245 % m, 12345
        x = 0x123456 % m
        states = []
        for _ in range(8):
            states.append(x)
            x = (a * x + c) % m
        ys = [str(s >> 8) for s in states]
        out = json.loads(M._lcg_truncated(ys, str(m), str(a), str(c), shift=8))
        self.assertTrue(out["solved"], out)
        self.assertEqual(out["states"], states)

        bits = [1, 0, 1, 1]
        while len(bits) < 24:
            bits.append(bits[-1] ^ bits[-4])
        bm = json.loads(M._lfsr_bm("".join(map(str, bits[:20])), 4))
        self.assertEqual(bm["next_bits"], "".join(map(str, bits[20:24])))

        ss = json.loads(M._subset_sum("9", "3, 34, 4, 12, 5, 2"))
        self.assertTrue(ss["solved"])
        self.assertEqual(ss["sum"], 9)

        try:
            import z3  # noqa: F401
        except Exception:
            return
        ops = [["in"], ["in"], ["xor"], ["push", 42], ["eq"], ["jz", 6],
               ["accept"], ["reject"]]
        vm = json.loads(M._vm_solve(json.dumps(ops), 2))
        self.assertTrue(vm["solved"], vm)
        self.assertEqual(vm["bytes"][0] ^ vm["bytes"][1], 42)


if __name__ == "__main__":
    unittest.main()


class TestKnowledgeBriefTool(unittest.TestCase):
    def test_knowledge_brief_tool(self):
        out = json.loads(M._knowledge_brief("audio wav tone frequency bursts", "", "", 3))
        self.assertIn("brief", out)
        self.assertIn("text", out)
        self.assertIn("# Knowledge brief", out["text"])
        ids = [h.get("lesson_id", "") for h in out["brief"]["lessons"]]
        self.assertTrue(any("fixed-grid-pure-tone" in i for i in ids), ids)

    def test_challenge_triage_includes_brief(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "clip.wav").write_bytes(b"RIFF....WAVE")
            (d / "README.md").write_text("audio tone frequency bursts")
            out = json.loads(M._challenge_triage(str(d)))
            self.assertIn("knowledge_brief", out)
            self.assertIn("lessons", out["knowledge_brief"])


class TestDispatchPacketTool(unittest.TestCase):
    def test_dispatch_packet_with_brief_and_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "solve"
            M._ctf_state("init", "--dir", str(state), "--mode", "FAST",
                         "--objective", "audio test")
            pkt = M._dispatch_packet("ctf-misc", "Solve audio tone challenge", "",
                                     "audio wav tone frequency bursts", str(state), 3)
            self.assertIn("Objective: Solve audio tone challenge", pkt)
            self.assertIn("Knowledge brief (auto)", pkt)
            self.assertIn("fixed-grid-pure-tone-bursts", pkt)
            self.assertIn("State packet:", pkt)
            self.assertIn("Return: STATUS", pkt)

    def test_dispatch_packet_requires_objective(self):
        self.assertIn("objective is required", M._dispatch_packet("ctf-web", ""))

    def test_dispatch_packet_no_state(self):
        pkt = M._dispatch_packet("ctf-web", "Solve web xss challenge", "", "xss csrf", "", 2)
        self.assertIn("Objective: Solve web xss challenge", pkt)
        self.assertNotIn("State packet:", pkt)
        self.assertNotIn("objective is required", pkt)
