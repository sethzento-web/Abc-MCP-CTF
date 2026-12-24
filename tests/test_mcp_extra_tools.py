"""Tests for ctftools v10 helpers: endpoints, app inspection, fingerprints, race, flag scoring."""

from __future__ import annotations

import importlib.util
import json
import os
import plistlib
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


if __name__ == "__main__":
    unittest.main()
