# CTF MCP comparison and gap report

Date: 2026-12-23
Compared: `github.com/joshbrunty/ctf-mcp` (47-tool MCP server, MIT-per-README
claims none; treat as reference only), plus the related projects reviewed on
the same date: `h1kibi/Opencode-for-CTF`, `0xAldoLim/skills`,
`ljagiello/ctf-skills`, CTFd/PicoCTF MCP servers, and the Ghidra/IDA/radare2
MCP ecosystem.

## What ctf-mcp provides

- **47 pure-Python tools**:
  - crypto/encoding: `auto_decode`, `transform` chains, `caesar_bruteforce`,
    `vigenere`, `vigenere_crack`, `frequency_analysis`, `xor_data`, `xor_crack`,
    `hash_identify`, `hash_crack`, `rsa_solve`, `rsa_hastad`,
    `rsa_common_modulus`, `rsa_shared_prime`, `rsa_parse_key`
  - forensics/stego: `file_triage`, `extract_strings`, `hexdump`, `carve`,
    `extract_embedded`, `image_analyze`, `png_fix_dimensions`, `lsb_extract`,
    `stego_lsb_scan`, `image_bit_planes`, `zip_inspect`, `zip_crack`,
    `pcap_summary`, `pcap_streams`
  - reversing/pwn: `binary_info`, `list_functions`, `disassemble`,
    `find_gadgets`, `cyclic`, `cyclic_find`, `pack`, `unpack`
  - web/OSINT: `http_request`, `web_recon`, `tcp_exchange`, `dns_lookup`,
    `jwt_decode`, `jwt_crack`, `jwt_forge`
  - execution: `run_tool` (CLI allowlist, no network clients), `run_python`
    (saves scripts to workspace), `toolchain_status`
- `solve_challenge` prompt; `CTF_FLAG_REGEX` flag extraction on every tool;
  `CTF_SCOPE` host/CIDR enforcement in network tools; `CTF_WORKSPACE`
  relative-path convention; event-rules warning; `CTF_MCP_DISABLE_EXEC`.

## Gap analysis vs our setup (2026-12-23)

| Area | ctf-mcp | Our setup before this pass | Verdict |
|---|---|---|---|
| Technique corpus | 47 tool functions | 67k lines / 14 skills, deep references | ours ahead in depth |
| One-shot deterministic helpers | full 47-tool set | none (docs + ad hoc Python) | **gap closed** via `scripts/ctf_quick.py` (16 core helpers) |
| Flag candidate extraction | `flags` field on every tool, `CTF_FLAG_REGEX` | generic grep snippets | **gap closed**: `flag-scan` + `flags` in helpers, `CTF_FLAG_REGEX` documented |
| Scope enforcement | `CTF_SCOPE` check in network tools | policy prose only | **partial gap closed**: `scripts/ctf_scope.py` guard + instruction to call before network requests |
| Toolchain status | `toolchain_status` with install hints | `install_ctf_tools.sh --verify` covers CLI+Python modules | covered (documented) |
| Workspace convention | `CTF_WORKSPACE` env + relative paths | `/tmp/ctf/<task>/` contract in agent prompts | covered by convention |
| Durable state | none | `scripts/ctf_state.py` (`STATE.md`, `evidence.jsonl`, routes) | ours ahead |
| Learning loop | none | lessons/rules/reference promotion + helpful-use threshold + active-line cap | ours ahead |
| Retrieval / token discipline | none (tool descriptions only) | `lookup_knowledge.py` + `token_audit.py` | ours ahead |
| Evals / benchmark | dev pytest only | 300+ tests, promptfoo routing/rules/solve, 9 drills, `bench_runner.py` | ours ahead |
| Orchestration | one prompt | leader + 10 specialists + similar-search, hard mode, parallel dispatch | ours ahead |
| Forensics one-shot helpers | image/LSB/PCAP helpers built in | referenced CLI tools (zsteg, tshark, zbarimg) | accepted difference; commands documented |
| Reversing helpers | binary_info/disassemble/find_gadgets built in | checksec/objdump/r2/ROPgadget documented | accepted difference |
| `run_tool` allowlist | yes (no shell, no net clients) | shell allowed by design; scope is policy + `ctf_scope.py` | accepted difference; documented |
| Actual MCP server | yes (stdio MCP server) | skills + OpenCode agents (no MCP server) | accepted difference |

## Sharpening actions in this pass

- `scripts/ctf_quick.py` — one-shot helpers: `auto-decode` (layered encodings
  with strict decoders and flag candidates), `xor-crack` (single-byte,
  known-plaintext, repeating-key), `caesar-bruteforce`, `frequency`,
  `vigenere-crack`, `hash-identify`, `cyclic` / `cyclic-find`, `jwt-decode` /
  `jwt-forge`, `flag-scan`.
- `scripts/ctf_scope.py` — host/CIDR/wildcard check against `CTF_SCOPE`.
- Wiring in `COMPETITION.md` (*Retrieval, state, and benchmarks*) and the
  fast-triage blocks of `ctf-misc`, `ctf-crypto`, `ctf-web`, `ctf-pwn`.
- Tests: `tests/test_ctf_quick.py`, `tests/test_ctf_scope.py`.

## Remaining gaps (not in this pass)

- **Platform client** (CTFd/PicoCTF): docs only (CTFd token flow + Playwright
  MCP); no stdlib client script yet.
- **MCP safety / adversarial content**: MCP tools are documented, but there is
  no MCP-server security checklist (loopback/stdio, read-only, untrusted
  decompiler output) and no `scan_untrusted.py`-style scanner yet.
- **Forensics/reversing one-shot wrappers**: covered by CLI commands in the
  skills rather than bundled pure-Python tools.
- **Upstream sync**: our corpus derives from `ljagiello/ctf-skills`; periodically
  diff upstream for new technique references.

## ARTEX comparison (2026-12-23)

Compared against ARTEX / ARTEX-CC (`SREsAreHumanToo/ARTEX-CC`, upstream
`BaaRai/ARTEX`): an autonomous pentest platform whose MCP server exposes 73
tools in 10 categories backed by PostgreSQL — exploration graph, assets and
scope, findings, credentials, evidence, enrichment/ingestion, engagement
management, activity, reporting/export, and a recording MITM proxy with 11
traffic tools. It also ships egress governance, approval gates, budgets, a
noise governor, prompt-injection framing, a web UI, hands-free mode and
published real-box evals (HTB Forest blind).

### Gaps found

- **G1 — engagement graph state**: goals, intent frontier with claims/leases,
  fact–intent links, hints, constraints, assets, coverage (`record_coverage`,
  `list_untested_assets`, `list_coverage_gaps`), target-change/restore ledger,
  `list_changes`, multi-session claims. Our `ctf_state.py` had observations,
  candidates and routes only.
- **G2 — traffic capture proxy**: recording MITM proxy, traffic
  search/get/blob/messages/replay/hosts/HAR/stats/timeline/patterns/clear,
  WebSocket and SOCKS5 streams. We have no traffic store.
- **G3 — scope/guardrail engine**: allow/deny rules over domain/IP/URL/CIDR,
  company vs task scope, egress governor, approval gates (argv-prefix), token
  and turn budgets, noise governor. Ours is `ctf_scope.py check` with one
  `CTF_SCOPE` list.
- **G4 — findings, evidence, reporting**: report/list/dismiss/merge findings,
  bind evidence/traffic, save/list/get evidence, `capture_command_output`,
  `generate_report`, export/import engagement JSON, credential ledger.
- **G5 — enrichment and ingestion**: DNS/TLS/service enrichment, scanner
  output and masscan ingestion.
- **G6 — prompt-injection framing** of untrusted tool output (still open).
- **G7 — real-box evals** (HTB Forest / Winforge CTF).

### Closed in this pass (G1 + G4 core)

Extended `scripts/ctf_state.py` (stdlib only, still `solve/STATE.md` +
`state.json` + `evidence.jsonl`) with: `goal add/met/list`, `intent
add/start/done/cancel/release/list` (claims via `--owner`), `fact add/list`,
`hint add/ack/list`, `constraint add/list`, `asset add/list/untested`,
`coverage add/list/gaps`, `finding add/list/dismiss/bind`, `evidence
add/list/get`, `capture` (run a command, store output as evidence),
`change add/restore/list`, `changes [--ack]`, `export`/`import`, `report`.
Wired into `COMPETITION.md`, the leader Step 1 and the specialist State
bullet. Tests: `tests/test_ctf_state.py::test_engagement_graph_workflow`.

### Still open from ARTEX

- G2 traffic capture proxy (largest build; requires a proxy + traffic store)
- G3 scope rule layers, deny rules, approval gates, budgets, noise governor
- G5 enrichment/ingestion helpers
- G6 prompt-injection framing
- G7 real-box evaluation harness
