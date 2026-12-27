---
name: ctf-reverse
description: Provides reverse engineering techniques for CTF challenges and labs. Use when the main job is to understand how a compiled, obfuscated, packed, or virtualized target works before exploiting or solving it, including binaries, APKs, WASM, firmware, custom VMs, bytecode, game clients, malware-like loaders, and anti-debug or anti-analysis logic. Do not use it when the vulnerability is already understood and the remaining task is exploitation; use pwn instead. Do not use it for pure web workflows, log or disk forensics, or standalone crypto problems unless reversing the implementation is the real blocker.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Reverse Engineering

## Competition workflow

Read the [shared workflow and reverse checks](../COMPETITION.md#reverse). Model
the real checker, validate machine-width semantics, and replay the recovered
input against the original artifact.

Quick reference for RE challenges. For detailed techniques, see supporting files.

## Fast triage (first 60 seconds)

1. `file`, `strings -a`, entropy, `binwalk`, run it; save full output to files
   and grep for success/failure strings.
2. Find the win path: xrefs to `flag`/`correct`/`wrong`, or the first
   `strace`/`ltrace` calls.
3. Try cheap dynamic wins: `ltrace`, `strace -f -s 500`, Frida hook on
   `strcmp`/`memcmp`.
4. Decompile statically (Ghidra/radare2/objdump); reconstruct `main` and the
   validation function.
5. Pin the shape: `transform(input)==constant` vs `input==transform(constant)`;
   check comparison direction and width.
6. Solve with the lightest tool that fits: inverse transform → Z3 → angr →
   Unicorn; patch branches to understand, never to fake a flag.
7. Validate the recovered input against the real binary.

See [Quick Wins (Try First!)](#quick-wins-try-first) and
[Problem-Solving Workflow](#problem-solving-workflow).

Stalled after three tests? Run the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and grep this skill's references for the observed symptom before repeating a probe.

After the exercise: run the [Learning loop](../COMPETITION.md#learning-loop) debrief and record the reusable cue.

## Fast Pattern Map

| Symptom / clue | Try first | Reference |
|---|---|---|
| Plain-looking flag or hint in data | `strings -a` (include UTF-16) before reversing | [tools.md](tools.md) |
| Prints Correct/Wrong after input | xrefs to the message; find the validator | [patterns.md](patterns.md) |
| `ltrace`/`strace` shows `strcmp`/`memcmp` | breakpoint or hook the compare arguments | [tools-dynamic.md](tools-dynamic.md) |
| Per-byte transform then compare | identify `transform(input)==const` vs `input==transform(const)`; invert | [patterns.md](patterns.md) |
| `memcmp` argument order unclear | check comparison direction and width | [patterns.md](patterns.md) |
| Custom VM / unusual bytecode | map opcodes, lift, emulate | [patterns.md](patterns.md), [unicorn-emulation.md](unicorn-emulation.md) |
| Simple stack-VM checker (push/add/xor/eq/jz opcodes) | `python3 scripts/ctf_quick.py vm-solve prog.json --length N` (z3 symbolic, MCP `vm_solve`) | [patterns.md](patterns.md) |
| Packed / high entropy / UPX | unpack, check sections and imports | [tools.md](tools.md), [anti-analysis.md](anti-analysis.md) |
| Anti-debug / anti-VM / timing checks | patch the check; Frida/ScyllaHide; attach late | [anti-analysis.md](anti-analysis.md), [anti-analysis-ctf.md](anti-analysis-ctf.md) |
| Depends on runtime state or heap | dump memory at the comparison, replay | [patterns-runtime.md](patterns-runtime.md) |
| Python bytecode (`pyc`) | decompile; match the Python version/opcodes | [languages.md](languages.md) |
| Go / Rust / Swift / Kotlin / C++ binary | platform-aware decompilation | [languages-compiled.md](languages-compiled.md) |
| Android / Electron / Node / Roblox / Godot | platform-specific extraction | [languages-platforms.md](languages-platforms.md) |
| Huge obfuscated JS + native addon; payload hidden in an image | instrument call/apply sites and Buffer methods; replay PRNG shuffle | [languages-platforms.md](languages-platforms.md) |
| Obfuscated JS hashes its own source and keys off that hash | load unmodified via `--require` preload hooks; instrument VM; brute `Date.now` around the file mtime | [languages-platforms.md](languages-platforms.md) |
| WASM / .NET / odd platform | identify the runtime and its tooling | [platforms.md](platforms.md), [tools.md](tools.md) |
| Obfuscated arithmetic (MBA) | simplification before solving | [mba-simplification.md](mba-simplification.md) |
| Hand inversion too slow | symbolic execution (angr, Z3) or emulation | [tools-dynamic.md](tools-dynamic.md), [tools-emulation.md](tools-emulation.md) |
| Need decompiler output at scale | r2/r2ghidra batch, dogbolt, Ghidra headless | [radare2-r2pipe.md](radare2-r2pipe.md), [tools.md](tools.md) |
| Firmware / hardware target | UART/JTAG extraction, platform RE | [platforms.md](platforms.md), [platforms-hardware.md](platforms-hardware.md) |

| MCP-driven decompilation | one server per tool: official IDA, GhidraMCP, Binary Ninja, r2mcp; read-only for untrusted binaries | [tools-mcp.md](tools-mcp.md) |
No row matches? Read [Additional Resources](#additional-resources) and grep the reference files before assuming the technique is missing.

## Verification and Pitfalls

- Replay the recovered input against the unmodified checker; a patched-binary "success" is not an answer.
- Model machine-width arithmetic exactly (8/32/64-bit wrap, signedness, shifts, rotations, endianness) and confirm the comparison direction before inverting.
- Verify outside a tracer when anti-debug behavior differs; a debugger-only result can be a decoy branch.
- Inspect the scalar tail of auto-vectorized code; the SIMD body may hide the real per-byte rule.
- Traps: planted "success" strings and decoy flags, ptrace/XOR-masked expected tables, index-parity terms, time-dependent checks.
- When three probes add no evidence, re-read the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and pivot; do not repeat the same probe.
- Record verified facts, findings, evidence and coverage (including negative results) in `solve/STATE.md` (`python3 scripts/ctf_state.py ...`); a negative result is coverage, never proof the technique is impossible.

## Prerequisites

**Python packages (all platforms):**
```bash
pip install frida-tools angr qiling uncompyle6 capstone lief z3-solver
# For Python 3.9+ bytecode: build pycdc from source
git clone https://github.com/zrax/pycdc && cd pycdc && cmake . && make
```

**Linux (apt):**
```bash
apt install gdb radare2 binutils strace ltrace apktool upx
```

**macOS (Homebrew):**
```bash
brew install gdb radare2 binutils apktool upx ghidra
```

**radare2 plugins:**
```bash
r2pm -ci r2ghidra   # Native Ghidra decompiler for radare2
# The prebuilt r2ghidra zip is ABI-locked to one radare2 version (WARN: ABI mismatch: Expect 142 vs 152); r2pm -ci r2ghidra builds the plugin from source instead.
```

**Manual install:**
- pwndbg — Linux: [GitHub](https://github.com/pwndbg/pwndbg), macOS: `brew install pwndbg/tap/pwndbg-gdb`

**MCP servers (optional, agent-driven RE):** IDA Pro MCP ([mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)), Ghidra MCP ([bethington/ghidra-mcp](https://github.com/bethington/ghidra-mcp) — has a headless server, no GUI needed), JADX MCP ([zinja-coder/jadx-ai-mcp](https://github.com/zinja-coder/jadx-ai-mcp)) — see [tools-mcp.md](tools-mcp.md) for setup and usage.

## Additional Resources

- [unicorn-emulation.md](unicorn-emulation.md) - Unicorn CPU emulation: raw binary assembly emulation, hooks, ARM/MIPS/Thumb, mixed-mode, firmware MMIO, Keystone+Capstone trace inversion, shellcode unpack, custom VM, vs Qiling decision (sometimes easier to rev with just unicorn + binary + assembly than full GDB/angr)
- [tools.md](tools.md) - Static analysis tools (GDB, Ghidra, radare2, IDA, Binary Ninja, dogbolt.org, RISC-V with Capstone, Unicorn emulation, Python bytecode, WASM, Android APK, .NET, packed binaries)
- [radare2-r2pipe.md](radare2-r2pipe.md) - radare2 scripting deep dive (batch mode without an interactive shell, `wx` byte patching in batch mode, r2ghidra decompilation with `pdg`/`pdgj` plus plugin ABI matching, ESIL single-function emulation with `aei`/`aeim`/`aesu`, r2pipe session lifecycle and `cmdj` JSON traps, mapping checkers with xrefs and `aflj`)
- [tools-mcp.md](tools-mcp.md) - MCP server integration (agent-driven RE): IDA Pro MCP (GUI plugin + idalib headless), Ghidra MCP (headless server, no GUI), JADX MCP (Android APK/DEX), plus crossing the JNI boundary by `dlopen`-ing an Android `.so` on the host instead of decompiling it
- [tools-dynamic.md](tools-dynamic.md) - Dynamic analysis tools: Frida (hooking, anti-debug bypass, memory scanning, Android/iOS), angr symbolic execution (path exploration, constraints, CFG), lldb (macOS/LLVM debugger), x64dbg (Windows)
- [tools-emulation.md](tools-emulation.md) - Emulation frameworks and side-channel tooling: Qiling (cross-platform OS-level emulation), Triton (DSE), Intel Pin instruction-counting + genetic algorithm side channel, opcode-only trace reconstruction, LD_PRELOAD time freeze and memcmp side-channel for byte-by-byte bruteforce
- [tools-advanced.md](tools-advanced.md) - Advanced tools (Part 1): VMProtect/Themida analysis, binary diffing (BinDiff, Diaphora), deobfuscation frameworks (D-810, GOOMBA, Miasm), Qiling framework, Triton DSE, Manticore, Rizin/Cutter, RetDec, custom VM bytecode lifting to LLVM IR
- [tools-advanced-2.md](tools-advanced-2.md) - Advanced tools (Part 2): advanced GDB (Python scripting, brute-force, conditional breakpoints, watchpoints, reverse debugging with rr, pwndbg/GEF), advanced Ghidra scripting, patching (Binary Ninja API, LIEF), GDB constraint extraction + ILP solver (BackdoorCTF 2017), GDB position-encoded input zero flag monitoring (EKOPARTY 2017), LD_PRELOAD execute-only binary dump (BackdoorCTF 2017), PEDA current_inst bit-by-bit flag scraper (CONFidence CTF 2019 Teaser)
- [mba-simplification.md](mba-simplification.md) - MBA simplification with msynth: oracle-backed Simplifier vs from-scratch Synthesizer search, mandatory random-input equivalence check, Miasm integration
- [anti-analysis.md](anti-analysis.md) - Anti-analysis taxonomy: Linux anti-debug (ptrace, /proc, timing, signals, direct syscalls), Windows anti-debug (PEB, NtQueryInformationProcess, heap flags, TLS callbacks, HW/SW breakpoint detection, exception-based, thread hiding), anti-VM/sandbox (CPUID, MAC, timing, artifacts, resources), anti-DBI (Frida detection/bypass), code integrity/self-hashing, anti-disassembly (opaque predicates, junk bytes), MBA identification/simplification, comprehensive bypass strategies
- [anti-analysis-ctf.md](anti-analysis-ctf.md) - CTF writeup techniques: SIGILL handler for execution mode switching (Hack.lu 2015), SIGFPE signal handler side-channel via strace counting (PlaidCTF 2017), instruction trace inversion with Keystone and Unicorn (MeePwn 2017), call-less function chaining via stack frame manipulation (THC 2018), parent-patched child binary dump via `process_vm_writev` (Google CTF Quals 2018)
- [patterns.md](patterns.md) - Foundational binary patterns: custom VMs, anti-debugging, nanomites, self-modifying code, XOR ciphers, mixed-mode stagers, LLVM obfuscation, S-box/keystream, SECCOMP/BPF, exception handlers, memory dumps, byte-wise transforms, x86-64 gotchas, custom mangle reversing, position-based transforms, hex-encoded string comparison, signal-based binary exploration
- [patterns-runtime.md](patterns-runtime.md) - Runtime patching and oracle techniques: malware anti-analysis bypass, multi-stage shellcode loaders, timing side-channel attacks, multi-thread anti-debug with decoy + signal handler MBA (ApoorvCTF 2026), INT3 patch + coredump brute-force oracle (Pwn2Win 2016), signal handler chain + LD_PRELOAD oracle (Nuit du Hack 2016), printf format string VM decompilation to Z3 (SECCON 2017), quadtree recursive image format parser (Google CTF Quals 2018)
- [patterns-ctf.md](patterns-ctf.md) - Competition-specific patterns (Part 1): hidden emulator opcodes, LD_PRELOAD key extraction, SPN static extraction, image XOR smoothness, byte-at-a-time cipher, mathematical convergence bitmap, Windows PE XOR bitmap OCR, two-stage RC4+VM loaders, GBA ROM meet-in-the-middle, Sprague-Grundy game theory, kernel module maze solving, multi-threaded VM channels, backdoored shared library detection via string diffing, custom binfmt kernel module with RC4 flat binaries, hash-resolved imports / no-import ransomware, ELF section header corruption for anti-analysis
- [patterns-ctf-2.md](patterns-ctf-2.md) - Competition-specific patterns (Part 2): multi-layer self-decrypting brute-force, embedded ZIP+XOR license, stack string deobfuscation, prefix hash brute-force, CVP/LLL lattice for integer validation, decision tree function obfuscation, GF(2^8) Gaussian elimination, ROP chain obfuscation analysis (ROPfuscation)
- [patterns-ctf-3.md](patterns-ctf-3.md) - Competition-specific patterns (Part 3): Z3 single-line Python circuit, sliding window popcount, keyboard LED Morse code via ioctl, C++ destructor-hidden validation, syscall side-effect memory corruption, MFC dialog event handlers, VM sequential key-chain brute-force, Burrows-Wheeler transform inversion, OpenType font ligature exploitation, GLSL shader VM with self-modifying code, instruction counter as cryptographic state, batch crackme automation via objdump, fork+pipe+dead branch anti-analysis, TensorFlow DNN inversion via sigmoid layer inversion, BPF filter analysis via kernel JIT to x64 assembly
- [languages.md](languages.md) - Language-specific: Python bytecode & opcode remapping, Python version-specific bytecode, Pyarmor static unpack, DOS stubs, Unity IL2CPP, HarmonyOS HAP/ABC, Brainfuck/esolangs (+ BF character-by-character static analysis, BF side-channel read count oracle, BF comparison idiom detection), UEFI, transpilation to C, code coverage side-channel, OPAL functional reversing, non-bijective substitution, FRACTRAN program inversion
- [languages-platforms.md](languages-platforms.md) - Platform/framework-specific: Roblox place file analysis, Godot game asset extraction, Rust serde_json schema recovery, Android JNI RegisterNatives obfuscation, Android DEX runtime bytecode patching via /proc/self/maps, Android native .so loading bypass via new project, Frida Firebase Cloud Functions bypass, Verilog/hardware RE, prefix-by-prefix hash reversal, Ruby/Perl polyglot constraint satisfaction, Electron ASAR extraction + native binary analysis, Node.js npm runtime introspection
- [languages-compiled.md](languages-compiled.md) - Go binary reversing (GoReSym, goroutines, memory layout, channel ops, embed.FS, Go binary UUID patching for C2 enumeration), Rust binary reversing (demangling, Option/Result, Vec, panic strings), Swift binary reversing (demangling, protocol witness tables), Kotlin/JVM (coroutine state machines), Haskell GHC CMM intermediate language for recursive structure analysis, C++ (vtable reconstruction, RTTI, STL patterns)
- [platforms.md](platforms.md) - Platform-specific RE: macOS/iOS (Mach-O, code signing, Objective-C runtime, Swift, dyld, jailbreak bypass), embedded/IoT firmware (binwalk, UART/JTAG/SPI extraction, ARM/MIPS, RTOS), kernel drivers (Linux .ko, eBPF, Windows .sys), game engines (Unreal Engine, Unity, anti-cheat, Lua), automotive CAN bus
- [platforms-hardware.md](platforms-hardware.md) - Hardware and advanced architecture RE: HD44780 LCD controller GPIO reconstruction, RISC-V advanced (custom extensions, privileged modes, debugging), ARM64/AArch64 reversing and exploitation (calling convention, ROP gadgets, qemu-aarch64-static emulation)
- [field-notes.md](field-notes.md) - Quick reference notes: binary types, anti-debugging bypass, specialized patterns, CTF case notes

---

## When to Pivot

- If you already understand the binary and now need heap, ROP, or kernel exploitation, switch to `/ctf-pwn`.
- If the challenge is really about recovering deleted files, PCAP data, or disk artifacts, switch to `/ctf-forensics`.
- If the target is a web app and you are only reversing a small client-side helper script, switch to `/ctf-web`.
- If the binary implements a machine learning model and the challenge is about model attacks or adversarial inputs, switch to `/ctf-ai-ml`.
- If the reversed binary's core logic is a cryptographic algorithm or math problem, switch to `/ctf-crypto`.
- If the binary is a real malware sample with C2, packing, or evasion behavior, switch to `/ctf-malware`.
- If the challenge is a toy VM, encoding puzzle, or pyjail rather than a real binary, switch to `/ctf-misc`.

## Problem-Solving Workflow

1. **Start with strings extraction** - many easy challenges have plaintext flags
2. **Try ltrace/strace** - dynamic analysis often reveals flags without reversing
3. **Try Frida hooking** - hook strcmp/memcmp to capture expected values without reversing
4. **Try angr** - symbolic execution solves many flag-checkers automatically
5. **Try Qiling** - emulate foreign-arch binaries or bypass heavy anti-debug without artifacts
6. **Map control flow** before modifying execution
7. **Automate manual processes** via scripting (r2pipe, Frida, angr, Python)
8. **Validate assumptions** by comparing decompiler outputs (dogbolt.org for side-by-side)

## Quick Wins (Try First!)

```bash
# Plaintext flag extraction
strings binary | grep -E "flag\{|CTF\{|pico"
strings binary | grep -iE "flag|secret|password"
rabin2 -z binary | grep -i "flag"

# Dynamic analysis - often captures flag directly
ltrace ./binary
strace -f -s 500 ./binary

# Hex dump search
xxd binary | grep -i flag

# Run with test inputs
./binary AAAA
echo "test" | ./binary
```

**Triage coverage:** Preserve full output, then search or page it deliberately.
A requested preview is fine, but cannot justify a "no flag" conclusion.

```bash
strings -a binary > strings.txt
grep -inE "flag|ctf\{|congrat|correct|wrong" strings.txt
objdump -d --disassemble=main binary
```

Record what was searched, including relevant encodings and sections. A negative
ASCII-string search does not rule out UTF-16 strings or transformed data.

## Initial Analysis

```bash
file binary           # Type, architecture
checksec --file=binary # Security features (for pwn)
chmod +x binary       # Make executable
```

## Memory Dumping Strategy

**Key insight:** Let the program compute the answer, then dump it. Break at final comparison (`b *main+OFFSET`), enter any input of correct length, then `x/s $rsi` to dump computed flag.

## Decoy Flag Detection

**Pattern:** Multiple fake targets before real check. Look for multiple comparison targets in sequence with different success messages. Set breakpoint at FINAL comparison, not earlier ones.

## GDB PIE Debugging

PIE binaries randomize base address. Use relative breakpoints:
```bash
gdb ./binary
start                    # Forces PIE base resolution
b *main+0xca            # Relative to main
run
```

## Comparison Direction (Critical!)

Two patterns: (1) `transform(flag) == stored_target` — reverse the transform. (2) `transform(stored_target) == flag` — flag IS the transformed data, just apply transform to stored target.

## Common Encryption Patterns

- XOR with single byte - try all 256 values
- XOR with known plaintext (`flag{`, `CTF{`)
- RC4 with hardcoded key
- Custom permutation + XOR
- XOR with position index (`^ i` or `^ (i & 0xff)`) layered with a repeating key

## Quick Tool Reference

```bash
# Radare2
r2 -d ./binary     # Debug mode
aaa                # Analyze
afl                # List functions
pdf @ main         # Disassemble main

# Ghidra (headless)
analyzeHeadless project/ tmp -import binary -postScript script.py

# IDA
ida64 binary       # Open in IDA64
```

## Deep-Dive Notes

Use [field-notes.md](field-notes.md) after the first round of triage when you know what kind of target you have.

- Target formats: Python bytecode, WASM, Android, Flutter, .NET, UPX, Tauri
- Technique notes: anti-debug bypass, VM analysis, x86-64 gotchas, iterative solvers, Unicorn, timing side channels
- Platform notes: Godot, Roblox, macOS/iOS, embedded firmware, kernel drivers, game engines, Swift, Kotlin, Go, Rust, D
- Case notes: modern CTF-specific reversing patterns and older classic challenge patterns

## Learned rules (agent-maintained)

Before a matching task, read `../training/lessons/ctf-reverse/lessons.md` if present.
Append only eligible evidence-linked rules under the [learning protocol](../training/LESSONS.md); this entire section is limited to 60 lines.
- For Python keygen checkers, extract static key parts and the exact hash-digest index order, compute the digest, and replay the key against the original script; importing may execute the UI. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-24-python-keygen-with-sha-256-index-selection---python-keygen-with-sha-256-index-selection)
- Reconstruct stack strings from exact immediate-store offsets, not naive concatenation; later stores can overlap and overwrite earlier bytes. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-overlapping-immediate-stores-when-reconstructing-stack-strin---overlapping-immediate-stores-when-reconstructing-stack-strings)
- If a grid key's row sums form an arithmetic progression, test the row-major consecutive filling before brute-force constraint solving. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-arithmetic-row-sums-reveal-row-major-grid-key---arithmetic-row-sums-reveal-row-major-grid-key)
- When a stripped binary sprintf-builds its expected input from .rodata pieces, order the pieces by the varargs registers (rdx, rcx, r8, r9 on SysV x86-64), not by their addresses, then replay the candidate. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-sprintf-built-expected-string-uses-varargs-register-order---sprintf-built-expected-string-uses-varargs-register-order)
- When reproducing a C expression that packs PRNG outputs into a fixed-width integer with shifts, mirror each shift and mask the final value to the C width; a shift near the width discards that output's high bits. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-packed-rand-outputs-truncate-at-the-destination-width---packed-rand-outputs-truncate-at-the-destination-width)
- When an Excel neural-network flag checker scores positions independently, extract each position's weight block from the formulas and enumerate all 256 byte inputs; keep the printable ASCII candidates. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-excel-per-character-neural-net-recovered-by-256-input-enumer---excel-per-character-neural-net-recovered-by-256-input-enumeration)
- When a binary protocol sends a plaintext per-packet key and an encrypted payload, reverse the key schedule from the send path, extract its constant tables, and reproduce the stream cipher to decrypt the capture. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-custom-rc4-like-chat-protocol-reversed-from-a-stripped-binar---custom-rc4-like-chat-protocol-reversed-from-a-stripped-binary)
- For a CAN-over-JSON simulation, encode frames as a big-endian 16-bit ID, a DLC byte, and data, and steer using the telemetry's obstacle distance and lateral position toward the side with the most clearance. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-can-over-json-telemetry-control-for-a-rover-simulation---can-over-json-telemetry-control-for-a-rover-simulation)
- When a packer expands each byte into two output bytes with split nibbles, invert by taking the preserved nibble from each pair; repeat in reverse layer order and undo the outer XOR/NOT. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-invert-a-nibble-expansion-packer-by-pairing-output-bytes---invert-a-nibble-expansion-packer-by-pairing-output-bytes)
- Godot 4 .NET exports: decompile data_*/<GAME>.dll with a runtime-compatible ilspycmd to recover networking and keys; the .pck holds assets, and unused derivation helpers hint at hidden server behavior. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-godot-net-exports-keep-game-logic-in-the-managed-dll---godot-net-exports-keep-game-logic-in-the-managed-dll)
- For CAN key-fob rolling codes, check periodic frames for the live window value; if the fob check byte is counter XOR key XOR command, derive the key from one captured frame and forge commands inside that window, sweeping opcodes when the unlock byte is unknown. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-11-25-can-key-fob-rolling-code-leaks-its-key-and-window-counter---can-key-fob-rolling-code-leaks-its-key-and-window-counter)
- For .NET WinForms keygens, decompile the success handler and solve its control constraints; treat a failure dialog that ignores the controls as a decoy and verify InitializeArray bytes against raw PE data. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-03-net-winforms-keygen-with-decoy-failure-handler---net-winforms-keygen-with-decoy-failure-handler)
- When a checker auto-vectorizes its per-byte transform, recover the formula from the scalar tail loop, verify the SIMD block mirrors it including index parity, then invert the stored target and replay against the binary. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-03-auto-vectorized-byte-transform-recovered-from-scalar-tail---auto-vectorized-byte-transform-recovered-from-scalar-tail)
- When a checker prints its secret only after a buffer comparison, trace the output loop's key source; if it reads the transformed comparison buffer, reconstruct with the static expected array instead of the raw input. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-04-post-check-certificate-keys-off-expected-buffer---post-check-certificate-keys-off-expected-buffer)
- When a ptrace(PTRACE_TRACEME) return value masks the expected comparison table instead of choosing a branch, rebuild the untraced table and verify outside a debugger; for E[i]=c[i-1]^c[i], rebuild c cumulatively before inverting the byte transform. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-04-ptrace-result-masks-expected-table-in-chained-xor-checker---ptrace-result-masks-expected-table-in-chained-xor-checker)
- For huge obfuscated JavaScript with a native addon, instrument call/apply and Buffer methods first; invert hidden payload transforms by replaying the PRNG shuffle and prove it by byte-identical re-encoding. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-23-instrument-obfuscated-js-to-invert-a-dct-coefficient-shuffle---instrument-obfuscated-js-to-invert-a-dct-coefficient-shuffle-exfil)
- When an obfuscated script hashes its own source for key derivation, load it unmodified through a preload hook to read the original hash, and brute a timestamp-seeded key over a narrow window around the artifact mtime. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-23-preload-hook-for-self-hash-js-anti-tamper-and-mtime-key-brut---preload-hook-for-self-hash-js-anti-tamper-and-mtime-key-brute)
- A MinGW PE with .debug_* sections keeps COFF symbols and line info; inspect objdump -t/DWARF before calling it stripped, and skip deliberate trap instructions to recover hidden buffer transforms. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-24-mingw-pe-trap-functions-hide-byte-shifts-before-aes-cbc---mingw-pe-trap-functions-hide-byte-shifts-before-aes-cbc)
- For an encrypted Godot PCK, locate script_encryption_key near the GDPC magic comparison in PackedSourcePCK::try_open_pack, decrypt the directory with AES-256-CFB, validate its MD5, then decode TileMapLayer coords pixel glyphs if needed. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-24-encrypted-godot-pck-key-recovery-and-tilemap-glyphs---encrypted-godot-pck-key-recovery-and-tilemap-glyphs)
- For Swift crackmes, demangle specialized closure symbols (they retain parent checker names), and decode small-string immediates as little-endian bytes with the length in the upper bits of the second word. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-swift-closure-symbols-and-small-string-immediates-reveal-a-c---swift-closure-symbols-and-small-string-immediates-reveal-a-crackme)
- For a stripped game that keys an AES flag blob from SHA-256 of a stats block, recover the field write sites and gating predicate, model reachable stats from spawn and HP rules, brute-force the small remaining gameplay parameters against the known flag prefix, and confirm by patching the stats in GDB and checking the flag hash oracle. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-game-stat-block-permutation-keys-an-aes-flag-behind-a-reacha---game-stat-block-permutation-keys-an-aes-flag-behind-a-reachable-score-predicate)
- In Dart AOT reversing, Smi-tagged immediates encode integers as n<<1 (0x10 is 8); when a token hashes a timestamp at second precision and a PIN is a round count, brute-force local-time second candidates with 4-digit PINs, exploit key-schedule periodicity, verify by re-encrypting the stored ciphertexts, and hash the recovered plaintext. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-dart-aot-smi-immediates-and-timestamp-seeded-cipher-brute-fo---dart-aot-smi-immediates-and-timestamp-seeded-cipher-brute-force)
- If a simulator or verifier compares a truncated 16-bit index against a length but indexes with the full-width value, probe the wrap-around region for out-of-bounds instruction/fetch data; with ASLR off and an env-preserving sandbox, attacker-padded environment values can hold fake instructions that read flag argv bits into Range-addressable output. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-16-bit-selector-compare-causes-oob-instruction-fetch-from-cg---16-bit-selector-compare-causes-oob-instruction-fetch-from-cgi-env-stack)
- When an RC4 key is assembled from a global .data state buffer, include bytes the checks never wrote (e.g. 0xCC filler); if several inputs pass all checks, decrypt the payload and keep the printable valid-format candidate, then confirm with the hash oracle. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-untouched-data-filler-bytes-belong-to-the-rc4-key---untouched-data-filler-bytes-belong-to-the-rc4-key)
- In Game Boy ROM reversing, check raw bytes between adjacent routines for a missing RET so fallthrough into a cipher is not mistaken for a separate call; derive CGB palette and VRAM attribute inputs from the supplied boot ROMs, invert the block transform against the stored target, and map tile glyphs through the ROM font. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-game-boy-fallthrough-cipher-keyed-by-boot-rom-palette-and-ti---game-boy-fallthrough-cipher-keyed-by-boot-rom-palette-and-tile-font)
- For enormous grid-puzzle circuits, enumerate each small polyomino component's valid tilings, derive affine bit labels for exposed cells, collapse XOR chains with parity DSU and fixpoint substitution, solve the residual cardinality constraints as CNF with a modern SAT solver, and verify the extracted bits with the hash oracle. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-25-giant-shakashaka-grid-compiled-to-cnf-with-affine-bit-encodi---giant-shakashaka-grid-compiled-to-cnf-with-affine-bit-encodings-and-cadical)
- For a crackme that checks a hash of the input and then decrypts an embedded blob with material derived from the input, crack the hash from a wordlist, read the cipher call for key and IV derivations such as the reversed input, decrypt the blob, and replay against the original binary and the hash oracle. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-27-md5-gated-aes-cbc-uses-the-password-as-key-and-its-reverse-a---md5-gated-aes-cbc-uses-the-password-as-key-and-its-reverse-as-iv)
- For a .NET WinForms challenge app, decompile the managed DLL and read form-field cipher keys and IVs; decrypt embedded base64 strings with the form's own scheme, validate a known quiz answer to identify the cipher (e.g. DES-CBC with zero IV), then apply the same routine to the final blob and confirm with the hash oracle. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-27-winforms-quiz-app-decrypts-strings-with-its-own-aes-and-des---winforms-quiz-app-decrypts-strings-with-its-own-aes-and-des-fields)
- For a custom VM handed guest bytecode, inspect the instruction selector and syscall table before solving the crackme; if a syscall prints the flag env and is gated only by reset-able or zero-initialized state, craft minimal bytecode that calls it directly while keeping selector bits on an ISA that supports the needed opcodes. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-28-custom-vm-flag-print-syscall-reachable-from-guest-bytecode---custom-vm-flag-print-syscall-reachable-from-guest-bytecode)
- When a password manager's load function is missing, reverse its save function: demangle Swift symbols to find the serializer and crypto helpers, reconstruct the length-prefixed salt/nonce/tag/ciphertext header, read inline KDF round constants such as 0xaaaa rounds of SHA256(h||salt), and verify the AES-GCM tag before decoding entries. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-28-reverse-swift-vault-save-path-to-decrypt-an-spm1-aes-gcm-fil---reverse-swift-vault-save-path-to-decrypt-an-spm1-aes-gcm-file)
- In Swift UI reverse challenges, View.disabled(true) only disables UI interaction and leaves the action closure in the binary; demangle specialized body/button closures and small-string immediates to find the button and disabled call, follow the action/partial-apply closure, and invert any small decoding loop such as a rolling XOR (start key plus per-byte step) before checking the hash oracle. [Evidence](../training/lessons/ctf-reverse/lessons.md#ctf-reverse-2026-12-28-swift-ui-disabled-button-action-closure-hides-a-rolling-xor---swift-ui-disabled-button-action-closure-hides-a-rolling-xor-flag)
