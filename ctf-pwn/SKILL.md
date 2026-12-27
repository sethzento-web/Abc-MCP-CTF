---
name: ctf-pwn
description: Provides binary exploitation techniques for CTF challenges and labs. Use when you already have a vulnerable native target or service and need to turn memory corruption or low-level primitives into code execution or privilege escalation, such as buffer overflows, format strings, heap bugs, ROP, ret2libc, shellcode, kernel exploitation, seccomp bypass, sandbox escape, or Windows/Linux exploit chains. Do not use it when the main blocker is understanding what the binary does; use reverse engineering first. Do not use it for general box enumeration, Active Directory, network, or cloud lab workflows; use ctf-pentest for those. Do not use it for pure web bugs, disk or packet forensics, or standalone crypto/math challenges.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Binary Exploitation (Pwn)

## Competition workflow

Read the [shared workflow and pwn checks](../COMPETITION.md#pwn). Confirm the
runtime, mitigations, primitive, and input framing before constructing an exploit.

Quick reference for binary exploitation (pwn) CTF challenges. Each technique has a one-liner here; see supporting files for full details.

For a lab workflow, ctf-pentest owns enumeration and privilege progression;
this skill owns native exploitation. Use pwn when the blocker is memory
corruption or a low-level primitive.

## Fast triage (first 60 seconds)

1. `checksec`, `file`, `readelf -h -l -s`, libc/build ID, `seccomp-tools dump`;
   record protections, ABI, and seccomp rules.
2. Run the binary; capture normal I/O, menu layout, and the win path
   (`strings` / xrefs to flag, win, system).
3. Classify the bug: cyclic offset (overflow), `%p` index (format string),
   menu alloc/free (heap), length or sign bugs (truncation).
4. Establish the smallest primitive: RIP overwrite, arbitrary read/write, leak.
5. Check leaks before building the chain (PIE/ASLR/canary), then
   ROP/ret2libc/ret2csu/FSOP/heap.
6. Match libc, loader, and build ID to the remote before replaying.

See [Quick Start Commands](#quick-start-commands) and [When to Pivot](#when-to-pivot).

Stalled after three tests? Run the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and grep this skill's references for the observed symptom before repeating a probe.

After the exercise: run the [Learning loop](../COMPETITION.md#learning-loop) debrief and record the reusable cue.

One-shot cyclic helpers: `python3 scripts/ctf_quick.py cyclic` and `cyclic-find <value>`.

## Fast Pattern Map

| Symptom / clue | Try first | Reference |
|---|---|---|
| Crash with cyclic pattern; saved RIP overwritten | find the offset; non-PIE -> ret2win; PIE -> leak first | [overflow-basics.md](overflow-basics.md), [rop-and-shellcode.md](rop-and-shellcode.md) |
| `printf(user_input)` | `%p` leak, `%n` write, GOT/return overwrite | [format-string.md](format-string.md) |
| No PIE + partial RELRO | GOT overwrite | [rop-and-shellcode.md](rop-and-shellcode.md) |
| PIE / ASLR | leak via puts/printf/format string, compute the base | [rop-and-shellcode.md](rop-and-shellcode.md), [format-string.md](format-string.md) |
| Canary present | leak the canary (format string or byte-wise brute on a forking server) | [overflow-basics.md](overflow-basics.md), [format-string.md](format-string.md) |
| NX enabled | ROP / ret2libc / ret2csu / SROP | [rop-and-shellcode.md](rop-and-shellcode.md), [rop-advanced.md](rop-advanced.md) |
| seccomp filter | ORW chain with open/read/write; check allowed syscalls first | [rop-advanced.md](rop-advanced.md) |
| Input validated then run from a fixed RWX mmap | zero-filled tail gives `00 00` add bytes; self-modify a gate into `push` | [rop-and-shellcode.md](rop-and-shellcode.md) |
| Menu with malloc/free, UAF, double free | tcache/fastbin/unsorted-bin grooming | [heap-techniques.md](heap-techniques.md), [heap-techniques-2.md](heap-techniques-2.md) |
| Signed index compared to vector size with no lower bound | negative index -> OOB pointer select; fake object reusing a real vtable | [heap-techniques-2.md](heap-techniques-2.md) |
| `_IO_FILE`, vtable, stdout leak | FSOP chains | [heap-fsop.md](heap-fsop.md) |
| Kernel module / ioctl / device | kernel exploit + KASLR/SMEP/SMAP bypass | [kernel.md](kernel.md), [kernel-bypass.md](kernel-bypass.md) |
| Kernel heap / SLUB / race | kernel heap techniques, cross-cache, userfaultfd | [kernel-techniques.md](kernel-techniques.md) |
| Sandbox or VM escape | emulator escape, restricted shell, FUSE | [sandbox-escape.md](sandbox-escape.md) |
| Length/sign/truncation bug in source | integer truncation, OOB read/write | [advanced.md](advanced.md), [advanced-exploits.md](advanced-exploits.md) |
| Binary does not make sense yet | switch to ctf-reverse before trying to exploit | [attack-playbook.md](attack-playbook.md), [static-signals.md](static-signals.md) |

| Live debugging / heap introspection | pwndbg-MCP (heap, bins, telescope), pwno-mcp, gdb-mcp | [tools-mcp.md](tools-mcp.md) |
No row matches? Read [Additional Resources](#additional-resources) and grep the reference files before assuming the technique is missing.

## Verification and Pitfalls

- Reproduce locally with the exact libc, loader and build ID; verify offsets against the real binary and confirm a second symbol before trusting any leaked base.
- Parse leaks byte-accurately (`puts` includes newlines; `read` can be short) and synchronize on protocol framing instead of sleeping.
- Check bad bytes, stack alignment, register widths and gadget side effects; a local gadget may differ remotely.
- Claim success only from the actual service response or flag; a local proof marker is not the flag.
- Traps: decoy win functions, seccomp filters, ASLR on the remote, a different libc, forking servers, and partial reads.
- When three probes add no evidence, re-read the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and pivot; do not repeat the same probe.
- Record verified facts, findings, evidence and coverage (including negative results) in `solve/STATE.md` (`python3 scripts/ctf_state.py ...`); a negative result is coverage, never proof the technique is impossible.

## Prerequisites

**Python packages (all platforms):**
```bash
pip install "pwntools==4.15.0" "ROPgadget==7.7" "ropper==1.13.13"
# or via script: bash scripts/install_ctf_tools.sh python
```

**uv alternative:**
```bash
uv venv && uv pip install "pwntools==4.15.0" "ROPgadget==7.7" "ropper==1.13.13"
```

**Linux (apt):**
```bash
apt install gdb binutils strace ltrace qemu-system-x86
```

**Optional cross-arch (ARM/MIPS — Debian/Ubuntu):**
```bash
apt install qemu-user qemu-user-static gdb-multiarch binutils-multiarch libc6-armhf-cross libc6-arm64-cross libc6-mips-cross
```

**macOS (Homebrew):**
```bash
brew install gdb binutils qemu
```

**Ruby gems (all platforms):**
```bash
gem install one_gadget seccomp-tools
```

**Manual install:**
- pwndbg — Linux: [GitHub](https://github.com/pwndbg/pwndbg), macOS: `brew install pwndbg/tap/pwndbg-gdb`
- checksec — included with pwntools (`checksec --file=binary`)

**MCP servers (optional):** WinDbg MCP ([svnscha/mcp-windbg](https://github.com/svnscha/mcp-windbg)) for Windows crash dumps, live breakpoint-driven exploitation, and kernel/driver debugging; IDA Pro MCP / Ghidra MCP for decompiling the vulnerable function — see [tools-mcp.md](tools-mcp.md).

## Additional Resources

- [overflow-basics.md](overflow-basics.md) - Stack/global buffer overflow, ret2win, canary bypass, canary byte-by-byte brute force on forking servers, struct pointer overwrite, signed integer bypass, hidden gadgets, stride-based OOB read leak, parser stack overflow via unchecked memcpy length with callee-saved register restoration
- [setuid-helper-exploitation.md](setuid-helper-exploitation.md) - Setuid helper privilege boundaries: saved setuid after setuid(getuid()), inherited SIG_IGN defeating post-overflow raise(SIGTERM), and PATH hijack of relative system() commands
- [rop-and-shellcode.md](rop-and-shellcode.md) - Core ROP chains (ret2libc, syscall ROP, rdx control, shell interaction), ret2csu, bad character XOR bypass, exotic x86 gadgets (BEXTR/XLAT/STOSB/PEXT), stack pivot via xchg rax,esp, sprintf() gadget chaining for bad character bypass, canary XOR epilogue as RDX zeroing gadget, stub_execveat syscall as execve alternative via read() return value
- [rop-advanced.md](rop-advanced.md) - Advanced ROP techniques: double stack pivot to BSS via leave;ret, SROP (Sigreturn-Oriented Programming) with UTF-8 constraints, seccomp bypass, RETF architecture switch (x64→x32) for seccomp bypass, shellcode with input reversal, .fini_array hijack, ret2vdso, pwntools template, x32 ABI syscall aliasing for seccomp bypass, time-based blind shellcode exfiltration
- [format-string.md](format-string.md) - Format string exploitation (leaks, GOT overwrite, blind pwn, filter bypass, canary leak, __free_hook, .rela.plt patching, saved EBP overwrite for .bss pivot, argv[0] overwrite for stack smash info leak, .fini_array loop for multi-stage exploitation, __printf_chk bypass with sequential %p, single-call leak + GOT overwrite, ROT13-encoded format string exploit through input transformation)
- [advanced.md](advanced.md) - Seccomp advanced techniques, UAF, JIT, esoteric GOT, heap overlap via base conversion, tree data structure stack underallocation, ret2dlresolve, kernel exploitation (basic)
- [heap-techniques.md](heap-techniques.md) - House of Apple 2 (+ setcontext SUID variant), House of Einherjar, House of Orange/Spirit/Lore/Force, heap grooming, custom allocators (nginx, talloc), classic unlink, musl libc heap (meta pointer + atexit hijack), tcache stashing unlink attack, unsafe unlink + top chunk consolidation
- [heap-techniques-2.md](heap-techniques-2.md) - CTF-writeup heap variants: UAF vtable pointer encoding shell argument, uninitialized chunk residue pointer leak, tcache strcpy null-byte overflow + backward consolidation, adjacent-struct fn-pointer overflow for libc leak + GOT overwrite, hidden-menu tcache poisoning, tcache double-free + fake _IO_FILE vtable stdout hijack, tcache-to-fastbin promotion cross-bin attack, 6-bit index OOB + written_bytes accumulator, IS_MMAPED bit-flip for unsorted bin leak on calloc'd chunk, filename-regex-constrained fastbin via LSB-only heap pointer overwrite, custom allocator unsafe unlink to GOT
- [heap-fsop.md](heap-fsop.md) - FILE-structure (_IO_FILE) exploitation: fastbin stdout vtable two-stage hijack for PIE + Full RELRO, _IO_buf_base null-byte stdin hijack, glibc 2.24+ _IO_FILE vtable validation bypass, unsorted-bin attack on stdin _IO_buf_end, unsorted-bin corruption via mp_ structure, realloc(ptr, 0) as free() UAF, single-byte reference counter wraparound UAF
- [advanced-exploits.md](advanced-exploits.md) - Advanced exploit techniques (part 1): VM signed comparison, BF JIT shellcode, type confusion, off-by-one index corruption, DNS overflow, ASAN shadow memory, format string with encoding constraints, custom canary preservation, signed integer bypass, canary-aware partial overflow, CSV injection, MD5 preimage gadgets, VM GC UAF slab reuse, path traversal sanitizer bypass, FSOP + seccomp bypass via openat/mmap/write
- [advanced-exploits-2.md](advanced-exploits-2.md) - Advanced exploit techniques (part 2): bytecode validator bypass via self-modification, io_uring UAF with SQE injection, integer truncation int32->int16, GC null-reference cascading corruption, leakless libc via multi-fgets stdout FILE overwrite, signed/unsigned char underflow heap overflow, XOR keystream brute-force write primitive, tcache pointer decryption heap leak, unsorted bin promotion via forged chunk size, FSOP stdout TLS leak, TLS destructor hijack via `__call_tls_dtors`, custom shadow stack pointer overflow bypass, signed int overflow negative OOB heap write, XSS-to-binary pwn bridge
- [advanced-exploits-4.md](advanced-exploits-4.md) - Advanced exploit techniques (part 4): Windows SEH overwrite + pushad VirtualAlloc ROP, IAT-relative resolution, detached process shell stability, SeDebugPrivilege SYSTEM escalation, ARM buffer overflow with Thumb shellcode, Forth interpreter system word exploitation, GF(2) Gaussian elimination for multi-pass tcache poisoning, single-bit-flip exploitation primitive (mprotect + iterative code patching), Game of Life shellcode evolution via still-lifes, UAF via menu-driven strdup/free ordering, Windows CFG bypass via system() as valid call target, neural network output as function pointer index OOB, shellcode unique-byte limit bypass via counter overflow
- [advanced-exploits-3.md](advanced-exploits-3.md) - Advanced exploit techniques (part 3): stack variable overlap / carry corruption OOB, 1-byte overflow via 8-bit loop counter, game AI arithmetic mean OOB read, arbitrary read/write GOT overwrite to shell, stack leak via __environ + memcpy overflow, JIT sandbox escape via uint16 jump truncation, DNS compression pointer stack overflow with multi-question ROP, ELF code signing bypass via program header manipulation, game level format signed/unsigned coordinate mismatch, file descriptor inheritance via missing O_CLOEXEC, sign extension integer underflow in metadata parsing, ROP chain construction with read-only primitive, 4-byte shellcode with timing side-channel via persistent registers, CRC oracle as arbitrary read, UTF-8 case conversion buffer overflow
- [advanced-exploits-5.md](advanced-exploits-5.md) - Advanced exploit techniques (part 5): data-interpretation exploitation — Chip-8 emulator OOB memory for ret2libc, double-precision float quicksort canary repositioning, bloom filter abs(INT_MIN) negative index OOB write
- [sandbox-escape.md](sandbox-escape.md) - Custom VM exploitation, FUSE/CUSE devices, busybox/restricted shell, shell tricks, process_vm_readv sandbox bypass, named pipe file size bypass, CPU emulator print opcode Python eval injection (cross-references ctf-misc/pyjails.md for Python jail techniques)
- [kernel.md](kernel.md) - Linux kernel exploitation fundamentals: environment setup, QEMU debug, heap spray structures (tty_struct, poll_list, user_key_payload, seq_operations), kernel stack overflow, canary leak, privilege escalation (ret2usr, kernel ROP), modprobe_path overwrite, core_pattern overwrite, kmalloc size mismatch heap overflow + struct file f_op corruption
- [kernel-techniques.md](kernel-techniques.md) - Kernel exploitation techniques: tty_struct kROP (fake vtable + stack pivot), AAW via ioctl register control, userfaultfd race stabilization, SLUB allocator internals (freelist hardening/obfuscation), leak via kernel panic, MADV_DONTNEED race window extension (DiceCTF 2026), cross-cache CPU-split attack (DiceCTF 2026), PTE overlap file write (DiceCTF 2026), addr_limit bypass via failed file open for kernel memory read/write
- [kernel-bypass.md](kernel-bypass.md) - Kernel protection bypass: KASLR/FGKASLR bypass (__ksymtab), KPTI bypass (swapgs trampoline, signal handler, modprobe_path/core_pattern via ROP), SMEP/SMAP bypass, GDB kernel module debugging, initramfs/virtio-9p workflow, exploit templates, exploit delivery
- [field-notes.md](field-notes.md) - Detailed pwn notes: heap exploitation quick reference, additional exploit notes, useful commands
- [attack-playbook.md](attack-playbook.md) - Linux userland attack playbook: recon of input/privilege boundaries, leak selection by mitigation, and primitive ranking workflow
- [static-signals.md](static-signals.md) - Exploit-relevant static signals (libc version, seccomp policy, RELRO/PIE/canary/NX evidence) for exploitability assessment
- [pwnable-tw/README.md](pwnable-tw/README.md) - 43 pwnable.tw writeups (orw, start, calc, hacknote, babystack, tcache_tear, death_note, dubblesort, applestore, bookwriter, and more) with per-challenge environment, protections, root-cause defects, and concrete exploitation chains
- [tools-mcp.md](tools-mcp.md) - MCP server integration for pwn: WinDbg MCP session model (`open_cdb_dump`/`open_cdb_remote`/`open_kd_session` + `session_id`), crash-dump triage, in-dump `flag{` memory scanning, live breakpoint/hardware-watchpoint/memory-patch exploitation, `!dh -f` Windows mitigation check (the `checksec` equivalent), kernel-mode token stealing with kd; IDA/Ghidra MCP for exploit development (decompile the vulnerable function first, drop to assembly only for exact gadget bytes)

---

## When to Pivot

- If you do not yet understand what the binary does, switch to `/ctf-reverse` before trying to exploit it.
- If the service is really a restricted shell, encoding puzzle, or sandbox language challenge, switch to `/ctf-misc`.
- If the exploit path depends on a web endpoint, session bug, or upload primitive more than memory corruption, switch to `/ctf-web`.
- If the vulnerability requires breaking a cryptographic primitive before exploitation, switch to `/ctf-crypto`.

## Quick Start Commands

```bash
# Binary analysis
checksec --file=binary
file binary
readelf -h binary

# Find gadgets
ROPgadget --binary binary | grep "pop rdi"
ropper -f binary --search "pop rdi"
one_gadget /lib/x86_64-linux-gnu/libc.so.6

# Debug
gdb -q binary -ex 'start' -ex 'checksec'

# Pattern for offset finding
python3 -c "from pwn import *; print(cyclic(200))"
python3 -c "from pwn import *; print(cyclic_find(0x61616168))"

# libc identification
./libc-database/find puts <leaked_addr_last_3_nibbles>
```

## Source Code Red Flags

- Threading/`pthread` -> race conditions
- `usleep()`/`sleep()` -> timing windows
- Global variables in multiple threads -> TOCTOU

## Race Condition Exploitation

```bash
bash -c '{ echo "cmd1"; echo "cmd2"; sleep 1; } | nc host port'
```

## Common Vulnerabilities

- Buffer overflow: `gets()`, `scanf("%s")`, `strcpy()`
- Format string: `printf(user_input)`
- Integer overflow, UAF, race conditions

## Protection Implications for Exploit Strategy

| Protection | Status | Implication |
|-----------|--------|-------------|
| PIE | Disabled | Main executable addresses are usually fixed; shared libraries, stack, and heap may still be randomized |
| RELRO | Partial | GOT is writable - GOT overwrite attacks possible |
| RELRO | Full | GOT is read-only - need alternative targets (hooks, vtables, return addr) |
| NX | Enabled | Inspect executable mappings; non-executable stack does not imply every heap/JIT mapping is non-executable |
| Canary | Present | Stack smash detected - need leak or avoid stack overflow (use heap) |

**Quick decision tree:**
- Partial RELRO + No PIE -> GOT overwrite (easiest, use fixed addresses)
- Full RELRO -> target `__free_hook`, `__malloc_hook` (glibc < 2.34), or return addresses
- Stack canary present -> prefer heap-based attacks or leak canary first

## Stack Buffer Overflow

1. Check architecture, input path, and protections: `checksec --file=binary`
2. Find offset: `cyclic 200` then `cyclic -l <value>` with matching word size
3. No PIE + No canary simplifies ROP; still verify control, gadgets, and other mitigations
4. Canary leak via format string or partial overwrite
5. Canary brute-force byte-by-byte on forking servers (7*256 attempts max)

**ret2win with magic value:** Overflow -> `ret` (alignment) -> `pop rdi; ret` -> magic -> win(). **Stack alignment:** SIGSEGV in `movaps` = add extra `ret` gadget. **Offset:** buffer at `rbp - N`, return at `rbp + 8`, total = N + 8. **Input filtering:** assert payload avoids `memmem()` banned strings. **Gadgets:** `ROPgadget --binary binary | grep "pop rdi"`, or pwntools `ROP()` for hidden gadgets in CMP immediates. See [overflow-basics.md](overflow-basics.md) for full exploit code.

## Parser Stack Overflow (Unchecked memcpy)

**Pattern:** Custom file parser (PCAP, image, archive) allocates fixed stack buffer but input records can exceed it. `memcpy` copies before length validation, overflowing saved registers and return address. Must restore callee-saved registers: `rbx` to readable memory (BSS), loop counters to exit values, then `ret` gadget + win function. See [overflow-basics.md](overflow-basics.md#parser-stack-overflow-via-unchecked-memcpy-length-metactf-flash-2026).

## Struct Pointer Overwrite (Heap Menu Challenges)

**Pattern:** Menu create/modify/delete on structs with data buffer + pointer. Overflow name into pointer field with GOT address, then write win address via modify. See [overflow-basics.md](overflow-basics.md) for full exploit and GOT target selection table.

## Signed Integer Bypass

**Pattern:** `scanf("%d")` without sign check; negative quantity * price = negative total, bypasses balance check. See [overflow-basics.md](overflow-basics.md).

## Canary-Aware Partial Overflow

**Pattern:** Overflow `valid` flag between buffer and canary. Use `./` as no-op path padding for precise length. See [overflow-basics.md](overflow-basics.md) and [advanced.md](advanced.md) for full exploit chain.

## Global Buffer Overflow (CSV Injection)

**Pattern:** Adjacent global variables; overflow via extra CSV delimiters changes filename pointer. See [overflow-basics.md](overflow-basics.md) and [advanced.md](advanced.md) for full exploit.

## ROP Chain Building

Leak libc via `puts@PLT(puts@GOT)`, return to vuln, stage 2 with `system("/bin/sh")`. See [rop-and-shellcode.md](rop-and-shellcode.md) for full two-stage ret2libc pattern, leak parsing, and return target selection.

**DynELF libc discovery:** `pwntools.DynELF(leak_func, pointer_in_libc)` resolves libc symbols remotely without knowing the libc version. See [rop-and-shellcode.md](rop-and-shellcode.md#dynelf-automated-libc-discovery-rc3-ctf-2016).

**Constrained shellcode in small buffers:** When buffer is too small, use `read()` shellcode stub (< 20 bytes) to pull full stage-2 shellcode. See [rop-and-shellcode.md](rop-and-shellcode.md#constrained-shellcode-in-small-buffers-tum-ctf-2016).

**Raw syscall ROP:** A syscall chain may avoid a libc-call constraint when return control and suitable gadgets are available. Diagnose crashes first; syscall ROP is not a generic CET shadow-stack bypass, and seccomp may still block the operation. See [rop-and-shellcode.md](rop-and-shellcode.md).

**ret2csu:** When present, suitable `__libc_csu_init` gadgets can set `rdx`, `rsi`, and `edi` for an indirect call. Inspect the actual binary: recent toolchains may omit them, and writing `edi` zero-extends a 32-bit argument. See [rop-and-shellcode.md](rop-and-shellcode.md#ret2csu--__libc_csu_init-gadgets-crypto-cat).

**Bad char XOR bypass:** XOR payload data with key before writing to `.data`, then XOR back in place with ROP gadgets. Avoids null bytes, newlines, and other filtered characters. See [rop-and-shellcode.md](rop-and-shellcode.md#bad-character-bypass-via-xor-encoding-in-rop-crypto-cat).

**Exotic gadgets (BEXTR/XLAT/STOSB/PEXT):** When standard `mov` write gadgets are unavailable, chain obscure x86 instructions for byte-by-byte memory writes. See [rop-and-shellcode.md](rop-and-shellcode.md#exotic-x86-gadgets--bextrxlatstosbpext-crypto-cat).

**Stack pivot (xchg rax,esp):** Swap stack pointer to attacker-controlled heap/buffer when overflow is too small for full ROP chain. Requires `pop rax; ret` to load pivot address first. See [rop-and-shellcode.md](rop-and-shellcode.md#stack-pivot-via-xchg-raxesp-crypto-cat).

**rdx control:** `rdx` is caller-saved on x86-64 SysV; its value after `puts()` is not guaranteed. Set it explicitly with verified gadgets or a known call setup. See [rop-and-shellcode.md](rop-and-shellcode.md).

**Canary XOR epilogue as rdx zeroing gadget:** When no `pop rdx; ret` exists, jump into the canary check epilogue `xor rdx, fs:28h` -- it zeros RDX when the canary is intact. See [rop-and-shellcode.md](rop-and-shellcode.md#stack-canary-xor-epilogue-as-rdx-zeroing-gadget-volgactf-2017).

**stub_execveat as execve alternative:** When no `pop rax; ret` exists, use `stub_execveat` (syscall 322/0x142) instead of `execve` -- send exactly 0x142 bytes so `read()` return value sets rax. See [rop-and-shellcode.md](rop-and-shellcode.md#stub_execveat-syscall-as-execve-alternative-asis-ctf-2018).

**Shell interaction:** Confirm the process transition with a unique command/output marker and bounded reads; fixed sleeps alone do not synchronize a protocol. See [rop-and-shellcode.md](rop-and-shellcode.md).

## Format String Through Input Transformation

**ROT13-encoded format string:** When input is ROT13/Caesar-transformed before reaching `printf`, pre-encode the format string payload with the inverse transform so it arrives intact. See [format-string.md](format-string.md#format-string-exploit-through-rot13-encoding-sunshinectf-2018).

## Kernel Exploitation

**addr_limit bypass via failed file open:** When a kernel module sets `addr_limit = KERNEL_DS` but fails to restore it on error paths, force the error (e.g., make target file a directory) to retain kernel memory access from userspace `read()`/`write()`. See [kernel-techniques.md](kernel-techniques.md#kernel-addr_limit-bypass-via-failed-file-open-midnight-sun-ctf-2018).

## Sandbox and Emulator Escape

**CPU emulator eval injection:** When an emulator's print opcode uses `eval('"' + buf + '"')` for escape sequences, build `"+__import__("os").system("cmd")#` in emulator memory via ADD opcodes to escape the string and execute Python. See [sandbox-escape.md](sandbox-escape.md#cpu-emulator-print-opcode-python-eval-injection-midnight-sun-ctf-2018).

## Advanced Exploit Primitives

**Neural network function pointer OOB:** When a binary uses NN output as an index into a function pointer array without bounds checking, retrain weights/biases to produce an out-of-bounds index that reads a target address from the biases array. See [advanced-exploits-4.md](advanced-exploits-4.md#neural-network-output-as-function-pointer-index-oob-swampctf-2018).

**Shellcode unique-byte limit bypass via counter overflow:** When shellcode is limited to N unique bytes, spray the stack to corrupt the `seen[256]` counter, then re-execute main (skipping `memset`) so the overflowed counter allows arbitrary bytes on the second run. See [advanced-exploits-4.md](advanced-exploits-4.md#shellcode-unique-byte-limit-bypass-via-counter-overflow-blaze-ctf-2018).

## Deep-Dive Notes

Use [field-notes.md](field-notes.md) once you have confirmed the challenge is truly exploitation-heavy.

- Heap and allocator notes: House of Apple, tcache, unsafe unlink, talloc, UAF, FSOP
- Advanced exploit notes: seccomp bypass, ret2vdso, io_uring, integer truncation, ASAN, timing oracles
- Sandbox and hybrid notes: pyjail crossover, busybox escapes, custom VMs, shell tricks, path sanitizers
- Kernel and Windows notes: kernel playbooks, SEH, CFG bypass, privilege escalation
- Historical case notes: older but still reusable CTF exploit patterns

## Learned rules (agent-maintained)

Before a matching task, read `../training/lessons/ctf-pwn/lessons.md` if present.
Append only eligible evidence-linked rules under the [learning protocol](../training/LESSONS.md); this entire section is limited to 60 lines.
- If a binary leaks its saved return address after input, place a distinct 4-byte marker after increasing padding and watch the leak to find the offset; then overwrite it with the target address. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-24-return-address-leak-finds-the-overflow-offset---return-address-leak-finds-the-overflow-offset)
- setuid(getuid()) in an unprivileged setuid helper can change only the effective UID, leaving the saved setuid at the file owner; try setresuid(owner,owner,owner) before assuming privileges are gone. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-24-setuid-getuid-drop-leaves-saved-setuid---setuid-getuid-drop-leaves-saved-setuid)
- A post-overflow raise(SIGTERM) check is defeated by setting SIGTERM to SIG_IGN in the parent before exec; ignored dispositions are inherited. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-24-inherited-sig-ign-defeats-post-overflow-raise-sigterm---inherited-sig_ign-defeats-post-overflow-raise-sigterm)
- When a copy loop's source pointer sits adjacent to an overflowed buffer, write back the pointer's original value so partial byte overwrites leave it valid; this keeps the loop reading the original payload. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-24-self-referential-source-pointer-in-copy-loop-overflow---self-referential-source-pointer-in-copy-loop-overflow)
- A setuid helper that calls system() with a relative command name can be hijacked by prepending a writable directory containing a same-named executable to PATH. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-24-path-hijack-of-a-relative-command-in-a-setuid-helper---path-hijack-of-a-relative-command-in-a-setuid-helper)
- When a failed realloc NULLs a global array pointer, a fill loop writes at index*stride; set the pre-failure count to target/stride so the first post-failure write hits the target, corrupt the count to exit, and use float-parsed fields as raw 32-bit stores. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-25-realloc-failure-turns-a-fill-loop-into-an-absolute-write---realloc-failure-turns-a-fill-loop-into-an-absolute-write)
- For a movfuscated binary, search the image for the auth constant bytes and test the reversed or byte-swapped arrangements at the overflow offset; the C source's little-endian declaration order may not match the VM stack. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-25-movfuscated-auth-constants-use-a-different-byte-order---movfuscated-auth-constants-use-a-different-byte-order)
- On a pre-fix kernel with unprivileged user namespaces, CVE-2023-0386: pre-create the FUSE mount parent, serve a SUID payload through FUSE as the overlay lower layer, trigger copy-up, then execute the copied-up file. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-25-cve-2023-0386-overlayfs-fuse-copy-up-yields-suid-root---cve-2023-0386-overlayfs-fuse-copy-up-yields-suid-root)
- When a ret2win target takes arguments but the binary lacks pop rdi and pop rsi gadgets, overwrite the saved rbp so the vulnerable function's leave;ret loads a fake frame, return to the target after its prologue, and place the arguments at [rbp-4] and [rbp-0x10] with a dummy rbp and return address; a .rodata string pointer keeps the payload short. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-25-reuse-leave-ret-to-pass-win-arguments-from-a-fake-frame---reuse-leave-ret-to-pass-win-arguments-from-a-fake-frame)
- When a 64-bit format-string buffer overlaps the variadic stack slots, leak with %p to map the slot offset, place target pointers after the specifiers at aligned offsets so null bytes do not truncate earlier conversions, and use positional %hn half-writes; for dprintf the first stack vararg is slot 5. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-11-25-positional-hn-writes-overwrite-a-global-through-a-stack-buff---positional-hn-writes-overwrite-a-global-through-a-stack-buffer)
- Under safe-linking with only 8-byte UAF tcache-fd leaks, free two same-size chunks: the tail's NULL-mangled fd yields B>>12, the head's fd yields B^(C>>12), and C=B+0x90 plus the page-crossing test resolves the head page; poison the head, not the tail, so the tcache count still returns the target. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-03-safe-linked-tcache-poison-without-a-heap-leak---safe-linked-tcache-poison-without-a-heap-leak)
- In a statically linked glibc binary, resolve PLT GOT slots flagged R_X86_64_IRELATIVE to their IFUNC names (readelf -r, nm) before trusting branch semantics; a strstr-style scoring gate with a length fallback can be passed by a long dummy answer. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-03-resolve-static-glibc-ifunc-plt-calls-before-trusting-branch---resolve-static-glibc-ifunc-plt-calls-before-trusting-branch-logic)
- Before an off-by-one-null heap chain, compare ptr plus the program's null offset with malloc_usable_size: request modulo 16 equal to 8 puts the null on next->size and enables Einherjar, while request modulo 16 equal to 0 lands 8 bytes short on next->prev_size, which glibc rewrites together with PREV_INUSE. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-03-off-by-one-null-target-depends-on-request-alignment---off-by-one-null-target-depends-on-request-alignment)
- A byte filter that only warns or sets a status flag without rejecting input does not constrain the payload; verify in disassembly that the scan result is unused and note its scan range before encoding around banned bytes. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-04-warning-only-byte-filter-does-not-constrain-payload---warning-only-byte-filter-does-not-constrain-payload)
- When a heap menu has a double-free/UAF and offset edits but no show primitive on glibc 2.35+, use House of Water to hijack tcache_perthread_struct, force a stdout libc leak, then House of Apple 2, brute-forcing the two 4-bit address nibbles across fork-per-connection retries. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-04-house-of-water-leakless-heap-takeover-on-glibc-2-40---house-of-water-leakless-heap-takeover-on-glibc-240)
- Before using a printed GOT entry as a libc address, check its relocation type: GLOB_DAT/.plt.got slots are eagerly resolved, while an untouched .got.plt JUMP_SLOT may still hold a PLT resolver stub. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-04-eager-glob-dat-got-slots-leak-libc-before-first-call---eager-glob_dat-got-slots-leak-libc-before-first-call)
- When a revive command reactivates a freed object without allocating, request a buffer whose chunk size equals the object-struct malloc size so a new struct reuses it; the stale show/edit pointer then aliases the struct, and overwriting its size and data pointer yields arbitrary read/write. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-04-revived-freed-buffer-aliased-by-same-size-struct-yields-arbi---revived-freed-buffer-aliased-by-same-size-struct-yields-arbitrary-read-and-write)
- If a vulnerable menu handler tail-jumps to the dispatcher instead of returning, the overwritten saved RIP of the outer function fires only when the menu loop exits; trigger it via the exit option and confirm the handler epilogue in disassembly. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-05-tail-jumping-menu-handler-overflow-fires-only-on-parent-retu---tail-jumping-menu-handler-overflow-fires-only-on-parent-return)
- When seccomp is installed mid-program, re-entering the entry point can re-run pre-filter syscalls (for example alarm) that the allowlist rejects; end the ROP chain with _exit instead. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-05-mid-run-seccomp-entry-re-entry-dies-on-pre-filter-syscalls---mid-run-seccomp-entry-re-entry-dies-on-pre-filter-syscalls)
- When a menu compares a signed index to vector size without a lower bound, negative indices select pointers before the buffer; a fake object reusing a real vtable turns that into arbitrary read/write. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-23-negative-index-into-a-cpp-note-vector-gives-fake-object-read---negative-index-into-a-cpp-note-vector-gives-fake-object-read-and-write)
- When code is validated then run from a larger fixed RWX mapping, the zero-filled tail executes as 00 00 add bytes and can self-modify a gate byte into a push. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-23-sse-only-validator-bypass-via-self-modifying-zero-filled-mma---sse-only-validator-bypass-via-self-modifying-zero-filled-mmap-tail)
- When a new eBPF ALU op makes verifier interval bounds rotate only endpoints, the scalar is under-approximated; pass it as ARG_CONST_SIZE to bpf_skb_load_bytes so the runtime length overflows a spilled PTR_TO_MAP_VALUE, reload as an arbitrary kernel pointer, leak KASLR from map->ops via dmesg register printks, then overwrite modprobe_path and trigger request_module. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-25-rol-verifier-range-bug-overflows-a-bpf-stack-spill-to-kernel---rol-verifier-range-bug-overflows-a-bpf-stack-spill-to-kernel-read-write)
- When a scavenger copy leaves F=(copy_addr-obj_addr)/2 as a compressed map pointer, tile one fake-map backing store to cover all worker semispace parity offsets (same mod-tile phase) instead of assuming a fixed copy address. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-25-v8-worker-scavenge-fake-map-tiling-covers-semispace-parity---v8-worker-scavenge-fake-map-tiling-covers-semispace-parity)
- When a per-call local pointer is reset while its bounds counter is global, drive the counter to max and use the opposite operation to move the pointer onto an adjacent size field; then enlarge the fgets bound and overflow an unchecked strcpy into a global record array to forge a command record for system(). [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-25-global-depth-counter-plus-reset-local-stack-pointer-forges-s---global-depth-counter-plus-reset-local-stack-pointer-forges-system-command)
- For CPython challenges with restricted co_names/co_consts and shuffled small ints, use dead code under an if None: block to populate co_names in a chosen order, avoid integer literals and arithmetic, derive strings from dir() output via iterators, and print the flag unbuffered before shutdown. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-25-dead-if-block-orders-restricted-co-names-and-dir-output-buil---dead-if-block-orders-restricted-co_names-and-dir-output-builds-filenames)
- For zlib inflate with incomplete-set checks removed, incomplete code sets can return from inflate_table with huff nonzero and drop positive, so next[huff] writes out of bounds; preserve stale DIST or LENS leaves across blocks to make inflate_fast decode an oversized length, overflow the output into z_stream, stage PIE/libc leaks, and redirect zalloc to system. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-25-removed-zlib-incomplete-set-check-turns-a-stale-huffman-leaf---removed-zlib-incomplete-set-check-turns-a-stale-huffman-leaf-into-overflow)
- For V8 worker-scavenge forwarding-pointer map forgeries, tile canonical PACKED_ELEMENTS map bytes across the phases the forwarding pointer can take, place fake JSArray headers in the tile for arbitrary 8-byte read-write, patch the target native object's internal field, call its genuine method, and read the resulting string field. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-25-worker-scavenge-forged-jsarray-maps-give-read-write-for-the---worker-scavenge-forged-jsarray-maps-give-read-write-for-the-flag-object)
- When a jailed service lets you pass file arguments to a tool while Python is PID 1 with write access to /proc and retained ptrace capability, dd of=/proc/1/mem oflag=seek_bytes seek=<non-PIE function addr> conv=notrunc can overwrite PyUnicode_Decode with newline-safe execve shellcode, triggered by bytes.decode() on dd stderr. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-dd-of-proc-1-mem-overwrites-python-decode-to-run-shellcode---dd-of-proc-1-mem-overwrites-python-decode-to-run-shellcode)
- On glibc 2.39 with GLIBC_TUNABLES=glibc.mem.tagging=1, MTE checks are asynchronous: a tag-mismatched store still writes memory and the deferred SIGSEGV/SEGV_MTEAERR (si_code=8) arrives at the next syscall, so an out-of-bounds store can retarget state used by the SIGSEGV handler (for example a frame name dispatched to a stored callback). [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-async-mte-tag-mismatch-store-defers-a-fault-to-a-signal-hand---async-mte-tag-mismatch-store-defers-a-fault-to-a-signal-handler)
- In CPython object-overwrite pwn with leaked id(obj) and a libc function, point ob_type = id(obj)+K-slot_offset so a type slot such as tp_str aliases a controlled word containing the function address, then trigger print/str so the slot is called with obj; encode a short command in ob_refcnt adjusted for Py_INCREF and confirm offsets on the exact pinned interpreter build. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-cpython-3-10-dict-overwrite-forges-a-type-tp-str-to-call-sys---cpython-310-dict-overwrite-forges-a-type-tp_str-to-call-system)
- When one overflow payload is copied into two binaries with different saved-RIP offsets, pivot both into separate ROP chains at fixed shared-memory addresses using pop-rsp gadgets and overlapping payload slots; under a read/write/open/exit seccomp allowlist, copy per-chroot files into shared memory to satisfy a parent memcmp, using unshare user/IPC namespaces to reproduce chroot and shm capabilities. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-pivot-two-overflowed-checkers-into-fixed-shared-memory-rop-c---pivot-two-overflowed-checkers-into-fixed-shared-memory-rop-chains)
- For Fortran arrays declared with the default lower bound 1 but indexed by loops starting at 0, every access shifts by -(stride+1) bytes; use that OOB window to leak saved RBP/PIE via a printed invertible mod-256 matrix and to overwrite return state, then pivot RBP so a shifted array print reveals a static SAVE flag buffer. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-fortran-1-based-arrays-with-0-based-loops-leak-stack-and-piv---fortran-1-based-arrays-with-0-based-loops-leak-stack-and-pivot)
- With an unbounded relative byte write from a CPython list and no leak, enlarge ob_size for OOB list reads, use object-type comparison as a heap layout oracle, rewrite a stable heap string into a legacy non-compact PyUnicodeObject for arbitrary memory reads to derive PIE/system, then forge a type slot tp_str=system and trigger it with str/print under a fixed interpreter and spawn layout. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-cpython-list-relative-byte-write-to-arbitrary-read-and-syste---cpython-list-relative-byte-write-to-arbitrary-read-and-system)
- For ring-0 shellcode entered with all GP registers and RSP zeroed under KASLR/KPTI, derive the slide from MSR_LSTAR minus entry_SYSCALL_64, recover current from MSR_GS_BASE plus the current_task per-cpu offset, patch current->cred uid/gid fields, and return through swapgs_restore_regs_and_return_to_usermode with a full pt_regs frame. [Evidence](../training/lessons/ctf-pwn/lessons.md#ctf-pwn-2026-12-28-ring0-shellcode-with-zeroed-rsp-recovers-kaslr-via-lstar-and---ring0-shellcode-with-zeroed-rsp-recovers-kaslr-via-lstar-and-gs)
