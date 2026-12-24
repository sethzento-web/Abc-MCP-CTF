# ctf-pwn lessons

## ctf-pwn-2026-11-24-return-address-leak-finds-the-overflow-offset - Return-address leak finds the overflow offset
- Evidence / verification status: verified; executed_payload: the printed return address changed to 0x42424242 at n=44, and the ret2win payload executed the win function and printed the local test flag
- Promoted to: [leak-marker offset variant](../../../ctf-pwn/overflow-basics.md#leak-marker-saved-return-offset)

## ctf-pwn-2026-11-24-setuid-getuid-drop-leaves-saved-setuid - Setuid getuid drop leaves saved setuid
- Evidence / verification status: verified; observed_output: After the helper's setuid call, shellcode calling setresuid with the file-owner UID succeeded and the shell read the protected credential; the same exploit without setresuid ran as the real user and was denied.
- Promoted to: [saved-setuid variant](../../../ctf-pwn/setuid-helper-exploitation.md#saved-setuid-after-setuidgetuid)

## ctf-pwn-2026-11-24-inherited-sig-ign-defeats-post-overflow-raise-sigterm - Inherited SIG_IGN defeats post-overflow raise SIGTERM
- Evidence / verification status: verified; observed_output: A direct exploit died at the signal before returning; with the parent ignoring SIGTERM, the same payload survived the check and executed shellcode as the file owner, which read the protected credential.
- Promoted to: [inherited SIG_IGN variant](../../../ctf-pwn/setuid-helper-exploitation.md#inherited-sig_ign-neutralizes-raisesigterm)

## ctf-pwn-2026-11-24-self-referential-source-pointer-in-copy-loop-overflow - Self-referential source pointer in copy-loop overflow
- Evidence / verification status: verified; observed_output: With the self-referential pointer, the copy completed and shellcode ran as the file owner; a second-stage pointer value produced a shell as the real user instead.
- Promoted to: [self-referential copy-loop variant](../../../ctf-pwn/overflow-basics.md#self-referential-source-pointer-in-a-copy-loop-overflow)

## ctf-pwn-2026-11-24-path-hijack-of-a-relative-command-in-a-setuid-helper - PATH hijack of a relative command in a setuid helper
- Evidence / verification status: verified; observed_output: With the writable directory prepended to PATH, the helper executed the injected touch script, which printed the next level credential; without the PATH change the helper created a normal file and slept.
- Promoted to: [relative-command PATH variant](../../../ctf-pwn/setuid-helper-exploitation.md#path-hijack-of-a-relative-system-command)

## ctf-pwn-2026-11-25-realloc-failure-turns-a-fill-loop-into-an-absolute-write - Realloc failure turns a fill loop into an absolute write
- Evidence / verification status: verified; observed_output: The overwritten strcmp executed the supplied cat command and printed the local marker; the same input without the GOT overwrite did not execute it.
- Promoted to: [failed-realloc absolute-write variant](../../../ctf-pwn/heap-techniques.md#failed-realloc-fill-loop-absolute-write)

## ctf-pwn-2026-11-25-movfuscated-auth-constants-use-a-different-byte-order - Movfuscated auth constants use a different byte order
- Evidence / verification status: verified; observed_output: The 321n then imda suffix produced the execution message and the local marker after the sleep loop; the source-order suffix produced the invalid-permissions message.
- Promoted to: [movfuscated constant-order variant](../../../ctf-pwn/advanced-exploits.md#movfuscated-auth-constant-byte-order)

## ctf-pwn-2026-11-25-cve-2023-0386-overlayfs-fuse-copy-up-yields-suid-root - CVE-2023-0386 OverlayFS FUSE copy-up yields SUID root
- Evidence / verification status: verified; executed_payload: The copied-up payload ran with euid 0, wrote the root flag to a readable path, and created a SUID bash that confirmed euid=0(root).
- Promoted to: [OverlayFS copy-up variant](../../../ctf-pwn/kernel-techniques.md#cve-2023-0386-overlayfs-fuse-copy-up)

## ctf-pwn-2026-11-25-reuse-leave-ret-to-pass-win-arguments-from-a-fake-frame - Reuse leave ret to pass win arguments from a fake frame
- Evidence / verification status: verified; executed_payload: The local binary compiled from the provided source spawned /bin/sh through the fake-frame chain; sending a cat command returned the local proof file marker and the DONE sentinel, confirming command execution without reading the challenge flag file.
- Promoted to: [fake-frame argument variant](../../../ctf-pwn/rop-and-shellcode.md#fake-frame-arguments-via-leaveret)

## ctf-pwn-2026-11-25-positional-hn-writes-overwrite-a-global-through-a-stack-buff - Positional hn writes overwrite a global through a stack buffer
- Evidence / verification status: verified; executed_payload: The locally compiled binary emitted 49,386 bytes of padding to stderr, exited 0, and its stdout contained the local proof marker after the Secret Flag message; a separate percent-p leak showed arg5 and arg6 contained the first two 8-byte buffer chunks.
- Promoted to: [dprintf positional %hn variant](../../../ctf-pwn/format-string.md#positional-hn-half-writes-to-a-global-dprintf-slot-5)

## ctf-pwn-2026-11-26-leaked-stack-address-printed-as-buf-minus-constant-ret2shell - Leaked stack address printed as buf minus constant ret2shellcode
- Evidence / verification status: verified; executed_payload: local x86-64 clone built from provided source printed SHELLCODE_RAN after exploit; three consecutive runs reproduced; leaked value plus 0x75 recovered buf and buf+72 recovered saved return slot; shipped aarch64 binary statically inspected but not executed.
- Promoted to: [adjusted stack leak ret2shellcode variant](../../../ctf-pwn/rop-and-shellcode.md#ret2shellcode-from-a-printed-adjusted-stack-address)

## ctf-pwn-2026-11-26-preserve-strcmp-gate-substring-while-overflowing-to-ret2win - Preserve strcmp gate substring while overflowing to ret2win
- Evidence / verification status: verified; executed_payload: Local executed payload preserved strcmp(buf+6, "Jaguars") plus its NUL, used saved-return offset 104 on x86-64, returned through a ret gadget to win, spawned /bin/sh, and printed PWNED_MARKER; three consecutive runs reproduced; compiled from provided source with -fno-stack-protector -no-pie; no target IP, credential, or flag stored.
- Promoted to: [strcmp-gate variant](../../../ctf-pwn/overflow-basics.md#preserve-a-strcmp-gate-while-overflowing-to-ret2win)

## ctf-pwn-2026-11-26-overwrite-adjacent-checked-int-to-bypass-magic-gate - Overwrite adjacent checked int to bypass magic gate
- Evidence / verification status: verified; executed_payload: Local clone of miami.c built with gcc -O0 + separate gets() shim on glibc 2.43 / gcc 15.2.0 (unmodified gcc -O0 build fails on implicit declaration of gets; glibc 2.43 removed gets). Unmodified input -> stdout 'Invalid credentials!'; payload b'A'*76 + b'\xde\xc0\x37\x13' + b'\n' -> 'Access granted...' then own local marker PWNED_MARKER_LOCAL_PROOF (read_flag prints CWD flag.txt); 3 consecutive runs byte-identical rc=0 empty stderr; disassembly: buf at rbp-0x50, checked int at rbp-0x4, cmp ...,0x1337c0de, no canary, PIE + NX + partial RELRO (none needed); verified no shellcode/ROP; no challenge flag.txt read/stored; no remote target.
- Promoted to: [adjacent-int gate variant](../../../ctf-pwn/overflow-basics.md#overwrite-an-adjacent-checked-int-magic-gate)

## ctf-pwn-2026-12-03-safe-linked-tcache-poison-without-a-heap-leak - Safe-linked tcache poison without a heap leak
- Evidence / verification status: verified; observed_output: Five fresh-ASLR runs of the final stdlib exploit printed sacred_antidote's banner and flag line; the team lead reproduced it once more independently. The exploit derives the tcache page dynamically and self-checks the derivation. Flag value intentionally omitted.
- Promoted to: [no-leak safe-linking variant](../../../ctf-pwn/heap-techniques.md#no-leak-safe-linked-tcache-poison-via-two-freed-chunks)

## ctf-pwn-2026-12-03-two-stage-srop-through-fixed-bss-when-no-shell-string-exists - Two-stage SROP through fixed BSS when no shell string exists
- Evidence / verification status: verified; executed_payload: Three fresh-ASLR runs against the provided binary produced an interactive shell; id showed the local account and cat proof.txt printed PWNED_LOCAL_PROOF. No challenge flag was present in the provided artifact and no remote endpoint was supplied, so no flag was read or stored.
- Promoted to: [two-stage BSS SROP counterexample](../../../ctf-pwn/rop-advanced.md#two-stage-srop-through-fixed-bss-without-a-shell-string)

## ctf-pwn-2026-12-03-resolve-static-glibc-ifunc-plt-calls-before-trusting-branch - Resolve static glibc IFUNC PLT calls before trusting branch logic
- Evidence / verification status: verified; observed_output: A one-byte wrong answer left the score at 0/4 and the final-answer attempt was rejected; four 12-byte dummy answers produced four pass messages, score 4/4, and the final-answer prompt in the same binary.
- Promoted to: [IFUNC PLT variant](../../../ctf-pwn/advanced.md#resolve-static-glibc-ifunc-plt-calls)

## ctf-pwn-2026-12-03-off-by-one-null-target-depends-on-request-alignment - Off-by-one null target depends on request alignment
- Evidence / verification status: verified; observed_output: gdb null write target 0x405090 versus next size field 0x405098 on the real binary; malloc_usable_size measurements above; dlsym returned NULL and free disassembly showed no hook reference; fuzzing produced no overlaps or aborts; no local or remote flag was available.
- Promoted to: [request-alignment variant](../../../ctf-pwn/heap-techniques.md#off-by-one-null-target-vs-malloc_usable_size-alignment)

## ctf-pwn-2026-12-04-warning-only-byte-filter-does-not-constrain-payload - Warning-only byte filter does not constrain payload
- Evidence / verification status: verified; observed_output: A payload with 0x20 at offset 0 printed the banned-byte warning and the loaded-anyway message, then returned to the win function; a payload with 0x20 at offset 150 printed no warning and also returned to the win function; 25-byte execve shellcode at the leaked buffer address ran and printed a marker. Sensitive values omitted.
- Promoted to: [warning-only filter variant](../../../ctf-pwn/overflow-basics.md#warning-only-byte-filter-does-not-constrain-the-payload)

## ctf-pwn-2026-12-04-house-of-water-leakless-heap-takeover-on-glibc-2-40 - House of Water leakless heap takeover on glibc 2.40
- Evidence / verification status: verified; executed_payload: The remote exploit returned a root shell and read the container user flag; a local replica succeeded and a successful remote run leaked the libc base after roughly 150 connections. Source: remote lab (challenge name withheld for redaction)
- Promoted to: [House of Water variant](../../../ctf-pwn/heap-techniques.md#house-of-water-leakless-heap-takeover-on-glibc-240)

## ctf-pwn-2026-12-04-custom-module-ioctl-overwrites-context-op-pointer - Custom module ioctl overwrites context op pointer
- Evidence / verification status: verified; executed_payload: The trigger ioctl produced a host uid=0 shell and read the host root flag; /proc/kallsyms confirmed the module op addresses. Source: remote lab (challenge name withheld for redaction)
- Promoted to: [module ioctl op-pointer variant](../../../ctf-pwn/kernel-techniques.md#custom-module-ioctl-context-op-pointer-overwrite)

## ctf-pwn-2026-12-04-eager-glob-dat-got-slots-leak-libc-before-first-call - Eager GLOB_DAT GOT slots leak libc before first call
- Evidence / verification status: verified; executed_payload: three fresh-ASLR local runs spawned /bin/sh after the printed system address was stored over atoi@GOT; readelf -r listed the slot as R_X86_64_GLOB_DAT and objdump showed the .plt.got stub jumping through it, confirming the printed value was an eagerly resolved libc address rather than a lazy stub.
- Promoted to: [GLOB_DAT leak variant](../../../ctf-pwn/advanced.md#eager-glob_dat-got-slots-leak-libc-before-first-call)

## ctf-pwn-2026-12-04-revived-freed-buffer-aliased-by-same-size-struct-yields-arbi - Revived freed buffer aliased by same-size struct yields arbitrary read and write
- Evidence / verification status: verified; executed_payload: the remote service spawned a shell through the fake FILE flush path, and reading the flag symlink printed the challenge flag (not stored); a local reproduction with Arch glibc 2.44 builds r50 and r83 also printed id output after the same payload
- Promoted to: [revive-alias variant](../../../ctf-pwn/heap-techniques-2.md#revived-freed-buffer-aliased-by-a-same-size-struct)

## ctf-pwn-2026-12-05-tail-jumping-menu-handler-overflow-fires-only-on-parent-retu - Tail-jumping menu handler overflow fires only on parent return
- Evidence / verification status: verified; executed_payload: The remote exploit sent the overflow, then chose the exit option; the ret2dlresolve ROP chain ran and printed the flag on three independent connections (specialist twice, lead once); a local gdb cyclic crash confirmed the saved RIP at buffer offset 0x98.
- Promoted to: [tail-jump epilogue variant](../../../ctf-pwn/overflow-basics.md#tail-jumping-menu-handler-fires-only-on-parent-return)

## ctf-pwn-2026-12-05-mid-run-seccomp-entry-re-entry-dies-on-pre-filter-syscalls - Mid-run seccomp entry re-entry dies on pre-filter syscalls
- Evidence / verification status: verified; observed_output: A local re-entry attempt after seccomp installation terminated with SIGSYS at alarm; the remote exploit that ended in _exit completed and printed the flag, and the lead reproduced it once.
- Promoted to: [seccomp entry re-entry variant](../../../ctf-pwn/rop-advanced.md#mid-run-seccomp-entry-re-entry-dies-on-pre-filter-syscalls)

## ctf-pwn-2026-12-23-negative-index-into-a-cpp-note-vector-gives-fake-object-read - Negative index into a Cpp note vector gives fake-object read and write
- Date: 2026-12-23
- Challenge type: C++ heap pwn with a signed index check missing its lower bound (std::vector of Note pointers)
- Symptom / obstacle: Set, Display and Delete compared the user index against std::ssize(vector) with a signed jge and no lower bound check, so a negative index read a pointer just before the vector buffer; Clang's vtable range check accepted only the four real class vtables, blocking arbitrary fake vtables.
- What failed and why: A naive fake object failed the vtable check; a RandomNote string_view pointer leaked nothing when the chunk layout made its +0x10 field overlap next->prev_size; old fastbin tricks did not apply on the modern glibc used for validation (tcache count 16, no legacy fastbins).
- What worked: Stored a fake DynamicNote in a FixedNote's 40-byte array and aimed a vector slot at it with index -99 from an SSO string buffer, turning Display into arbitrary read and Set Content into arbitrary write; filled tcache bins and used an oversized unsorted chunk to leak PIE, libc and heap pointers; then read libc environ, found the vector triple (begin, end, cap) at environ-0x160 to locate the frame, and overwrote main's saved RIP with ret; pop rdi; ret; cmd; system.
- Evidence / verification status: verified; observed_output: The exploit printed the local marker 5 out of 5 fresh-ASLR runs; with the marker file removed, the same ROP executed cat and printed No such file, proving code execution and that the marker came from the file. No outside help used.
- Generalizable rule and prerequisites: When menu handlers compare an index against vector size with a signed comparison, test negative indices: an OOB read of one pointer before a std::vector of object pointers selects any attacker-controlled pointer. Keep a genuine vtable to pass Clang's vtable range check, host fake objects in another object's inline array, and use libc environ plus the vector begin/end/cap triple to find the saved return address.
- Confirmed helpful uses:
  - 2026-12-24 | L3akCTF 2025 pwn Notes++ re-run under the real Ubuntu 24.04/glibc 2.39 Docker image | observed_output: The signed vector index to fake C++ object chain from the lesson transferred to glibc 2.39 after porting chunk sizes; five fresh-ASLR Docker runs printed the local marker through the ROP system call, and a control flag file changed the output

## ctf-pwn-2026-12-23-sse-only-validator-bypass-via-self-modifying-zero-filled-mma - SSE-only validator bypass via self-modifying zero-filled mmap tail
- Date: 2026-12-23
- Challenge type: JIT-style pwn: hex bytes validated with capstone (SSE1/SSE2 only, no explicit memory operand) then executed from a fixed RWX mmap
- Symptom / obstacle: The validator allowed only SSE1/SSE2 instructions with no CS_OP_MEM operand, banned MASKMOVDQU, limited the input to 0x200 bytes, then mmap'd a 0x1000-byte RWX page at 0x13370000, copied the code and called it while the flag sat in a file in the working directory.
- What failed and why: Seeking an SSE instruction with an implicit memory operand failed, and any explicit store or syscall was rejected by the validator.
- What worked: Observed the mapping is larger than the validated prefix so bytes after the code are zero-filled; with RAX aimed into that tail the zero bytes decode as repeated add byte ptr [rax], al. Set RAX to a future gate byte, let the add loop turn it into 0x53 (one-byte push rbx), and use SSE reg-only chains from the entry registers (R11=0x13370000, RAX=0) to compute values: a jmp rcx stub (ff e1) with an adjacent sh string, rcx=system@plt (0x4226d0), rbx=the stub address, rdi=E+2, rsp=E+8. The add loop then pushed the stub address so execution reached system('sh').
- Evidence / verification status: verified; observed_output: The accepted 349-byte payload of 81 SSE instructions (validator mirror: 0 CS_OP_MEM operands) launched a shell and printed the local TESTFLAG marker in 3 of 3 fresh-ASLR trials; a control run without flag.txt printed cat: flag.txt: No such file or directory. No outside help used.
- Generalizable rule and prerequisites: When a validator checks only the supplied code bytes but execution happens in a larger fixed RWX mapping, the zero-filled tail is attacker data: with a register pointing into it, 00 00 decodes as add byte ptr [rax], al and can rewrite a later byte into a one-byte push. Use SSE reg-only arithmetic from the entry register state to assemble addresses and a jmp stub, making the self-modification transfer control to a shell.
- Confirmed helpful uses:

## ctf-pwn-2026-12-24-glibc-2-39-tcache7-fastbin-consolidation-for-a-cpp-note-heap - glibc 2.39 tcache7 fastbin consolidation for a Cpp note heap port
- Date: 2026-12-24
- Challenge type: C++ heap pwn: porting a notes-manager exploit from glibc 2.43 (tcache 16) to glibc 2.39 (tcache 7 plus legacy fastbins)
- Symptom / obstacle: The exploit was developed on a host glibc 2.43 (tcache count 16, no legacy fastbins) while the challenge image is Ubuntu 24.04 with glibc 2.39 (libc BuildID 42c84c92e6f98126b3e2230ebfdead22c235b667); allocator behavior and offsets differ.
- What failed and why: Copying 2.43 sizing and offsets failed on 2.39: tcache count 16 and the absent-fastbin assumption broke the coalesce path, and a one-character digest typo in the image reference stopped the container from running.
- What worked: On the real image (glibc 2.39-0ubuntu8.4): fill tcache 0x30 and 0x20, free an adjacent 0x30 plus 0x20 pair into fastbins and trigger malloc_consolidate via a large getline to obtain a coalesced 0x50 smallbin chunk; a FixedNote taking it leaks the RandomNote phrase pointer (PIE) and the smallbin bk (libc + 0x203b60); largebin fd_nextsize gives heap; a fresh SSO DynamicNote aims vector index -57 at a fake DynamicNote using the PIE vtable at +0x8ca0. Offsets from the image libc: system 0x58750, environ 0x20ad58, ret 0x2882f, pop rdi 0x10f75b; vector triple at environ-0x160, saved RIP at V+0x30; retry if an ASLR address byte is a getline terminator.
- Evidence / verification status: verified; observed_output: Five fresh-ASLR Docker runs printed the local marker; changing the flag file changed the printed output; ldd and dpkg showed glibc 2.39-0ubuntu8.4; the image libc was extracted with the docker helper and its sha256 matched the shipped image. No outside help used.
- Generalizable rule and prerequisites: When porting a heap exploit by glibc version, re-derive tcache and fastbin specifics from the image libc (2.39 still has legacy fastbins and 7 tcache entries, unlike newer 16-entry builds): use fastbin consolidation through malloc_consolidate to craft a smallbin chunk for PIE and libc leaks. Extract the image libc with the docker helper and compute offsets from its BuildID.
- Confirmed helpful uses:

## ctf-pwn-2026-12-24-kmalloc-1k-fault-handler-off-by-one-reads-a-pipe-buffer-page - kmalloc-1k fault-handler off-by-one reads a pipe_buffer page pointer
- Date: 2026-12-24
- Challenge type: Kernel pwn: miscdevice mmap fault handler with an off-by-one over a 128-entry kmalloc-1k page array
- Symptom / obstacle: dev_vma_fault checks pgoff > pagecount instead of >=, so pgoff=128 reads pages[128] past the 128-entry kmalloc-1k array and treats the next 8 bytes as a struct page pointer; the attacker must control that neighbour and turn it into a write to a privileged file page.
- What failed and why: Random kmalloc-1k neighbours left pages[128] pointing at unrelated data and crashed; freeing pipes at random left holes across slab boundaries so the neighbour slot was not a live pipe_buffer entry.
- What worked: Sprayed kmalloc-1k with pipe ring arrays (first field is pipe_buffer[0].page), freed every 16th pipe so each hole sits inside an otherwise-full slab, and opened 32 /dev/challenge fds until cfd[8] landed at slot 0 of a hole slab (confirmed by kcore marker correlation for cfd[6..10]). pages[128] then read the live slot-1 pipe's page pointer, a page of /bin/busybox at file offset 0x7000. Faulting pgoff=128 mapped that page writable; wrote 172 bytes of 32-bit shellcode (setuid(0), getuid/geteuid check, open/read/write /root/flag) at the entry offset and execve'd /bin/busybox, whose setuid bit made the loader jump to the patched entry and print the root-only marker.
- Evidence / verification status: verified; observed_output: 32 of 32 fresh-boot auto-run trials printed the injected root-only marker; the negative control at the uid-1000 console could not read /root/flag; kcore correlation confirmed the device fd-to-slot mapping. No outside help used.
- Generalizable rule and prerequisites: An off-by-one pgoff check in a fault handler over a kmalloc-1k pointer array is a page-pointer read primitive. Groom the next kmalloc-1k slot with pipe_buffer arrays, free every 16th pipe so holes stay in-slab, pick the device fd landing at slot 0, then map the leaked page writable and patch a setuid binary's entry page with shellcode before exec.
- Confirmed helpful uses:

## ctf-pwn-2026-12-25-rol-verifier-range-bug-overflows-a-bpf-stack-spill-to-kernel - ROL verifier range bug overflows a BPF stack spill to kernel read-write
- Date: 2026-12-25
- Challenge type: Pwn: hard kernel challenge adding a BPF ROL instruction with unsound verifier range tracking plus noisy interpreter logging
- Symptom / obstacle: The patched kernel adds a BPF ROL opcode and runs unprivileged BPF as uid 1000 inside QEMU with SMEP/SMAP and KASLR; the goal is root or reading root-only flag.txt. Straight map OOB access was blocked by the verifier, and userspace had no direct pointer leak.
- What failed and why: Treating the new instruction as a sound ALU operation and attempting ordinary bounded pointer arithmetic failed because the verifier rejected out-of-bounds accesses. The missing steps were turning the mis-bounded scalar into a helper-length overflow rather than an immediate map access, and locating the debug register leak.
- What worked: The ROL range code rotates only interval endpoints. Constraining a scalar to [0, 0x80000000] and rotating by 1 made the verifier infer [0,1] while runtime values reached 0xe0..0xe1. After +1 the verifier saw [1,2]; passing that scalar as ARG_CONST_SIZE to bpf_skb_load_bytes with destination fp-0x100 wrote 225 attacker bytes over a spilled PTR_TO_MAP_VALUE at fp-0x28. Reloading the spill yielded a verifier-typed map-value pointer containing an arbitrary kernel address, giving arbitrary 64-bit read/write. The supplied kernel logs every interpreted instruction and all BPF registers via printk; with dmesg_restrict=0 the exploit read dmesg to leak the map pointer and FP, read map->ops for the KASLR slide (matching the panic Kernel Offset), overwrote modprobe_path with a /proc/<pid>/exe path, and triggered request_module via unregistered socket families/protocols; the re-executed exploit as root chmodded flag.txt, which the parent then read.
- Evidence / verification status: verified; observed_output: Against the supplied bzImage and an initramfs repacked with the real 47-character oracle flag at root-owned /flag.txt mode 0400, the exploit booted to the uid-1000 shell and printed the real flag after 3.37s; the 47-char candidate hashed to flag.sha256. Earlier runs covered 27-byte and 47-byte dummy flags, root-owned /home/user, and six fresh boots where the leaked slide matched the panic Kernel Offset. No outside help used.
- Generalizable rule and prerequisites: For a new eBPF ALU instruction, inspect whether the verifier's interval transform is non-monotonic (e.g. rotate applied only to endpoints), producing a strict under-approximation. Convert the mis-bounded scalar into a helper ARG_CONST_SIZE length for bpf_skb_load_bytes (or similar copy helper) so the larger runtime length overflows a stack slot holding a spilled pointer; reloading that slot yields verifier-typed arbitrary kernel read/write. If dmesg_restrict is 0 and the interpreter logs registers, use dmesg to leak map/stack pointers and derive KASLR from map->ops before overwriting modprobe_path and triggering request_module.
- Confirmed helpful uses:

## ctf-pwn-2026-12-25-v8-worker-scavenge-fake-map-tiling-covers-semispace-parity - V8 worker scavenge fake-map tiling covers semispace parity
- Date: 2026-12-25
- Challenge type: Pwn: hard V8 d8 sandbox challenge with raw cross-isolate HeapObject passing and a hidden native Flag object that reads flag.txt when internal field 0 matches a magic Smi
- Symptom / obstacle: The exploit must give a main-isolate string a forged Map so a native function's slow internal-field path reads controlled memory. A d8 worker receives the raw address and its scavenger copies the main-owned string, overwriting its map word with a forwarding pointer F=(C-V)/2 that main then treats as a compressed Map pointer. Tiling one FixedDoubleArray with the fake-map pattern worked only about 95% per run; failures kept the same F mod 32 but placed F just beyond the array.
- What failed and why: Phase sweeps could not remove the ~5% failure because the failing F was still congruent to the working tile phase. Cores from failures showed F was exactly 0x20000 higher than the common value, matching a 0x40000 difference in the worker copy address from semispace parity. Adding a second tiled array or extra allocations before the Worker changed the worker new-space placement and moved F off the tile.
- What worked: Read V's map word from failure cores and identified the two parity values F and F+0x20000. Shrunk the tiled FixedDoubleArray from 0x10000 to 0xfffd doubles so its data ended exactly on the 0x40000 page boundary at cage offset 0x200000; that moved the worker semispace base down by 0x40000 so both parity outcomes 0x1c6a98 and 0x1e6a98 landed inside the same phase-31 tile. The final 4096-byte payload succeeded in 500/500 direct d8 runs and 260/260 runs through the supplied run.py harness. Temporarily replacing the local flag.txt content changed the printed value on the next run, and restoring it changed the output back, proving the native initializer read the file at runtime.
- Evidence / verification status: verified; executed_payload: final 4096-byte payload printed the runtime flag line in 500/500 direct d8 runs with a 16-character script path and in 260/260 run.py trials; swapping the local flag.txt content changed the printed result and restoring it restored the original result. No outside help used.
- Generalizable rule and prerequisites: When a scavenger copies a foreign young object and leaves F=(copy_addr-obj_addr)/2 as a compressed map pointer, enumerate the worker semispace parity values (they differ by half the semispace size and can share the same mod-tile phase) and size or reposition one phasematched fake-map backing store to contain all of them; ending the backing store at a page boundary is one way to move the worker semispace base.
- Confirmed helpful uses:

## ctf-pwn-2026-12-25-global-depth-counter-plus-reset-local-stack-pointer-forges-s - Global depth counter plus reset local stack pointer forges system command
- Date: 2026-12-25
- Challenge type: Pwn: static not-stripped C playbook-manager menu binary with a global nesting depth, a per-call local pointer into a stack array, and a fixed global step array
- Symptom / obstacle: The menu lets someone build, delete, and run playbook step trees; commands are allowlisted by strcmp (date, sleep 1, ls) and run with system(). A per-call local struct holds line and word buffers, soft_buf_limit, and an int stack[10] with a pointer sp, while nesting_depth is a separate global that persists across playbook sessions. The goal is to make execute() call system() with an arbitrary command that reads /flag.
- What failed and why: Searching for a direct overflow in the input parser failed because fgets used soft_buf_limit = 251 and each line was bounded; step fanout was capped at 10 and nesting was checked against MAX_NESTING_DEPTH. The command validator rejected anything except date, sleep 1, and ls.
- What worked: Ended one new_playbook session with 9 unbalanced STEPs so the global nesting_depth stayed 9. In the next session s.sp was reinitialized to stack[0], so two ENDSTEPs moved it to stack[-2] while nesting_depth remained >= 0; a STEP then wrote a freshly allocated playbook id into stack[-1], which is soft_buf_limit. Preallocating 610 nodes made that id 612, so fgets accepted a 576-byte line. The note: handler then did an unchecked strcpy into the 512-byte steps[id].buf, overflowing into steps[id+1].type (set to 0x41414143, allocated|cmd) and steps[id+1].buf ('/bin/cat /flag'). Running step 613 skipped validate_command and executed system('/bin/cat /flag'); stdout was unbuffered, so the flag printed before the following invalid-id exit.
- Evidence / verification status: verified; observed_output: Against the unmodified binary in a mock-root bwrap environment with the real 40-character flag at /flag: work/exploit.py returned rc 0 in about 0.03s and printed the 40-character flag whose SHA-256 matched flag.sha256; the same run reported soft_buf_limit=612 and victim=613. The raw payload.bin also produced the same flag in repeated mock-root runs; disassembly confirmed the stack layout, sp reset, global nesting_depth, unchecked strcpy, and the system call. No outside help used.
- Generalizable rule and prerequisites: When a per-call local pointer is reset while its bounds or depth counter is global, leave the counter at its maximum and use the opposite operation to move the pointer onto an adjacent scalar such as the fgets size field. Enlarge that size by controlling an allocation index, then overflow an unchecked strcpy into a fixed global record array so the adjacent record gains allocated and command type bits plus a controlled command buffer for system(). Index-based records make the exploit independent of PIE and ASLR.
- Confirmed helpful uses:

## ctf-pwn-2026-12-25-dead-if-block-orders-restricted-co-names-and-dir-output-buil - Dead if block orders restricted co_names and dir output builds filenames
- Date: 2026-12-25
- Challenge type: Pwn: CPython 3.12 service that compiles stdin source into a restricted CodeType, permutes the cached small-int digits via ctypes, and limits co_names to eight entries
- Symptom / obstacle: The service replaced the compiled code object's co_names with a fixed 8-entry tuple (p, dir, __iter__, f, __next__, print, open, read), set co_consts to (None,), cleared varnames, and then shuffled the digit values of cached small ints 1..255 via ctypes. The submitted source had to expose the right names and construct the filename 'flag' without normal string constants, integer literals, or arithmetic, and print the flag before interpreter shutdown.
- What failed and why: Using integer literals, len(), range loops, or normal string constants failed because small-int values were randomized after compilation and the restricted co_consts/co_names made the bytecode indexes resolve to None or the wrong names. Directly assigning names at module level also populated co_names in the wrong order.
- What worked: Wrapped dead name assignments in an if None: block; CPython 3.12 compiles that body to a NOP but still records co_names in first-occurrence order. Because assignment emits its RHS first, chained dead assignments (dir = p; __iter__ = dir; ...; read = open) seeded co_names exactly as (p, dir, __iter__, f, __next__, print, open, read). The live code used no integer literals or arithmetic (only None), avoiding the shuffled small-int cache. It used dir(print) (deterministic) with iter() and next() via the seeded names to extract characters from names such as __format__, __call__, and __ge__, concatenated them into the string 'flag', then called f = open('flag'); p = f.read(); print(p). The flag printed before the process eventually segfaulted during interpreter shutdown from the corrupted small-int cache.
- Evidence / verification status: verified; observed_output: Ran the 1147-byte, 59-line exploit_input.txt against the unmodified publish/bad.py in the ctf-py312 Docker image (Ubuntu 24.04, Python 3.12.3) as uid 1000 with PYTHONUNBUFFERED=1. With the real 42-character flag: both a 42-byte flag file and a deployment-layout 43-byte flag file (flag plus newline) produced a 42-character line immediately after the prompt whose SHA-256 matched flag.sha256; stderr was empty and the flag printed before the expected exit code 139. With dummy flags the harness matched 10/10 trials in 0.34-0.44s. No outside help used.
- Generalizable rule and prerequisites: For CPython challenges that restrict co_names/co_consts and shuffle small ints, use dead code under an if None: block to populate co_names in a chosen first-occurrence order (assignment emits its RHS first), avoid integer literals and arithmetic so shuffled small-int values do not matter, and derive needed strings from deterministic dir() output using iterator protocols rather than indexing. Print the flag with unbuffered stdout before interpreter shutdown can crash on the corrupted cache.
- Confirmed helpful uses:
