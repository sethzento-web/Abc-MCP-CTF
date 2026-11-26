# ctf-pwn lessons

## ctf-pwn-2026-11-24-return-address-leak-finds-the-overflow-offset - Return-address leak finds the overflow offset
- Date: 2026-11-24
- Challenge type: 32-bit stack ret2win with a diagnostic return-address leak
- Symptom / obstacle: gdb and cyclic-pattern tooling were unavailable; the saved return address had to be located without a debugger.
- What failed and why: Assuming a fixed offset without checking would be brittle, and no cyclic pattern generator was installed.
- What worked: Send A*n followed by a distinct 4-byte marker (BBBB) for increasing n. The program prints the saved return address after gets; when the printed value becomes 0x42424242, n is the exact offset. Overwrite that position with the little-endian address of the win function and send the payload; win executes and reads the local flag file.
- Evidence / verification status: verified; executed_payload: the printed return address changed to 0x42424242 at n=44, and the ret2win payload executed the win function and printed the local test flag
- Generalizable rule and prerequisites: When a binary leaks its saved return address after input, place a distinct 4-byte marker after increasing padding and watch the leak to find the offset; then overwrite it with the target address. This avoids gdb or cyclic-pattern tooling.
- Confirmed helpful uses:

## ctf-pwn-2026-11-24-setuid-getuid-drop-leaves-saved-setuid - Setuid getuid drop leaves saved setuid
- Date: 2026-11-24
- Challenge type: Setuid C helper with a misleading privilege drop before a buffer overflow
- Symptom / obstacle: The helper called setuid(getuid()) before the overflow. Executing a normal shell after the overflow dropped to the real user, so reading the file owned by the setuid user failed.
- What failed and why: Assuming setuid(getuid()) fully dropped privileges and that exec'ing a shell would retain the effective UID; the shell ran as the real user and the protected file read was denied.
- What worked: Because the process was unprivileged, setuid(getuid()) changed the effective UID but left the saved setuid at the file owner. Shellcode that called setresuid(file_owner, file_owner, file_owner) successfully set all three IDs, and the subsequent shell read the protected credential.
- Evidence / verification status: verified; observed_output: After the helper's setuid call, shellcode calling setresuid with the file-owner UID succeeded and the shell read the protected credential; the same exploit without setresuid ran as the real user and was denied.
- Generalizable rule and prerequisites: setuid(getuid()) in an unprivileged setuid helper may change only the effective UID while the saved setuid remains the file owner; try setresuid(owner,owner,owner) before assuming the privilege drop is complete. Prerequisite: the process lacks CAP_SETUID and the saved setuid still names the owner.
- Confirmed helpful uses:

## ctf-pwn-2026-11-24-inherited-sig-ign-defeats-post-overflow-raise-sigterm - Inherited SIG_IGN defeats post-overflow raise SIGTERM
- Date: 2026-11-24
- Challenge type: Setuid C helper with a post-copy length check that raises SIGTERM
- Symptom / obstacle: Overflowing the buffer made strlen(buf) exceed the limit, and the program called raise(SIGTERM) before returning, so the overwritten return address was never used.
- What failed and why: A direct overflow with a return address always produced a string length above the check threshold, so raise terminated the process before the return.
- What worked: Set SIGTERM to SIG_IGN in the parent process before executing the helper. Ignored signal dispositions are inherited across exec, so raise(SIGTERM) became a no-op, the function returned, and the overwritten return address executed shellcode as the file owner.
- Evidence / verification status: verified; observed_output: A direct exploit died at the signal before returning; with the parent ignoring SIGTERM, the same payload survived the check and executed shellcode as the file owner, which read the protected credential.
- Generalizable rule and prerequisites: If a binary calls raise(SIGTERM) after a copy or overflow check, set SIGTERM to SIG_IGN in the parent before exec; ignored dispositions survive exec and neutralize the check. Prerequisite: the check runs after the overflow and the signal is not blocked or reset by the program.
- Confirmed helpful uses:

## ctf-pwn-2026-11-24-self-referential-source-pointer-in-copy-loop-overflow - Self-referential source pointer in copy-loop overflow
- Date: 2026-11-24
- Challenge type: Setuid C helper with a byte-copy loop and an adjacent source pointer
- Symptom / obstacle: The copy loop wrote into a 20-byte buffer and read from a source pointer stored immediately after it. Overflowing the buffer overwrote that pointer, so the loop began reading from an invalid address instead of the rest of the input.
- What failed and why: Pointing the overwritten source pointer at a second-stage address did not work: the loop overwrites the pointer one byte at a time, so after the first byte subsequent reads use a partially corrupted pointer.
- What worked: Set the four bytes at the pointer offset to the original source pointer, the address of the input string. Each partial byte write then leaves the pointer unchanged, so the loop continues reading the original payload and can copy over the saved return address and shellcode. The original stack address was brute-forced over a small range because it was not leaked.
- Evidence / verification status: verified; observed_output: With the self-referential pointer, the copy completed and shellcode ran as the file owner; a second-stage pointer value produced a shell as the real user instead.
- Generalizable rule and prerequisites: If a copy loop's source pointer is adjacent to the destination buffer, a linear overflow overwrites it byte by byte; set the overwritten pointer back to its original value so partial writes are idempotent, then continue the overflow with the saved return address and payload. Brute-force the original stack pointer if it is not leaked.
- Confirmed helpful uses:

## ctf-pwn-2026-11-24-path-hijack-of-a-relative-command-in-a-setuid-helper - PATH hijack of a relative command in a setuid helper
- Date: 2026-11-24
- Challenge type: Setuid C helper calling system() with a relative command name
- Symptom / obstacle: The helper built a command with system("touch <pid>") and then slept for a long time. The filename was predictable, but symlink races and waiting for the sleep were impractical.
- What failed and why: Replacing the generated file with a symlink and waiting for the later cat was too slow; the helper also unlinked non-regular files before invoking the command.
- What worked: Created a writable directory containing an executable script named touch that read the protected credential, prepended that directory to PATH, and ran the helper. The helper's system() call resolved touch from PATH and executed the script as the setuid file owner, printing the credential immediately. A timeout/kill stopped the subsequent sleep.
- Evidence / verification status: verified; observed_output: With the writable directory prepended to PATH, the helper executed the injected touch script, which printed the next level credential; without the PATH change the helper created a normal file and slept.
- Generalizable rule and prerequisites: When a setuid binary calls system() with a command name that is not an absolute path, prepend a writable directory containing a same-named executable to PATH; system() inherits PATH and executes the script as the file owner. Prerequisite: the environment is not sanitized and the helper does not use an absolute command path.
- Confirmed helpful uses:

## ctf-pwn-2026-11-25-realloc-failure-turns-a-fill-loop-into-an-absolute-write - Realloc failure turns a fill loop into an absolute write
- Date: 2026-11-25
- Challenge type: Heap clone-array manager using realloc, a global pointer/count pair, and clone fields parsed as decimal floats
- Symptom / obstacle: The only write primitive was the clone-fill loop after a failed realloc. The target was a GOT entry holding a libc function, and the replacement pointer's low 32 bits could not be supplied through the integer ID field.
- What failed and why: Requesting the oversized allocation from an empty array made realloc return NULL and the loop start at index 0, writing to address 0. Reading the process maps before the exec completed selected the shell's libc base, so the computed float inputs targeted the wrong address.
- What worked: Allocated a first batch equal to target/stride so old_count made the first post-failure write land on the global pointer/count pair. Requested an allocation beyond the memory limit so realloc failed and the global became NULL; the clone written at the target set the pointer to the GOT-adjacent address and the count to 1 via a denormal float whose stored bits were 1, exiting the loop. A second edit modified only the weight field at the function's GOT slot; the decimal float was chosen so the fixed multiplication stored exactly the low 32 bits of system. The high 32 bits already matched libc, so the next strcmp call executed system with the supplied line.
- Evidence / verification status: verified; observed_output: The overwritten strcmp executed the supplied cat command and printed the local marker; the same input without the GOT overwrite did not execute it.
- Generalizable rule and prerequisites: When a failed realloc assigns NULL to a global array pointer and the fill loop writes ptr[i] fields at i*stride, the loop becomes an absolute write: set the pre-failure count to target/stride so the first post-failure write lands on the target, and corrupt the count to exit. Fields parsed as floats can act as raw 32-bit stores when decimal inputs are chosen so the post-conversion bits equal the target.
- Confirmed helpful uses:

## ctf-pwn-2026-11-25-movfuscated-auth-constants-use-a-different-byte-order - Movfuscated auth constants use a different byte order
- Date: 2026-11-25
- Challenge type: Movfuscated 32-bit binary with a 40-byte read into a 32-byte buffer and an authentication check on two adjacent constants
- Symptom / obstacle: The C source declared two little-endian constants in one order, but the movfuscated binary's VM stack expected the two constants in reversed order and one of them byte-swapped. The source-order suffix failed authentication.
- What failed and why: Sending the source-order suffix imda then n123 failed. Trying the reversed constant order with the source byte orders also failed; the binary reported invalid permissions and never reached the command execution.
- What worked: Searched the movfuscated image for the constant byte sequences, found imda and 321n, and sent a 32-byte command followed by 321n then imda. The binary printed the execution message, slept through its dots, and ran the command, which printed the local marker.
- Evidence / verification status: verified; observed_output: The 321n then imda suffix produced the execution message and the local marker after the sleep loop; the source-order suffix produced the invalid-permissions message.
- Generalizable rule and prerequisites: In a movfuscated binary, adjacent authentication constants may be stored in reversed or byte-swapped order relative to the C source. Search the image for the constant byte sequences and test the arrangements at the overflow offset before assuming the source's little-endian declaration order.
- Confirmed helpful uses:

## ctf-pwn-2026-11-25-cve-2023-0386-overlayfs-fuse-copy-up-yields-suid-root - CVE-2023-0386 OverlayFS FUSE copy-up yields SUID root
- Date: 2026-11-25
- Challenge type: Linux kernel local privilege escalation via OverlayFS copy-up
- Symptom / obstacle: The host ran a pre-fix mainline 5.15 kernel, the account had no sudo rights, and SUID and capability enumeration found no intended escalation path.
- What failed and why: sudo required a password and the account was not in sudoers; the public PoC FUSE helper also failed when its mount parent did not exist.
- What worked: With unprivileged user namespaces and FUSE available, pre-create the FUSE mount parent, run the FUSE helper serving a SUID root payload as the overlay lower layer in the background, then run the overlay trigger. Copy-up places the file in the upper layer owned by root, and executing it gives euid 0. Replace the interactive shell payload with a non-interactive one that copies /root contents and creates a SUID bash for remote sessions.
- Evidence / verification status: verified; executed_payload: The copied-up payload ran with euid 0, wrote the root flag to a readable path, and created a SUID bash that confirmed euid=0(root).
- Generalizable rule and prerequisites: On kernels before the CVE-2023-0386 fix with unprivileged user namespaces enabled, use the OverlayFS FUSE copy-up exploit: pre-create the FUSE mount parent, serve a SUID root payload through FUSE as the lower layer, trigger copy-up as an unprivileged user, and execute the copied-up file. Prerequisites: FUSE, overlayfs in user namespaces, and a build toolchain; use a non-interactive payload over remote exec.
- Confirmed helpful uses:

## ctf-pwn-2026-11-25-reuse-leave-ret-to-pass-win-arguments-from-a-fake-frame - Reuse leave ret to pass win arguments from a fake frame
- Date: 2026-11-25
- Challenge type: 64-bit non-PIE stack overflow with a two-argument win function and no usable pop rdi or pop rsi gadgets
- Symptom / obstacle: The win function required edi=0x31337 and rsi pointing to '/bin/sh'. The binary had no pop rdi or pop rsi gadget, NX blocked shellcode, and the 100-byte read limit made a long ROP chain impractical.
- What failed and why: A plain ret2win only controls RIP, so stack arguments after the return address never reached edi or rsi. Adding a pop rbp gadget plus a separate ret for alignment pushed the chain over the 100-byte read, and the truncated chain crashed.
- What worked: Overwrote the saved RBP at offset 64 with a pointer to a fake frame inside the buffer and the saved RIP at offset 72 with the win comparison after its prologue. The vulnerable function's own leave;ret loaded the fake RBP and returned into win, which read the first argument from [rbp-4] and the second from [rbp-0x10]. The fake frame held 0x31337, a pointer to the .rodata '/bin/sh' string, a dummy RBP, and a return address, all within an 80-byte payload.
- Evidence / verification status: verified; executed_payload: The local binary compiled from the provided source spawned /bin/sh through the fake-frame chain; sending a cat command returned the local proof file marker and the DONE sentinel, confirming command execution without reading the challenge flag file.
- Generalizable rule and prerequisites: When a ret2win target takes arguments but the binary lacks pop rdi and pop rsi gadgets, check whether the vulnerable function ends in leave;ret: overwrite the saved rbp with a fake frame inside the buffer, return to the target just after its prologue, and place the arguments at [rbp-4] and [rbp-0x10] with a dummy rbp and return address at [rbp] and [rbp+8]. Keep the payload within the read length and use a .rodata string pointer instead of a second stack address when possible.
- Confirmed helpful uses:

## ctf-pwn-2026-11-25-positional-hn-writes-overwrite-a-global-through-a-stack-buff - Positional hn writes overwrite a global through a stack buffer
- Date: 2026-11-25
- Challenge type: 64-bit non-PIE format string in dprintf with a stack buffer and a global secret_key compared to a large constant
- Symptom / obstacle: The target was a 32-bit global value equal to 0x1337c0de. A single percent-n write would need about 322 million output characters, and 64-bit target addresses contain null bytes that truncate a C format string when placed first.
- What failed and why: A single percent-n conversion with a huge width was impractical. Placing the target address at the start of the format string terminated it at the first null byte before the specifiers. Mixing non-positional width conversions with positional writes was unnecessary and fragile.
- What worked: Confirmed with a percent-p leak that the 88-byte stack buffer overlaps the variadic stack area, with arg5 equal to buffer offset 0 and arg6 to offset 8. Placed two 8-byte pointers at offsets 40 and 48, referenced as arg10 and arg11, and used %10$4919c%10$hn to write 0x1337 to secret_key+2, then %11$44455c%11$hn to reach 0xc0de and write the low half at secret_key. The 56-byte payload stayed under the 87-byte read, and the program called read_flag and printed the local proof.
- Evidence / verification status: verified; executed_payload: The locally compiled binary emitted 49,386 bytes of padding to stderr, exited 0, and its stdout contained the local proof marker after the Secret Flag message; a separate percent-p leak showed arg5 and arg6 contained the first two 8-byte buffer chunks.
- Generalizable rule and prerequisites: When a 64-bit format string buffer overlaps the variadic stack slots, confirm the slot mapping with a percent-p leak, place 8-byte target pointers after the specifiers at aligned offsets so null bytes do not truncate earlier conversions, and use positional %hn half-writes to set a 32-bit global in two counts. For dprintf the first stack variadic argument is slot 5, and the slot index is 5 plus offset divided by 8; keep the whole payload within the read size.
- Confirmed helpful uses:

## ctf-pwn-2026-11-26-leaked-stack-address-printed-as-buf-minus-constant-ret2shell - Leaked stack address printed as buf minus constant ret2shellcode
- Date: 2026-11-26
- Challenge type: 64-bit non-PIE stack buffer overflow via unbounded gets with executable stack and no stack canary; target prints a stack address adjusted by a fixed constant before reading input; no win function.
- Symptom / obstacle: No win or ret2libc target exists and the saved-return slot must be hit exactly; the printed leak is buf minus a constant, not buf itself; the shipped artifact is statically linked aarch64 and this host cannot run it (no qemu-aarch64, no root to install it, no container runtime).
- What failed and why: Could not execute the shipped aarch64 binary in this environment; assuming the printed leak equals buf, or padding to the buffer end without adding back the printed constant and the saved-frame-pointer slot, would not place the return address correctly. The BBBB marker offset rule does not apply because the leak is a buffer address, not the saved return address.
- What worked: Read the provided C source; built a local x86-64 clone from it with gcc -std=gnu89 -O0 -fno-stack-protector -no-pie -z execstack; disassembly showed buf at rbp-0x40 with saved return at buf+72. Source and ELF inspection showed no canary, executable stack (GNU_STACK RWE), non-PIE, and the per the project README shipped build uses -static -z execstack -fno-stack-protector. Printed leak equals buf - 0x75 on this build, so buf = leak + 0x75. Sent 47-byte x86-64 syscall shellcode at buf offset 0, padded with filler to 72, overwrote saved return address with buf, read the printed leak before sending input over a pipe. The process printed the marker SHELLCODE_RAN; reproducible 3/3 runs. Local proof only; the source-shipped flag file was not read or stored; no remote judge.
- Evidence / verification status: verified; executed_payload: local x86-64 clone built from provided source printed SHELLCODE_RAN after exploit; three consecutive runs reproduced; leaked value plus 0x75 recovered buf and buf+72 recovered saved return slot; shipped aarch64 binary statically inspected but not executed.
- Generalizable rule and prerequisites: When a no-canary non-PIE target with executable stack prints a stack address as buf +/- K before an unbounded read into buf, recover buf by inverting K, compute saved-return as buf + buffer_size + saved_frame_pointer (8 on x86-64; confirm per architecture), place shellcode in buf, pad to the saved-return offset, and return to buf; architecture-specific shellcode bytes are required (x86-64 vs aarch64).
- Confirmed helpful uses:

## ctf-pwn-2026-11-26-preserve-strcmp-gate-substring-while-overflowing-to-ret2win - Preserve strcmp gate substring while overflowing to ret2win
- Date: 2026-11-26
- Challenge type: 64-bit non-PIE stack overflow via gets with a strcmp check on a subbuffer before return
- Symptom / obstacle: A strcmp gate runs after the unbounded read but before returning; padding that overwrites the required substring or its NUL terminator makes the target unreachable.
- What failed and why: Padding with a non-NUL byte immediately after the required substring makes strcmp compare a longer string and exit; a plain ret2win without satisfying the gate never returns.
- What worked: Place the required substring at its exact checked offset, put a NUL byte at the substring end, pad to the saved-return offset, then overwrite saved RIP with an optional ret gadget for 16-byte stack alignment followed by the win address. Verified on a locally built no-canary no-PIE clone from provided source: a shell spawned and printed a marker; 3/3 reproducible; no challenge flag read or stored; no remote judge.
- Evidence / verification status: verified; executed_payload: Local executed payload preserved strcmp(buf+6, "Jaguars") plus its NUL, used saved-return offset 104 on x86-64, returned through a ret gadget to win, spawned /bin/sh, and printed PWNED_MARKER; three consecutive runs reproduced; compiled from provided source with -fno-stack-protector -no-pie; no target IP, credential, or flag stored.
- Generalizable rule and prerequisites: If an unbounded read is checked by strcmp(subbuf, literal) before return, keep literal plus a NUL at the exact checked offset while padding to saved RIP; then overwrite saved RIP with [optional ret gadget] + <WIN>; verify no canary and known win address.
- Confirmed helpful uses:

## ctf-pwn-2026-11-26-overwrite-adjacent-checked-int-to-bypass-magic-gate - Overwrite adjacent checked int to bypass magic gate
- Date: 2026-11-26
- Challenge type: C stack overflow via gets() into a fixed buffer immediately before a stack-local int that a post-input if compares to an exact magic value; no win call, no shellcode
- Symptom / obstacle: An unbounded gets() writes into a fixed char buffer placed directly before a checked local int; defeating the gate needs setting that int to an exact 4-byte little-endian magic value, not code execution; the offset from buffer start to the int is not obvious from source order alone; the challenge gate runs after the read.
- What failed and why: Plain gcc -O0 on this toolchain fails: glibc 2.43 removed gets() and GCC 15 hard-errors on implicit declaration, so a local clone needs a separately linked gets() shim (source unmodified); original-target layout can shift, so a fixed source-order guess for the offset is fragile; guessing small offsets (e.g. buffer size 68, then 72, 64, 60) misses the adjacent int; checksec and gdb are unavailable; a stray newline byte would end gets early; shellcode/ROP are unnecessary.
- What worked: Read source; build local x86-64 clone from the provided C with gcc -O0 plus a separate gets shim file (do not modify challenge source); create own local marker file the binary would read (never read any challenge flag); empirically scan offset N sending b'A'*N + little-endian magic 0x1337c0de (bytes de c0 37 13) + b'\n', oracle = prints Access granted; verify against disassembly; N=76 works (68-byte buffer + 8-byte padding; checked int at buffer+76); unmodified input prints Invalid credentials; success prints Access granted then local marker; 3/3 consecutive identical runs.
- Evidence / verification status: verified; executed_payload: Local clone of miami.c built with gcc -O0 + separate gets() shim on glibc 2.43 / gcc 15.2.0 (unmodified gcc -O0 build fails on implicit declaration of gets; glibc 2.43 removed gets). Unmodified input -> stdout 'Invalid credentials!'; payload b'A'*76 + b'\xde\xc0\x37\x13' + b'\n' -> 'Access granted...' then own local marker PWNED_MARKER_LOCAL_PROOF (read_flag prints CWD flag.txt); 3 consecutive runs byte-identical rc=0 empty stderr; disassembly: buf at rbp-0x50, checked int at rbp-0x4, cmp ...,0x1337c0de, no canary, PIE + NX + partial RELRO (none needed); verified no shellcode/ROP; no challenge flag.txt read/stored; no remote target.
- Generalizable rule and prerequisites: Prerequisites: unbounded linear write (gets/read/memcpy with attacker length) into a stack buffer immediately before (lower address than) a stack-local integer that a post-input if compares to a known exact value, no stack canary in the way, no need to alter saved return. Send padding of length = empirically found offset (scan; confirm vs disassembly showing buffer and int frame offsets; do not trust source declaration order) + little-endian required value for the int width; no shellcode, no ROP, no address knowledge, so NX/PIE/RELRO are irrelevant; leave saved return intact; avoid newline/terminator bytes in padding; verify baseline failure output first; original binaries on other toolchains may shift offset, re-scan. Distinct from saved-return overwrite/ret2win (no code-address target) and from canary-aware valid-flag overwrite (no canary present) and from win-argument magic via ROP pop (checked int is in the same frame, not a win parameter).
- Confirmed helpful uses:
