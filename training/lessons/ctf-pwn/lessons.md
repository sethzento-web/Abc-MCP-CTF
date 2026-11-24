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
