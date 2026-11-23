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
