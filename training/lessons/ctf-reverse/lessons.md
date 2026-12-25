# ctf-reverse lessons

## ctf-reverse-2026-11-24-python-keygen-with-sha-256-index-selection - Python keygen with SHA-256 index selection
- Evidence / verification status: verified; executed_payload: the reconstructed key passed check_key and the original script decrypted and executed the full version
- Promoted to: [Python keygen with SHA-256 index selection](../../../ctf-reverse/languages.md#python-keygen-with-sha-256-index-selection)

## ctf-reverse-2026-11-25-overlapping-immediate-stores-when-reconstructing-stack-strin - Overlapping immediate stores when reconstructing stack strings
- Date: 2026-11-25
- Challenge type: PIE ELF with an embedded expected string built from 64-bit immediate stores
- Symptom / obstacle: The expected input was not visible as one string. The compiler built it in stack slots with overlapping mov offsets, then subtracted one from each byte before strcmp.
- What failed and why: Concatenating the immediates in source order produced a candidate containing s1mp13 instead of s1mpl3, because the third eight-byte store overlapped the last four bytes of the second store. The binary rejected it.
- What worked: Read each store offset from the disassembly, mapped every immediate to its exact stack bytes, and dropped the bytes overwritten by the later store. After applying the subtract-one loop, the corrected string passed strcmp and the binary printed its success message.
- Evidence / verification status: unverified; source files not retained, not re-checked (pre-provenance cycle, audited 2026-11-26); observed_output: The corrected string produced the success message from the binary; the naive concatenation produced the failure message.
- Generalizable rule and prerequisites: When reconstructing an embedded stack string from multiple immediate stores, map each store to its exact stack offset and check for overlaps; a later store can overwrite part of an earlier one, so naive concatenation may be wrong. Replay the candidate against the checker after accounting for any post-processing loop.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-arithmetic-row-sums-reveal-row-major-grid-key - Arithmetic row sums reveal row-major grid key
- Date: 2026-11-25
- Challenge type: Keygen grid with row-sum constraints feeding a SHA-256/AES check
- Symptom / obstacle: A 5x5 grid key had several sum constraints and seemed to allow many permutations; brute-forcing the grid was infeasible.
- What failed and why: Assuming a complex magic square or enumerating row permutations did not produce the key.
- What worked: The row sums 15, 40, 65, 90, and 115 are an arithmetic progression matching five consecutive blocks of 1..25. The canonical row-major matrix passed every constraint, and its SHA-256 key decrypted the AES-CBC payload to the flag.
- Evidence / verification status: unverified; source files not retained, not re-checked (pre-provenance cycle, audited 2026-11-26); observed_output: Running the checker with the row-major matrix passed all constraints and decrypted the flag; the constraint equations matched exactly.
- Generalizable rule and prerequisites: When a grid key's row sums form an arithmetic progression, test the canonical row-major consecutive filling, or a simple shifted variant, before brute-force constraint solving; the intended key may be the ordered grid.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-sprintf-built-expected-string-uses-varargs-register-order - Sprintf-built expected string uses varargs register order
- Evidence / verification status: verified; observed_output: The register-order candidate produced Access Granted!, while the .rodata-address-order candidate produced Access Denied! in the same binary.
- Promoted to: [Sprintf-built expected string uses varargs register order](../../../ctf-reverse/patterns.md#sprintf-built-expected-string-uses-varargs-register-order)

## ctf-reverse-2026-11-25-packed-rand-outputs-truncate-at-the-destination-width - Packed rand outputs truncate at the destination width
- Evidence / verification status: verified; observed_output: The ctypes-composed candidate for the launch second printed the local marker, while a fixed guess printed the failure message from the same binary.
- Promoted to: [Packed rand outputs truncate at the destination width](../../../ctf-reverse/patterns.md#packed-rand-outputs-truncate-at-the-destination-width)

## ctf-reverse-2026-11-25-excel-per-character-neural-net-recovered-by-256-input-enumer - Excel per-character neural net recovered by 256-input enumeration
- Evidence / verification status: verified; observed_output: All 27 recovered printable characters produced output 1, the visible Z1 sum matched 27, and the resulting string was a coherent flag-format value.
- Promoted to: [Excel per-character neural net recovered by 256-input enumeration](../../../ctf-reverse/patterns-ctf-3.md#excel-per-character-neural-net-recovered-by-256-input-enumeration)

## ctf-reverse-2026-11-25-custom-rc4-like-chat-protocol-reversed-from-a-stripped-binar - Custom RC4-like chat protocol reversed from a stripped binary
- Evidence / verification status: verified; observed_output: Decrypting the captured login and chat payloads produced readable usernames, passwords, and chat text; one chat message contained the flag.
- Promoted to: [Custom RC4-like chat protocol reversed from a stripped binary](../../../ctf-reverse/patterns.md#custom-rc4-like-chat-protocol-reversed-from-a-stripped-binary)

## ctf-reverse-2026-11-25-can-over-json-telemetry-control-for-a-rover-simulation - CAN-over-JSON telemetry control for a rover simulation
- Evidence / verification status: verified; observed_output: Telemetry status became finished and the flag field was non-null after the control loop; the flag value was not stored.
- Promoted to: [CAN-over-JSON telemetry control for a rover simulation](../../../ctf-reverse/platforms.md#can-over-json-telemetry-control-for-a-rover-simulation)

## ctf-reverse-2026-11-25-invert-a-nibble-expansion-packer-by-pairing-output-bytes - Invert a nibble-expansion packer by pairing output bytes
- Evidence / verification status: verified; observed_output: Three inverse passes reduced 296 bytes to 148, 74, and 37 bytes, and the final inverse XOR/NOT produced a flag-format string with readable words; the flag value was not stored.
- Promoted to: [Invert a nibble-expansion packer by pairing output bytes](../../../ctf-reverse/patterns.md#invert-a-nibble-expansion-packer-by-pairing-output-bytes)

## ctf-reverse-2026-11-25-godot-net-exports-keep-game-logic-in-the-managed-dll - Godot .NET exports keep game logic in the managed DLL
- Evidence / verification status: verified; executed_payload: The decompiled client gave the exact signing key and request format; a replayed API session authenticated and returned server-side flags.
- Promoted to: [Godot .NET exports keep game logic in the managed DLL](../../../ctf-reverse/languages-platforms.md#godot-net-exports-keep-game-logic-in-the-managed-dll)

## ctf-reverse-2026-11-25-can-key-fob-rolling-code-leaks-its-key-and-window-counter - CAN key-fob rolling code leaks its key and window counter
- Evidence / verification status: verified; executed_payload: A forged immobiliser-disarm frame flipped the dashboard state, and the 256-command sweep unlocked the vehicle; the bus-fed flag field then contained the room flag.
- Promoted to: [CAN key-fob rolling code leaks its key and window counter](../../../ctf-reverse/platforms.md#can-key-fob-rolling-code-leaks-its-key-and-window-counter)

## ctf-reverse-2026-12-03-net-winforms-keygen-with-decoy-failure-handler - NET WinForms keygen with decoy failure handler
- Evidence / verification status: verified; observed_output: the reconstructed C# handler plus raw PE bytes reproduced a 32-character hexadecimal key whose XOR output was ASCII hex, while the failure function produced a non-hex taunt; the arithmetic constraints had one reachable solution.
- Promoted to: [NET WinForms keygen with decoy failure handler](../../../ctf-reverse/tools.md#net-winforms-keygen-with-decoy-failure-handler)

## ctf-reverse-2026-12-03-auto-vectorized-byte-transform-recovered-from-scalar-tail - Auto-vectorized byte transform recovered from scalar tail
- Evidence / verification status: verified; observed_output: The recovered 30-character input made the binary print Access Granted; a wrong 30-character input printed Access Denied in the same binary.
- Promoted to: [Auto-vectorized byte transform recovered from scalar tail](../../../ctf-reverse/patterns.md#auto-vectorized-byte-transform-recovered-from-scalar-tail)
- Confirmed helpful uses:
  - 2026-12-22 | practice drill: invert a per-byte affine-rotate-XOR checker | observed_output: the inverted candidate was printed accepted by the unmodified checker; changing the last byte printed rejected, and an exhaustive 0..255 preimage check was unique

## ctf-reverse-2026-12-04-post-check-certificate-keys-off-expected-buffer - Post-check certificate keys off expected buffer
- Evidence / verification status: verified; observed_output: the recovered access code was accepted and the binary printed a certificate string in the challenge flag format; an incorrect code printed the denial message from the same binary
- Promoted to: [Post-check certificate keys off expected buffer](../../../ctf-reverse/patterns.md#post-check-certificate-keys-off-expected-buffer)

## ctf-reverse-2026-12-04-ptrace-result-masks-expected-table-in-chained-xor-checker - Ptrace result masks expected table in chained XOR checker
- Evidence / verification status: verified; observed_output: the unmodified binary printed its access-granted message for the reconstructed 39-byte input and its denial message for a wrong input of the same length
- Promoted to: [Ptrace result masks expected table in chained XOR checker](../../../ctf-reverse/anti-analysis-ctf.md#ptrace-result-masks-expected-table-in-chained-xor-checker)

## ctf-reverse-2026-12-23-instrument-obfuscated-js-to-invert-a-dct-coefficient-shuffle - Instrument obfuscated JS to invert a DCT-coefficient shuffle exfil
- Evidence / verification status: verified; observed_output: Re-encoding the recovered payload with chal.js produced a file with the same sha256 as exfil.jpg and 0 differing DCT coefficients; the decoder matched all 21 known encoder outputs for payloads of 0 to 256 bytes and up to 17 chunks. No outside help used.
- Promoted to: [Instrument obfuscated JS to invert a DCT-coefficient shuffle exfil](../../../ctf-reverse/languages-platforms.md#obfuscated-nodejs-dct-coefficient-exfiltration-and-permutation-replay-l3akctf-2025-quantam-exfil)
- Confirmed helpful uses:
  - 2026-12-23 | L3akCTF 2025 rev I Did a Thing: obfuscated JS custom VM with source-hash anti-tamper | observed_output: Runtime instrumentation of VM dispatch and closures plus Buffer.from preload hooks recovered the cipher and timestamp, and byte-identical re-encryption with the unmodified script validated the result

## ctf-reverse-2026-12-23-preload-hook-for-self-hash-js-anti-tamper-and-mtime-key-brut - Preload hook for self-hash JS anti-tamper and mtime key brute
- Evidence / verification status: verified; observed_output: The timestamp hit produced a single printable flag-format plaintext; with Date.now and randomBytes fixed to the recovered values, the unmodified chal.js output matched cipher.txt byte for byte, and a simulation matched the original script on a control input. No outside help used.
- Promoted to: [Preload hook for self-hash JS anti-tamper and mtime key brute](../../../ctf-reverse/languages-platforms.md#vm-obfuscated-javascript-with-source-hash-anti-tamper-l3akctf-2025-i-did-a-thing)

## ctf-reverse-2026-12-24-apple-aea-archive-key-derivation-and-overwritten-metadata-re - Apple AEA archive key derivation and overwritten metadata recovery
- Evidence / verification status: verified; observed_output: The recovered cat segment was a valid 620x571 PNG and the rebuilt chunk HMAC matched the stored prologue tag; the flag plaintext decrypted and every AEA HMAC and the SHA-256 checksum passed. No outside help used.
- Promoted to: [Apple AEA archive key derivation and overwritten metadata recovery](../../../ctf-reverse/platforms.md#apple-aea-archive-key-derivation-and-overwritten-metadata-recovery)

## ctf-reverse-2026-12-24-python-hosted-pe-dll-checker-builds-callback-expressions - Python-hosted PE DLL checker builds callback expressions
- Date: 2026-12-24
- Challenge type: Reverse: Python script loading an embedded Windows PE DLL with exported Check functions and an eval callback table
- Symptom / obstacle: The Python wrapper extracted an embedded Windows PE DLL and passed ctypes callbacks into it: Check2 used a per-index callback returning password characters, while Check3/Check4 passed a callback table whose function evaluated wide expression strings built inside the DLL. The DLL could not be loaded by ctypes on Linux.
- What failed and why: Running the script natively on Linux raised an invalid ELF header when ctypes tried to load the DLL; assuming the enums or the visible encrypted flag blob were directly usable did not solve the check chain; static guessing of password positions without decoding the DLL's expression-building paths failed.
- What worked: Decompiled the DLL in Ghidra and reconstructed each check: Check1 compared byte 0 after XOR with a constant; Check2 used two callback calls to constrain positions 5 and 6; Check3 built ord(PASSWORD[i]) expression strings via a thread/format template and enforced equal/offset decimal digits plus one character check; Check4 RC4-decrypted embedded wide-expression blobs using a key formed from mutable global state bytes, then evaluated expressions such as int(KEY[0:4]) and ord(PASSWORD[9]); combining constraints produced the 12-character password. Finally reimplemented the DLL's RC4 KSA/PRGA in Python to decrypt the base64 flag payload and matched the SHA-256 oracle.
- Evidence / verification status: verified; observed_output: Ghidra decompilation exposed Check1..Check4 and Decrypt; Python reimplementation of the DLL's RC4 produced wide expression strings int(KEY[0:4]) and ord(PASSWORD[9]) from embedded blobs; constraint solving yielded a 12-character password; RC4-decrypting the base64 payload produced a readable flag-format plaintext whose SHA-256 matched the workspace oracle.
- Generalizable rule and prerequisites: When a Python script loads an embedded PE DLL and passes ctypes callbacks that evaluate strings built by the DLL, decompile the check exports, recover the format strings and RC4-obfuscated wide blobs keyed by global state, and reproduce the checks/decryption in Python instead of trying to load the PE on Linux. Prerequisites: exported check functions and a callback that evaluates expressions; verify the recovered candidate against the challenge oracle.
- Confirmed helpful uses:
  - 2026-12-25 | DUCTF 2025 bilingual: Python wrapper around an embedded Windows PE DLL with Check1-4 and a native Decrypt, statically reversed on Linux | observed_output: Following the lesson, statically reconstructed Check1-4 (ctypes callback-evaluated expression strings, RC4 blobs keyed from .data state) and recovered check-passing passwords; the RC4-decrypted FLAG blob gave a 61-char DUCTF flag whose SHA-256 matched flag.sha256

## ctf-reverse-2026-12-24-mingw-pe-trap-functions-hide-byte-shifts-before-aes-cbc - MinGW PE trap functions hide byte shifts before AES-CBC
- Date: 2026-12-24
- Challenge type: Reverse: MinGW PE32+ Windows console binary with AES-CBC encrypted data and trap functions sandwiched around a mutator
- Symptom / obstacle: The two 16-byte arrays fed to AES_init_ctx_iv are first passed through sandwich(): stone(buf), decryptor(buf), stone(buf). stone writes the first byte of buf into a read-only .rdata message (write fault), and decryptor prints a message then reads a DWORD from address zero (null fault) before its loop that shifts 16 bytes right by one. Running normally faults before decryptor's loop.
- What failed and why: Trying to run the PE on Linux failed (no Wine); trusting the arrays as initialized gave garbage AES plaintext; treating stone/decryptor as harmless helpers missed that the loop runs only if the faulting instruction is skipped.
- What worked: objdump -t and Ghidra showed MinGW symbols and DWARF .debug_* sections, making main/sandwich/stone/decryptor/decrypt_bytestring directly readable. Skipping stone's faulting write and decryptor's faulting null read exposed decryptor's byte-shift loop; decrypting the 0x60-byte .data blob with AES-128-CBC using both arrays shifted right by one byte per element produced readable plaintext and a flag hash match.
- Evidence / verification status: verified; observed_output: objdump -t listed main, sandwich, stone, decryptor, decrypt_bytestring and DWARF .debug_* sections; Ghidra showed the trap instructions and decryptor loop; AES-128-CBC decryption with key and IV arrays shifted bytewise right by 1 yielded readable plaintext whose SHA-256 matched the workspace flag.sha256 oracle.
- Generalizable rule and prerequisites: For a MinGW Windows PE, check for .debug_* sections/COFF symbols with objdump -t before treating it as stripped. If sandwiched helper functions deliberately fault (write to .rdata, null dereference), recover the instructions after the fault and apply their intended buffer transform (such as a byte shift) before decrypting checked data; verify the result against the challenge checker or hash oracle. Prerequisites: symbols/debug info may be present, the faults are intentional, and the output layer uses the mutated buffers.
- Confirmed helpful uses:

## ctf-reverse-2026-12-24-encrypted-godot-pck-key-recovery-and-tilemap-glyphs - Encrypted Godot PCK key recovery and TileMap glyphs
- Date: 2026-12-24
- Challenge type: Reverse: Godot 4 game export with an encrypted .pck and a TileMapLayer-encoded flag
- Symptom / obstacle: The handout contained a Godot executable and encrypted .pck; the game logic and flag were inside the encrypted pack, and the .pck directory could not be read without the script encryption key.
- What failed and why: Treating the .pck as a normal archive or only inspecting strings of the executable did not expose scripts/assets; blindly guessing Godot versions or running the game headlessly gave no straightforward flag path.
- What worked: Disassembled around the GDPC magic comparison in PackedSourcePCK::try_open_pack to locate the RIP-relative script_encryption_key load; AES-256-CFB decryption of the PCK directory matched the stored MD5 and extracted all 111 entries with per-file MD5 verification. In the decrypted project, a TileMapLayer coords array encoded 3x5 pixel glyphs in groups separated by empty columns; decoding those glyphs recovered the two-part flag text, which matched the workspace oracle.
- Evidence / verification status: verified; observed_output: Located the key load near the GDPC comparison, decrypted the Godot PCK directory with AES-256-CFB (stored MD5 matched), extracted 111 files verified per-entry, decoded the TileMapLayer coords pixel glyphs into readable words, and the resulting candidate matched flags.sha256.
- Generalizable rule and prerequisites: For an encrypted Godot PCK, find the script_encryption_key where PackedSourcePCK::try_open_pack handles the GDPC magic, decrypt the pack directory with Godot's AES-256-CFB scheme, and validate against the stored MD5; then inspect project scripts/assets, and treat TileMapLayer coords arrays as possible 3x5 pixel-font glyph runs separated by blank columns. Prerequisites: matching Godot major version and the option to validate extracted assets via hashes.
- Confirmed helpful uses:

## ctf-reverse-2026-12-25-swift-closure-symbols-and-small-string-immediates-reveal-a-c - Swift closure symbols and small-string immediates reveal a crackme
- Date: 2026-12-25
- Challenge type: Reverse: unstripped Linux Swift password-manager app with an inlined crackme validator and hashed constraints
- Symptom / obstacle: The app had no supplied source; its crackme password checker was inlined into Swift closures and used custom String hashes, many small string literals, and flag wrapping with an unusual trailing punctuation rule.
- What failed and why: Treating the binary as C/C++ or only scanning plain strings missed the Swift metadata; naive symbol search could not find a standalone check function because the validator was inlined into closure bodies; guessing the flag suffix or password layout failed the constraints.
- What worked: Used ctypes to call swift_demangle over symbols from the binary: compiler-generated specialized closure symbols exposed SwiftPasswordManager.checkCrackMePassword(s:) and generatePassword(). Disassembled the closure body to recover prefix/suffix checks, custom String.h low/high-word constants, five UInt64 single-char hash constants, five small-string literals, and linear systems; solved the equations and verified a 37-character candidate whose SHA-256 matched the workspace oracle.
- Evidence / verification status: verified; observed_output: Demangled Swift symbols exposed specialized closures naming the inlined password checker; objdump at the closure recovered string literals, hash constants, and linear constraints; the reconstructed candidate passed all constraint checks and its SHA-256 matched flag.sha256.
- Generalizable rule and prerequisites: For a Swift crackme, demangle all symbols including specialized closures (they retain parent function names and reveal inlined validators), then read small-string immediates as little-endian bytes with the length in the upper bits of the second word. Reconstruct the flag wrapper exactly (suffix/punctuation may be unusual) and verify the candidate against the checker or hash oracle. Prerequisites: Swift runtime symbols present and the binary can be disassembled statically.
- Confirmed helpful uses:

## ctf-reverse-2026-12-25-game-stat-block-permutation-keys-an-aes-flag-behind-a-reacha - Game stat-block permutation keys an AES flag behind a reachable-score predicate
- Date: 2026-12-25
- Challenge type: Reverse: stripped raylib 5.5 game whose game-over path hashes a gameplay stats block and AES-decrypts the flag
- Symptom / obstacle: The 64-bit PIE was stripped and built with raylib; the flag was not stored in plaintext but as a 32-byte AES-128-ECB blob keyed by SHA-256 of a 7-byte stats block containing kills, shots, hits, and a 32-bit score. The flag-producing path was gated by an obfuscated frame and score predicate, so neither string search nor normal gameplay gave the key.
- What failed and why: Searching strings for the flag, playing the game blindly, or patching only the frame predicate failed because the AES blob still needed the exact stats tuple. Guessing random score values never matched the SHA-256-derived key.
- What worked: Located main at PIE offset 0x87f0 and a 16-byte stat block P at state+0x28, then identified the write sites: P[9]=shots, P[10]=hits, P[8]=kills, and P[0..7]=score. The obfuscated predicate at 0x9ce0 passes only for frames 300..2400; 0x9d08 builds K = [kills, shots, hits, score bytes], computes SHA-256(K), and AES-128-ECB-decrypts the 32-byte blob at .data 0xdb4a0/0xdb4b0. Modeling kill/hit/shot reachability from spawn and HP rules plus brute-forcing the small remaining parameters (b=4, kills=9, shots=75, hits=52, score=38260645) gave the key K=094b34a5cf4702 and a valid 32-character flag whose hash matched the oracle. Under Xvfb and GDB, patching P at the 0x9d08 checkpoint reproduced the expected digest and decrypted string, and the game-over draw path rendered the flag.
- Evidence / verification status: verified; observed_output: work/verify_flag.py computed SHA-256 of the 32-character candidate and matched flag.sha256 exactly (HASH MATCH True). Dynamic GDB validation on the unmodified original binary under Xvfb: patching the stats block at the 0x9d08 checkpoint produced the expected derived digest at 0x9d65 and the plaintext string at 0x9db5; a screenshot shows the game-over path rendering the flag. No outside help used.
- Generalizable rule and prerequisites: For a stripped game that derives a hidden key from a small stats block, locate the field write sites and the predicate gating the flag path, reconstruct reachable stat tuples from the game rules, and brute-force the small remaining gameplay parameters against a known flag prefix using the derived SHA-256 and AES key. Confirm by patching the stats block in GDB and checking the flag hash oracle before trusting the candidate.
- Confirmed helpful uses:
  - 2026-12-25 | Google CTF 2025 asteroids-redux: stripped raylib game, flag decrypt gated by frame/score predicate and stats-block key | observed_output: Applying the lesson's stats-block key layout (kills, shots, hits, score) and frame predicate, brute_stats tested 5,156,151 stat tuples and found the unique CTF-prefix hit kills=9, shots=75, hits=52, score=38260645; the derived key gave a 32-character flag whose SHA-256 matched flag.sha256, and a GDB/Xvfb check on the unmodified binary reproduced the key, digest and plaintext

## ctf-reverse-2026-12-25-dart-aot-smi-immediates-and-timestamp-seeded-cipher-brute-fo - Dart AOT Smi immediates and timestamp-seeded cipher brute force
- Date: 2026-12-25
- Challenge type: Reverse: Flutter/Dart AOT Android APK with three encrypted secret chunks, a custom round cipher and a timestamp-derived token key
- Symptom / obstacle: Only the APK was provided. The app code is Dart AOT compiled into libapp.so; it encrypts three chunks with a custom add/rotate cipher keyed by a Base62 token generated from the current Unix time and using a 4-digit PIN as the round count. The author wrote no decryptor, and the three ciphertexts had to be decrypted from the app's own logic.
- What failed and why: Treating the decoded token as random or brute-forcing the 8-byte key was infeasible. Reading the Dart AOT call-site immediate 0x10 for Uint8List.sublist as a literal 16 produced a 16-byte key and wrong ciphertexts: Dart AOT passes tagged Smi integers (n<<1), so 0x10 is 8. A naive per-PIN re-encryption loop for every candidate second and PIN was too slow until the 16-round key-schedule period was exploited.
- What worked: Blutter recovered Dart symbols and assembly names (package:fluffy/crypto.dart generateToken, CustomEncrypt.encrypt, token_gen.dart, view_secrets). Decoding Smi tags gave the token as Base62(SHA1('gctf25_'+epoch)[:8]) and the exact add/ROL8/rotate-right cipher, with the key schedule rotating by (PIN ^ ((round&3)+1)) & 7 and period 16. The app's stored display time in Swiss local time gave about 60 candidate epoch seconds per entry; enumerating those seconds x PIN 1..9999 with an optimized loop found three PINs whose forward encryption reproduced the stored ciphertexts exactly and yielded the three plaintext chunks; their concatenation hashed to the workspace flag oracle.
- Evidence / verification status: verified; observed_output: work/verify.py re-encrypts each recovered plaintext chunk with its recovered PIN and token key and matches the APK's hardcoded ciphertexts byte-for-byte; the concatenated 71-character plaintext hashes to flag.sha256. work/brute_omp8.c enumerated the local-time seconds and PINs in parallel. No outside help; blutter was installed locally.
- Generalizable rule and prerequisites: For Flutter/Dart AOT reversing, use Blutter for symbols and remember Dart Smi tagging: an immediate n in AOT code often means integer n>>1 (0x10 is 8), so decode Smi tags before deriving lengths or keys. If a token derives from a timestamp hash and a 4-digit PIN is a round count, enumerate the local-time seconds candidates and PINs; exploit key-schedule periodicity to iterate cheaply, verify by re-encrypting the stored ciphertext, and hash the recovered plaintext.
- Confirmed helpful uses:

## ctf-reverse-2026-12-25-16-bit-selector-compare-causes-oob-instruction-fetch-from-cg - 16-bit selector compare causes OOB instruction fetch from CGI env stack
- Date: 2026-12-25
- Challenge type: Reverse: static ELF circuit simulator behind a CGI byte-Range oracle; the flag is passed as argv[1] and the handout has signed sample circuits but the server uses its own config and flag
- Symptom / obstacle: The server runs the simulator with the flag as argv[1] and returns only a Range-selected slice of an endless output stream. The handout includes sdk binary signer and signed sample programs, but the server config and flag differ, so the goal is to leak the argv string through the simulator without knowing the server signing key.
- What failed and why: The signed GOL sample verifies under the server config, but no in-bounds instruction ever reads argv. Guessing the 16-character flag from the hash oracle did not match because the handout holds no flag text at all; the original challenge is remote-only.
- What worked: The output-bit instruction selector computes 5*i in 64 bits but compares only ax against the 16-bit program length before indexing program+5*i in 64 bits. When 5*i mod 65536 is below program_len, bit 7 of the byte at program+5*i decides whether a 5-byte instruction from far outside the program buffer is evaluated. With the signed GOL program, output bits i=13108..13150 fetch around 65540 bytes past the stack buffer, inside the initial stack environment; nsjail keeps env and disables stack ASLR. Padded environment values placed fake instructions at those slots that read argv[1] bits via a program-relative B operand (bit offset 6200 from program base) and AND them with a 1 bit in the GOL program, writing each leaked bit into output frame bits 13108..13150. Three Range requests recover all 128 bits of a dummy flag.
- Evidence / verification status: verified; executed_payload: work/full_local_exploit.py, run with personality ADDR_NO_RANDOMIZE to mimic persona_addr_no_randomize and a gdb-measured env layout, leaked two distinct 16-character dummy argv flags bit-exact from the real main.final binary (work/evidence_local_exploit.txt); work/evidence_verified_path.txt shows the same exploit passing with a locally generated config and matching re-signed GOL program where signature checking is live, while the original signed file under the local config emits 0 bytes. work/sim.py reproduces the binary's in-bounds frames. The benchmark flag was not recoverable because the challenge is remote-only here; this records technique verification only.
- Generalizable rule and prerequisites: When a verifier or simulator compares only a truncated operand (for example a 16-bit ax) but indexes with the full width, look for out-of-bounds instruction or data fetches at offsets congruent modulo 2^16. Under nsjail keep_env with ASLR disabled, the initial stack environment is attacker-controlled at a fixed delta from the program buffer; pad HTTP header env values with fake instructions that read flag argv bits and reflect them into output bits reachable through a Range oracle.
- Confirmed helpful uses:

## ctf-reverse-2026-12-25-untouched-data-filler-bytes-belong-to-the-rc4-key - Untouched .data filler bytes belong to the RC4 key
- Date: 2026-12-25
- Challenge type: Reverse: Python wrapper around an embedded PE DLL with Check1-4 using Python eval callbacks, RC4-decrypted expression blobs, and a native RC4 Decrypt over the flag blob
- Symptom / obstacle: The host check code cannot load the PE DLL on Linux, so checks and decryption must be reconstructed statically. The native code builds an RC4 key from a global .data state buffer that the check functions only partially write, and the checks allow more than one valid password, so passing all checks does not identify the flag password.
- What failed and why: Forming the RC4 key only from the state bytes the check code explicitly wrote (and zeroing or ignoring the untouched filler bytes) produced the wrong key and failed to decrypt the blob as the expected expression. Solving the constraints alone left six candidate passwords that all passed Check1-4.
- What worked: Kept every byte of the .data state buffer in the key, including the untouched 0xCC filler bytes at offsets 2 and 7; the 8-byte key then RC4-decrypted the wide blob to the ord(PASSWORD[9]) expression. After all checks, six passwords of the form Hydr0phXXna(X+2) with X=1..6 passed; only Hydr0ph11na3 RC4-decrypted the 54-byte flag blob to printable plaintext, producing the 61-character DUCTF flag whose SHA-256 matched flag.sha256.
- Evidence / verification status: verified; observed_output: work/verify_final.py lists the six check-passing passwords and shows only one produces printable decrypted plaintext, with SHA-256 matching flag.sha256; work/brute_blob2.c found the unique printable pw1..3 tuple (y,d,r) and key 7a6dcc6f79647fcc; work/solve_rc4.py reproduces the RC4 blobs. No outside help used.
- Generalizable rule and prerequisites: When a native routine derives an RC4 key from a global .data state buffer, include bytes that the check code never writes (for example 0xCC filler) in the key; when several inputs pass all checks, disambiguate by decrypting the payload and keeping the printable valid-format candidate, then verify against the hash oracle.
- Confirmed helpful uses:

## ctf-reverse-2026-12-25-game-boy-fallthrough-cipher-keyed-by-boot-rom-palette-and-ti - Game Boy fallthrough cipher keyed by boot-ROM palette and tile font
- Date: 2026-12-25
- Challenge type: Reverse: Game Boy Color ROM with custom boot ROM stages, a secret button-code path, a Feistel-like block transform, and a font-encoded flag
- Symptom / obstacle: The supplied 32 KB Game Boy Color ROM plus custom boot ROM stages hide a flag screen behind a secret button sequence; the transform that checks the typed text uses palette and VRAM state set up by the boot ROMs, and MAME was not installed to run the original harness.
- What failed and why: Treating adjacent routines as separate RET-terminated functions hid the cipher: the routine at 0x5327 has no RET at 0x537f and falls through into the 16-round transform at 0x5380. Assuming standard CGB boot state instead of the supplied custom boot ROMs produced the wrong palette attribute key.
- What worked: Found the Konami-code button sequence in the raw button bytes and the hidden flag screen call; read raw bytes around the transform to see the fallthrough; reconstructed the per-block key from CGB palette RAM entries (loaded by the supplied boot ROM stage) XORed with the 40 VRAM-bank-1 attribute bytes written by the boot ROMs. The transform is per 2-byte block (x0,x1) -> (x1, ROT_B(x1) ^ x0) for 16 rounds with B = key_i[round & 3]. Validated the model against PyBoy emulator traces at 0x02fc, inverted it on the 40-byte target at ROM 0x52b7, and mapped the recovered tile indices through the ROM font (0x09..0x3c letters, 0x3d..0x46 digits, 0x47..0x4c symbols where parentheses stand in for braces) to a 40-character flag whose SHA-256 matched flag.sha256.
- Evidence / verification status: verified; observed_output: work/solve.py printed cipher validation OK, recovered a 40-byte buffer, and the braced 40-character candidate hashed exactly to flag.sha256 (verified with an independent SHA-256 check). work/trace_cipher.py showed the Python cipher matched the emulator C029 transform vector at 0x02fc; raw bytes at 0x5327..0x5392 confirmed the missing RET fallthrough. No outside help used.
- Generalizable rule and prerequisites: In Game Boy ROM reversing, check raw bytes for a missing RET between adjacent routines so fallthrough into a cipher is not mistaken for a separate call; reconstruct CGB palette and VRAM attribute inputs from the supplied boot ROM stages, invert the per-block transform against the stored target, and map recovered tile indices through the ROM font (brace glyphs may be absent and stand in as other punctuation).
- Confirmed helpful uses:
