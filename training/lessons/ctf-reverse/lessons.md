# ctf-reverse lessons

## ctf-reverse-2026-11-24-python-keygen-with-sha-256-index-selection - Python keygen with SHA-256 index selection
- Date: 2026-11-24
- Challenge type: Python license-key checker with a SHA-256-derived dynamic segment
- Symptom / obstacle: The key was not fully hardcoded; the static prefix and suffix were visible, but an 8-character dynamic segment was compared against individual characters of a SHA-256 digest in a non-sequential order.
- What failed and why: Importing the script to call check_key also executed the interactive UI, and reading the digest in natural order produced the wrong dynamic segment.
- What worked: Parse the static prefix and suffix, the username, and the exact sequence of hexdigest indices from the checker. Compute SHA-256 of the username, select the digest characters in checker order, and concatenate them between the static parts. Replay the key against the original script.
- Evidence / verification status: verified; executed_payload: the reconstructed key passed check_key and the original script decrypted and executed the full version
- Generalizable rule and prerequisites: For Python keygens, extract the static key parts and the exact hash-digest index order from check_key; compute the digest of the supplied username and select characters in that order. Replay the key against the original script because importing it may execute the interactive UI.
- Confirmed helpful uses:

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
- Date: 2026-11-25
- Challenge type: Stripped PIE x86-64 ELF that builds the expected command at runtime with sprintf from separate .rodata string pieces and compares it with strcmp
- Symptom / obstacle: The expected input was not a single stored string. Main passed a format string and three separate .rodata pointers to sprintf, so the user-visible pieces gave no reliable ordering by themselves.
- What failed and why: Concatenating the .rodata pieces in ascending address order produced a candidate that the binary rejected with its failure message; the actual argument order was the reverse of the address order.
- What worked: Located main from the entry point's __libc_start_main argument, read the sprintf call, and applied the SysV x86-64 call convention: rdi is the destination, rsi the format, then rdx, rcx, and r8 are the first varargs. Reading the three pieces in register order and applying the format reconstructed the accepted command. Replaying the candidate produced the success message.
- Evidence / verification status: verified; observed_output: The register-order candidate produced Access Granted!, while the .rodata-address-order candidate produced Access Denied! in the same binary.
- Generalizable rule and prerequisites: When a stripped binary sprintf-builds its expected input from separate .rodata pieces, order the pieces by the varargs registers (rdx, rcx, r8, r9 on SysV x86-64), not by their addresses, and replay the candidate against the checker. Adjacent constants may be stored in reverse order.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-packed-rand-outputs-truncate-at-the-destination-width - Packed rand outputs truncate at the destination width
- Date: 2026-11-25
- Challenge type: One-shot number-guessing binary seeded with srand(time(NULL)) that packs three glibc rand() outputs into a 64-bit value
- Symptom / obstacle: The expected number was assembled from three 31-bit rand() outputs at shifts 0, 31, and 62. A direct Python composition produced a value wider than the C destination, and the last shift contributes only the low bits of that output.
- What failed and why: A fixed guess produced the failure message. Composing the outputs without applying the C destination width does not mirror the binary's expression, because the shift by 62 discards all but two bits of the third output.
- What worked: Loaded the same libc through ctypes, seeded it with the launch second, consumed the three rand() calls in order, applied the same shifts, and masked the result to 64 bits. Feeding that value within the same second printed the local flag marker; the fixed guess did not.
- Evidence / verification status: verified; observed_output: The ctypes-composed candidate for the launch second printed the local marker, while a fixed guess printed the failure message from the same binary.
- Generalizable rule and prerequisites: When reproducing a C expression that packs PRNG outputs into a fixed-width integer with shifts, mirror each shift and mask the final value to the C destination width; a shift near the width discards that output's high bits. Seed the same libc and consume the calls in the same order.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-excel-per-character-neural-net-recovered-by-256-input-enumer - Excel per-character neural net recovered by 256-input enumeration
- Date: 2026-11-25
- Challenge type: XLSX flag checker with hidden BITS, WEIGHTS, and VERIFY sheets implementing a per-character 8-bit classifier
- Symptom / obstacle: The visible sheet only returned Correct or Incorrect. The bit extraction, weights, and verification formulas were hidden in other sheets, and brute-forcing the 27-character flag was infeasible.
- What failed and why: Treating the workbook as one monolithic model or trying to invert the full 27-character network was unnecessary. Several high-byte values also passed each position because the model was trained only on ASCII.
- What worked: Parsed the VERIFY formulas to map each character position to its 26-row weight block: eight input weights for each of eight hidden units, eight hidden biases, eight output weights, and one output bias. Reproduced the ReLU hidden layer and the step output, then evaluated all 256 byte values per position. The unique printable ASCII candidates formed a readable flag.
- Evidence / verification status: verified; observed_output: All 27 recovered printable characters produced output 1, the visible Z1 sum matched 27, and the resulting string was a coherent flag-format value.
- Generalizable rule and prerequisites: When a spreadsheet flag checker scores each character position independently, parse the formula blocks, extract the per-position weights and biases, and enumerate all 256 byte inputs per position. Keep printable ASCII candidates and use word structure to resolve false positives.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-custom-rc4-like-chat-protocol-reversed-from-a-stripped-binar - Custom RC4-like chat protocol reversed from a stripped binary
- Date: 2026-11-25
- Challenge type: Stripped PIE chat client plus a pcap of its TCP traffic, using a per-packet 32-bit key and a custom stream cipher
- Symptom / obstacle: The binary was stripped and linked only against libc and pthread. Each packet began with a changing four-byte value, a four-byte length, and random-looking data, with no visible key exchange.
- What failed and why: Treating the four-byte header as a timestamp or XORing with a time-seeded rand sequence did not decrypt the packets. Concatenating payloads or assuming a plain repeating XOR also failed.
- What worked: Disassembled the send path and found a four-byte key generated by two rand calls, followed by an eight-byte header and a payload XORed by a custom RC4-like generator. Reproduced the key schedule: twenty words from the 32-bit key using rotate-left by the low nibble, a twenty-byte permutation table, an eighty-byte transform through a 256-byte table with chained XOR, then RC4 KSA and PRGA with the eighty-byte key. Decrypting each captured payload with its header key recovered readable login and chat messages.
- Evidence / verification status: verified; observed_output: Decrypting the captured login and chat payloads produced readable usernames, passwords, and chat text; one chat message contained the flag.
- Generalizable rule and prerequisites: When a binary protocol sends a plaintext per-packet key and an encrypted payload, reverse the key schedule from the send path, extract its constant tables, and reproduce the stream cipher to decrypt the capture. If the code is RC4-like, implement KSA and PRGA with the expanded key and XOR the ciphertext.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-can-over-json-telemetry-control-for-a-rover-simulation - CAN-over-JSON telemetry control for a rover simulation
- Date: 2026-11-25
- Challenge type: Go rover simulation exposing JSON telemetry and accepting CAN frames as hex over stdin, with a client control loop left unimplemented
- Symptom / obstacle: The client skeleton had no controls. The frame format and arbitration IDs were only in the server binary, and driving straight at full throttle crashed into the first obstacle.
- What failed and why: Sending high-level JSON commands or keyboard-like values was ignored because the parser required a raw CAN frame. Full throttle with neutral steering crashed at the first obstacle.
- What worked: Reversed the frame parser to two-byte big-endian arbitration ID, one DLC byte, and data, then mapped the throttle, steering, brake, stabilize, and reset IDs. Implemented a loop that keeps throttle at 100, reads the nearest obstacle distance and lateral position from telemetry, and steers toward the side with more clearance; on a crash it sent reset and resumed. The rover reached the finish and the server returned the flag field.
- Evidence / verification status: verified; observed_output: Telemetry status became finished and the flag field was non-null after the control loop; the flag value was not stored.
- Generalizable rule and prerequisites: For a CAN-over-JSON simulation, encode each frame as a two-byte big-endian arbitration ID, one DLC byte, and data. Map the IDs from the binary, then steer using the telemetry's obstacle ahead-distance and lateral position toward the side with the most clearance.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-invert-a-nibble-expansion-packer-by-pairing-output-bytes - Invert a nibble-expansion packer by pairing output bytes
- Date: 2026-11-25
- Challenge type: Custom packer that reads a plaintext flag, applies an alternating NOT/XOR layer and three nibble-expansion layers, then writes an encrypted blob
- Symptom / obstacle: The binary was a packer with anti-debugging and several decoy switch states. The encrypted file was eight times the plaintext length, and each expansion inserted key nibbles alongside the original data nibbles.
- What failed and why: Treating the expansion as a simple XOR or brute-forcing a password failed. The commented de-expansion helper used a different key schedule and did not recover the input directly.
- What worked: Reversed the expansion: each input byte is preserved as the low nibble of one output byte and the high nibble of the next, with an alternating shift deciding which side. Recovered the original nibbles from every output pair, repeated the inverse three times, then undid the alternating NOT/XOR layer. The result was the plaintext flag.
- Evidence / verification status: verified; observed_output: Three inverse passes reduced 296 bytes to 148, 74, and 37 bytes, and the final inverse XOR/NOT produced a flag-format string with readable words; the flag value was not stored.
- Generalizable rule and prerequisites: When a packer expands each byte into two output bytes by splitting its nibbles and inserting key nibbles, invert it by recovering the preserved nibble from each output pair; the inserted key nibbles are not needed. Apply the inverse in reverse layer order, then undo the outer XOR/NOT layer.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-godot-net-exports-keep-game-logic-in-the-managed-dll - Godot .NET exports keep game logic in the managed DLL
- Date: 2026-11-25
- Challenge type: Godot 4 .NET game client reverse engineering
- Symptom / obstacle: The game export was a Godot runtime plus an opaque resource pack; strings from the pack and binary did not expose the network protocol or keys.
- What failed and why: Searching the resource pack and the native runtime strings only produced asset names and engine symbols; the pack directory format also yielded no useful files.
- What worked: The export's data_* directory contains the game's managed DLL and GodotSharp. Decompiled the game DLL with an ilspycmd version compatible with the installed runtime, then read the HTTP client and crypto helper classes to recover the API endpoints, the HMAC key, the signature message format, the rotated-token handling, and unused derivation helpers.
- Evidence / verification status: verified; executed_payload: The decompiled client gave the exact signing key and request format; a replayed API session authenticated and returned server-side flags.
- Generalizable rule and prerequisites: For Godot 4 .NET exports, decompile data_*/<GAME>.dll rather than the .pck: the managed assembly holds networking, keys, and protocol logic, while the pack holds assets. Install an ilspycmd version that matches the local .NET runtime, and treat unused crypto or derivation helpers as hints to hidden server behavior.
- Confirmed helpful uses:

## ctf-reverse-2026-11-25-can-key-fob-rolling-code-leaks-its-key-and-window-counter - CAN key-fob rolling code leaks its key and window counter
- Date: 2026-11-25
- Challenge type: Automotive CAN bus key-fob rolling-code forgery
- Symptom / obstacle: The fob frame carried a rolling code and an anti-replay counter; the vehicle rejected replayed frames and frames with only the counter advanced, and the fob had no unlock button.
- What failed and why: Replaying a captured frame, bumping only the sequence or counter, and sweeping command bytes with a stale or replayed frame all failed because the frame check byte and rolling code were bound to a live window.
- What worked: A separate periodic CAN ID broadcast the rolling window value; its low counter byte incremented about once per second. Grouping fob frames by that value showed a constant code pair and a check byte satisfying check = counter XOR key XOR command, so key = check XOR counter XOR command falls out of one sniffed press. Forging a frame with the current code pair, a recomputed check byte, and a chosen command was accepted; sweeping all 256 command bytes with incrementing counters inside the same roughly one-second window hit the hidden unlock and released the flag on the bus.
- Evidence / verification status: verified; executed_payload: A forged immobiliser-disarm frame flipped the dashboard state, and the 256-command sweep unlocked the vehicle; the bus-fed flag field then contained the room flag.
- Generalizable rule and prerequisites: For CAN key-fob rolling codes, check periodic frames for the window value; if the fob check byte equals counter XOR key XOR command, derive the key from one captured frame and forge any command, including a missing unlock, with the current code pair, recomputed check byte, and incrementing counters inside the same window; sweep command bytes when the opcode is unknown.
- Confirmed helpful uses:

## ctf-reverse-2026-12-03-net-winforms-keygen-with-decoy-failure-handler - NET WinForms keygen with decoy failure handler
- Date: 2026-12-03
- Challenge type: .NET WinForms GUI with four scrollbar values and an XOR key output
- Symptom / obstacle: The GUI could not run on the available Linux host, names were obfuscated, and the failure dialog was implemented in a separate method that ignored the control values.
- What failed and why: Treating the failure-dialog string as the intended output or trying to run the WinForms executable without the Windows desktop runtime did not yield the key; the failure method was a taunt, not a key generator.
- What worked: Decompiled both C# and IL with ilspycmd, read the success handler's arithmetic constraints and strict ordering checks, solved the unique nonnegative integer tuple, applied the success XOR with the second scrollbar value, and re-derived the RuntimeHelpers.InitializeArray byte array from raw PE bytes to confirm the decompiler output.
- Evidence / verification status: verified; observed_output: the reconstructed C# handler plus raw PE bytes reproduced a 32-character hexadecimal key whose XOR output was ASCII hex, while the failure function produced a non-hex taunt; the arithmetic constraints had one reachable solution.
- Generalizable rule and prerequisites: For a .NET WinForms keygen, decompile the success handler rather than the failure handler, solve the exact control-value constraints including Minimum/Maximum reachability, and verify any InitializeArray byte arrays against raw PE metadata before trusting the decompiler; a failure dialog that ignores the controls is usually a decoy.
- Confirmed helpful uses:

## ctf-reverse-2026-12-03-auto-vectorized-byte-transform-recovered-from-scalar-tail - Auto-vectorized byte transform recovered from scalar tail
- Date: 2026-12-03
- Challenge type: Stripped PIE ELF input checker with a ptrace anti-debug call, an in-place per-byte transform, and a static target comparison
- Symptom / obstacle: The transform was compiler-autovectorized into a large SSE2 block full of pcmpeqb, punpck, and packuswb operations, so the per-byte rule was not directly readable. The comparison folds every byte equality into one boolean, so a single wrong byte prints the denial message.
- What failed and why: No dynamic tracing was used: the binary calls ptrace(PTRACE_TRACEME) and exits with a cheating message when a tracer is already attached. Reading the SIMD block alone was slow and easy to misread, and brute force over the full 30-byte input is infeasible.
- What worked: Read the scalar remainder loop first: each byte is XORed with a constant, rotated left by three, then has the byte index added when the index is even and subtracted when it is odd. Checked the SIMD block's parity masks and confirmed it applies the same operation. Extracted the 30 static target bytes from .data, inverted each position (undo add or subtract, rotate right, XOR), and replayed the recovered input.
- Evidence / verification status: verified; observed_output: The recovered 30-character input made the binary print Access Granted; a wrong 30-character input printed Access Denied in the same binary.
- Generalizable rule and prerequisites: For a checker whose transform is auto-vectorized, recover the per-byte semantics from the scalar tail loop instead of decoding the SIMD block first, confirm the vector body mirrors it including index-parity add or subtract, then invert the stored target bytes per index and replay the result against the binary.
- Confirmed helpful uses:
  - 2026-12-22 | practice drill: invert a per-byte affine-rotate-XOR checker | observed_output: the inverted candidate was printed accepted by the unmodified checker; changing the last byte printed rejected, and an exhaustive 0..255 preimage check was unique

## ctf-reverse-2026-12-04-post-check-certificate-keys-off-expected-buffer - Post-check certificate keys off expected buffer
- Date: 2026-12-04
- Challenge type: Stripped PIE access-code checker with ptrace anti-debug and a certificate printed only on success
- Symptom / obstacle: The 16-byte access code was validated through a per-index transform of the form T[i] = A[i] XOR (i + code[i]) and compared with a static expected array B. The success certificate was then generated from T, which equals B after a passing comparison, not from the raw access code. Reconstructing the certificate with the recovered access code produced binary garbage.
- What failed and why: The first certificate reconstruction XORed the static certificate table with the recovered access-code bytes. The output was non-printable because the output loop indexes the transformed buffer with i mod 16, and that buffer holds the expected comparison bytes by the time the success path runs.
- What worked: Read the success-path loop to identify which buffer supplies its XOR key, inverted the per-index validation to recover the 16-byte access code, and generated the certificate by XORing the static table with the expected array B at i mod 16. Replaying the code made the binary print the certificate in the challenge flag format.
- Evidence / verification status: verified; observed_output: the recovered access code was accepted and the binary printed a certificate string in the challenge flag format; an incorrect code printed the denial message from the same binary
- Generalizable rule and prerequisites: When a checker prints a secret only after a comparison, trace which buffer keys the output. If the output loop reads the transformed buffer that passed memcmp rather than the raw user input, reconstruct the secret from the static expected array (equality is already required) and the exact index expression, then require printable output before accepting it. Prerequisites: the success path is only reached on equality, so the transformed buffer equals the expected array; confirm whether the output indexes the user input, the transformed buffer, or a separate table.
- Confirmed helpful uses:

## ctf-reverse-2026-12-04-ptrace-result-masks-expected-table-in-chained-xor-checker - Ptrace result masks expected table in chained XOR checker
- Date: 2026-12-04
- Challenge type: Stripped PIE x86-64 ELF checker with a ptrace anti-debug, a repeating-key per-byte transform, and a chained XOR comparison
- Symptom / obstacle: The expected comparison bytes were not per-position targets: each was the XOR of adjacent transformed bytes, and the whole expected table was XOR-masked by whether PTRACE_TRACEME failed, so a debugger-observed table is the wrong branch.
- What failed and why: Treating the ptrace call as only a branch to an exit or cheat message misses that it selects the expected data; a per-byte inversion of the expected array is also wrong because each value is a difference of adjacent transformed bytes.
- What worked: Disassembled the whole 0x2a9-byte main and modeled ptrace(PTRACE_TRACEME) success or failure as a 0/1 mask applied on top of the 0xa5 XOR of every .rodata expected byte. Used the untraced branch, unrolled the difference chain as c[0]=E[0] and c[i]=E[i]^c[i-1], then inverted the per-byte map c[i]=rol8((input[i]^K[i%12])+i,(i%5)+1) with ror8 and subtraction. Replaying the 39-byte result against the unmodified binary printed its access-granted message.
- Evidence / verification status: verified; observed_output: the unmodified binary printed its access-granted message for the reconstructed 39-byte input and its denial message for a wrong input of the same length
- Generalizable rule and prerequisites: When a ptrace(PTRACE_TRACEME) return value masks expected data instead of controlling a branch, recover the untraced table and verify by running the binary normally, not under a tracer; when comparisons form the difference chain E[i]=c[i-1]^c[i], rebuild c cumulatively from E[0] before inverting the per-byte transform. No outside help was used.
- Confirmed helpful uses:

## ctf-reverse-2026-12-23-instrument-obfuscated-js-to-invert-a-dct-coefficient-shuffle - Instrument obfuscated JS to invert a DCT-coefficient shuffle exfil
- Date: 2026-12-23
- Challenge type: Reverse engineering of an obfuscated Node.js image-exfiltration program (chal.js plus a native helper.node) with several encoding layers
- Symptom / obstacle: The 2.5 MB JavaScript bundle was heavily obfuscated and relied on a native addon; the exfiltrated payload was spread across JPEG DCT AC coefficients in a shuffled carrier order, protected by a hash chain, a PRNG permutation and a bit permutation.
- What failed and why: Static reading of the bundle stalled because builtins were reached through dynamic call/apply sites; comparing exfil.jpg and original.jpg pixels did not reveal the payload order, and treating the PRNG state as masked 64-bit values blocked state recovery.
- What worked: Instrumented dynamic call/apply sites and native Buffer methods to recover the high-level builtins and dataflow; that exposed a SHA-512 hash chain Hnext=SHA512(T(H)||chunk) where T reverses 8-byte groups in the first 32 bytes, an xorshift128+ whose BigInt state is unmasked (only outputs are masked), Fisher-Yates permutations from 255+127+7175 PRNG draws, and shuffling of all 7176 nonzero AC coefficients; the recovered inverse reproduced the original exfil.jpg byte-for-byte and validated on 21 known outputs.
- Evidence / verification status: verified; observed_output: Re-encoding the recovered payload with chal.js produced a file with the same sha256 as exfil.jpg and 0 differing DCT coefficients; the decoder matched all 21 known encoder outputs for payloads of 0 to 256 bytes and up to 17 chunks. No outside help used.
- Generalizable rule and prerequisites: For obfuscated JavaScript with a native helper, instrument call/apply sites and Buffer methods at runtime to recover the real builtins and dataflow before writing any decoder. When a payload hides in JPEG DCT AC coefficients, replay the PRNG-driven Fisher-Yates shuffle to map carriers, and prove the inverse by feeding the payload back through the encoder for a byte-identical file.
- Confirmed helpful uses:
  - 2026-12-23 | L3akCTF 2025 rev I Did a Thing: obfuscated JS custom VM with source-hash anti-tamper | observed_output: Runtime instrumentation of VM dispatch and closures plus Buffer.from preload hooks recovered the cipher and timestamp, and byte-identical re-encryption with the unmodified script validated the result

## ctf-reverse-2026-12-23-preload-hook-for-self-hash-js-anti-tamper-and-mtime-key-brut - Preload hook for self-hash JS anti-tamper and mtime key brute
- Date: 2026-12-23
- Challenge type: Obfuscated JavaScript custom VM with a source-hash anti-tamper record and a Date.now-derived key
- Symptom / obstacle: The script packed 2207 XOR/LCG-encoded bytecode records into a custom VM with shuffled handler names; its loader hashed its own source and fed that hash into key derivation, and a timestamp-derived seed fed the cipher, so editing the source broke decryption.
- What failed and why: Editing the script to add logging changed its source hash and broke key derivation; static decoding stalled on the shuffled handler table and nested closures, and timestamp guesses without the IV and padding layout gave no plaintext.
- What worked: Loaded the unmodified script with node --require preload hooks (overriding Buffer.from) to recover the original anti-tamper value and the randomBytes IV, instrumented VM dispatch and closures with the expected hash patched, reimplemented the cipher (HMAC-SHA256-derived S-box, GF(2^8) 4x4 matrix, 10 round keys, 4-byte blocks, CBC, HMAC mask), and brute-forced the Date.now-derived timestamp in a narrow window around the handout ZIP mtime (hit 3 s before it).
- Evidence / verification status: verified; observed_output: The timestamp hit produced a single printable flag-format plaintext; with Date.now and randomBytes fixed to the recovered values, the unmodified chal.js output matched cipher.txt byte for byte, and a simulation matched the original script on a control input. No outside help used.
- Generalizable rule and prerequisites: When an obfuscated program hashes its own source for key derivation, never edit it in place: use a runtime preload hook (node --require overriding Buffer.from) to read the original hash or value, instrument around the hash check, and brute a timestamp-derived key over a narrow window around the handout file mtime; prove by re-encrypting with the unmodified artifact.
- Confirmed helpful uses:

## ctf-reverse-2026-12-24-apple-aea-archive-key-derivation-and-overwritten-metadata-re - Apple AEA archive key derivation and overwritten metadata recovery
- Date: 2026-12-24
- Challenge type: Reverse: AppleEncryptedArchive (AEA1 profile 1) files produced by a Mach-O arm64 program, no macOS runtime
- Symptom / obstacle: The handout had encrypted .aea files plus the macOS aea/chall binaries; Linux only, so the archives and key derivation had to be reconstructed statically.
- What failed and why: Treating the .aea files as opaque encryption without parsing the AppleArchive container gave nothing; the program also zeroed specific 32-byte slices of the animal archive before encrypting the flag.
- What worked: Disassembled chall main (0x100003a60): a 32-byte _KEY constant at 0x100003edc, copies of cat.png.aea[0xa4:0xc4] and cat.png.aea[0x28bc:0x28dc] (A and B), both replaced with 0x5a, and flag encryption with hex(A xor B). Rebuilding those slices from the parsed AEA prologue gave the archive key; the AEA1 profile-1 hierarchy is main = HKDF-SHA256(symkey, prologue[0xc:0x2c], "AEA_AMK"+u32(1)), with root/chunk/segment key blobs labelled AEA_RHEK, AEA_CK<idx>/AEA_CHEK and AEA_SK<idx> (empty salt). Validating the prologue/chunk HMACs and the SHA-256 checksum confirmed the reconstruction, then both files decrypted.
- Evidence / verification status: verified; observed_output: The recovered cat segment was a valid 620x571 PNG and the rebuilt chunk HMAC matched the stored prologue tag; the flag plaintext decrypted and every AEA HMAC and the SHA-256 checksum passed. No outside help used.
- Generalizable rule and prerequisites: For Apple AEA1 profile-1 archives, derive main = HKDF-SHA256(symkey, prologue[0xc:0x2c], "AEA_AMK"+u32(1)) and the key blobs with labels AEA_RHEK, AEA_CK<idx>/AEA_CHEK and AEA_SK<idx>; validate any reconstructed metadata against the stored HMAC/SHA-256 checksums. Read the encrypting binary for key constants and overwritten slices before attacking the container.
- Confirmed helpful uses:
