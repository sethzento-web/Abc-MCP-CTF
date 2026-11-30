# Training session log

Cycles are listed newest-last. No flags, credentials, or target addresses.

## Cycle 1
- Date: 2026-11-25
- Exercise: CyberGame-2026-malware-Malware_Sanity_Check
- Category: ctf-malware
- Level: L1
- Result: solved
- Help: none
- Rules: added 0; merged 0; rejected 1 (plaintext source read is covered by existing static-analysis guidance)
- Uncertainty: trivial warm-up; no dynamic behavior analyzed.

## Cycle 2
- Date: 2026-11-25
- Exercise: DamCTF-2021-malware-danceparty-1
- Category: ctf-malware
- Level: L2
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (base64 + single-byte XOR config)
- Uncertainty: static analysis only; sample was not executed.

## Cycle 3
- Date: 2026-11-25
- Exercise: CyberApocalypse-2025-osint-Echoes_in_Stone
- Category: ctf-osint
- Level: L1
- Result: solved
- Help: 1 (self-derived visual identification; one targeted web confirmation)
- Rules: added 0; merged 0; rejected 1 (reverse-image/Commons comparison is already covered)
- Uncertainty: no official judge; flag confirmed by a public search snippet.

## Cycle 4
- Date: 2026-11-25
- Exercise: CyberApocalypse-2025-osint-The_Ancient_Citadel
- Category: ctf-osint
- Level: L2
- Result: solved
- Help: 1 (targeted building/address searches; no official submit)
- Rules: added 1; merged 0; rejected 0 (exact address verification)
- Uncertainty: no official judge; postal code confirmed by local listing.

## Cycle 5
- Date: 2026-11-25
- Exercise: CyberApocalypse-2025-rev-EncryptedScroll
- Category: ctf-reverse
- Level: L1
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (overlapping immediate stores)
- Uncertainty: static analysis only; anti-debug path not dynamically tested.

## Cycle 6
- Date: 2026-11-25
- Exercise: CyberGame-2026-malware-Reversing_Matrix_sudoku
- Category: ctf-malware
- Level: L2
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (row-major grid key)
- Uncertainty: static keygen logic only; no sample execution.

## Cycle 7
- Date: 2026-11-25
- Exercise: CyberApocalypse-2025-osint-The_Hillside_Haven
- Category: ctf-osint
- Level: L2
- Result: solved
- Help: 3 (full writeup after overcomplicating with architecture/Chile)
- Rules: added 0; merged 0; rejected 1 (visible-address-fragment search is covered)
- Uncertainty: flag came from the writeup, not an independent solve; address was confirmed from a local listing.

## Cycle 8
- Date: 2026-11-25
- Exercise: CyberGame-2026-malware-To_True_or_Not_To_True
- Category: ctf-malware
- Level: L2
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (XORed marshal payload)
- Uncertainty: sample not executed; dis failed on Python-version mismatch, constants verified.

## Cycle 9
- Date: 2026-11-25
- Exercise: CyberApocalypse-2025-osint-The_Stone_That_Whispers
- Category: ctf-osint
- Level: L1
- Result: solved
- Help: 3 (full writeup; the expected name was the local/original name, not the English epithet)
- Rules: added 0; merged 0; rejected 1 (no independent verification)
- Uncertainty: second full-writeup OSINT solve in a row; image-search prerequisite is weak.

## Cycle 10
- Date: 2026-11-25
- Exercise: CyberApocalypse-2025-osint-The_Mechanical_Birds_Nest
- Category: ctf-osint
- Level: L2
- Result: solved
- Help: 3 (full writeup; coordinates)
- Rules: added 0; merged 0; rejected 1 (writeup-assisted, no independent verification)
- Uncertainty: third consecutive full-writeup OSINT solve; independent image-search workflow unavailable.

## Stop
- Date: 2026-11-25
- Reason: deterministic target selection still points to ctf-osint, but the last three OSINT cycles required hint/full-writeup help and the available toolchain cannot upload a local image to a reverse-image engine. Continuing would force another writeup cycle, while switching categories would violate the target-selection rule. This is an unresolved training-protocol/tooling contradiction requiring user guidance.

## Cycle 12
- Date: 2026-11-25
- Exercise: none; stopped before source selection
- Category: ctf-misc (diagnostic selection only; lowest eligible verified-lesson count at 1)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Uncertainty: no exercise was attempted and no technical finding was produced.
- Stop reason: training/ENGAGEMENT.md contains no pre-cleared source marked allowed: yes, and this cycle was restricted to existing repo files; evals and other repo fixtures are explicitly prohibited as exercises. No cleared unused exercise could be sourced.

## Cycle 13
- Date: 2026-11-25
- Exercise: none; stopped before source selection
- Category: ctf-misc (diagnostic selection only; lowest eligible verified-lesson count at 1)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Lessons: reviewed ctf-misc-2026-11-24-lambda-captures-replaced-builtins-in-pyjail; none applied because no exercise was attempted.
- Uncertainty: no exercise was attempted and no technical finding was produced.
- Stop reason: training/ENGAGEMENT.md lists no source with allowed: yes, so no cleared unused exercise can be sourced; repository fixtures remain prohibited as training exercises.

## Cycle 14
- Date: 2026-11-25
- Exercise: none; stopped before source selection
- Category: ctf-misc (diagnostic selection only; lowest eligible verified-lesson count at 1)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Lessons: reviewed ctf-misc-2026-11-24-lambda-captures-replaced-builtins-in-pyjail; none applied because no exercise was attempted.
- Uncertainty: no exercise was attempted and no technical finding was produced.
- Stop reason: training/ENGAGEMENT.md lists no source with allowed: yes, so no cleared unused exercise can be sourced; repository fixtures remain prohibited as training exercises, and this cycle's existing-repo-files-only restriction also precludes discovery browsing.

## Cycle 15
- Date: 2026-11-25
- Exercise: none; DISCOVERY cycle before source selection
- Category: ctf-misc (diagnostic selection only; lowest eligible verified-lesson count at 1)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Lessons: reviewed ctf-misc-2026-11-24-lambda-captures-replaced-builtins-in-pyjail; none applied because no exercise was attempted.
- Discovery: appended three neutral candidate-source [PROPOSAL] lines to training/PROPOSALS.md after reading each candidate's README and license; no candidate was downloaded, installed, or executed.
- Uncertainty: no exercise was attempted and no technical finding was produced; the reviewed README/license pages contain no explicit AI/automation clause, so source clearance remains for user review.
- Stop reason: training/ENGAGEMENT.md lists no source with allowed: yes, so Cycle step 2 required DISCOVERY instead of sourcing an exercise. Discovery proposals are pending approval, and the requested one-cycle limit is reached.

## Cycle 16
- Date: 2026-11-25
- Exercise: none; stopped before source selection
- Category: not selected
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Uncertainty: no exercise was attempted and no technical finding was produced.
- Stop reason: mandatory dirty-worktree stop. training/ENGAGEMENT.md has an uncommitted SunshineCTF clearance edit with unfilled date/basis placeholders; it was not staged, committed, or modified.

## Cycle 17
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-missioncritical1
- Category: ctf-reverse (lowest-count category with a usable cleared exercise; ctf-misc=1 had no directory free of an individual LICENSE, ctf-ai-ml=2 and ctf-malware=2 are absent from the source, ctf-forensics=3 also had no LICENSE-free directory)
- Level: L1
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (sprintf varargs register order)
- Lessons: applied ctf-reverse-2026-11-25-overlapping-immediate-stores-when-reconstructing-stack-strin as a related string-reconstruction pattern; the new lesson records the distinct sprintf varargs ordering pitfall.
- Uncertainty: local success message only; no official judge or remote submission.

## Cycle 18
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-crypto-BitsOfSpace
- Category: ctf-crypto (tie at 4 verified lessons with ctf-reverse; no approved level file, so selected the category whose cleared exercise offered an unrecorded variation, while ctf-reverse's remaining local exercise re-tested the documented ctypes srand/rand technique)
- Level: L2
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (CBC IV delta enumeration)
- Lessons: applied ctf-crypto-2026-11-24-deterministic-stream-cipher-keystream-period-recovery as a contrasting mode; the new lesson records the unknown-source IV enumeration variant.
- Uncertainty: local deployment with a generated key and marker; no remote submission or official judge. The attachment relay copy differs from the server source in stdin handling, so local reproduction used the server source.

## Cycle 19
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-NumbersGame
- Category: ctf-reverse (lowest verified-lesson count with an accessible cleared exercise; the only other local ctf-reverse artifact, Warp, distributes its binary through a non-approved external link)
- Level: L1
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (packed PRNG outputs and destination-width truncation)
- Lessons: applied ctf-crypto's documented ctypes srand/rand synchronization; the new lesson records the packed-value width pitfall.
- Uncertainty: local compile with a local marker; no remote judge. The solve raced time(NULL) successfully on the first attempt.

## Cycle 20
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-pwn-CloneArmy
- Category: ctf-pwn (tie at 5 verified lessons with ctf-crypto and ctf-reverse; ctf-reverse had no accessible local binary, ctf-crypto's remaining exercise re-tested documented ECB block splicing, so ctf-pwn was selected for its novel realloc-failure write primitive)
- Level: L3
- Result: solved
- Help: 2 (the published challenge source comments described the realloc-failure and float-field primitives; no writeup used)
- Rules: added 1; merged 0; rejected 0 (realloc-failure absolute write and float bit-pattern stores)
- Lessons: reviewed the existing ctf-pwn lessons; none covered the failed-realloc absolute-write pattern, so the new lesson records it.
- Uncertainty: local build with the system libc, a 512 MiB address-space limit, and a local marker; no remote judge or official libc. The first maps read raced the exec and selected the shell's libc base; reading after startup fixed it.

## Cycle 21
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-crypto-MoonClicker
- Category: ctf-crypto (lowest accessible verified-lesson count at 5; ctf-reverse also had 5 but its remaining local artifact was unavailable, and ctf-pwn was at 6)
- Level: L2
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (ECB final-field splice and separate padding block)
- Lessons: applied the documented AES-ECB cut-and-paste technique; the new lesson records the final-field closing-brace and padding-block variant.
- Uncertainty: local Flask test client with the challenge source and a local marker; no remote submission or official judge.

## Cycle 22
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-pwn-HAL9000
- Category: ctf-pwn (lowest accessible category after the ctf-crypto and ctf-reverse sources were exhausted; ctf-crypto had no unused local artifact and ctf-reverse had no usable binary)
- Level: L2
- Result: solved
- Help: 1 (C source and README; the movfuscated order was found by searching the binary, no writeup used)
- Rules: added 1; merged 0; rejected 0 (movfuscated auth constant byte order)
- Lessons: reviewed the existing movfuscation instruction-count note; it did not cover the stack-layout/constant-order difference, so the new lesson records it.
- Abandoned sub-attempt: HeapX was analyzed and its writeup was read (help 3), but the published libc 2.41 was not present; no HeapX lesson or rule was written.
- Uncertainty: local run of the actual movfuscated binary with a local marker; no remote judge. The binary's expected suffix was 321n then imda, unlike the source order.

## Cycle 23
- Date: 2026-11-25
- Exercise: none; DISCOVERY cycle before source selection
- Category: not selected (the cleared SunshineCTF source has no usable unused exercise: HeapX needs the missing libc 2.41 for its largebin/printf exploit, and the remaining directories are skipped by the per-directory LICENSE note)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Discovery: appended two neutral candidate-source [PROPOSAL] lines (RPISEC/MBE and CyLabAcademy/picoCTF) after reading their README and LICENSE pages; no candidate was downloaded, installed, or executed.
- Uncertainty: the new sources and the pending SunshineCTF LICENSE clarification require user approval; no exercise was attempted and no technical finding was produced.
- Stop reason: no cleared source has a usable unused exercise; discovery proposals are pending, and the discovery cycle ends here per protocol.

## Cycle 24
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-misc-BigMak
- Category: ctf-misc (lowest verified-lesson count at 1, now eligible after the approved SunshineCTF license clarification)
- Level: L1
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (keyboard-layout inverse mapping)
- Lessons: reviewed the existing keyboard-shift note; this challenge was a full layout substitution, so the new lesson records the inverse-map method.
- Uncertainty: local text decode; no official judge. The decoded prefix and readable body confirmed the layout mapping.

## Cycle 25
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-misc-t9
- Category: ctf-misc (lowest verified-lesson count at 2; the other count-two categories had no SunshineCTF challenges)
- Level: L1
- Result: solved
- Help: none
- Rules: added 1; merged 0; rejected 0 (multi-tap run splitting)
- Lessons: reviewed the existing multi-tap note; the new lesson records the no-pause ambiguity and alternate-string selection.
- Uncertainty: local text decode; no official judge. The flag prefix selected the alternate string, and the decoded body was readable.

## Cycle 26
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-forensics-IntergalacticCopyrightInfringement
- Category: ctf-forensics (count 3, tied with ctf-misc at 3; selected the less recently used category)
- Level: L2
- Result: solved
- Help: 3 (the writeup indicated the flag was on page 2; the BitTorrent TCP and piece-message reassembly was implemented independently and matched the reference file byte-for-byte before that hint)
- Rules: added 1; merged 0; rejected 0 (BitTorrent piece reassembly)
- Lessons: no existing BitTorrent lesson; the new lesson records the piece-index/offset reassembly and the piece-length validation pitfall.
- Uncertainty: local reconstruction and page render; no official judge. The first reconstruction used the wrong piece length and produced a corrupt PDF with a valid header.

## Cycle 27
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-misc-Poop-Challenge
- Category: ctf-misc (lowest verified-lesson count at 3; the remaining Misc challenge required an external Minecraft skin fetch)
- Level: L2
- Result: solved
- Help: 3 (the provided solve.py was read after the 7-bit-per-line attempt failed; its bit rule was then reimplemented independently)
- Rules: added 1; merged 0; rejected 0 (zero-width presence bits)
- Lessons: reviewed the whitespace/zero-width detection notes; none covered one-bit-per-visible-glyph presence encoding, so the new lesson records it.
- Uncertainty: local decode; no official judge. The 8-bit mapping produced a flag-format string, while the 7-bit gap mapping did not.

## Cycle 28
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-forensics-t0let0le
- Category: ctf-forensics (count 4, tied with ctf-misc and ctf-web at 4; selected the lower-level category with a local artifact)
- Level: L1
- Result: solved
- Help: 1 (README only; no writeup used)
- Rules: added 1; merged 0; rejected 0 (OLE package Ole10Native stream)
- Lessons: reviewed the DOCX-as-ZIP and embedded-file notes; neither covered OLE package streams, so the new lesson records the Ole10Native path.
- Uncertainty: local extraction; no official judge. Base64 decoding plus ROT13 produced a flag-format string.

## Cycle 29
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-ExceLLM
- Category: ctf-reverse (count 5, tied with ctf-forensics at 5; selected reverse for diversity and the local xlsx artifact)
- Level: L2
- Result: solved
- Help: none (the xlsx formulas and weights were parsed directly; generate.py and writeup were not read)
- Rules: added 1; merged 0; rejected 0 (per-character Excel model enumeration)
- Lessons: reviewed the ctf-reverse and ctf-ai-ml lessons; none covered spreadsheet neural-network reversal, so the new lesson records it.
- Uncertainty: local xlsx evaluation; no official judge. High-byte false positives were filtered to printable ASCII, and all 27 positions passed.

## Cycle 30
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-web-WebForge
- Category: ctf-web (count 4, tied with ctf-misc at 4; ctf-misc had no remaining local artifact, so ctf-web was the lowest usable category)
- Level: L2
- Result: solved
- Help: none (source provided; no writeup used)
- Rules: added 1; merged 0; rejected 0 (SSTI parameter-smuggling blocklist bypass)
- Lessons: reviewed the SSTI and SSRF notes; the new lesson records smuggling forbidden attribute names in unchecked query parameters.
- Uncertainty: local Flask run with a local marker; the production flag path differs, and no remote judge was used.

## Cycle 31
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-forensics-Pretty-Delicious-Food
- Category: ctf-forensics (count 5, tied with ctf-web at 5; selected the lower-level local artifact)
- Level: L1
- Result: solved
- Help: none
- Rules: added 0; merged 0; rejected 0
- Lessons: reviewed the PDF/binwalk and base64 notes; this cycle re-tested documented PDF embedded-file extraction and base64 decoding, so no new lesson was written.
- Uncertainty: local extraction; no official judge. The embedded payload was a base64 assignment, and the decoded value had the flag format.

## Cycle 32
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-PlutoChat
- Category: ctf-reverse (count 6; the lower-count forensics and web categories had only re-tests, unavailable links, or external services, so reverse was the lowest category with a novel local artifact)
- Level: L3
- Result: solved
- Help: none (stripped binary and pcap were reversed directly; source and writeup were not read)
- Rules: added 1; merged 0; rejected 0 (custom RC4-like protocol key schedule)
- Lessons: reviewed the crypto stream-cipher and reverse-engineering notes; none covered this custom key expansion and table-driven RC4 variant, so the new lesson records it.
- Uncertainty: local binary and pcap; no official judge. The decrypted chat contained the flag; captured credentials were not stored.

## Cycle 33
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-crypto-Plutonian
- Category: ctf-crypto (count 6; the lower-count forensics and web categories had no usable local novel exercise, and this challenge was unlocked by the approved license clarification)
- Level: L2
- Result: solved
- Help: 1 (the README described the counter shift; the collection and decryption were implemented independently)
- Rules: added 1; merged 0; rejected 0 (CTR counter-shift keystream windows)
- Lessons: reviewed the AES-GCM/CTR reuse notes; they covered static nonce reuse, not the incrementing-counter sliding-window variant, so the new lesson records it.
- Uncertainty: local server with a generated key and a local message; no remote flag. Eighteen ciphertexts covered all 94 bytes.

## Cycle 34
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-RomanRomance
- Category: ctf-reverse (count 7; the lower-count categories had no remaining local novel exercise)
- Level: L1
- Result: solved
- Help: none
- Rules: added 0; merged 0; rejected 0
- Lessons: reviewed the Caesar/substitution notes; the binary adds a constant 1 to every byte, and the known prefix revealed the shift. This re-tested documented Caesar analysis, so no new lesson was written.
- Uncertainty: local `enc.txt` decode; no official judge. The trailing newline also shifted and was ignored.

## Cycle 35
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-SpaceRace
- Category: ctf-reverse (count 7; the lower-count categories had no remaining local novel exercise)
- Level: L2
- Result: solved
- Help: 2 (the Go server source and symbols exposed the CAN IDs; the telemetry-driven controller was implemented and tested)
- Rules: added 1; merged 0; rejected 0 (CAN-over-JSON frame and steering loop)
- Lessons: reviewed the standard CAN-bus note; it did not cover the JSON wrapper or telemetry control loop, so the new lesson records them.
- Uncertainty: local server; the flag field was present after the finish but its value was not stored. No remote judge.

## Cycle 36
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-PalatinePack
- Category: ctf-reverse (count 8; the lower-count categories had no remaining local novel exercise)
- Level: L3
- Result: solved
- Help: 3 (the author-side packer source was read after binary triage; the inverse was implemented independently against the encrypted file)
- Rules: added 1; merged 0; rejected 0 (nibble-expansion inverse)
- Lessons: reviewed the custom-cipher/packer notes; none covered split-nibble expansion, so the new lesson records it.
- Uncertainty: local encrypted flag; the plaintext flag value was not stored. No remote judge.

## Cycle 37
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-scripting-HailMary
- Category: ctf-misc (count 4; lowest verified-lesson count with a local artifact)
- Level: L2
- Result: solved
- Help: 1 (the server source described the sigmoid and weight generation; the probing optimizer was implemented independently)
- Rules: added 1; merged 0; rejected 0 (coordinate-sign probing of a hidden logistic model)
- Lessons: reviewed the ctf-misc and ctf-ai-ml notes; none covered black-box coordinate sign probing, so the new lesson records it.
- Uncertainty: local server; the flag was hardcoded and was not stored. No remote judge.

## Cycle 38
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-reverse-BASEic
- Category: ctf-reverse (count 9; lower-count categories had no remaining local novel exercise)
- Level: L1
- Result: solved
- Help: 3 (the author-side source was read after binary triage; the base64 concatenation was reproduced against the binary)
- Rules: added 0; merged 0; rejected 0
- Lessons: re-tested base64 encoding/concatenation and the length check; no new lesson was written.
- Uncertainty: local binary; no official judge. The decoded input passed the binary's success branch.

## Cycle 39
- Date: 2026-11-25
- Exercise: none; DISCOVERY cycle before source selection
- Category: not selected (the remaining SunshineCTF local exercises are documented re-tests: webhook DNS rebinding and Lunar_Auth hardcoded credentials; the rest are external links or HeapX, which is blocked by the missing libc)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Discovery: reviewed the four pending source proposals and their repository sizes/licenses; no download or execution. Google CTF is about 740 MB, cryptohack about 21 MB, picoCTF about 9.5 MB, and RPISEC/MBE about 355 KB.
- Uncertainty: no exercise was attempted; new source approval is pending. Google CTF exceeds the 200 MB single-fetch limit unless a partial checkout is approved.
- Stop reason: no cleared source has an eligible novel unused exercise; pending source approvals are required to continue.

## Cycle 40
- Date: 2026-11-25
- Exercise: cryptohack-hkcert2021-a-joke-cipher
- Category: ctf-crypto (count 7; the cryptohack archive is crypto-only, while the lower-count categories had no cleared source with a novel local exercise)
- Level: L2
- Result: solved
- Help: none (the release challenge script and output were used; no writeup)
- Rules: added 1; merged 0; rejected 0 (public-value collapse of a custom key exchange)
- Lessons: reviewed the custom-cipher/key-exchange notes; none covered a shared secret that reduces to a product of public values, so the new lesson records it.
- Uncertainty: static output; no official judge. The decoded flag had the original event format, not the Sunshine format, and was not stored.

## Cycle 41
- Date: 2026-11-25
- Exercise: cryptohack-TETCTF2021-unimplemented
- Category: ctf-crypto (count 8; the cryptohack archive is crypto-only and the lower-count categories had no cleared source with a novel local exercise)
- Level: L3
- Result: solved
- Help: none (the release source and output were used; no writeup)
- Rules: added 1; merged 0; rejected 0 (Gaussian-integer RSA unit-group order)
- Lessons: reviewed the RSA and advanced-math notes; none covered the unit-group order of Z[i] modulo prime powers, so the new lesson records it.
- Uncertainty: static output; no official judge. The decoded flag had the original TETCTF format and was not stored.

## Cycle 42
- Date: 2026-11-25
- Exercise: cryptohack-firebird2022-lack-of-entropy
- Category: ctf-crypto (count 9; cryptohack is crypto-only and lower-count categories had no cleared novel local exercise)
- Level: L2
- Result: solved
- Help: none (release source and output; no writeup)
- Rules: added 1; merged 0; rejected 0 (binary-search factor with a monotonic digit transform)
- Lessons: reviewed the RSA factoring notes; none covered a factor defined by a digit transformation of the other, so the new lesson records it.
- Uncertainty: static output; no official judge. The decoded flag had the original Firebird format and was not stored.

## Cycle 43
- Date: 2026-11-25
- Exercise: cryptohack-HackTMCTF2023-d-phi-enc
- Category: ctf-crypto (count 10; cryptohack is crypto-only)
- Level: L3
- Result: solved
- Help: none (release source and output; no writeup)
- Rules: added 1; merged 0; rejected 0 (RSA phi recovery from encrypted d and phi)
- Lessons: reviewed the RSA/d-phi notes; none covered eliminating d with e*d - 1 = k*phi and taking a polynomial gcd, so the new lesson records it.
- Uncertainty: static output; no official judge. The decoded flag had the original HackTM format and was not stored.

## Cycle 44
- Date: 2026-11-25
- Exercise: cryptohack-DUCTF2020-1337crypt
- Category: ctf-crypto
- Level: L3
- Result: abandoned
- Help: 1 (source and output analysis; no writeup)
- Rules: added 0; merged 0; rejected 0
- Lessons: reviewed the Legendre/Jacobi and Coppersmith notes. The Jacobi symbol of every ciphertext was +1 because the base is a non-residue modulo both primes, so the intended bit leak needs factoring. The scaled square-root hint gives only an approximate p+q, and the approximate-sum Coppersmith/lattice step was not implemented.
- Uncertainty: the challenge may still be solvable with a lattice/Coppersmith tool; no flag was recovered.

## Cycle 45
- Date: 2026-11-25
- Exercise: cryptohack-DUCTF2020-1337crypt (retry of the Cycle 44 abandoned attempt)
- Category: ctf-crypto
- Level: L3
- Result: solved
- Help: 1 (release source/hint; no writeup; used the newly installed fpylll lattice tooling)
- Rules: added 2; merged 0; rejected 0 (scaled sqrt-hint Coppersmith; Legendre parity bit leak)
- Lessons: reviewed the Coppersmith and Legendre notes; the new lessons record the approximate-factor lattice and the square-mask parity oracle.
- Uncertainty: static output; no official judge. The Coppersmith parameters were X=2^620, m=16, t=8; the flag value was not stored.

## Cycle 46
- Date: 2026-11-25
- Exercise: cryptohack-hkcert2021-freedom
- Category: ctf-crypto
- Level: L2
- Result: solved
- Help: none (release source; no writeup)
- Rules: added 1; merged 0; rejected 0 (CFB-zero equals OFB keystream)
- Lessons: reviewed the AES mode notes; none covered cross-mode CFB/OFB keystream equivalence, so the new lesson records it.
- Uncertainty: local server with a local 80-byte marker; no remote judge. The flag value was not stored.

## Cycle 47
- Date: 2026-11-25
- Exercise: google-ctf-2025-js-safe-6
- Category: ctf-web
- Level: L3
- Result: solved
- Help: writeup (CTFtime 40335) after independent static analysis and Node/CDP attempts; re-solved with an independent no-log leak variant
- Rules: added 1; merged 0; rejected 0 (DevTools conditional-breakpoint source injection)
- Lessons: reviewed the ctf-web lessons and learned rules; none covered DevTools breakpoint-condition source injection or U+FFA0/ASI assignment targeting, so two lessons were added.
- Substitution: ctf-web was chosen by explicit user priority to improve web coverage rather than the fewest-lessons rule; Google CTF was approved and sparse-checked out for this cycle.
- Uncertainty: headless Chromium 142 with a source-patched page; no remote judge. The 49-character leak matched the challenge metadata flag by SHA-256 and window.success was true; the flag value was not stored.

## Cycle 48
- Date: 2026-11-25
- Exercise: google-ctf-2025-web-mythos-python
- Category: ctf-web
- Level: L3
- Result: solved
- Help: official solution (solution/solve.py) after independent code analysis; each stage and the Flask-to-Perl chain re-verified locally
- Rules: added 2; merged 0; rejected 0 (Python object-graph copy to Flask SECRET_KEY; Perl glob assignment to UNIVERSAL::can file read)
- Lessons: reviewed the ctf-web lessons and rules; none covered recursive object-graph pollution of framework config or Perl symbol-table pollution, so two lessons were added.
- Substitution: ctf-web retained per explicit user priority; the archive's official solution was used as a hint after initial analysis.
- Uncertainty: no Docker or Dancer2; used the actual Flask app and the challenge's Perl copyItems/setAttribute/item_delegate code in a local harness. The chain returned the local proof file content, not a remote flag; the flag value was not stored.

## Cycle 49
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-pwn-Canaveral
- Category: ctf-pwn
- Level: L2
- Result: solved
- Help: none (source provided; no writeup read)
- Rules: added 1; merged 0; rejected 0 (reuse leave;ret to pass win arguments from a fake frame)
- Lessons: reviewed the pwn lessons and rules; none covered passing arguments to a prologue-skipped win via the caller's leave;ret and a fake frame, so one lesson was added.
- Substitution: ctf-pwn selected because the lower-count categories had no allowed offline exercise (forensics dumps and accounts unavailable, ai-ml and malware had no cleared exercise).
- Uncertainty: compiled the provided source locally with gcc -fno-stack-protector -no-pie, not the remote binary; local shell proof, no remote judge; the challenge flag file was not read or stored.

## Cycle 50
- Date: 2026-11-25
- Exercise: SunshineCTF-2025-pwn-Jupiter
- Category: ctf-pwn
- Level: L2
- Result: solved
- Help: none (source provided; no writeup read)
- Rules: added 1; merged 0; rejected 0 (positional %hn half-writes to a global through an overlapping stack buffer)
- Lessons: reviewed the pwn lessons and rules; none covered format-string writes through a buffer that overlaps the variadic stack slots, so one lesson was added.
- Substitution: ctf-pwn retained because the lower-count categories still lack allowed offline exercises.
- Uncertainty: locally compiled binary, not the remote build; local proof file, no remote judge; the challenge flag file was not read or stored.

## Cycle 51
- Date: 2026-11-25
- Exercise: google-ctf-2025-misc-hwsim
- Category: ctf-misc
- Level: L3
- Result: solved
- Help: official solution.md hint (inconsistent circuit only for reads) after reading chal.py and README; implemented the 115-gate design and verified locally
- Rules: added 1; merged 0; rejected 0 (contradictory circuit hides selected decoder inputs from Z3)
- Lessons: reviewed the misc lessons and rules; none covered excluding an input class from Z3 verification with a contradictory gate, so one lesson was added.
- Substitution: ctf-misc selected as the lowest-count category with an allowed offline exercise; hwsim is self-contained Python/Z3.
- Uncertainty: local proof flag in flag.py, no remote service; z3 5.4.1 in the venv; the real challenge flag was not read or stored.

[STOP] 2026-11-25 | ctf-web lessons are at 141/150 lines, so further web lessons require consolidation approval; the lower-count categories with allowed offline exercises are exhausted for now (forensics dumps and accounts unavailable, ai-ml and malware have no cleared exercise).
## Cycle 52
- Date: 2026-11-26
- Exercise: SunshineCTF-2025-pwn-Daytona
- Category: ctf-pwn (lowest verified-lesson count at 10 among eligible categories with a cleared unused exercise; ctf-ai-ml=2 and ctf-malware=2 are tied-lower but have no pre-cleared offline source, so two gap [PROPOSAL] lines were logged; substitution recorded per protocol; checkpoint reset honored by re-running AGENTS.md step 1)
- Level: L2
- Result: solved
- Help: none (provided source and README only; no hint, no writeup read, no external help)
- Source path: /home/neo/ctf-archive/sunshinectf-2025-public/i95/Daytona (confirmed present with test -e; per-directory MIT license substantively matches repository MIT; not in training/DONE.md; exercise copied to /tmp/ctf and deleted at cycle end; working copy artifacts outside the repo)
- Rules: added 0; merged 0; rejected 0
- Lessons: applied ctf-pwn-2026-11-24-return-address-leak-finds-the-overflow-offset (leak-to-find-offset concept) and no-NX shellcode guidance; reviewed ctf-pwn lessons and Learned rules plus pwnable-tw ret-to-stack-shellcode references; no matching lesson for a leaked buffer address printed as buf minus a constant, so one verified lesson was added.
- Evidence: shipped artifact is statically linked aarch64; host cannot run it (no qemu-aarch64, no root to install, no container runtime); verified on a locally built x86-64 clone from provided source: no canary, executable stack, non-PIE; buf=rbp-0x40; saved return at buf+72; printed leak = buf-0x75; 47-byte x86-64 shellcode + pad + saved-return=buf; marker SHELLCODE_RAN printed; 3/3 reproducible; local proof only; shipped flag file not read or stored; no remote judge.
- Uncertainty: shipped aarch64 artifact not executed in this environment; aarch64 shellcode bytes would differ; saved-frame-pointer slot size and offset are architecture-specific (verified only for x86-64); no official judge.

## Cycle 53
- Date: 2026-11-26
- Exercise: SunshineCTF-2025-pwn-Jacksonville
- Category: ctf-pwn (lowest verified-lesson count at 11 among eligible autonomous categories with a cleared unused offline exercise; ctf-ai-ml=2 and ctf-malware=2 are tied-lower but have no pre-cleared source; ctf-forensics=5 and ctf-misc=5 have no eligible unused offline exercise; ctf-reverse=11 tie not selected; substitution recorded per protocol; checkpoint reset honored by re-running AGENTS.md step 1)
- Level: L2
- Result: solved
- Help: none (provided source only; no hint; no writeup read; no external help; no remote target touched; no credentials used)
- Source path: /home/neo/ctf-archive/sunshinectf-2025-public/i95/Jacksonville (confirmed present with test -e; per-directory MIT license substantively matches repository MIT; not in training/DONE.md; exercise copied to /tmp/ctf and deleted at cycle end; source flag.txt not read or stored; no remote judge)
- Rules: added 0; merged 0; rejected 0
- Lessons: applied saved-return-overwrite reasoning and 64-bit stack-alignment ret-gadget notes from ctf-pwn lessons and Learned rules; no exact lesson covered preserving a strcmp literal plus NUL at a fixed checked offset while overflowing to ret2win, so one verified lesson was added. Stated before attempt which lessons would apply.
- Evidence: provided C source read; locally built x86-64 no-canary no-PIE clone in /tmp/ctf with gcc -std=gnu89 -O0 -fno-stack-protector -no-pie; win address resolved with nm; objdump showed buf at rbp-0x60 and saved return at buf+104; payload kept strcmp(buf+6, "Jaguars") plus NUL at offset 6/13, padded to offset 104, overwrote saved RIP with ret gadget then win; inner /bin/sh printed PWNED_MARKER; 3/3 reproducible; challenge flag file not read; no flag stored.
- Uncertainty: shipped binary not present in source checkout; verified on locally built clone, not remote service; exact saved-return offset and win/ret addresses are build-specific; no official judge. No source path missing. No suspected injection in read files.

## Cycle 52
- Date: 2026-11-26
- Exercise: none; DISCOVERY cycle before source selection
- Category: ctf-ai-ml, ctf-forensics, ctf-malware (source discovery only)
- Level: N/A
- Result: stopped
- Help: none
- Rules: added 0; merged 0; rejected 0
- Path: none (DISCOVERY; no exercise sourced)
- Lessons: none (no lesson or rule written)
- Discovery: appended three candidate-source [PROPOSAL] lines to training/PROPOSALS.md after reading each candidate's README, LICENSE, and file tree; no candidate was downloaded, installed, or executed.
- Uncertainty: no exercise was attempted and no technical finding was produced; source clearance and per-challenge terms remain for user review.
- Stop reason: DISCOVERY cycle ends after appending proposals, per the BROWSING rules; approvals are pending.
## Cycle 54
- Date: 2026-11-26
- Exercise: SunshineCTF-2025-pwn-Miami
- Category: ctf-pwn (lowest verified-lesson count among eligible autonomous categories: ctf-ai-ml=2 and ctf-malware=2 tied-lower but have no pre-cleared source, gap proposals already logged; ctf-misc=5 and ctf-forensics=5 have no eligible unused offline exercise, two gap [PROPOSAL] lines appended; ctf-reverse=11 lacks a runnable offline artifact (Warp source-only, external binary link, no cargo/rustc); ctf-pwn=12 has i95/Miami; not in training/DONE.md; per-directory MIT matches repository MIT; third consecutive ctf-pwn is allowed, not more than 3; no cooldown since no hint/writeup and no tooling block; exercise copied source-only to /tmp/ctf, challenge flag.txt/solve.py/writeup.md not read; artifacts deleted at cycle end)
- Level: L1
- Result: solved
- Help: none (provided miami.c source + README + Build.mk only; no hint; no writeup read; no external help; no remote target touched; no credentials used; source-only; no web search)
- Path: /home/neo/ctf-archive/sunshinectf-2025-public/i95/Miami
- Source path check: `test -e /home/neo/ctf-archive/sunshinectf-2025-public/i95/Miami/miami.c` returned OK before writing any lesson; absolute path above read in step 2
- Rules: added 0; merged 0; rejected 0
- Lessons applied: ctf-pwn-2026-11-24-return-address-leak-finds-the-overflow-offset (empirical marker/oracle offset scan; here a behavioral 'Access granted' oracle locates the checked int, verified against disassembly) plus general gets() unbounded linear-overflow reasoning; dedup-checked existing ctf-pwn lessons + Learned rules + overflow-basics.md ret2win magic check + advanced-exploits.md Canary-Aware Partial Overflow + struct pointer overwrite + signed integer bypass; the specific no-canary exact-magic in-frame checked-int no-ROP no-address variant was not already covered, so one verified lesson was added.
- Lesson: ## ctf-pwn-2026-11-26-overwrite-adjacent-checked-int-to-bypass-magic-gate - Overwrite adjacent checked int to bypass magic gate
- Evidence: dispatched ctf-pwn subagent; verified observed output; locally built x86-64 clone of provided miami.c with gcc -O0 + separate gets() shim (glibc 2.43 removed gets; unmodified gcc -O0 build fails on implicit declaration); own local marker flag in /tmp/ctf read by read_flag; no challenge flag read or stored; no remote judge.
- Uncertainty: local proof only, not the shipped binary nor remote service; source ships no binary and a remote nc target that is not contacted in autonomous mode; offset 76 and protections (PIE + NX + partial RELRO + no canary) are toolchain-specific on this clone, re-scan empirically on target; no official judge. No suspected injection in read files; challenge-source flag.txt/solve.py/writeup.md not read. Clean worktree before; nothing in live/competition stored.

## Cycle 12
- Date: 2026-11-27
- Note: numbering per training/CHECKPOINT.md reset (cycle 11; reset by user); historical entries retained; appended last.
- Exercise: shadow-forensics-gdgco
- Category: ctf-forensics (DIAGNOSE: ctf-malware=0 and ctf-ai-ml=2 are lower-count but have no pre-cleared source; matching [PROPOSAL] gap lines already logged in training/PROPOSALS.md and not duplicated; next eligible autonomous category is ctf-forensics=5 with cleared source shadow-forensics; ctf-osint/ctf-pentest supervised-only; no cooldown; not in training/DONE.md; source artifact copied to /tmp/ctf, deleted at cycle end; no evals or repo fixtures used)
- Level: L2
- Result: solved (flag-shaped output reconstructed reproducibly; ordering key inferred; no official judge available offline; no flag stored)
- Help: none (no hint; no web; no writeup; in-repo solution.md not read; only cleared-source artifact GDGCO.jpg read; no credentials; no remote target; no suspected injection in read files)
- Path: /home/ctfbot/ctf-archive/shadow-forensics/gdgco (confirmed with test -e on GDGCO.jpg before writing; per-source terms checked: BSD-3-Clause repo LICENSE, no per-file license/terms in challenge directory; skip-any-file-with-own-license honored; exercise dir contains only artifact + README)
- Lessons applied: ctf-forensics JPEG magic restore (not needed; header intact), JPEG file-overlay/appended-archive check (applied), base64 fragment reconstruction (applied), verify-structure-not-magic (applied), PCAP timestamp-ordering lesson read as analogy (not applicable); no matching existing lesson for appended RAR5 + per-member base64 composition, so one verified lesson was added.
- Lesson: ## ctf-forensics-2026-11-27-jpeg-appended-rar5-base64-fragment-chain - JPEG-appended RAR5 base64 fragment chain
- Rule: when 7z reports 'Unsupported Method' on RAR5-compressed members and leaves empty outputs, extract with unrar; check output sizes. [added]
- Rules: added 1; merged 0; rejected 0
- Evidence: independently verified on artifact copied to /tmp/ctf plus subagent reproduction; carve offset, RAR5 listing, 7z Unsupported Method counts + zero-byte outputs vs unrar byte-identical extraction, base64 decodes, PNG 8-glyph read + base64-validity + case check, mtime ordering; ordering key inferred; no flag stored; no accepted submission.
- Uncertainty: ordering key inferred (no explicit marker); no official judge to confirm final acceptance; rendered-glyph read verified by thresholding + valid-base64 + decoded-target checks, not a full OCR engine; ordering among equal-minute members resolved by sub-second mtime. No suspected injection. No flags/credentials/target addresses stored.
