# ctf-misc lessons

## ctf-misc-2026-11-24-lambda-captures-replaced-builtins-in-pyjail - Lambda captures replaced builtins in pyjail
- Date: 2026-11-24
- Challenge type: Character-restricted Python eval jail with only __import__ available in builtins
- Symptom / obstacle: Only a small character subset was allowed (no digits, spaces, dots, brackets, or commas), and eval ran with __builtins__ reduced to a dict containing only __import__, so exec, input, and print were unavailable.
- What failed and why: Calling a lambda that used exec(input()) directly failed with name 'exec' is not defined, because the lambda captured the restricted builtins dictionary.
- What worked: Use the walrus operator to assign the real builtins module to __builtins__ in the eval globals, then create the lambda later in the same expression (the left side of == is evaluated first): (__builtins__:=__import__('builtins'))==(lambda:exec(input()))(). On Python 3.10+ the lambda stores the new builtins at creation, so exec(input()) reads an unrestricted second line from stdin and runs it.
- Evidence / verification status: verified; executed_payload: the restricted first line read the local flag from a second unrestricted line, while the same lambda without the assignment raised name 'exec' is not defined
- Generalizable rule and prerequisites: When a pyjail replaces __builtins__, assign the real builtins module to __builtins__ and create a lambda after that assignment; Python 3.10+ functions capture globals __builtins__ at creation, so exec(input()) can pivot to an unrestricted second line.
- Confirmed helpful uses:

[CYCLE] 2026-11-25 | ctf-misc-pyjail-lambda-variation | ctf-misc | L1 | solved | help 0 | rules +0/merge0/reject1 | uncertainty: variation confirmed the existing lambda-capture rule, no new lesson.
[STOP] 2026-11-25 | strict no-new-file rule leaves the lowest-count categories without an exercisable existing target; variation-only cycles cannot add verified lessons. Contradiction requires user guidance.
[APPROVED] 2026-11-25 | Permit one ephemeral challenge directory under /tmp/ctf per cycle, deleted at cycle end; state remains in lessons.md. Exact change: allow temporary exercise artifacts without adding repo files.

## ctf-misc-2026-11-25-colemak-output-maps-back-to-qwerty-physical-keys - Colemak output maps back to QWERTY physical keys
- Date: 2026-11-25
- Challenge type: Text challenge with a flag-shaped string produced under a mismatched keyboard layout, hinted by Colemak wordplay
- Symptom / obstacle: The ciphertext looked like a flag with substituted letters, but the substitution was not a Caesar shift or an adjacent-key shift. The hint pointed to a named keyboard layout instead.
- What failed and why: Applying Caesar shifts and simple left/right keyboard shifts did not produce readable text; the mapping required the full Colemak key table, not a per-character offset.
- What worked: Built the QWERTY-to-Colemak character map from the physical key positions, inverted it so each Colemak output character mapped back to its QWERTY key, and applied that inverse map to the whole string. The prefix became the expected flag format and the body decoded to readable words.
- Evidence / verification status: verified; observed_output: The inverse Colemak map produced a string starting with the flag prefix and containing readable words; Caesar and adjacent-key mappings did not.
- Generalizable rule and prerequisites: For a keyboard-layout mismatch, build the target layout's character map from the US QWERTY physical positions, invert it to map each output character back to the QWERTY key, and apply it to the full text. The hint may name the layout in wordplay; verify the result against the known flag prefix.
- Confirmed helpful uses:

## ctf-misc-2026-11-25-multi-tap-keypad-runs-split-by-word-context - Multi-tap keypad runs split by word context
- Date: 2026-11-25
- Challenge type: Text-based T9/multi-tap keypad encoding with no pause markers and two slightly different digit strings
- Symptom / obstacle: Consecutive letters on the same key merged into one digit run, so a maximal-run-per-letter decoder produced the wrong prefix and non-words. The challenge supplied two similar strings with different run lengths.
- What failed and why: Treating every maximal digit run as exactly one letter decoded the prefix to the wrong word. Choosing the first listed string also gave the wrong prefix; the alternate string was the valid encoding.
- What worked: Used the known flag prefix to select the alternate string, then split each same-key run into letter groups of two, three, or four presses using the word boundaries and readable words. Verified every group against the keypad letter table; the result had the flag format and readable words.
- Evidence / verification status: verified; observed_output: The context-based split decoded to a flag-format string with readable words, while the maximal-run-per-letter variant produced a different prefix and non-words.
- Generalizable rule and prerequisites: In multi-tap keypad text, a maximal run of one digit can encode several consecutive letters on that key. Split the run into two-, three-, or four-press groups using word context or the known flag prefix, and when alternate digit strings are supplied, use the prefix to choose the correct one.
- Confirmed helpful uses:

## ctf-misc-2026-11-25-zero-width-presence-after-emojis-encodes-one-bit-per-glyph - Zero-width presence after emojis encodes one bit per glyph
- Date: 2026-11-25
- Challenge type: Text file of repeated emojis with optional zero-width spaces interleaved, hiding a flag with no visible payload
- Symptom / obstacle: The file looked like emoji spam. The zero-width spaces were invisible, and treating each line's seven inter-emoji gaps as a 7-bit ASCII character produced only digits and punctuation.
- What failed and why: The 7-bit-per-line gap interpretation failed. Ignoring the line breaks and grouping the inter-emoji gaps without the trailing bit also failed, because the last emoji on each line carried an eighth bit.
- What worked: For every visible emoji, recorded 1 when the next character was U+200B and 0 otherwise, including the final emoji on each line. Grouped the 328 bits into 8-bit bytes across line breaks; the result was a flag-format string with readable words.
- Evidence / verification status: verified; observed_output: The 8-bit presence/absence mapping produced a flag-format string with readable words, while the 7-bit-per-line gap mapping produced digits and punctuation.
- Generalizable rule and prerequisites: When zero-width characters follow visible glyphs, treat each visible glyph as one bit and encode 1 by the presence of the following zero-width character (0 by absence). Group eight bits per byte across line breaks, not seven bits per line or per inter-glyph gap.
- Confirmed helpful uses:

## ctf-misc-2026-11-25-probe-signs-of-a-hidden-logistic-model-with-coordinate-pairs - Probe signs of a hidden logistic model with coordinate pairs
- Date: 2026-11-25
- Challenge type: Interactive scripting challenge with ten hidden weights, a sigmoid score, one hundred samples per generation, and a 0.95 average threshold
- Symptom / obstacle: The weights were randomized per connection and hidden. Each generation returned only per-sample sigmoid scores, and the limit was one hundred generations.
- What failed and why: Submitting all-ones, all-zeros, or random populations stayed below the threshold. Fitting the full weight vector from arbitrary samples was unnecessary and slower.
- What worked: Used one generation of one hundred samples: for each coordinate, submitted a pair with that coordinate at zero and at one while the others stayed at 0.5, plus baseline fillers. The sigmoid is monotonic, so the score difference revealed the sign of each hidden weight. Submitted one hundred copies of the sign vector with one for positive weights and zero for negative weights; the average exceeded the threshold and the server returned the flag.
- Evidence / verification status: verified; observed_output: The first generation's paired scores ordered every coordinate's zero and one probes, the second-generation average exceeded the threshold, and the success response contained the flag; the flag value was not stored.
- Generalizable rule and prerequisites: For a hidden linear score behind a monotonic sigmoid, probe each coordinate at zero and one with the others fixed; the pairwise score order reveals the weight sign. The optimal corner is one for positive weights and zero for negative weights.
- Confirmed helpful uses:

## ctf-misc-2026-11-25-hwsim-RETRACTED
- Date retracted: 2026-11-26
- Original claim: google-ctf-2025-misc-hwsim solved via self-referential NAND gate hiding load/putc from Z3 verification.
- Retraction reason: no exercise directory matching this ID exists under the only cleared Google CTF path (sparse checkout limited to 2024/quals and 2025/quals). The challenge is a well-known Google CTF 2023 problem; this entry was very likely reconstructed from training-data familiarity with the named challenge rather than executed against local files. No on-disk provenance could be confirmed.
- Disposition: not applied as a lesson. Retained per Invariant 3 rather than deleted.

## ctf-misc-2026-12-01-self-documenting-xfs-bridge-reveals-dispenser-commands - Self-documenting XFS bridge reveals dispenser commands
- Date: 2026-12-01
- Challenge type: Exposed ATM maintenance gateway implementing a custom XFS bridge over TCP
- Symptom / obstacle: The web console exposed only terminal status and a downloadable service tool; the hardware-facing service on another port spoke an undocumented framed protocol with no UI for issuing commands.
- What failed and why: Assuming JSON bodies for the supervisor commands: ARM with JSON or binary-encoded activation codes returned invalid activation code, and SET_MONITOR with JSON returned success without changing the monitor. A JSON DISPENSE without a transaction id tripped the fraud monitor, locked the terminal for 45 seconds, and rolled the vault and session nonce back.
- What worked: The hardware port sent a self-describing banner with the framing and a hint to query WFS_INF_CDM_CAPABILITIES; that GETINFO response listed the CDM command IDs. ARM accepted the eight-digit code from the provided service tool as a raw ASCII payload, not JSON. SET_MONITOR accepted the raw ASCII word off and disabled the fraud monitor. DISPENSE with an empty payload defaulted to the maximum 40 notes from the highest available cassette, so repeated empty DISPENSE calls drained every cassette; GET_FLAG then returned the flag.
- Evidence / verification status: verified; executed_payload: the bridge returned the command table, raw-ASCII ARM and SET_MONITOR payloads changed the armed and monitor state, repeated empty DISPENSE calls reduced every cassette count to zero, and GET_FLAG returned the flag
- Generalizable rule and prerequisites: When a custom hardware bridge self-documents its framing, query the advertised capabilities interface first and test raw ASCII values for simple string or enum parameters before JSON; disable any fraud monitor with its supervisor command before probing dispense schemas, because a rejected dispense can lock the terminal and roll back the vault and session nonce. An empty dispense payload may default to the maximum allowed.
- Confirmed helpful uses:

## ctf-misc-2026-12-23-split-zip-volume-symlink-to-read-files-through-a-7-zip-extra - Split-ZIP volume symlink to read files through a 7-Zip extractor
- Date: 2026-12-23
- Challenge type: Archive-tool quirk challenge: a Flask app extracts uploads with unzip -: then zips them, or extracts 7z then re-archives with 7z a
- Symptom / obstacle: The app stored uploads at /tmp/<sha256>.zip and returned a re-archived copy; the target flag sat at /flag and the extractor ran as an unprivileged user. Direct escaping symlink entries are blocked by modern 7-Zip's dangerous-link check, and zip -y stores symlinks without following them.
- What failed and why: Traversal entries under /unzip only wrote files outside the random extract dir with no read-back path; a symlink-to-/flag entry was rejected by 7-Zip; zip -y stored a symlink rather than the target contents.
- What worked: Used the predictable upload path across requests: /unzip with unzip -: planted /tmp/<sha>.z01 (filler) and /tmp/<sha>.z02 as a symlink to /flag just outside its extraction dir (both survive cleanup). Then /un7z received a 3-volume split ZIP whose .z02 is the symlink: 7-Zip multivolume extraction (feature since 16.00, in Alpine p7zip 16.02) read /flag through the .z02 symlink as the stored data of member x; CRC failed but the extracted file stayed (exit status ignored) and 7z a re-archived it into the returned ZIP.
- Evidence / verification status: verified; observed_output: The local proof returned member x (131037 bytes) containing the absolute marker after 65501 filler bytes; the control without planted volumes returned a 0-byte member with no marker; the 7z log showed Multivolume +, Volume Index 2, CRC Failed and Everything is Ok; 7-Zip changelog lists multivolume ZIP support from 16.00. No outside help used.
- Generalizable rule and prerequisites: When a service stores uploads at predictable hash-named paths and exposes more than one archive extractor, chain them: use a traversal-enabled extractor (unzip -:) to plant a split-ZIP volume symlink beside a hash-named upload, then have a multivolume-capable 7-Zip extractor read the symlink target as member data (a CRC failure does not stop extract-and-rearchive wrappers).
- Confirmed helpful uses:

## ctf-misc-2026-12-24-deinterleave-1024-byte-blocks-to-reunite-png-streams - Deinterleave 1024-byte blocks to reunite PNG streams
- Date: 2026-12-24
- Challenge type: Misc: corrupted-looking PNG file whose bytes are block-interleaved across three PNG images
- Symptom / obstacle: warped.png was 1,569,792 bytes (exactly 1533 blocks of 1024 bytes) and failed normal PNG decoding; the file size and repeated PNG signature positions were the only structural clues.
- What failed and why: Parsing it as a single PNG, running standard image analysis, or chasing pixel/steganography transforms failed because the file was actually interleaved content.
- What worked: Treated the file as 1024-byte blocks and split blocks by index modulo 3: blocks 0,1,2 formed the starts of three independent PNG streams. Each stream had valid PNG chunks and CRCs, and visual inspection of the reconstructed images yielded text fragments that concatenated into the flag; the candidate matched the SHA-256 oracle.
- Evidence / verification status: verified; observed_output: Split warped.png into 1024-byte blocks and distributed every third block into three files; all three reconstructed PNGs parsed with valid chunk CRCs (13/9/10 chunks) and revealed readable text fragments; the concatenated candidate SHA-256 matched flag.sha256.
- Generalizable rule and prerequisites: When a corrupt media file has a size that is an exact multiple of a block size and valid file signatures appear at regular block strides, test deinterleaving by block index modulo the signature count before assuming steganography; validate each reconstructed stream with the file format's own parser/CRC checks. Prerequisites: repeated signatures or headers at fixed offsets and enough blocks per stream to pass container validation.
- Confirmed helpful uses:

## ctf-misc-2026-12-24-fixed-grid-pure-tone-bursts-encode-a-frequency-alphabet - Fixed-grid pure-tone bursts encode a frequency alphabet
- Date: 2026-12-24
- Challenge type: Misc: audio decoding of stereo WAV containing a sequence of pure-tone bursts
- Symptom / obstacle: The WAV had no obvious DTMF/modem framing; extracting readable content required recognizing fixed-duration tone bursts whose frequencies mapped to letters, despite background ringing and a narrative monologue.
- What failed and why: Trying DTMF decoding, Morse/FSK assumptions, SSTV, and direct string/spectrogram guessing did not decode the content; treating the low-level signal between bursts or the stereo side channel as the payload produced noise.
- What worked: Measured 16-bit stereo 8000 Hz audio with 1,036,200 frames = 1727 bursts of 600 samples (50 ms tone + 25 ms gap since period 75 ms). Per-burst FFT found pure tones on a 100 Hz grid (1000–3500 Hz, 26 levels); the first 26 bursts decoded to the alphabet, confirming the mapping. Decoding all bursts recovered the spoken flag phrase inside the monologue; lowercased/no-separator candidate matched the SHA-256 oracle.
- Evidence / verification status: verified; observed_output: WAV frame count divided exactly into 1727 bursts of 600 samples at 75 ms period; FFT of each burst yielded 26 quantized frequencies mapping to A–Z; decoded text contained the flag phrase; its normalized candidate SHA-256 matched the workspace flag.sha256 oracle.
- Generalizable rule and prerequisites: For an audio puzzle, check whether total samples divide evenly into fixed-period bursts; if so, measure the dominant frequency per window and look for a quantized alphabet (the header symbols can confirm the mapping). Ignore inter-burst filter ringing and unrelated background text; verify the decoded flag's normalized casing/separator form against the checker or hash oracle. Prerequisites: deterministic tone bursts and a segmentable periodic grid.
- Confirmed helpful uses:
  - 2026-12-27 | DUCTF 2025 beepbeep: stereo WAV of 1727 fixed-grid pure-tone bursts encoding a monologue that contains the flag | observed_output: Per-burst FFT on the 600-sample (75 ms period) grid yielded 26 pure tones at 1000-3500 Hz mapped to A-Z; decoding all bursts recovered the monologue and the 35-character candidate inside it, whose SHA-256 matched the corrected flag.sha256. The initial 96-character oracle was wrong because the challenge manifest stored the flag as a dict (content plus case_insensitive data) and had been stringified

## ctf-misc-2026-12-25-game-recording-submitted-to-remote-server-puts-flag-outside - Game recording submitted to remote server puts flag outside the handout
- Date: 2026-12-25
- Challenge type: Misc: Sega Mega Drive game source handout where the player records a run and uploads it to a remote verification server that returns the flag
- Symptom / obstacle: The in-game objective involves finding flags, but no flag text exists in the handout assets; the real flag arrives only after submitting a valid recording to the event server.
- What failed and why: Byte-for-byte comparison of ROM arrays against source showed no hidden differences, and extensive stego and encoding sweeps (single-byte XOR, rotations, bit planes, base encodings, rendered maps, tilesheets and fonts) plus about 50 million oracle hash guesses found nothing. Treating in-game flag IDs as the answer does not produce the flag string.
- What worked: Read the README and game code first: the README says to record a solution and send it to the server to get the flag, and the game writes only a flag-ID byte ('A' or 'B') to a fixed RAM offset explicitly commented for server-side verification. ROM arrays match the source maps, tiles and font byte-for-byte, so the handout is a faithful build with no embedded flag; the exact flag can only come from the remote checker after submitting a valid recording (unavailable and out of scope here).
- Evidence / verification status: verified; observed_output: work/compare_rom_source.py showed LAYER_A and LAYER_B differ from map_data.rs in zero bytes, all tiles match, and no flag text is embedded in the ROM; publish/README.md instructs sending the recording to the remote challenge server, and game.rs shows only the flag-ID byte written for server-side verification. Work logs and rendered asset dumps are in work/ANALYSIS.md and work/evidence_log.md. No outside help used.
- Generalizable rule and prerequisites: When a game handout's README says to submit a recording to a remote server to get the flag and the code only writes a flag-ID byte marked for server-side verification, classify the flag as remote-only; confirm from the README and source, then stop before deep stego or oracle guessing (revisit only if the deployment is in scope).
- Confirmed helpful uses:

## ctf-misc-2026-12-28-wire-name-shadowing-in-a-nand-verifier-makes-security-except - Wire name shadowing in a NAND verifier makes security_exception false
- Date: 2026-12-28
- Challenge type: Misc: hardware CPU design verified with Z3 and then simulated; design a NAND gate circuit (at most 200 gates) decoding an ISA with kernel-only instructions and a security_exception output. Note: an earlier retracted ctf-misc entry described a similar self-referential NAND idea without on-disk provenance; this entry is verified against the actual 2025 challenge files and leaves the retracted entry untouched.
- Symptom / obstacle: The verifier checks the NAND design symbolically with Z3 over basic inputs including is_root_now and demands a security_exception output that is true for illegal user accesses or privileged instructions; implementing the whole privilege check in NAND gates under the 200-gate limit is awkward, and simply driving security_exception false is caught because the solver considers is_root_now false.
- What failed and why: Implementing direct gates for the address and privilege logic is gate-expensive and error-prone, while attempting a constant-false security_exception fails Z3 because a non-root execution row must raise the exception. The key is that the verifier and runtime resolve the same name differently when a gate shadows a primary input.
- What worked: Adding a gate named is_root_now = NAND(ins_0, ~ins_0) shadows the basic input name. In the Z3 model the name is constrained by the tautological gate, so is_root_now is effectively True and all privileged operations are allowed; security_exception can be constant 0. At runtime the simulator looks up known[is_root_now] among basic inputs first, gets False, and ignores the shadowing gate, so the CPU stays unprivileged. The decoder gates were correct enough to satisfy all 256 opcode checks with 48 gates, and a 77-byte user program used data-memory reads and kernel-only putc to leak the flag.
- Evidence / verification status: verified; observed_output: Running work/solve.py with the real 24-character oracle flag injected via a temporary flag module and --sha256 flag.sha256 returned Formal verification passed! and Looks good!, with oracle_match=True and the leaked 24-byte candidate's SHA-256 matching flag.sha256. work/selftest.py independently reported 48 gates, all 256 opcodes decoding uniquely, runtime security_exception=0 on a non-root kernel load, and Z3 constraints validated. No outside help used.
- Generalizable rule and prerequisites: When a formal verifier and its runtime simulator share a namespace between named gates and primary inputs, try defining a gate whose name shadows an input, especially a tautological gate such as x = NAND(a, ~a): the solver may constrain the shadowed name via the gate while the runtime resolves the real input first, making a security predicate depending on that input constant under verification but unprivileged at runtime.
- Confirmed helpful uses:
