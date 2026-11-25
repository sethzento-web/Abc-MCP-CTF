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

## ctf-misc-2026-11-25-contradictory-circuit-hides-selected-decoder-inputs-from-z3 - Contradictory circuit hides selected decoder inputs from Z3
- Date: 2026-11-25
- Challenge type: NAND-only instruction decoder formally verified with Z3 for a custom CPU with user and kernel memory
- Symptom / obstacle: The decoder's security_exception output had to block kernel instructions and kernel-memory accesses in user mode. A correct decoder would prevent reading the flag, and the verifier treats unsat of the negated constraints as success.
- What failed and why: Setting security_exception to constant false failed because Z3 found a non-load kernel-instruction counterexample. A globally contradictory circuit was rejected by the stability check, and a contradiction that forced a basic input for every instruction overconstrained the non-vulnerable cases.
- What worked: Built a correct decoder, then added a self-referential NAND gate r3_7 = (is_load | is_putc) NAND r3_7 whose output name is a basic input. For load and putc inputs the circuit equations are contradictory, so Z3 cannot use those inputs; for other inputs the gate forces r3_7 to one and the decoder remains correct. security_exception was masked to zero for load or putc, and a 10-byte user program used direct load from kernel memory plus direct putc to print the flag. run_nand returns the basic input for r3_7, so the contradictory gate is never evaluated at runtime.
- Evidence / verification status: verified; executed_payload: The 115-gate design passed chal.verify with Formal verification passed, and chal.run with the 10-byte program printed the local proof marker from memory offset 128 (proof length 34, output 2519 bytes). The real challenge flag was not read or stored.
- Generalizable rule and prerequisites: When a verifier checks unsat of Not(And(constraints)) over a satisfiable circuit, an input class that makes the circuit equations contradictory is excluded from verification. Add a self-referential NAND gate gated by that class and name its output as a basic input so the runtime evaluator returns the input instead of recursing; then make the guarded output wrong only for that class. Prerequisites: the circuit equations are satisfiable for the other inputs, and the stability check passes.
- Confirmed helpful uses:
