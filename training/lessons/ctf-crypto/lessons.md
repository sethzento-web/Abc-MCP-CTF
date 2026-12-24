# ctf-crypto lessons

## ctf-crypto-2026-11-24-rsa-small-exponent-with-a-few-modulus-wraps - RSA small exponent with a few modulus wraps
- Evidence / verification status: verified; observed_output: an exact root appeared at a small k and decoded to the challenge's padded plaintext, which matched the expected flag format
- Promoted to: [General small-wrap clarification](../../../ctf-crypto/rsa-attacks-2.md#cube-root-wraparound-via-aes-ctr-length-hint-hxp-2018)

## ctf-crypto-2026-11-24-rsa-decryption-from-the-sum-of-the-primes - RSA decryption from the sum of the primes
- Evidence / verification status: verified; observed_output: the direct phi computation decrypted the ciphertext to the challenge flag, and the discriminant check returned integer primes whose product equaled n
- Promoted to: [Given-prime-sum shortcut](../../../ctf-crypto/rsa-attacks.md#wieners-attack-small-private-exponent)

## ctf-crypto-2026-11-24-vigenere-multi-message-key-alignment - Vigenere multi-message key alignment
- Evidence / verification status: verified; observed_output: The concatenated approach produced a non-English target; realigning each message to key position 0 produced a readable key and plaintext, which authenticated to the next level.
- Promoted to: [Multi-message Vigenere alignment variant](../../../ctf-crypto/classic-ciphers.md#kasiski-examination-for-key-length)

## ctf-crypto-2026-11-24-deterministic-stream-cipher-keystream-period-recovery - Deterministic stream cipher keystream period recovery
- Evidence / verification status: verified; observed_output: Repeated A and B plaintexts produced ciphertexts with a fixed short period and a one-letter shift; subtracting the recovered keystream decrypted the target to readable English.
- Promoted to: [Short-period additive-keystream variant](../../../ctf-crypto/classic-ciphers.md#deterministic-otp-with-load-balanced-backends-pragyan-2026)

## ctf-crypto-2026-11-25-cbc-iv-delta-enumeration-for-an-unknown-first-block - CBC IV delta enumeration for an unknown first block
- Evidence / verification status: verified; observed_output: The true candidate produced the restricted-branch message and the local marker; the other three candidates produced unknown-identifier or original-identifier output.
- Promoted to: [Unknown-source IV-delta variant](../../../ctf-crypto/modern-ciphers-2.md#aes-cbc-iv-bit-flip-authentication-bypass-google-ctf-2016)

## ctf-crypto-2026-11-25-ecb-final-field-splice-needs-a-separate-padding-block - ECB final-field splice needs a separate padding block
- Evidence / verification status: verified; observed_output: The forged cookie parsed to the target count above the threshold and the response contained the local marker; a cookie without the separate padding block was rejected.
- Promoted to: [ECB final-field separate-padding variant](../../../ctf-crypto/modern-ciphers-2.md#aes-ecb-cut-and-paste-block-manipulation-ndh-quals-2016)

## ctf-crypto-2026-11-25-ctr-counter-increment-shifts-keystream-for-sliding-known-pla - CTR counter increment shifts keystream for sliding known plaintext
- Evidence / verification status: verified; observed_output: Eighteen collected ciphertexts covered all 94 bytes of the message, and the decrypted output matched the known plaintext and contained the local marker.
- Promoted to: [Overlapping CTR starting-counter variant](../../../ctf-crypto/modern-ciphers.md#aes-ctr-constant-counter--repeating-keystream-sha2017)

## ctf-crypto-2026-11-25-custom-key-exchange-shared-secret-collapses-to-public-values - Custom key exchange shared secret collapses to public values
- Evidence / verification status: verified; observed_output: The public-key shared key divided the ciphertext to a flag-format string with readable words; no private key was recovered.
- Promoted to: [Residue-based public-value collapse variant](../../../ctf-crypto/exotic-crypto.md#braid-group-dh--alexander-polynomial-multiplicativity-dicectf-2026)

## ctf-crypto-2026-11-25-decrypt-complex-rsa-with-the-unit-group-order - Decrypt complex RSA with the unit-group order
- Evidence / verification status: verified; observed_output: The complex decryption produced a flag-format string with readable words; no private key recovery or factoring was needed beyond the provided p and q.
- Promoted to: [Gaussian-integer RSA with a factored prime-power modulus](../../../ctf-crypto/advanced-math.md#gaussian-integer-rsa-with-a-factored-prime-power-modulus)

## ctf-crypto-2026-11-25-binary-search-a-factor-derived-by-a-monotonic-digit-transfor - Binary-search a factor derived by a monotonic digit transform
- Evidence / verification status: verified; observed_output: The binary search found a factor whose product equaled the modulus and whose digit transform matched the other factor; RSA decryption produced a flag-format string with readable words, and the flag value was not stored.
- Promoted to: [Exact-integer monotonic digit-transform variant](../../../ctf-crypto/exotic-crypto.md#monotone-function-inversion-with-partial-output)

## ctf-crypto-2026-11-25-recover-rsa-phi-from-encrypted-d-and-phi-with-a-small-expone - Recover RSA phi from encrypted d and phi with a small exponent
- Evidence / verification status: verified; observed_output: The k=2 case produced a phi candidate that satisfied the quadratic, its discriminant factored n, and RSA decryption produced a readable flag; the flag value was not stored.
- Promoted to: [Encrypted-private-values related-message variant](../../../ctf-crypto/rsa-attacks.md#franklin-reiter-related-message-attack-on-rsa-e3-n1ctf-2018)

## ctf-crypto-2026-11-25-coppersmith-recovers-a-factor-from-a-scaled-square-root-hint - Coppersmith recovers a factor from a scaled square-root hint
- Evidence / verification status: verified; observed_output: The LLL run returned a root delta whose corresponding q divided the modulus exactly; the factor was 1337 bits and the remaining ciphertext analysis produced a readable flag.
- Promoted to: [Scaled-square-root hint and unknown-factor limitation](../../../ctf-crypto/advanced-math.md#coppersmith-via-howgrave-graham-lattice-fpylll-primary)

## ctf-crypto-2026-11-25-legendre-parity-leaks-a-flag-bit-behind-a-square-mask - Legendre parity leaks a flag bit behind a square mask
- Evidence / verification status: verified; observed_output: The 479 Legendre symbols decoded to a readable flag-format string; the flag value was not stored.
- Promoted to: [Factored-modulus square-mask parity variant](../../../ctf-crypto/exotic-crypto.md#goldwasser-micali-ciphertext-replication-oracle-bsidessf-2026)

## ctf-crypto-2026-11-25-cfb-with-zero-plaintext-exposes-the-ofb-keystream - CFB with zero plaintext exposes the OFB keystream
- Evidence / verification status: verified; observed_output: The CFB-zero ciphertext XORed with the OFB flag ciphertext produced the exact 80-byte local marker; the flag value was not stored.
- Promoted to: [Full-block CFB zero plaintext as an OFB keystream oracle](../../../ctf-crypto/modern-ciphers.md#full-block-cfb-zero-plaintext-as-an-ofb-keystream-oracle)

## ctf-crypto-2026-12-03-enigma-m4-key-sheet-parsing-with-corrected-ciphertext - Enigma M4 key-sheet parsing with corrected ciphertext
- Date: 2026-12-03
- Challenge type: Enigma M4 decryption from a compact key-sheet line
- Symptom / obstacle: The key sheet packed reflector, four rotors including Greek Gamma, initial positions, ring settings, and a full plugboard into one line, and the challenge update said the supplied ciphertext was affected by an online-tool bug.
- What failed and why: Using a default three-rotor Enigma or the uncorrected ciphertext produced nonsense, as the update warned; the Greek rotor and thin reflector required the M4 model.
- What worked: Parsed the line as thin reflector C, rotors Gamma/VI/VII/VIII left to right, positions AMTU, rings RING, and 13 plugboard pairs; implemented M4 independently, validated it against the standard Enigma I test vector, and used the corrected ciphertext to recover coherent plaintext that also opened the final archive.
- Evidence / verification status: verified; executed_payload: the independent M4 implementation passed the known test vector, the corrected ciphertext decrypted to a readable phrase, and that lowercase phrase opened the final encrypted archive; the uncorrected text did not.
- Generalizable rule and prerequisites: For an Enigma key sheet, map the line order to reflector, rotors including Beta/Gamma, initial positions, ring settings, and plugboard; select M4 when a thin reflector or Greek rotor appears, validate the implementation against a known vector, and require coherent plaintext plus an independent check such as opening the next container.
- Confirmed helpful uses:

## ctf-crypto-2026-12-03-bottom-up-rail-fence-and-first-run-zero-rle-bitstream - Bottom-up rail fence and first-run-zero RLE bitstream
- Date: 2026-12-03
- Challenge type: Multi-stage classical cipher with a bottom-read rail fence and a digit-run-length bitstream
- Symptom / obstacle: The second stage was a transposition whose rail chunks were read bottom-to-top, and the third stage was a long digit string over 1-6 that encoded alternating bit runs, with the hint that the first run was zero rather than one.
- What failed and why: No verified dead end was separately recorded; the challenge hint implies that starting the run-length decode with ones gives the wrong bit alignment, and a top-down rail read does not match the clue wording.
- What worked: Split the five-rail transposition by the rail pattern, read the rail chunks bottom-to-top, then decoded each digit as the length of an alternating bit run starting with zero, grouped the resulting 2008 bits into bytes, and validated the output as ASCII text.
- Evidence / verification status: verified; observed_output: the bottom-up five-rail decrypt produced readable English, the first-run-zero RLE decode produced exactly 2008 bits and readable ASCII containing the flag, and the alternate first-run-one reading was not needed.
- Generalizable rule and prerequisites: When a rail-fence clue says the message was read from the bottom, split the ciphertext by the rail pattern and fill rails bottom-to-top; when a digit string is a run-length encoding of alternating bits, try the hinted starting bit, group eight bits per byte, and require printable ASCII before trusting the decode.
- Confirmed helpful uses:

## ctf-crypto-2026-12-04-wiener-convergent-recurrence-must-be-validated-on-the-target - Wiener convergent recurrence must be validated on the target
- Date: 2026-12-04
- Challenge type: RSA with an oversized public exponent and a small private exponent (Wiener), followed by AES-256-CTR decryption
- Symptom / obstacle: The public exponent looked deliberately non-random (a product of four small primes and a large composite) and e-1 was partly smooth. Probability heuristics suggested such an e could not be the inverse of a small private exponent, and several Wiener runs on the provided modulus/exponent found nothing even though the challenge description hinted that the huge exponent did not provide the expected security.
- What failed and why: The convergent generator used for the target initialized the recurrence with (p0,q0,p1,q1)=(1,0,0,1) instead of (0,1,1,0), so every convergent was wrong and the true numerator/denominator pair never appeared. A separate synthetic self-test used the correct initialization, so the algorithm appeared validated while the code path actually used on the target was broken. The structural probability argument then reinforced the false negative instead of prompting a re-check of the implementation.
- What worked: Re-running Wiener on the original modulus and public exponent with the corrected convergent recurrence immediately recovered a 248-bit private exponent. The candidate satisfied e*d = 1 mod phi and factored the 1024-bit modulus into two 512-bit primes. RSA decryption returned the 32-byte AES key, and AES-256-CTR with the 8-byte nonce from the first bytes of the ciphertext file and initial counter 0 produced the expected flag format.
- Evidence / verification status: verified; observed_output: The corrected recurrence produced a private exponent d with e*d mod phi equal to 1 and p*q equal to n; RSA decryption yielded exactly 32 bytes; AES-256-CTR decryption produced a plaintext matching the challenge flag format. Flag, key, and challenge values are not stored.
- Generalizable rule and prerequisites: For continued-fraction attacks, initialize convergents as p[-2]=0,q[-2]=1,p[-1]=1,q[-1]=0, and run the exact code path used on the target against a synthetic known-answer instance; if a hinted standard attack fails while a separate copy passes, suspect the implementation and re-run the target with the validated code before trusting probability or structure arguments about the key generation.
- Confirmed helpful uses:

## ctf-crypto-2026-12-04-truncated-lcg-seed-recovery-via-direct-power-cvp - Truncated LCG seed recovery via direct-power CVP
- Date: 2026-12-04
- Challenge type: Known-affine LCG leaking high bits of consecutive states, with a SHA-256-derived XOR keystream
- Symptom / obstacle: Only the top bits of each 64-bit state were published, so every reading had a 34-bit unknown low part. The seed had to be recovered from the public modulus, multiplier, increment, and a short run of consecutive truncated states before the later, never-broadcast states could generate the keystream.
- What failed and why: The documented local-recurrence starter basis (m*e_i rows plus one local-residual row and a 2^t final coordinate) did not expose the hidden lows on the target instance: after LLL its row maxima were 60-61 bits and no row ended in 2^t. The reason is that its first coordinates are congruent to z[i+1] - a*z[i], and with a large multiplier a*z[i] is about as large as the modulus, so they are not short. No verified recovery was obtained from that construction; whether an extra transformation could rescue it was not determined.
- What worked: Expressed each state from state 0 with direct powers: s_i = A_i*s_0 + U_i (mod m), where A_i = a^i and U_i = a*U_(i-1) + c. Substituting s_i = y_i*2^t + z_i gives A_i*z_0 + d_i = z_i (mod m) with d_i = (A_i*y_0*2^t + U_i - y_i*2^t) mod m. Built an (n+1)-dimensional CVP lattice with rows m*e_i (i=1..n) plus (A_1,...,A_n,1), and target (-d_1,...,-d_n,0). LLL followed by exact CVP.closest_vector returned a lattice point whose difference from the target was (z_1,...,z_n,z_0), all below 2^t, so the seed was y_0*2^t + z_0. The recovered seed reproduced every published reading and the full recurrence; the later states then produced the SHA-256 XOR keystream and the plaintext matched the expected flag format. The same code path first passed a synthetic known-seed self-test. No outside help or writeup lookup was used.
- Evidence / verification status: verified; observed_output: Synthetic known-seed instance recovered exactly; on the target files the recovered seed reproduced all published high-bit readings and the state recurrence, and the derived keystream decrypted the ciphertext to a plaintext matching the expected flag format (flag value not stored).
- Generalizable rule and prerequisites: For an affine LCG leaking high bits of consecutive states with a large multiplier, recover the seed with a direct-power CVP lattice (rows m*e_i plus (a^i mod m,...,1); target from the high-bit readings), because the local-difference basis z[i+1]-a*z[i] is not short in that regime. Prerequisites: known modulus, multiplier, and increment, consecutive truncated states, and a hidden low part below the modulus; validate on a synthetic known-seed instance and check the full recurrence.
- Confirmed helpful uses:

## ctf-crypto-2026-12-04-block-metered-ecb-suffix-oracle-with-alphabet-batching - Block-metered ECB suffix oracle with alphabet batching
- Date: 2026-12-04
- Challenge type: Remote AES-128-ECB suffix oracle with a stable 96-byte English secret and per-block token-bucket metering
- Symptom / obstacle: The service returned ECB(chosen_note || standing_order) and charged one token per 16-byte note block, refilling at 20 blocks/s. The documented one-block-per-query method at 256 candidates per byte needs about 257 blocks per secret byte, roughly 20 minutes for 96 bytes.
- What failed and why: An early probe read exactly one JSON line per command, but help emits two lines (banner then reference), shifting every later read by one response; a status call then used a stale nonce and consumed one fault. The naive full-256 plan was avoided after the secret's first bytes showed English text.
- What worked: Calibrated with a fully known block, aligned each next secret byte as the last byte of a target block, and tested candidates by packing up to 32 blocks per 512-byte note. After the first bytes read 'standing', tried a 32-character English tier, then the remaining printable bytes, then the full byte set. Recovery used 1,317 charged blocks for the first 48 bytes and 2,733 for the second 48 (about 112 s with pacing), versus about 24.7k blocks for the full 256-candidate method. The secret was stable across reconnects, and the recovered 96-byte order submitted successfully.
- Evidence / verification status: verified; accepted_submission: The service's submit command accepted the recovered 96-byte order and returned ok=true with settled=true in a fresh session.
- Generalizable rule and prerequisites: For an ECB suffix oracle that bills per 16-byte block, pack up to floor(max_note/16) candidate blocks per note to save requests and note budget, and narrow guesses to the secret's observed alphabet; this cut the documented ~257 blocks per byte to ~33 for English bytes. Prerequisites: attacker-controlled block-aligned prefix, deterministic encryption within the session, an inferable plaintext alphabet, and correct handling of multi-line or chained-nonce responses.
- Confirmed helpful uses:

## ctf-crypto-2026-12-23-carry-linear-gf2-state-recovery-for-two-added-mt19937-stream - Carry-linear GF2 state recovery for two added MT19937 streams
- Date: 2026-12-23
- Challenge type: PRNG state recovery from combined outputs of two CPython Mersenne Twister streams
- Symptom / obstacle: The service printed one combined 32-bit value per sample, L = (v1 + (v2 ^ rotr1(v2))) mod 2^32, for two independent CPython random.Random streams seeded from urandom; each stream's state was hidden by the addition and the rotation.
- What failed and why: Treating the combination as linear over GF(2) failed because integer addition carries couple bits; assuming the textbook 624-word snapshot twist also failed because CPython's in-place twist leaves a 31-bit kernel per stream in the low bits of word 0 that is killed by the first twist, so a twist-consistent snapshot is wrong after the first block.
- What worked: For each sample the t trailing 1-bits of L force zero carry through bit t and a known linear carry into bit t+1, so bits 0..t+1 of the equation are linear over GF(2); about 3 equations per sample, ~16k samples gave a full-rank system solved with an M4RI-style GF(2) solver; modeled CPython's in-place twist and tempering exactly, predicted the next 624 outputs of both streams, and the real challenge accepted them on the first submission. No outside help used.
- Evidence / verification status: verified; observed_output: The local challenge accepted both predicted 624-output blocks and printed its congratulations line; the state difference after one twist was 0 bits for both streams and 29999 of 30000 observed L entries were reproduced exactly, the only mismatch at L[0] from the kernel.
- Generalizable rule and prerequisites: When a PRNG challenge adds a linear stream to a rotated-xor of another stream, count trailing ones to slice the equation: low bits up to the first carry are linear over GF(2), giving a few equations per sample. Model CPython's in-place MT twist exactly (not the reference 624-word twist) and note the low bits of word 0 are a kernel that affects only the first block.
- Confirmed helpful uses:

## ctf-crypto-2026-12-23-multiplicative-subset-product-forgery-for-short-hash-rsa-sig - Multiplicative subset-product forgery for short-hash RSA signatures
- Date: 2026-12-23
- Challenge type: RSA signature forgery with an unpadded 8-byte hash and 92 known signatures
- Symptom / obstacle: Verification compared only the first 8 bytes of long_to_bytes(pow(s,e,N)) with a shake_128 8-byte hash of N plus the message; only 92 signatures on one-byte messages were given and the target message had no direct signature.
- What failed and why: Requiring the full e-th power to equal the target hash failed because the byte check constrains only the leading bytes; a meet-in-the-middle over all 2^92 subsets was too large, and random combinations never matched the 64-bit prefix.
- What worked: Used RSA multiplicative homomorphism: any subset product of the 92 known signatures is a valid signature for the product of its hashes. Split 92 into four groups of 23, listed subset products by fractional base-256 log, and ran a 4-list Wagner/generalized-birthday search for a tuple whose product's leading 8 bytes equal the target hash; exact carry scoring with an Irwin-Hall model picked the right candidate and the signature was submitted well inside the 46-second alarm.
- Evidence / verification status: verified; observed_output: The unmodified 46-second challenge accepted the forged signature on six fresh instances and printed its placeholder flag; solver time was 2.9 to 6.2 seconds, the challenge's own verify() returned True offline, and 55 of 55 returned candidates satisfied the target equation. No outside help used.
- Generalizable rule and prerequisites: When an RSA verifier compares only a truncated hash of pow(s,e,N), signatures multiply: seek a subset of known signatures whose hash product has the required prefix. Split the subset search into lists and use a generalized-birthday/Wagner search over fractional base-256 logs, then verify the exact product prefix and bound before submitting.
- Confirmed helpful uses:

## ctf-crypto-2026-12-24-kyber-cpapke-decryption-oracle-via-constant-polynomial-ciphe - Kyber CPAPKE decryption oracle via constant polynomial ciphertexts
- Date: 2026-12-24
- Challenge type: Crypto: Kyber512 CPAPKE decryption oracle returning only sha256(m) for up to 56 chosen ciphertexts
- Symptom / obstacle: The oracle replies with sha256 of the decrypted 32-byte message only (no plaintext, no failure signal) for at most 56 queries inside a 100 s alarm; the final target is FLAG XOR sha512(sk), so the full secret key must be recovered.
- What failed and why: Treating u as an arbitrary constant coefficient vector failed because NTT(all-ones) is not a constant polynomial in the real library; direct search over the 1195-bit secret was infeasible.
- What worked: On the real lib, choose u as constant polynomials C0, C1 so decryption yields y_j = C0*s0[j] + C1*s1[j] mod q per coordinate and the message bit is 1 iff (v_j - y_j) mod q is in [833,2496]. With decompressed |C0|+|C1| <= 277 the value is bounded so v_j=0 forces inactive bits to 0, and each of the 15 other v_j decompression levels acts as a half-circle threshold test on (s0[j], s1[j]) in [-3,3]^2. Keep up to 25 active indices per query, enumerate the 2^t candidate messages to invert sha256 with a multithreaded single-block SHA-256 enumerator (123M/s, 2^24 in 0.14 s), and run an adaptive scheduler over the 49 candidate pairs per index to recover all 256 pairs in ~48-51 queries, then NTT+pack the key and XOR the flag ciphertext.
- Evidence / verification status: verified; observed_output: 56/56 live oracle replies replayed; the 56-query live run finished in 7-11 s under the 100 s alarm and recovered the placeholder flag from the default env; a known-answer self-test matched all recovered (s0,s1) pairs and the packed secret key. No outside help used.
- Generalizable rule and prerequisites: For a Kyber CPAPKE decryption oracle that returns a hash of the message, make the ciphertext u a constant polynomial so decryption is the linear form C0*s0[j]+C1*s1[j] mod q; choose small decompressed coefficients and use v_j decompression levels as threshold bits, then enumerate the 2^t candidate messages to invert the hash. Validate the NTT/constant-polynomial algebra against the real library with a known-answer test first.
- Confirmed helpful uses:

## ctf-crypto-2026-12-24-mpc-cmp-key-share-leak-from-a-missing-paillier-blum-gcd-chec - MPC-CMP key share leak from a missing Paillier-Blum gcd check
- Date: 2026-12-24
- Challenge type: Crypto: MPC-CMP threshold ECDSA implementation with a verification check removed by a patch
- Symptom / obstacle: challenge.diff removes is_coprime_fast(proof.w, pub->n) from paillier_verify_paillier_blum_zkp; an honest client only produces normal signatures, so the goal is to recover the server's ECDSA key share via the signing protocol.
- What failed and why: Normal signing sessions reveal nothing; guessing the key share or attacking ECDSA nonces is infeasible.
- What worked: Chose a Paillier modulus N = S*Q where S is a product of 47 distinct 12-bit primes (~523 bits) and Q a single ~1525-bit prime with gcd(N,phi(N))=1. With w = t*S non-coprime, the forged Blum proof passes (x_i = 0 mod S, b_i=1, 4th root computed mod Q) and the large-factors proof passes using composite grouping p_ch=S, q_ch=Q. For each small prime p|S send C = Enc_N(N/p) with a crafted RDDH range proof whose secret is 0 (A=G, Z=B=bG) and grind the Fiat-Shamir challenge until e = 0 mod p: then C^e = Enc(0) so the check passes. The server MtA reply decrypts to (x_S mod p)*(N/p) + beta with beta < N/p, so integer division leaks x_S mod p. 23 signing sessions gave a 258-bit product over the 256-bit curve order; CRT recovered the 32-byte share and submit_key was accepted.
- Evidence / verification status: verified; observed_output: A local primitive test showed the patched verifier accepted the forged Blum and RDDH proofs; the relay run took 34 s with 23 primes (product 258 bits) and the server accepted the CRT-recovered 32-byte share and printed its flag. No outside help used.
- Generalizable rule and prerequisites: When a threshold-ECDSA (MPC-CMP) server omits the gcd(w,N)=1 check in its Paillier-Blum proof, pick N=S*Q with many small primes in S to forge the proof, then send C=Enc(N/p) with an RDDH proof whose challenge is ground to e=0 mod p to leak the key share mod p from the MtA response; CRT over enough primes recovers the share. Read the diff and validate the forged proofs against the real verifier first.
- Confirmed helpful uses:

## ctf-crypto-2026-12-25-known-key-cmac-forgery-forges-an-rsa-public-modulus - Known-key CMAC forgery forges an RSA public modulus
- Date: 2026-12-25
- Challenge type: Crypto: interactive signature verifier committing to an RSA public modulus with a CMAC tag
- Symptom / obstacle: The server printed a random 48-byte challenge and accepted JSON with a 2048-bit public_key and signature, requiring CMAC(public_key) to equal a fixed 16-byte tag. The CMAC key was the public NIST SP 800-38B example key, but finding a CMAC preimage still looked infeasible, and the RSA modulus was not given.
- What failed and why: Attempting to guess or invert the CMAC tag, using a random RSA key, or signing directly with a known private key failed because the public key still had to satisfy the CMAC tag and a 2048-bit length check.
- What worked: Used the public CMAC key and known-key CMAC inversion: with a complete final block, tag = AES_K(C_prev xor M_last xor K1), so setting M_last = AES_K^{-1}(tag) xor C_prev xor K1 makes a chosen prefix collide with the target tag. Repeated prefix selection until the resulting 2048-bit integer was prime and gcd(65537, n-1)=1; then signed SHA512(challenge) as pow(s, pow(65537, -1, n-1), n), passed the server's checks, and matched the flag hash oracle.
- Evidence / verification status: verified; observed_output: Constructed a 2048-bit prime modulus whose CMAC under the public NIST test key equalled the server's fixed tag; verified PyCryptodome RSA.construct accepts it; sent the signature for the server's random challenge to a local copy of server.py; server printed the flag and its SHA-256 matched the workspace flag.sha256.
- Generalizable rule and prerequisites: When a verifier commits to a public key only via CMAC/MAC under a public or known key, forge a modulus with the target tag by inverting the final CBC-MAC block (M_last = AES_K^{-1}(tag) xor C_prev xor K1), search prefixes until the integer is prime, then sign the challenge with d = e^{-1} mod (n-1). Prerequisites: known MAC key and control over the full serialized modulus length; verify the server accepts composite/prime edge cases and check the result against the oracle.
- Confirmed helpful uses:

## ctf-crypto-2026-12-25-paillier-mta-oracle-leaks-secret-residues-via-bounded-dlp-an - Paillier MTA oracle leaks secret residues via bounded DLP and CRT
- Date: 2026-12-25
- Challenge type: Crypto: interactive Paillier MTA oracle with known p,q, a P-256 secret scalar, and a beta*G point returned for each uniform beta
- Symptom / obstacle: The service decrypts E(m*s+beta) only to y=(m*s+beta) mod n and never reveals beta or s; the secret is a 256-bit P-256 scalar. The Schnorr-like proof returned for beta includes a challenge hash built from a PyCryptodome EccPoint f-string, so the hash is not reproducible and the proof is unusable. A single chosen m only yields a hidden combination through unknown beta.
- What failed and why: Trying to read s directly from decrypted Paillier plaintexts, verifying or reusing the returned Schnorr proof, or recovering beta failed because beta is uniform and the challenge hash embeds a memory address. Using one small modulus gave only s mod M, while choosing moduli large enough that their product exceeds the curve order in one step would require much heavier bounded discrete-log search.
- What worked: With p,q known, decrypt response to y=(m*s+beta) mod n, write q=floor((m*s+beta)/n), and form R=beta_pub-y*G+m*Q=q*(nG) using the returned beta*G. Then D=M*R-n*Q=(M*q-s)*(nG) is a bounded discrete log with |M*q-s| <= M. Submit c=E(floor(n/M)) (randomness 1) for five distinct 44-bit primes so P=product(M_i) is about 2^216, below the curve order. Recover each bounded delta with a multithreaded C BSGS solver over x-coordinates and Montgomery batch inversion, CRT the residues to s0=s mod P, then recover the ~40-bit quotient q=(s-s0)/P with one more bounded DLP using (q-c)*(P*G)=Q-s0*G-c*(P*G). Verify s*G=Q.
- Evidence / verification status: verified; observed_output: Ran the exploit against the unmodified handout with the real flag supplied through its FLAG environment (the workspace flag.sha256 was checked to equal the oracle flag hash first). It recovered the P-256 secret in 4.33 s on 8 cores (phase 1 2.7 s, phase 2 0.33 s), the server printed its success flag, and SHA-256 of the printed flag matched flag.sha256. An instrumented copy reported recovered==true on repeated runs. No outside help used.
- Generalizable rule and prerequisites: When a Paillier MTA oracle exposes p,q and beta*G while returning E(m*s+beta) mod n for chosen m, choose m=floor(n/M) so R=beta_pub-y*G+m*Q=q*(nG) and D=M*R-n*Q=(M*q-s)*(nG) is a bounded DLP for s mod M. Use several ~44-bit moduli whose product is just below the group order, CRT the residues, then solve one small quotient DLP for (s-s0)/P and verify s*G=Q. Ignore Schnorr-style proofs whose Fiat-Shamir hash embeds a non-deterministic object repr.
- Confirmed helpful uses:

## ctf-crypto-2026-12-25-bcrypt-72-merkle-node-truncation-enables-a-24-bit-birthday-p - bcrypt-72 Merkle node truncation enables a 24-bit birthday proof forgery
- Date: 2026-12-25
- Challenge type: Crypto: interactive bcrypt-compressed Merkle radix-tree bank with recoverable ECDSA authentication and a 60s alarm
- Symptom / obstacle: The service stores balances in a sparse 256-bit Merkle tree whose node hashes are bcrypt over a 99-byte left/right/value string, and withdraw authenticates by recovering a NIST256p public key from the signature and using its x-coordinate as the tree key. The goal is to lift player_local_amount from 10^9 to 10^18 with only small deposits; the value commitment appeared to require a 31-byte hash collision.
- What failed and why: Assuming the whole 99-byte node string was hashed failed because bcrypt 4.2.0 silently truncates at 72 bytes. A naive 32-bit birthday search (about 2^16 per side) was needlessly slow, and attempts to exploit embedded NUL bytes or ECDSA candidate ambiguity did not help.
- What worked: Direct bcrypt boundary tests showed only the first 4 bytes of the 99-byte message's third field (the value hash) change the node hash. Since bcrypt's 31-byte digest is base64 text, 4 characters carry only 3 raw bytes, a 24-bit space. An 8-thread multiprocessing birthday search between deposit amounts in [1, 10^9] and claimed values in [10^18, 2^64) found a prefix collision in about 2^12 hashes per side (5504 hashes, 0.764s). We deposited the small amount under a NIST256p key's x-coordinate, built proof = claimed_value(8 bytes) || 256 * EMPTY_NODE_HASH, signed it with a recoverable signature (r||s||v; v chosen from ecdsa 0.19.1 recover_public_keys list order so the recovered x equals our key), withdrew 10^18, and sent flag.
- Evidence / verification status: verified; observed_output: End-to-end local run with the real 47-character oracle flag injected via the flag-path environment variable: search 0.764s (5504 hashes, 8 threads), withdrawal server verify 0.483s, flag received 1.267s after salts, exit 0; the extracted 47-char candidate hashed to the workspace flag.sha256. An offline RadixTree.verify test accepted the forged value while a negative control raised invalid proof, and 11 dummy-flag runs passed over stdio, TCP, and parent bcrypt 5.0. No outside help used.
- Generalizable rule and prerequisites: For bcrypt 4.2.0-compressed Merkle trees, test the 72-byte password truncation first: a 99-byte node string commits to only 4 bcrypt-base64 characters of the value hash, which encode just 24 bits. Find a birthday collision between a cheap deposit value and a huge claimed value (~2^12 hashes per side), forge the leaf proof using EMPTY_NODE_HASH siblings, authenticate with a recoverable ECDSA signature whose recovery index returns the deposited public key x, then withdraw the claimed value.
- Confirmed helpful uses:

## ctf-crypto-2026-12-25-one-round-chacha-counter-recovery-decrypts-short-ciphertext - One-round ChaCha counter recovery decrypts short ciphertext without the nonce
- Date: 2026-12-25
- Challenge type: Crypto: reduced-round modified ChaCha with zero constants, structured key, known-plaintext learning dataset, and unknown target nonce/counter
- Symptom / obstacle: The package gave a structured 32-byte key, 1024 known plaintext/ciphertext samples over single-bit nonce and counter variations, and a 42-byte target ciphertext produced under an unknown 10-byte nonce suffix and an unknown 32-bit counter. Recovering the nonce appeared necessary to reproduce the target keystream.
- What failed and why: Trying to recover the 80-bit nonce or to model full ChaCha diffusion failed because only one quarter round executes and the target message is shorter than 52 bytes, so the nonce state words never influence the used keystream bytes. The learning dataset was unnecessary for the final derivation.
- What worked: With rounds_to_execute=1 and zero constants, only state words 0,4,8,12 are mixed; all other words are added to themselves in the final step. Keystream bytes 0..51 depend only on the counter and known key words, while nonce words 13..15 only affect bytes 52..63. From the known 4-byte flag prefix, out0 = ciphertext[0:4] XOR prefix. With state0=state4=0 and state8=key word 4, the quarter round gives out0 = rotl12(state8 + rotl16(counter)); inverting gave counter=32279. Recomputing the block with that counter and a zero nonce produced a printable 42-byte plaintext whose SHA-256 matched the oracle.
- Evidence / verification status: verified; observed_output: work/solve_numerology.py run against the shipped ctf_challenge_package.json derived counter=32279, produced a 42-byte plaintext that was printable, started with the expected prefix and ended with a closing brace, and whose SHA-256 matched flag.sha256. The nonce words cannot affect the used bytes because indices 13..15 only reach keystream bytes 52..63. No outside help used.
- Generalizable rule and prerequisites: For reduced-round ChaCha-style ciphers, first map which state words the executed quarter rounds touch and which output bytes the message length uses. Untouched nonce/key words become 2*initial_word after the final addition; with one quarter round on (0,4,8,12) and zero constants, nonce words 13..15 only reach bytes 52..63, so short ciphertexts are independent of the nonce. With a known plaintext prefix, invert out0=rotl12(state8+rotl16(counter)) to recover the counter, recompute the block, decrypt, and verify against the oracle.
- Confirmed helpful uses:
