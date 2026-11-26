# ctf-crypto lessons

## ctf-crypto-2026-11-24-rsa-small-exponent-with-a-few-modulus-wraps - RSA small exponent with a few modulus wraps
- Date: 2026-11-24
- Challenge type: RSA small-exponent partial wrap with a padded message above n
- Symptom / obstacle: The plaintext was padded so that m^e was only slightly larger than n; a direct integer root of c failed because the ciphertext is reduced modulo n.
- What failed and why: Taking the exact e-th root of c alone did not yield printable plaintext; the simple small-message root attack assumes m^e < n.
- What worked: Iterate k from zero and compute an exact integer e-th root of c + k*n. Stop at the first exact root and decode it; the plaintext was padded with spaces before the flag. The correct k was small (a few thousand), so no factorization of n was needed.
- Evidence / verification status: verified; observed_output: an exact root appeared at a small k and decoded to the challenge's padded plaintext, which matched the expected flag format
- Generalizable rule and prerequisites: For RSA with a small exponent and a padded plaintext only a few multiples above n, iterate k and take the exact integer e-th root of c + k*n; a small k recovers the message without factoring n.
- Confirmed helpful uses:

## ctf-crypto-2026-11-24-rsa-decryption-from-the-sum-of-the-primes - RSA decryption from the sum of the primes
- Date: 2026-11-24
- Challenge type: RSA with the sum of the primes provided
- Symptom / obstacle: The challenge provided n, e, c, and x=p+q for a 2048-bit modulus; factoring n with generic tools was unnecessary and potentially slow.
- What failed and why: Trying to factor the 2048-bit n directly, or relying on floating-point quadratic roots, risked wasted time and precision loss.
- What worked: Use phi(n)=(p-1)(q-1)=n-(p+q)+1. With the given x, compute phi=n-x+1 directly, d=pow(e,-1,phi), and m=pow(c,d,n). The plaintext decoded to the flag. As a check, x^2-4n was a perfect square, and the recovered p and q satisfied p*q=n and (p-1)(q-1)=phi.
- Evidence / verification status: verified; observed_output: the direct phi computation decrypted the ciphertext to the challenge flag, and the discriminant check returned integer primes whose product equaled n
- Generalizable rule and prerequisites: If an RSA challenge provides p+q along with n, compute phi(n)=n-(p+q)+1 directly, invert e modulo phi, and decrypt c; factoring is unnecessary. Verify with x^2-4n being a perfect square.
- Confirmed helpful uses:

## ctf-crypto-2026-11-24-vigenere-multi-message-key-alignment - Vigenere multi-message key alignment
- Date: 2026-11-24
- Challenge type: Vigenere cryptanalysis over multiple intercepted messages
- Symptom / obstacle: The key length was known, but concatenating two intercepted ciphertexts before frequency analysis produced a wrong key and gibberish plaintext.
- What failed and why: Treating the messages as one continuous stream shifted the key phase at the start of the second message; per-column frequency scoring then selected wrong shifts.
- What worked: Reset the key alignment at the start of each message and combine column counts per key position across messages. The correct key emerged and decrypted the target to readable English. The exact key and plaintext are omitted.
- Evidence / verification status: verified; observed_output: The concatenated approach produced a non-English target; realigning each message to key position 0 produced a readable key and plaintext, which authenticated to the next level.
- Generalizable rule and prerequisites: For Vigenere or other repeating-key ciphers with multiple intercepted messages, align each message to key position 0 before combining frequency counts; concatenating messages whose lengths are not multiples of the key length shifts the key phase and corrupts the analysis.
- Confirmed helpful uses:

## ctf-crypto-2026-11-24-deterministic-stream-cipher-keystream-period-recovery - Deterministic stream cipher keystream period recovery
- Date: 2026-11-24
- Challenge type: Custom stream cipher with a deterministic encryption oracle
- Symptom / obstacle: The keyfile was unreadable and the service claimed to add a random value, but identical plaintext produced identical ciphertext; the keystream period was unknown.
- What failed and why: Assuming a full 8-bit LFSR period did not match the observed output, and the keyfile could not be read directly.
- What worked: Encrypt a long run of one character, observe that the ciphertext repeats after a short period, and derive the additive keystream from the known plaintext. Encrypting a second repeated character confirmed a one-position shift per increment rather than XOR. Subtracting the recovered keystream decrypted the target.
- Evidence / verification status: verified; observed_output: Repeated A and B plaintexts produced ciphertexts with a fixed short period and a one-letter shift; subtracting the recovered keystream decrypted the target to readable English.
- Generalizable rule and prerequisites: If a stream-cipher oracle is deterministic, encrypt a long repeated plaintext and find the ciphertext period; the repeating pattern reveals the keystream, and a second plaintext distinguishes additive from XOR encryption.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-cbc-iv-delta-enumeration-for-an-unknown-first-block - CBC IV delta enumeration for an unknown first block
- Date: 2026-11-25
- Challenge type: AES-CBC token whose first plaintext block contains a device identifier and whose IV is attacker-controlled, with no MAC
- Symptom / obstacle: The restricted branch required a specific first-block identifier, but the captured token belonged to an unknown member of a small set of valid identifiers; the usual IV bit-flip formula needs the original plaintext value.
- What failed and why: Assuming one source identifier and applying a single delta only works when the assumption is correct; wrong assumptions produced unknown-identifier or original-identifier responses. Running the bundled client-facing relay copy as a local server also failed on binary input because it reads stdin as text; the server source reads the binary buffer.
- What worked: For each candidate source identifier, computed delta = candidate XOR target, XORed the delta into the first four IV bytes, left the ciphertext unchanged, and submitted the forged token to a local server with a generated key and marker. Exactly the true source candidate reached the restricted branch.
- Evidence / verification status: verified; observed_output: The true candidate produced the restricted-branch message and the local marker; the other three candidates produced unknown-identifier or original-identifier output.
- Generalizable rule and prerequisites: For an unauthenticated CBC token whose block-0 plaintext must become a target value but whose original value is unknown, enumerate the small known candidate set: XOR the IV with candidate XOR target and test each token; only the true original produces the target. Keep the ciphertext and later plaintext blocks unchanged. This requires no MAC and a block-0 target.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-ecb-final-field-splice-needs-a-separate-padding-block - ECB final-field splice needs a separate padding block
- Date: 2026-11-25
- Challenge type: AES-ECB JSON cookie with a numeric count in the final field and no MAC
- Symptom / obstacle: The count threshold was far above the increment limit, and the count occupied the final JSON field. A simple block copy either left the closing brace outside the spliced block or produced invalid PKCS#7 padding.
- What failed and why: Reusing the original last block kept its padding attached to the old plaintext length, so the forged cookie failed unpadding or JSON parsing. A count block without the closing brace also failed parsing.
- What worked: Created three cookies: a prefix cookie whose name length placed the count field on a block boundary; a count-block cookie whose name placed the target decimal digits, a closing brace, and trailing spaces at a block boundary; and a pad cookie with a full 0x10 padding block. Concatenated the prefix blocks, the count block, and the padding block. The server removed the padding block, JSON parsing ignored the trailing spaces, and the parsed count exceeded the threshold.
- Evidence / verification status: verified; observed_output: The forged cookie parsed to the target count above the threshold and the response contained the local marker; a cookie without the separate padding block was rejected.
- Generalizable rule and prerequisites: For an ECB-encrypted JSON cookie, align the target final-field value in a chosen name block, extract that ciphertext block, include the closing brace and trailing spaces in the same block, and append a separate full PKCS#7 padding block. Unpadding runs before JSON parsing, so the trailing spaces are safe.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-ctr-counter-increment-shifts-keystream-for-sliding-known-pla - CTR counter increment shifts keystream for sliding known plaintext
- Date: 2026-11-25
- Challenge type: AES-CTR service that encrypts the same message with a fixed nonce and an incrementing counter, sending one ciphertext per interval
- Symptom / obstacle: Each ciphertext used the same plaintext but a different counter, so XORing two ciphertexts directly did not cancel a static keystream. Only the first 21 bytes of the message were known.
- What failed and why: XORing two ciphertexts directly, or assuming the same keystream for every message, produced garbage. A single ciphertext left the later plaintext offsets unknown.
- What worked: Collected successive ciphertexts. For message i, recovered the keystream window starting at offset 16i by XORing the known prefix with the first 21 ciphertext bytes. The overlapping windows covered the whole message; decrypting message zero byte by byte with the combined keystream map recovered the full plaintext.
- Evidence / verification status: verified; observed_output: Eighteen collected ciphertexts covered all 94 bytes of the message, and the decrypted output matched the known plaintext and contained the local marker.
- Generalizable rule and prerequisites: When a CTR service reuses a nonce but increments the counter per message, the keystream shifts by one block per message. Use a known prefix at the start of each ciphertext to recover successive keystream windows, then decrypt an earlier message with the overlapping map.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-custom-key-exchange-shared-secret-collapses-to-public-values - Custom key exchange shared secret collapses to public values
- Date: 2026-11-25
- Challenge type: Custom key exchange over a 1024-bit prime where private keys are sums of random values reduced modulo p, and the shared secret multiplies the plaintext
- Symptom / obstacle: The private keys were large sums of 1024 random 1024-bit values, and only their residues modulo p were published. The encryption was plaintext times a shared key without a modulus.
- What failed and why: Recovering the private sums or factoring the 1024-bit prime was infeasible. Treating the shared key as an unknown that required a private-key exchange was unnecessary.
- What worked: Substituted the public residues y_A and y_B into both sides of the exchange. Alice's side is y_A times y_B squared times S_A, and Bob's side is y_A squared times y_B times S_B; modulo p both reduce to (y_A times y_B) squared. Computed the shared key directly from the public keys, divided the ciphertext by it, and decoded the flag.
- Evidence / verification status: verified; observed_output: The public-key shared key divided the ciphertext to a flag-format string with readable words; no private key was recovered.
- Generalizable rule and prerequisites: For a custom key exchange, write the shared secret algebraically in terms of the published values. If private keys appear only modulo p, substitute the public residue and check whether the secret reduces to a product of public values; then decrypt directly.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-decrypt-complex-rsa-with-the-unit-group-order - Decrypt complex RSA with the unit-group order
- Date: 2026-11-25
- Challenge type: Complex-number RSA over a modulus n equal to p squared times q squared, with a provided private key and an unimplemented decryption routine
- Symptom / obstacle: The public modulus was a perfect square, the ciphertext was two large integers representing real and imaginary parts, and the source's decrypt function raised unimplemented. Encryption used complex multiplication modulo n.
- What failed and why: Treating it as ordinary RSA with phi equal to (p-1)(q-1) or trying to factor n was wrong. The ring of Gaussian integers has a different unit-group order, and n already factors as p squared times q squared.
- What worked: Computed the unit-group order for Z[i] modulo p squared and modulo q squared, multiplied them for the CRT product, inverted the exponent 65537 modulo that order, and applied the complex power map to the ciphertext. The recovered real and imaginary halves formed the padded plaintext; splitting at the zero separator produced the flag.
- Evidence / verification status: verified; observed_output: The complex decryption produced a flag-format string with readable words; no private key recovery or factoring was needed beyond the provided p and q.
- Generalizable rule and prerequisites: For RSA over Gaussian integers modulo n, compute the unit-group order of Z[i] modulo each prime power p^k: p^(2(k-1)) times (p^2-1) when p is 3 mod 4, or p^(2(k-1)) times (p-1)^2 when p is 1 mod 4. Multiply across factors, invert e modulo that order, and apply the complex power map.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-binary-search-a-factor-derived-by-a-monotonic-digit-transfor - Binary-search a factor derived by a monotonic digit transform
- Date: 2026-11-25
- Challenge type: RSA where one prime is the base-3 digit string of the other prime reinterpreted as a decimal integer
- Symptom / obstacle: The public modulus had no obvious shared-prime or close-prime weakness. The second factor was not independent of the first; it was a digit-level transformation, so standard factoring checks failed.
- What failed and why: Fermat and close-prime tests, shared-prime gcd, and direct factoring did not apply. The transformed factor was much larger than the original and did not behave like a normal RSA prime.
- What worked: Observed that the transformed factor is nondecreasing in the original factor, so the product with the modulus is monotonic. Binary-searched the 256-bit original factor, computed the digit transformation for each midpoint, and compared the product to the modulus. The exact factor satisfied the relation; standard RSA decryption with phi then recovered the flag.
- Evidence / verification status: verified; observed_output: The binary search found a factor whose product equaled the modulus and whose digit transform matched the other factor; RSA decryption produced a flag-format string with readable words, and the flag value was not stored.
- Generalizable rule and prerequisites: If one RSA factor is a deterministic nondecreasing digit transformation of the other factor, binary-search the original factor over its bit range using the product n as the monotonic comparator. Verify the digit relation, then decrypt normally with phi.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-recover-rsa-phi-from-encrypted-d-and-phi-with-a-small-expone - Recover RSA phi from encrypted d and phi with a small exponent
- Date: 2026-11-25
- Challenge type: RSA with e equal to three and public modular cubes of d, phi, and the flag under a 2048-bit modulus
- Symptom / obstacle: The private exponent d and phi were published only as cubes modulo n. Direct cube-root extraction was infeasible, and the modulus had no factoring weakness.
- What failed and why: Trying to take cube roots of the encrypted d or phi, or factoring n directly, failed. Treating the two ciphertexts as unrelated modular cubes left no usable equation.
- What worked: Used the relation e*d - 1 = k*phi for small k, so d equals (k*phi+1)/3. Substituted that into enc_d = d cubed mod n and used enc_phi = phi cubed mod n to obtain a quadratic in phi. Combined the quadratic with the cubic via polynomial division and a gcd modulo n, recovered phi, factored n from p+q = n - phi + 1, and decrypted the flag with d = 3 inverse mod phi.
- Evidence / verification status: verified; observed_output: The k=2 case produced a phi candidate that satisfied the quadratic, its discriminant factored n, and RSA decryption produced a readable flag; the flag value was not stored.
- Generalizable rule and prerequisites: When RSA exposes small-exponent encryptions of d and phi, use e*d - 1 = k*phi with small k to write d in terms of phi, substitute into the encrypted-d equation, and take the polynomial gcd with the encrypted-phi equation modulo n to recover phi. Then factor n from p+q = n - phi + 1.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-coppersmith-recovers-a-factor-from-a-scaled-square-root-hint - Coppersmith recovers a factor from a scaled square-root hint
- Date: 2026-11-25
- Challenge type: RSA with a public scaled integer hint of sqrt(p) plus sqrt(q), where the factors are 1337-bit primes
- Symptom / obstacle: The hint was precise enough to approximate sqrt(p)+sqrt(q), but the induced error in p+q was several hundred bits, far too large to round. The modulus was 2674 bits and the factors were 1337 bits.
- What failed and why: Rounding the hint to p+q, Fermat/close-prime search, and direct factoring failed because the approximation error was much larger than one. The raw ciphertext Jacobi symbols were all +1.
- What worked: Derived an approximation A to p+q from the hint and n, computed q_approx from the quadratic, and treated delta = q_approx - q as a small root of f(x) = q_approx - x modulo q. Built a Howgrave-Graham lattice with X = 2^620, m = 16, t = 8, reduced it with fpylll, recovered delta and q, and verified q divides n.
- Evidence / verification status: verified; observed_output: The LLL run returned a root delta whose corresponding q divided the modulus exactly; the factor was 1337 bits and the remaining ciphertext analysis produced a readable flag.
- Generalizable rule and prerequisites: When a hint gives a high-precision approximation to sqrt(p)+sqrt(q), derive an approximate q, treat delta = q_approx - q as a small root of a linear polynomial modulo q, and use Howgrave-Graham/Coppersmith with beta = 0.5 to recover delta. Then factor n.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-legendre-parity-leaks-a-flag-bit-behind-a-square-mask - Legendre parity leaks a flag bit behind a square mask
- Date: 2026-11-25
- Challenge type: RSA ciphertext list where each entry is x to the power odd-plus-bit times r to an even power modulo n, with x a non-residue modulo both primes
- Symptom / obstacle: Every ciphertext had Jacobi symbol plus one, so the obvious Jacobi test could not distinguish the embedded bits. The mask r squared to an even power and vanished from the Legendre symbol.
- What failed and why: Computing the Jacobi symbol modulo n gave plus one for all ciphertexts. Trying to read the bits without factoring n or assuming the wrong exponent parity produced no readable message.
- What worked: After factoring n, computed the Legendre symbol of each ciphertext modulo one prime. Because x is a non-residue modulo both primes and the exponent is odd plus the flag bit, the Legendre symbol is minus one for bit zero and plus one for bit one. The r term has an even exponent and is a square, so it does not change the symbol. Reconstructed the flag bits most-significant first.
- Evidence / verification status: verified; observed_output: The 479 Legendre symbols decoded to a readable flag-format string; the flag value was not stored.
- Generalizable rule and prerequisites: If c = x to the power (odd + b) times r to an even power modulo n, x is a non-residue modulo a factor p, and r is coprime to p, the Legendre symbol of c modulo p equals the parity of that exponent. Factor n, then use the symbol as a one-bit oracle.
- Confirmed helpful uses:

## ctf-crypto-2026-11-25-cfb-with-zero-plaintext-exposes-the-ofb-keystream - CFB with zero plaintext exposes the OFB keystream
- Date: 2026-11-25
- Challenge type: AES mode-picker service with a fixed key and IV, one query per mode, and a choice between chosen data and the flag
- Symptom / obstacle: Five cipher modes shared one key and IV but each mode could be used only once. The flag was 80 bytes and no key material was revealed.
- What failed and why: Choosing CBC or CTR for the flag without a matching oracle did not reveal the keystream. Reusing a mode was blocked, and ECB or CFB with arbitrary plaintext did not directly align with OFB.
- What worked: Sent an 80-byte all-zero plaintext in CFB mode. Because CFB feeds the previous ciphertext block into AES and XORs the plaintext, zero plaintext makes each ciphertext block equal the AES chain applied to the IV, exactly the OFB keystream. Then encrypted the flag in OFB mode with the same key and IV and XORed the two ciphertexts to recover the flag.
- Evidence / verification status: verified; observed_output: The CFB-zero ciphertext XORed with the OFB flag ciphertext produced the exact 80-byte local marker; the flag value was not stored.
- Generalizable rule and prerequisites: When a service reuses a key and IV across AES modes in full-block CFB (128-bit feedback), CFB encryption of all-zero plaintext produces the same AES chain as OFB. Use it as a keystream oracle for an OFB-encrypted secret.
- Confirmed helpful uses:
