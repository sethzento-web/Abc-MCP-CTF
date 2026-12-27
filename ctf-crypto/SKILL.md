---
name: ctf-crypto
description: Provides cryptography attack techniques for CTF challenges and labs. Use when attacking encryption, hashing, signatures, ZKP, PRNG, or mathematical crypto problems involving RSA, AES, ECC, lattices, LWE, CVP, number theory, Coppersmith, Pollard, Wiener, padding oracle, GCM, key derivation, or stream/block cipher weaknesses.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Cryptography

## Competition workflow

Read the [shared workflow and crypto checks](../COMPETITION.md#crypto) before
selecting an attack. State its prerequisites and verify the recovered secret
against the original equations; small toy tests do not validate a full attack.

Quick reference for crypto CTF challenges. Each technique has a one-liner here; see supporting files for full details with code.

## Fast triage (first 60 seconds)

1. Write down every primitive and parameter: key size, `n,e,c`, mode,
   IV/nonce, curve, hash, and encoding.
2. Hunt reuse and degeneracy: repeated nonce/IV/`r`, shared modulus (GCD),
   tiny or huge `e`, small factors, low-entropy keys, linear relations.
3. RSA quick pass: small factors, Fermat, Pollard p-1, small-e root, common
   modulus, broadcast, Coppersmith; verify `p*q==n` and `pow(m,e,n)==c`.
4. Block ciphers: mode (ECB block equality), padding oracle, bit flip,
   CTR/GCM nonce reuse, key derivation.
5. ECC/DH: invalid points, small subgroups/torsion, ECDSA nonce reuse,
   shared prime, smooth order.
6. PRNG: identify the algorithm and outputs consumed (MT19937 state recovery,
   LCG, xorshift, time seeds).
7. Lattice: derive equations and bounds first; verify candidates in every
   original equation.
8. Classical/encoding: quick frequency/XOR/known-plaintext pass; check layered
   encodings.

See [Quick Start Commands](#quick-start-commands) and [When to Pivot](#when-to-pivot).

Stalled after three tests? Run the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and grep this skill's references for the observed symptom before repeating a probe.

After the exercise: run the [Learning loop](../COMPETITION.md#learning-loop) debrief and record the reusable cue.

One-shot crypto helpers: `python3 scripts/ctf_quick.py xor-crack|caesar-bruteforce|vigenere-crack|frequency|hash-identify|lcg-truncated|lfsr-bm|subset-sum ...` (from the repository root). `lcg-truncated` solves high-bit-truncated LCG outputs with a built-in LLL HNP lattice, `lfsr-bm` runs Berlekamp-Massey over GF(2) and predicts bits, and `subset-sum` is a meet-in-the-middle subset-sum search (also MCP `lcg_truncated`, `lfsr_bm`, `subset_sum`).

## Fast Pattern Map

| Symptom / clue | Try first | Reference |
|---|---|---|
| Two moduli share a factor | `gcd(n1, n2)`; factor both, decrypt, confirm re-encryption | [rsa-attacks-2.md](rsa-attacks-2.md) |
| Small `e` (3/5/17), short unpadded message | exact e-th root of `c` (or `c + k*n` if wrapped) | [rsa-attacks.md](rsa-attacks.md) |
| Same message to several moduli | Hastad broadcast (CRT + root); linear padding via Coppersmith | [rsa-attacks.md](rsa-attacks.md) |
| Same modulus, two coprime exponents | common-modulus attack (Bezout), watch negative powers | [rsa-attacks.md](rsa-attacks.md) |
| Given `p+q`, close primes, many primes, small factors | `phi = n - (p+q) + 1`; Fermat; trial division | [rsa-attacks.md](rsa-attacks.md), [rsa-attacks-2.md](rsa-attacks-2.md) |
| Huge `e`, tiny `d`, or leaked `dp`/`dq`/`d` | Wiener, Boneh-Durfee, partial-key recovery | [rsa-attacks.md](rsa-attacks.md), [rsa-attacks-2.md](rsa-attacks-2.md) |
| Decryption oracle / padding error / parity bit | Bleichenbacher/Manger, parity oracles, low-exponent signature forgery | [rsa-attacks.md](rsa-attacks.md), [modern-ciphers-2.md](modern-ciphers-2.md) |
| Signature check compares only the leading bytes of a short hash | subset-product of known signatures; Wagner 4-list search | [rsa-attacks-2.md](rsa-attacks-2.md) |
| Equal ciphertext blocks / repeated 16-byte blocks | ECB: byte-at-a-time, cut-and-paste, block splice | [modern-ciphers.md](modern-ciphers.md), [modern-ciphers-2.md](modern-ciphers-2.md) |
| Padding error / tamperable CBC / IV reuse | CBC padding oracle, bit flip, error oracle | [modern-ciphers.md](modern-ciphers.md), [modern-ciphers-3.md](modern-ciphers-3.md) |
| Same nonce/IV/keystream across messages | CTR/GCM reuse, `C1 xor C2 = P1 xor P2`, Poly1305 forbidden attack | [modern-ciphers-4.md](modern-ciphers-4.md) |
| Bitstream, LFSR, many outputs | Berlekamp-Massey, correlation, GF(2) linear algebra | [stream-ciphers.md](stream-ciphers.md) |
| Predictable outputs (MT/LCG/xorshift/time seed) | state recovery (`randcrack`, Z3), seeded-RNG matching | [prng.md](prng.md), [prng-attacks.md](prng-attacks.md) |
| Two MT19937 streams combined with `+` and a rotate, one value per sample | trailing-1 carry split -> GF(2) rows; model the CPython in-place twist | [prng-attacks.md](prng-attacks.md) |
| ECDSA/DSA reused `r`, shared prime, small subgroup | nonce reuse, GCD, invalid/torsion points | [ecc-attacks.md](ecc-attacks.md) |
| Partial bits, small roots, hints | Coppersmith, LLL/BKZ, HNP, LWE/CVP | [lattice-and-lwe.md](lattice-and-lwe.md), [advanced-math.md](advanced-math.md) |
| Custom hash/CRC/XOR pipeline over GF(2) | build a linear system; Gaussian elimination | [advanced-math.md](advanced-math.md) |
| Classical text / repeating shifts | frequency, IoC/Kasiski, Vigenere, affine, transposition | [classic-ciphers.md](classic-ciphers.md) |
| Exotic group or algebraic structure | identify the group/operation; map to the known attack | [exotic-crypto.md](exotic-crypto.md), [exotic-crypto-2.md](exotic-crypto-2.md) |
| Post-quantum parameters | ML-KEM / ML-DSA / Falcon recognition | [post-quantum.md](post-quantum.md) |

No row matches? Read [Additional Resources](#additional-resources) and grep the reference files before assuming the technique is missing.

## Verification and Pitfalls

- Substitute every recovered secret back into the original equations: re-encrypt, check `p*q == n`, verify signatures; a short root is a candidate until it re-encrypts.
- Check the attack's bounds and no-wrap assumptions (small-e root, Coppersmith, lattice sizes); an unmet bound means the attack does not apply.
- Distinguish Z3 `unsat` from timeout/`unknown`; validate the returned model against the real checker.
- For PRNG recovery, predict held-out outputs before trusting the state.
- Traps: decoy ciphertexts, partial or shifted flags, multi-layer encodings, oracle rate limits and noise, leading-zero ambiguity, endianness.
- When three probes add no evidence, re-read the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and pivot; do not repeat the same attack.
- Record verified facts, findings, evidence and coverage (including negative results) in `solve/STATE.md` (`python3 scripts/ctf_state.py ...`); a negative result is coverage, never proof the technique is impossible.

## Prerequisites

**Python packages (all platforms):**
```bash
pip install pycryptodome z3-solver sympy gmpy2 hashpumpy fpylll py_ecc
# Coppersmith (optional) is not a PyPI package; never install a PyPI name
# for it. Use: git clone https://github.com/jvdsn/crypto-attacks ~/.ctf-tools/crypto-attacks  (no requirements.txt; deps come from this venv)
```

**Linux (apt):**
```bash
apt install hashcat
```

**macOS (Homebrew):**
```bash
brew install hashcat
```

**Manual install:**
- SageMath (optional — only for legacy Sage fallback snippets (collapsed sections)) — Linux: `apt install sagemath`, macOS: `brew install --cask sage`
- RsaCtfTool — `git clone https://github.com/RsaCtfTool/RsaCtfTool` (automated RSA attacks)
- crypto-attacks (Coppersmith) — `git clone https://github.com/jvdsn/crypto-attacks ~/.ctf-tools/crypto-attacks` (the repo has no requirements.txt; the installer venv already provides pycryptodome/sympy/gmpy2/fpylll; pure-Python fpylll Coppersmith in advanced-math.md)

> **Note:** `gmpy2` requires libgmp — Linux: `apt install libgmp-dev`, macOS: `brew install gmp`.

## Additional Resources

- [classic-ciphers.md](classic-ciphers.md) - Classic ciphers: Vigenere (+ Kasiski examination), Atbash, substitution wheels, XOR variants (+ multi-byte frequency analysis), deterministic OTP, cascade XOR, book cipher, OTP key reuse / many-time pad, variable-length homophonic substitution, grid permutation cipher keyspace reduction, image-based Caesar shift ciphers, XOR key recovery via file format headers
- [modern-ciphers.md](modern-ciphers.md) - Modern cipher attacks: AES (CFB-8, ECB leakage), CBC-MAC/OFB-MAC, padding oracle, S-box collisions, GF(2) elimination, LCG partial output recovery, affine cipher over composite modulus, AES-GCM with derived keys, AES-GCM nonce reuse (forbidden attack), Ascon-like reduced-round differential cryptanalysis, custom linear MAC forgery, CBC padding oracle (full block decryption), Bleichenbacher RSA PKCS#1 v1.5 padding oracle (ROBOT), birthday attack / meet-in-the-middle, CRC32 collision signature forgery, AES key recovery via byte-by-byte zeroing oracle, AES-CBC ciphertext forging via error-message decryption oracle
- [modern-ciphers-2.md](modern-ciphers-2.md) - Modern cipher attacks (Part 2): Blum-Goldwasser bit-extension oracle, hash length extension, compression oracle (CRIME-style), hash function time reversal via cycle detection, OFB mode invertible RNG backward decryption, weak key derivation via public key hash XOR, HMAC-CRC linearity attack, DES weak keys in OFB mode, SRP protocol bypass, modified AES S-Box brute-force, square attack on reduced-round AES, AES-ECB byte-at-a-time chosen plaintext, AES-ECB cut-and-paste block manipulation, AES-CBC IV bit-flip auth bypass, Rabin LSB parity oracle, PBKDF2 pre-hash bypass, MD5 multi-collision via fastcol
- [modern-ciphers-3.md](modern-ciphers-3.md) - Modern cipher attacks (Part 3): custom hash state reversal, CRC32 brute-force for small payloads, noisy RSA LSB oracle error correction, sponge hash MITM collision, CBC IV forgery + block truncation, padding oracle to CBC bitflip RCE, SPN S-box intersection attack, AES-CFB IV recovery from timestamp-seeded PRNG, three-round XOR protocol key cancellation, AES-CBC UnicodeDecodeError side-channel oracle, SHA-256 basis attack for XOR-aggregate hash bypass, custom MAC forgery via XOR block cancellation, HMAC key recovery via XOR+addition arithmetic
- [modern-ciphers-4.md](modern-ciphers-4.md) - Modern cipher attacks (Part 4): ChaCha20-Poly1305 nonce reuse forbidden attack over $2^{130}-5$ (RFC 8439, CTR $C_1\oplus C_2=P_1\oplus P_2$, Poly1305 $\sum c_i r^{n-i}$ via galois/sympy, 2-msg $ad=""$ vectors), partitioning-oracle / key-committing AEAD splitting lattice, sponge generality (SHA-3/Keccak $0x06$ vs $0x01$, Ascon/Gimli/Sparkle rate/capacity/rounds/pad table + endianness workflow), eSTREAM Trivium 1152-round warmup & cube attack outline (Grain)
- [stream-ciphers.md](stream-ciphers.md) - Stream cipher attacks: LFSR (Berlekamp-Massey, correlation attack, known-plaintext, Galois vs Fibonacci, Galois tap recovery via autocorrelation), RC4 second-byte bias, XOR consecutive byte correlation
- [rsa-attacks.md](rsa-attacks.md) - RSA attacks: small e (cube root), common modulus, Wiener's, Pollard's p-1, Hastad's broadcast, Hastad with linear padding (Coppersmith), Franklin-Reiter related message (e=3), Coppersmith linearly-related primes, Fermat/consecutive primes, multi-prime, restricted-digit, Coppersmith structured primes, Manger oracle, polynomial hash
- [rsa-attacks-2.md](rsa-attacks-2.md) - RSA attacks (specialized): RSA p=q validation bypass, cube root CRT gcd(e,phi)>1, factoring from phi(n) multiple, multiplicative homomorphism signature forgery, weak keygen via base representation, RSA with gcd(e,phi)>1 exponent reduction, batch GCD shared prime factoring, partial key recovery from dp/dq/qinv, RSA-CRT fault attack, homomorphic decryption oracle bypass, small prime CRT decomposition, Montgomery reduction timing attack, Bleichenbacher low-exponent signature forgery, RSA signature bypass with e=1 and crafted modulus
- [ecc-attacks.md](ecc-attacks.md) - ECC attacks: small subgroup, invalid curve, Smart's attack (anomalous, with Sage code), fault injection, clock group DLP, Pohlig-Hellman, ECDSA nonce reuse, Ed25519 torsion side channel, DSA nonce reuse, DSA key recovery via MD5 collision on k-generation, X25519 low-order points + all-zero check
- [dh-attacks.md](dh-attacks.md) - Classic finite-field DH: trivial g (0/1/p-1), Pohlig-Hellman when p-1 smooth, small-subgroup confinement / Lim-Lee static key recovery via CRT, static vs ephemeral + Logjam downgrade triage
- [zkp-and-advanced.md](zkp-and-advanced.md) - ZKP/graph 3-coloring, Z3 solver guide, garbled circuits, Shamir SSS, bigram constraint solving, race conditions, Groth16 broken setup, DV-SNARG forgery, KZG pairing oracle for permutation recovery, Shamir SSS reused polynomial coefficients
- [prng.md](prng.md) - PRNG attacks (foundational): MT19937, MT float recovery via GF(2) magic matrix for token prediction, LCG, GF(2) matrix PRNG, V8 XorShift128+ Math.random state recovery via Z3, middle-square, deterministic RNG hill climbing, random-mode oracle, time-based seeds, C srand/rand synchronization via ctypes, password cracking, logistic map chaotic PRNG
- [prng-attacks.md](prng-attacks.md) - PRNG attacks (CTF-era, 2017+): MT subset-sum seed recovery, MT19937 constraint propagation, Rule 86 cellular automaton reversal via Z3, Java LCG meet-in-the-middle partial modulo, LCG backward stepping via modular inverse, LFSR bit-fold ASCII parity, Z3 solve-time timing oracle, randcrack DSA k prediction, format-string PRNG seed offset, NTP-poisoned PRNG UUID XOR
- [historical.md](historical.md) - Historical ciphers (Lorenz SZ40/42, book cipher implementation)
- [advanced-math.md](advanced-math.md) - Advanced mathematical attacks (isogenies, Pohlig-Hellman, baby-step giant-step (BSGS) for general DLP, LLL, Merkle-Hellman knapsack via LLL, Coppersmith via Howgrave-Graham hg_matrix -> IntegerMatrix -> LLL -> sympy Poly (beta=0.5, monic check, flatter optional dim>100), quaternion RSA, GF(2)[x] CRT, S-box collision code, LWE lattice CVP attack, affine cipher over non-prime modulus, introspective CRC via GF(2) linear algebra)
- [lattice-and-lwe.md](lattice-and-lwe.md) - Lattice attack triage and workflow: LLL/BKZ/Babai, HNP from partial or biased nonces, truncated LCG state recovery, LWE embedding and CVP, Ring-LWE / Module-LWE recognition, NTRU lattice B=[[qI 0],[H I]] (negacyclic, BKZ, centered g), GGH embedding [[B 0],[c lambda]] sweep lambda, Mersenne AJPS p=2^n-1 n=11213 w=10 6x6 s=5, BDD predicate/LadderLeak >100 sigs 1-4 bits, orthogonal lattices, subset sum / knapsack, and common failure modes
- [post-quantum.md](post-quantum.md) - Post-quantum recognition: ML-KEM (Kyber) k=2/3/4 q=3329 etau dv, ML-DSA, Falcon, Module-LWE flattening, FO failure oracle, NTT, Kannan/Bai-Galbraith/Arora-Ge/estimator decision tree, Mersenne AJPS details
- [exotic-crypto.md](exotic-crypto.md) - Exotic algebraic structures (braid group DH / Alexander polynomial, monotone function inversion, tropical semiring residuation, Paillier cryptosystem, Hamming code helical interleaving, ElGamal universal re-encryption, FPE Feistel brute-force, icosahedral symmetry group cipher, Goldwasser-Micali replication oracle)
- [exotic-crypto-2.md](exotic-crypto-2.md) - Exotic algebraic structures (Part 2, 2017+): BB-84 QKD MITM, ElGamal trivial DLP (B=p-1), Paillier LSB oracle via homomorphic doubling, differential privacy noise cancellation, homomorphic encryption bit-extraction, ElGamal over matrices via Jordan normal form, OSS signature forgery via Pollard, Cayley-Purser decryption without private key, BIP39 partial mnemonic checksum brute force, Asmuth-Bloom CRT threshold recovery, Rabin with polynomial primes, LCG period detection, Vandermonde polynomial coefficient recovery

---

## When to Pivot

- If the real blocker is understanding a binary, obfuscated client, or weird VM, switch to `/ctf-reverse`.
- If the challenge is mostly packet carving, disk recovery, or stego extraction before any decryption starts, switch to `/ctf-forensics`.
- If the task is just implementing an exploit against a vulnerable network service after the crypto part is solved, switch to `/ctf-pwn` or `/ctf-web`.
- If the crypto challenge involves adversarial ML, model extraction, or neural-network-based ciphers, switch to `/ctf-ai-ml`.
- If the challenge is really an encoding puzzle, esoteric cipher, or polyglot trick rather than true cryptanalysis, switch to `/ctf-misc`.

## Quick Start Commands

```bash
# Identify cipher type
python3 -c "from Crypto.Util.number import *; n=<N>; print(f'bits={n.bit_length()}')"

# RSA quick check
python3 -c "from sympy import factorint; print(factorint(<n>))"  # Small factors?
openssl rsa -pubin -in key.pub -text -noout  # Extract n, e from PEM

# Quick factorization tools
python3 RsaCtfTool.py -n <n> -e <e> --uncipher <c>

# XOR analysis
python3 -c "from pwn import xor; print(xor(bytes.fromhex('<hex>'), b'flag{'))"

# Hash identification
hashid '<hash>'
hashcat --identify '<hash>'

# Quick factorization (sympy, primary)
python3 -c "from sympy import factorint; print(factorint(<n>))"
# Sage alternative: sage -c "print(factor(<n>))"
```

## Classic Ciphers

- **Caesar:** Frequency analysis or brute force 26 keys
- **Vigenere:** Known plaintext attack with flag format prefix; derive key from `(ct - pt) mod 26`. Kasiski examination for unknown key length (GCD of repeated sequence distances)
- **Atbash:** A<->Z substitution; look for "Abashed" hints in challenge name
- **Substitution wheel:** Brute force all rotations of inner/outer alphabet mapping
- **Multi-byte XOR:** Split ciphertext by key position, frequency-analyze each column independently; score by English letter frequency (space = 0x20)
- **Cascade XOR:** Brute force first byte (256 attempts), rest follows deterministically
- **XOR rotation (power-of-2):** Even/odd bits never mix; only 4 candidate states
- **Weak XOR verification:** Single-byte XOR check has 1/256 pass rate; brute force with enough budget
- **Deterministic OTP:** Known-plaintext XOR to recover keystream; match load-balanced backends
- **OTP key reuse (many-time pad):** `C1 XOR C2 XOR known_P = unknown_P`; crib dragging when no plaintext known
- **Homophonic (variable-length):** Multi-character ciphertext groups map to single plaintext chars. Find n-grams with identical sub-n-gram frequencies, replace with symbols, solve as monoalphabetic. See [classic-ciphers.md](classic-ciphers.md#variable-length-homophonic-substitution-asis-ctf-finals-2013).
- **Grid permutation cipher:** 5x5 grid with independent row/column permutations collapses keyspace to 5! x 5! = 14,400; brute-force in milliseconds. See [classic-ciphers.md](classic-ciphers.md#grid-permutation-cipher-keyspace-reduction-bsidessf-2026).
- **Image-based Caesar shift:** Pixel rows/columns shifted by per-strip offsets; compare original vs shifted image to extract ASCII-encoded flag from shift amounts. See [classic-ciphers.md](classic-ciphers.md#image-based-caesar-shift-ciphers-bsidessf-2026).
- **Polybius square cipher:** 5x5 grid maps letter pairs to plaintext; digits/coordinates encode positions. See [classic-ciphers.md](classic-ciphers.md#polybius-square-cipher-qiwi-infosec-2016).
- **XOR key recovery via file format headers:** File claims to be PDF/PNG/ZIP but `file` reports "data". XOR first bytes against expected magic bytes to derive repeating key; extend using trailer structures (`%%EOF`, IEND marker). See [classic-ciphers.md](classic-ciphers.md#xor-key-recovery-via-file-format-headers-metactf-flash-2026).

See [classic-ciphers.md](classic-ciphers.md) for full code examples.

## Modern Cipher Attacks

- **AES-ECB:** Block shuffling, byte-at-a-time chosen-plaintext suffix recovery (256 queries per byte worst case; for stateful/nonce-chained oracles reuse one connection, and when billed per block pack candidate blocks and narrow guesses by alphabet; tool: FeatherDuster `ecb_cpa_decrypt`); image ECB preserves visual patterns. ECB cut-and-paste: splice ciphertext blocks to forge JSON fields (e.g., `is_admin: true`). See [modern-ciphers-2.md](modern-ciphers-2.md#aes-ecb-byte-at-a-time-chosen-plaintext-abctf-2016).
- **AES-CBC:** Bit flipping to change plaintext; padding oracle for decryption without key. IV bit-flip: flip specific bits in the IV to change first plaintext block (requires no MAC). See [modern-ciphers-2.md](modern-ciphers-2.md#aes-cbc-iv-bit-flip-authentication-bypass-google-ctf-2016).
- **CBC IV forgery + block truncation:** XOR IV bytes to change decrypted block 0; strip trailing ciphertext blocks (no length integrity in CBC). Forges authenticated tokens when MAC is embedded in the ciphertext. See [modern-ciphers-3.md](modern-ciphers-3.md#cbc-iv-forgery--block-truncation-for-authentication-bypass-0ctf-2017).
- **Padding oracle to CBC bitflip RCE:** Chain padding oracle (recover plaintext) with CBC bitflipping (inject shell metacharacters) for command injection via encrypted parameters. See [modern-ciphers-3.md](modern-ciphers-3.md#padding-oracle-to-cbc-bitflip-command-injection-bsidessf-2017).
- **AES-CFB-8:** Static IV with 8-bit feedback allows state reconstruction after 16 known bytes
- **CBC-MAC/OFB-MAC:** XOR keystream for signature forgery: `new_sig = old_sig XOR block_diff`
- **S-box collisions:** Non-permutation S-box (`len(set(sbox)) < 256`) enables 4,097-query key recovery
- **GF(2) elimination:** Linear hash functions (XOR + rotations) solved via Gaussian elimination over GF(2)
- **Padding oracle:** Byte-by-byte decryption by modifying previous block and testing padding validity
- **LFSR stream ciphers:** Berlekamp-Massey recovers feedback polynomial from 2L keystream bits; correlation attack breaks combined generators with biased combining functions
- **Galois LFSR tap recovery:** XOR known file header (PNG/PDF/ZIP) with ciphertext to get keystream; split into N-bit windows, compute `(state >> 1) XOR next_state` for LSB=1 transitions to directly recover tap mask. Autocorrelation sliding finds correct length. See [stream-ciphers.md](stream-ciphers.md#galois-lfsr-tap-recovery-via-autocorrelation-bsidessf-2026).
- **OFB with invertible RNG:** Known plaintext in any block leaks RNG state; if state transition is bijective, run RNG backwards to decrypt all blocks. See [modern-ciphers-2.md](modern-ciphers-2.md#ofb-mode-with-invertible-rng-backward-decryption-bsidessf-2026).
- **Weak key derivation (public key hash XOR):** AES key derived from `SHA256(public_key) XOR seed` is fully recoverable without private key; "hybrid" RSA+AES provides no security. See [modern-ciphers-2.md](modern-ciphers-2.md#weak-key-derivation-via-public-key-hash-xor-bsidessf-2026).
- **HMAC-CRC linearity:** CRC is linear over GF(2), so HMAC-CRC key is recoverable from a single message-MAC pair via polynomial arithmetic. See [modern-ciphers-2.md](modern-ciphers-2.md#hmac-crc-linearity-attack-boston-key-party-2016).
- **DES weak keys in OFB:** 4 DES weak keys make encryption self-inverse; OFB keystream cycles with period 2, reducing to 16-byte repeating XOR. See [modern-ciphers-2.md](modern-ciphers-2.md#des-weak-keys-in-ofb-mode-boston-key-party-2016).
- **Square attack (reduced-round AES):** 4-round AES broken by integral cryptanalysis: 256-plaintext lambda set, guess last round key bytes via XOR-sum = 0 distinguisher. See [modern-ciphers-2.md](modern-ciphers-2.md#square-attack-on-reduced-round-aes-0ctf-2016).
- **AES-GCM nonce reuse (forbidden attack):** Same nonce = CTR keystream reuse + GHASH authentication key recovery via polynomial factoring over GF(2^128). Tool: `nonce-disrespect`. See [modern-ciphers.md](modern-ciphers.md#aes-gcm-nonce-reuse--forbidden-attack).
- **SRP protocol bypass:** Send `A = 0` or `A = n` to force shared secret to 0, bypassing password verification entirely. See [modern-ciphers-2.md](modern-ciphers-2.md#srp-secure-remote-password-protocol-bypass-via-modular-arithmetic-asis-ctf-finals-2016).
- **Modified AES S-Box brute force:** Custom S-Box with only 16 unique outputs reduces key entropy; brute-force feasible key bytes per round. See [modern-ciphers-2.md](modern-ciphers-2.md#modified-aes-s-box-brute-force-recovery-h4ckit-ctf-2016).
- **Rabin LSB parity oracle:** Rabin ciphertext `c = m^2 mod n` with LSB oracle enables binary search plaintext recovery in `log2(n)` queries via multiplicative homomorphism (`c * 4 mod n` doubles plaintext). See [modern-ciphers-2.md](modern-ciphers-2.md#rabin-cryptosystem-lsb-parity-oracle-plaidctf-2016).
- **Noisy RSA LSB oracle error correction:** When LSB oracle has sporadic errors, run standard attack then inspect output charset. Flip oracle results at error positions to correct remaining decryption. See [modern-ciphers-3.md](modern-ciphers-3.md#noisy-rsa-lsb-oracle-with-post-hoc-error-correction-sharifctf-7-2016).
- **PBKDF2 pre-hash bypass:** HMAC pre-hashes keys > 64 bytes (SHA-1/SHA-256 block size). Login with `SHA1(password)` instead of `password` when original exceeds 64 bytes. See [modern-ciphers-2.md](modern-ciphers-2.md#pbkdf2-pre-hash-bypass-for-long-passwords-backdoorctf-2016).
- **MD5 multi-collision (fastcol):** Chain `fastcol` runs to produce 2^k files with identical MD5. Merkle-Damgard composition: collisions propagate through appended suffixes. See [modern-ciphers-2.md](modern-ciphers-2.md#md5-multi-collision-via-fastcol-backdoorctf-2016).
- **Custom hash state reversal:** When iterative hash leaks intermediate states, isolate per-block hash values by inverting the state update equation, then brute-force each 4-byte block independently. See [modern-ciphers-3.md](modern-ciphers-3.md#custom-hash-state-reversal-via-known-intermediates-backdoorctf-2016).
- **CRC32 brute-force (small payloads):** ZIP CRC32 headers are unencrypted; brute-force content of small files (≤ 6 bytes) by checking all printable strings against stored CRC32. See [modern-ciphers-3.md](modern-ciphers-3.md#crc32-brute-force-for-small-payloads-backdoorctf-2016).
- **Custom MAC forgery via XOR block cancellation:** When MAC key stream repeats periodically, craft three queries where filler blocks cancel via XOR, forging any target command's MAC. See [modern-ciphers-3.md](modern-ciphers-3.md#custom-mac-forgery-via-xor-block-cancellation-with-key-rotation-plaidctf-2018).
- **HMAC key recovery (XOR + addition arithmetic):** Flawed HMAC using `sha256((key XOR msg) + msg)` leaks key bits: `msg=0` gives `sha256(key)`, `msg=2^i` matches iff key bit `i` is set. See [modern-ciphers-3.md](modern-ciphers-3.md#bit-by-bit-hmac-key-recovery-via-xor-plus-addition-arithmetic-midnight-sun-ctf-2018).
- **AES-CBC ciphertext forging (error-message oracle):** Server leaks decrypted bytes in error messages; send zero blocks to learn intermediate state, XOR with desired plaintext to forge ciphertext block-by-block. See [modern-ciphers.md](modern-ciphers.md#aes-cbc-ciphertext-forging-via-error-message-decryption-oracle-nuit-du-hack-ctf-2018).

See [modern-ciphers.md](modern-ciphers.md) and [modern-ciphers-2.md](modern-ciphers-2.md) for full code examples.

## RSA Attacks

- **Small e with small message:** Take eth root
- **Common modulus:** Extended GCD attack
- **Wiener's attack:** Small d
- **Fermat factorization:** p and q close together
- **Pollard's p-1:** Smooth p-1
- **Hastad's broadcast:** Same message, multiple e=3 encryptions
- **Consecutive primes:** q = next_prime(p); find first prime below sqrt(N)
- **Multi-prime:** Factor N with sympy; compute phi from all factors
- **Restricted-digit primes:** Digit-by-digit factoring from LSB with modular pruning
- **Coppersmith structured primes:** Partially known prime; small_roots via coppersmith lib (Sage fallback in details)
- **Manger oracle (simplified):** Phase 1 doubling + phase 2 binary search; ~128 queries for 64-bit key
- **Manger on RSA-OAEP (timing):** Python `or` short-circuit skips expensive PBKDF2 when Y != 0, creating fast/slow timing oracle. Full 3-step attack (~1024 iterations for 1024-bit RSA). Calibrate timing bounds with known-fast/known-slow samples.
- **Polynomial hash (trivial root):** `g(0) = 0` for polynomial hash; craft suffix for `msg = 0 (mod P)`, signature = 0
- **Polynomial CRT in GF(2)[x]:** Collect ~20 remainders `r = flag mod f`, filter coprime, CRT combine
- **Affine over composite modulus:** CRT in each prime factor field; Gauss-Jordan per prime
- **RSA p=q validation bypass:** Set `p=q` so server computes wrong `phi=(p-1)^2` instead of `p*(p-1)`; test decryption fails, leaking ciphertext
- **RSA cube root CRT (gcd(e,phi)>1):** When all primes ≡ 1 mod e, compute eth roots per-prime via `nthroot_mod`, enumerate CRT combinations (3^k feasible for small k)
- **Factoring from phi(n) multiple:** Any multiple of `phi(n)` (e.g., `e*d-1`) enables factoring via Miller-Rabin square root technique; succeeds with prob ≥ 1/2 per attempt
- **Weak keygen via base representation:** Primes `p = kp*B + tp` with small kp create mixed-radix structure in n; brute-force kp*kq (2^24) to factor
- **RSA with gcd(e,phi)>1:** Ordinary private-exponent inversion fails. Factor the modulus and enumerate modular roots with the message constraints. Exponent reduction requires an invertible reduced exponent, and an integer-root shortcut additionally requires a verified no-wrap bound.
- **RSA partial key recovery (dp/dq/qinv):** CRT exponents from partial PEM leak allow O(e) prime recovery: iterate k, check if `(dp*e-1)/k+1` is prime. See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-partial-key-recovery-from-dp-dq-qinv-0ctf-2016).
- **RSA-CRT fault attack:** Single faulty CRT signature leaks factor via `gcd(s^e - m, n)` (Bellcore attack). See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-crt-fault-attack--bit-flip-recovery-csaw-ctf-2016).
- **RSA homomorphic decryption bypass:** Multiplicative homomorphism lets you decrypt `c` by querying oracle with `c * r^e mod n`, then dividing result by `r`. See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-homomorphic-decryption-oracle-bypass-ectf-2016).
- **RSA small prime CRT decomposition:** When `n` has many small prime factors, factor with trial division, solve `m mod p_i` per prime, CRT combine. See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-with-small-prime-factors-and-crt-decomposition-hack-the-vote-2016).
- **Hastad broadcast with linear padding (Coppersmith):** When each of `e` recipients applies a known affine transform `a_i*m+b_i` before encryption, CRT + Coppersmith small_roots recovers `m`. See [rsa-attacks.md](rsa-attacks.md#hastad-broadcast-attack-with-linear-padding----coppersmith-plaidctf-2017).
- **RSA Montgomery reduction timing attack:** Leaked extra-subtraction counts in Montgomery multiplication reveal private key bits MSB-to-LSB via statistical correlation. See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-timing-attack-on-montgomery-reduction-def-con-2017).
- **Bleichenbacher low-exponent signature forgery:** With e=3, forge PKCS#1 v1.5 signatures by computing cube root of a value with correct padding prefix; trailing garbage absorbs the remainder. See [rsa-attacks-2.md](rsa-attacks-2.md#bleichenbacher-low-exponent-rsa-signature-forgery-google-ctf-2017).
- **Franklin-Reiter related message attack (e=3):** Two ciphertexts of `m+pad1` and `m+pad2` with known padding difference; polynomial GCD in `Zmod(n)` recovers `m` directly. See [rsa-attacks.md](rsa-attacks.md#franklin-reiter-related-message-attack-on-rsa-e3-n1ctf-2018).
- **RSA signature bypass (e=1, crafted modulus):** Verifier accepts user-supplied `(n, e)`; set `e=1` and `n = sig - PKCS1_pad(msg)` so `pow(sig, 1, n)` equals expected padded hash. See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-signature-bypass-with-e1-and-crafted-modulus-backdoorctf-2018).
- **Coppersmith on linearly-related primes:** When `q ~ k*p` for known `k`, approximate `q ~ sqrt(k*n)` and use Coppersmith `small_roots` on the error term. Generalizes Fermat factorization to non-consecutive primes. See [rsa-attacks.md](rsa-attacks.md#coppersmith-attack-on-linearly-related-rsa-primes-asis-ctf-2018).

See [rsa-attacks.md](rsa-attacks.md) and [advanced-math.md](advanced-math.md) for full code examples.

## Elliptic Curve Attacks

- **Small subgroup:** Check curve order for small factors; Pohlig-Hellman + CRT
- **Invalid curve:** Send points on weaker curves if validation missing
- **Singular curves:** Discriminant = 0; DLP maps to additive/multiplicative group
- **Smart's attack:** Anomalous curves (order = p); a suitable p-adic lift reduces the DLP to field arithmetic in polynomial time, not constant bit complexity.
- **Baby-step giant-step (BSGS):** General DLP in O(sqrt(n)) time/space. Combined with Pohlig-Hellman for smooth-order groups (all factors of `p-1` or curve order are small). sympy/fpylll BSGS+Pohlig-Hellman (Sage alternative collapsed). See [advanced-math.md](advanced-math.md#baby-step-giant-step-for-general-dlp).
- **Fault injection:** Compare correct vs faulty output; recover key bit-by-bit
- **Clock group (x^2+y^2=1):** Order = p+1 (not p-1!); Pohlig-Hellman when p+1 is smooth
- **Isogenies:** Graph traversal via modular polynomials; pathfinding via LCA
- **ECDSA nonce reuse:** Same `r` in two signatures leaks nonce `k` and private key `d` via modular arithmetic. Check for repeated `r` values
- **Braid group DH:** Alexander polynomial is multiplicative under braid concatenation — Eve computes shared secret from public keys. See [exotic-crypto.md](exotic-crypto.md#braid-group-dh--alexander-polynomial-multiplicativity-dicectf-2026)
- **Ed25519 torsion side channel:** Cofactor h=8 leaks secret scalar bits when key derivation uses `key = master * uid mod l`; query powers of 2, check y-coordinate consistency
- **Tropical semiring residuation:** Tropical (min-plus) DH is broken — residual `b* = max(Mb[i] - M[i][j])` recovers shared secret directly from public matrices
- **FPE Feistel brute-force:** Format-preserving encryption with 16-bit round key is brute-forceable; remaining affine GF(2) mixing layer solved via Gaussian elimination. See [exotic-crypto.md](exotic-crypto.md#format-preserving-encryption-feistel-brute-force-bsidessf-2026)
- **Icosahedral symmetry cipher:** Dodecahedron face permutations form order-120 group; build lookup table of all permutations via API probing, match visible face patterns. See [exotic-crypto.md](exotic-crypto.md#icosahedral-symmetry-group-cipher-bsidessf-2026)
- **Goldwasser-Micali replication oracle:** GM encrypts one bit per ciphertext; replaying a single ciphertext value N times as an N-bit key forces all-zero or all-one key, distinguishable via hash oracle. 128 queries recover full AES key. See [exotic-crypto.md](exotic-crypto.md#goldwasser-micali-ciphertext-replication-oracle-bsidessf-2026)
- **DSA nonce reuse:** Same r in two DSA signatures leaks private key via same formula as ECDSA nonce reuse. See [ecc-attacks.md](ecc-attacks.md#dsa-nonce-reuse-for-private-key-recovery-volgactf-2016).
- **DSA limited k brute force:** When nonce `k` is small (e.g., 20-bit), brute-force all `k` values and check which yields the known `r`. See [ecc-attacks.md](ecc-attacks.md#dsa-limited-k-value-brute-force-asis-ctf-finals-2016).
- **ECC shared prime GCD:** Multiple ECC curves sharing a prime factor in their modulus; `gcd(n1, n2)` reveals the shared prime. See [ecc-attacks.md](ecc-attacks.md#ecc-shared-prime-factor-via-gcd-asis-ctf-finals-2016).
- **DSA key recovery via MD5 collision on k-generation:** When nonce `k` derives from `MD5(prefix+counter)`, use `fastcoll` to produce MD5 prefix collision forcing nonce reuse, then standard private key recovery. See [ecc-attacks.md](ecc-attacks.md#dsa-key-recovery-via-md5-collision-on-k-generation-confidence-ctf-2017).
- **BB-84 QKD MITM:** Simulated BB-84 without authenticated classical channels allows full MITM -- independently negotiate keys with both parties, force constant value to one side. See [exotic-crypto-2.md](exotic-crypto-2.md#bb-84-quantum-key-distribution-mitm-attack-plaidctf-2017).

See [ecc-attacks.md](ecc-attacks.md), [advanced-math.md](advanced-math.md), and [exotic-crypto.md](exotic-crypto.md) for full code examples.

## Diffie-Hellman Attacks

- **Trivial g:** Try `g = 0, 1, p-1` and peer values `A = 0, 1, p-1, p` first; unvalidated range checks give known-constant secrets. See [dh-attacks.md](dh-attacks.md#trivial-generator-values-g--0-1-p-1).
- **Pohlig-Hellman:** Factor `p-1`; smooth means full DLP via BSGS per subgroup + CRT. See [dh-attacks.md](dh-attacks.md#pohlig-hellman-when-p-1-is-smooth).
- **Small-subgroup confinement / Lim-Lee:** Static key + composite `p-1` with small factors; send order-`r` element, brute `b mod r` via MAC/decrypt oracle, CRT across `r_i`. See [dh-attacks.md](dh-attacks.md#small-subgroup-confinement--lim-lee-static-key-recovery-via-crt).
- **X25519 low-order:** Cofactor 8 + clamping means small-order `u` forces all-zero `K`; `u = 0, 1` always probe. Missing all-zero check = 1-2 query break. See [ecc-attacks.md](ecc-attacks.md#x25519-low-order-points--all-zero-check-rfc-7748).

## Lattice / LWE Attacks

- **Quick triage:** If the challenge gives modular linear equations plus a promise that the hidden quantity is small, sparse, biased, or only partially leaked, treat it as a lattice candidate first. See [lattice-and-lwe.md](lattice-and-lwe.md#quick-triage-is-this-a-lattice-problem).
- **LLL / BKZ / Babai:** fpylll LLL.reduction / BKZ.reduction / GSO.Mat.babai / CVP.closest_vector (Sage Matrix(ZZ).LLL() / M.BKZ fallback in details) — start with LLL, move to BKZ when LLL almost works, use Babai for approximate CVP. See [lattice-and-lwe.md](lattice-and-lwe.md#core-tools-lll-bkz-babai-cvp-svp-asis-ctf-finals-2015-ctfzone-2017).
- **HNP from partial nonce leakage:** Partial or biased ECDSA/Schnorr nonces often reduce to Hidden Number Problem lattices; normalize equations, isolate bounded error, reduce, then brute-force the last few bits if needed. See [lattice-and-lwe.md](lattice-and-lwe.md#hidden-number-problem-hnp-partial-nonce--biased-nonce-nullcon-hackim-2020-ledger-donjon-ctf-2020).
- **Truncated LCG state recovery:** High-bit or low-bit leakage from affine recurrences is often just HNP in disguise; write each state as `observed * 2^t + hidden` and solve for the small hidden corrections. See [lattice-and-lwe.md](lattice-and-lwe.md#lcg-and-truncated-output-as-a-lattice-problem-x-mas-ctf-2018-fwordctf-2020).
- **LWE via CVP (Babai):** Construct lattice from `[q*I | 0; A^T | I]`, use fpylll GSO.Mat.babai or CVP.closest_vector to find closest vector, project to ternary {-1,0,1}. Watch for endianness mismatches between server description and actual encoding.
- **Ring-LWE / Module-LWE recognition:** Polynomial or negacyclic structure often looks scary but many CTFs weaken it with tiny coefficients, buggy representations, or enough leakage to flatten back into plain LWE. See [lattice-and-lwe.md](lattice-and-lwe.md#ring-lwe--module-lwe-recognition-notes-plaidctf-2016-dicectf-2022).
- **Orthogonal lattices:** Hidden subset or hidden subspace problems may need you to recover an orthogonal lattice first, then reconstruct the actual binary or short basis from its complement. See [lattice-and-lwe.md](lattice-and-lwe.md#orthogonal-lattices-hssp--ahssp-style-recovery-zer0pts-ctf-2022).
- **LLL for approximate GCD:** fpylll LLL.reduction (Sage Matrix(ZZ).LLL() fallback in details) — short vector in lattice reveals hidden factors
- **Subset sum / knapsack:** Binary knapsack and low-density subset-sum instances are still classic lattice territory; build the standard basis and look for a reduced row with a zero final coordinate. See [lattice-and-lwe.md](lattice-and-lwe.md#subset-sum--knapsack-via-lattice-reduction-hitcon-ctf-2017-backdoorctf-2023).
- **Multi-layer challenges:** Geometry → subspace recovery → LWE → AES-GCM decryption chain

See [advanced-math.md](advanced-math.md) for worked LWE solving code and [lattice-and-lwe.md](lattice-and-lwe.md) for attack selection, embeddings, and failure-mode triage.

## ZKP & Constraint Solving

- **ZKP cheating:** For impossible problems (3-coloring K4), find hash collisions or predict PRNG salts
- **Graph 3-coloring:** `nx.coloring.greedy_color(G, strategy='saturation_largest_first')`
- **Z3 solver:** BitVec for bit-level, Int for arbitrary precision; BPF/SECCOMP filter solving
- **Garbled circuits (free XOR):** XOR three truth table entries to recover global delta
- **Bigram substitution:** OR-Tools CP-SAT with automaton constraint for known plaintext structure
- **Trigram decomposition:** Positions mod n form independent monoalphabetic ciphers
- **Shamir SSS (deterministic coefficients):** One share + seeded RNG = univariate equation in secret
- **Race condition (TOCTOU):** Synchronized concurrent requests bypass `counter < N` checks
- **Groth16 broken setup (delta==gamma):** Trivially forge: A=alpha, B=beta, C=-vk_x. Always check verifier constants first
- **Groth16 proof replay:** Unconstrained nullifier + no tracking = infinite replays from setup tx
- **DV-SNARG forgery:** With verifier oracle access, learn secret v values from unconstrained pairs, forge via CRS entry cancellation
- **Shamir SSS reused polynomial coefficients:** When same random coefficients are used for every secret byte, subtracting shares cancels all randomness, leaving only plaintext differences. See [zkp-and-advanced.md](zkp-and-advanced.md#shamir-secret-sharing-with-reused-polynomial-coefficients-polictf-2017).

See [zkp-and-advanced.md](zkp-and-advanced.md) for full code examples and solver patterns.

## Modern Cipher Attacks (Additional)

- **Affine over composite modulus:** `c = A*x+b (mod M)`, M composite (e.g., 65=5*13). Chosen-plaintext recovery via one-hot vectors, CRT inversion per prime factor. See [modern-ciphers.md](modern-ciphers.md#affine-cipher-over-composite-modulus-nullcon-2026).
- **Custom linear MAC forgery:** XOR-based signature linear in secret blocks. Recover secrets from ~5 known pairs, forge for target. See [modern-ciphers.md](modern-ciphers.md#custom-linear-mac-forgery-nullcon-2026).
- **Manger oracle (RSA threshold):** RSA multiplicative + binary search on `m*s < 2^128`. ~128 queries to recover AES key.
- **AES key recovery via byte-by-byte zeroing oracle:** Integer overflow in key slot indexing allows selective byte zeroing; brute-force one byte at a time (256 per byte, 4096 total). See [modern-ciphers.md](modern-ciphers.md#aes-key-recovery-via-byte-by-byte-zeroing-oracle-confidence-ctf-2017).

## Introspective CRC via GF(2) Linear Algebra

Self-referential CRC: find ASCII string whose CRC equals itself. CRC is linear over GF(2), so the constraint becomes a solvable linear system. Free variables chosen for printable ASCII range. See [advanced-math.md](advanced-math.md#introspective-crc-via-gf2-linear-algebra-google-ctf-2017).

## CBC Padding Oracle Attack

Server reveals valid/invalid padding → decrypt any CBC ciphertext without key. ~4096 queries per 16-byte block. Use PadBuster or `padding-oracle` Python library. See [modern-ciphers.md](modern-ciphers.md#cbc-padding-oracle-attack).

## Bleichenbacher RSA Padding Oracle (ROBOT)

RSA PKCS#1 v1.5 padding validation oracle → adaptive chosen-ciphertext plaintext recovery. Query cost depends strongly on oracle strength, ciphertext, and noise; measure it rather than assuming a fixed RSA-2048 query count. See [modern-ciphers.md](modern-ciphers.md#bleichenbacher--pkcs1-v15-rsa-padding-oracle).

## Birthday Attack / Meet-in-the-Middle

n-bit hash collision in ~2^(n/2) attempts. Meet-in-the-middle breaks double encryption in O(2^k) instead of O(2^(2k)). See [modern-ciphers.md](modern-ciphers.md#birthday-attack--meet-in-the-middle).

- **Sponge hash MITM collision:** When sponge rate < state size, uncontrolled state bytes enable MITM — precompute forward encryptions keyed on uncontrolled bytes, search backward for matches. Reduces 2^48 to 2^24. See [modern-ciphers-3.md](modern-ciphers-3.md#sponge-hash-collision-via-meet-in-the-middle-on-partial-state-bkp-2017).

## CRC32 Collision-Based Signature Forgery (iCTF 2013)

CRC32 is linear — append 4 chosen bytes to force any target CRC32, forging `CRC32(msg || secret)` signatures without the secret. See [modern-ciphers.md](modern-ciphers.md#crc32-collision-based-signature-forgery-ictf-2013).

## Blum-Goldwasser Bit-Extension Oracle (PlaidCTF 2013)

Extend ciphertext by one bit per oracle query to leak plaintext via parity. Manipulate BBS squaring sequence to produce valid extended ciphertexts. See [modern-ciphers-2.md](modern-ciphers-2.md#blum-goldwasser-bit-extension-oracle-plaidctf-2013).

## Hash Length Extension Attack

Exploits Merkle-Damgard hashes (`hash(SECRET || user_data)`) — append arbitrary data and compute valid hash without knowing the secret. Use `hashpump` or `hashpumpy`. See [modern-ciphers-2.md](modern-ciphers-2.md#hash-length-extension-attack-plaidctf-2014).

## Compression Oracle (CRIME-Style)

Compression before encryption leaks plaintext via ciphertext length changes. Send chosen plaintexts; matching n-grams compress shorter. Same class as CRIME/BREACH. See [modern-ciphers-2.md](modern-ciphers-2.md#compression-oracle--crime-style-attack-bctf-2015).

## RC4 Second-Byte Bias

RC4's second output byte is biased toward `0x00` (probability 1/128 vs 1/256). Distinguishes RC4 from random with ~2048 samples. See [stream-ciphers.md](stream-ciphers.md#rc4-second-byte-bias-distinguisher-hackover-ctf-2015).

## RSA Multiplicative Homomorphism Signature Forgery

Unpadded RSA: `S(a) * S(b) mod n = S(a*b) mod n`. If oracle blacklists target message, sign its factors and multiply. See [rsa-attacks-2.md](rsa-attacks-2.md#rsa-signature-forgery-via-multiplicative-homomorphism-mma-ctf-2015).

## Common Patterns

- **RSA basics:** `phi = (p-1)*(q-1)`, `d = inverse(e, phi)`, `m = pow(c, d, n)`. See [rsa-attacks.md](rsa-attacks.md) for full examples.
- **XOR:** `from pwn import xor; xor(ct, key)`. See [classic-ciphers.md](classic-ciphers.md) for XOR variants.

## C srand/rand Prediction via ctypes (L3akCTF 2024, MireaCTF)

**Pattern:** Binary uses `srand(time(NULL))` + `rand()` for keys/XOR masks. Python's `random` module uses a different PRNG. Use `ctypes.CDLL('./libc.so.6')` to call C's `srand(int(time()))` and `rand()` directly, reproducing the exact sequence. See [prng.md](prng.md#c-srandrand-synchronization-via-python-ctypes) for XOR decryption examples and timing tips.

## V8 XorShift128+ (Math.random) State Recovery

**Pattern:** V8 JavaScript engine uses xs128p PRNG for `Math.random()`. Given 5-10 consecutive outputs of `Math.floor(CONST * Math.random())`, recover internal state (state0, state1) with Z3 QF_BV solver and predict future values. Values must be reversed (LIFO cache). Tool: `d0nutptr/v8_rand_buster`. See [prng.md](prng.md#v8-xorshift128-state-recovery-mathrandom-prediction).

## MT State Recovery from Float Outputs (PHD CTF Quals 2012)

**Pattern:** Server exposes `random.random()` floats. Standard untemper needs 624 × 32-bit integers, but floats yield only ~8 usable bits each. A precomputed GF(2) magic matrix (`not_random` library) recovers the full MT state from 3360+ float observations. Use to predict password reset tokens, session IDs, or CSRF tokens derived from `random.random()`. See [prng.md](prng.md#mt-state-recovery-from-randomrandom-floats-via-gf2-matrix-phd-ctf-quals-2012).

## Chaotic PRNG (Logistic Map)

- **Logistic map:** `x = r * x * (1 - x)`, `r ≈ 3.99-4.0`; seed recovery by brute-forcing high-precision decimals
- **Keystream:** `struct.pack("<f", x)` per iteration; XOR with ciphertext

See [prng.md](prng.md#logistic-map--chaotic-prng-seed-recovery-bypass-ctf-2025) for full code.

## SPN S-box Intersection Attack

Divide-and-conquer SPN key recovery: attack each S-box position independently, intersect valid key candidates across multiple plaintext-ciphertext pairs. Reduces exponential key space to independent sub-key searches. See [modern-ciphers-3.md](modern-ciphers-3.md#spn-cipher-partial-key-recovery-via-s-box-intersection-sharifctf-7-2016).

## Useful Tools

- **Python:** `pip install pycryptodome z3-solver sympy gmpy2`
- **SageMath (optional fallback):** `sage -python script.py` — only for collapsed Sage alternatives
- **RsaCtfTool:** `python RsaCtfTool.py -n <n> -e <e> --uncipher <c>` — automated RSA attack suite (tries Wiener, Hastad, Fermat, Pollard, and many more)
- **quipqiup.com:** Automated substitution cipher solver (frequency + word pattern analysis)

## Learned rules (agent-maintained)

Before a matching task, read `../training/lessons/ctf-crypto/lessons.md` if present.
Append only eligible evidence-linked rules under the [learning protocol](../training/LESSONS.md); this entire section is limited to 60 lines.
- For RSA with a small exponent and a padded plaintext only a few multiples above n, iterate k and take the exact e-th root of c + k*n instead of factoring n. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-24-rsa-small-exponent-with-a-few-modulus-wraps---rsa-small-exponent-with-a-few-modulus-wraps)
- If RSA gives p+q and n, compute phi=n-(p+q)+1, invert e modulo phi, and decrypt c; factoring is unnecessary. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-24-rsa-decryption-from-the-sum-of-the-primes---rsa-decryption-from-the-sum-of-the-primes)
- For repeating-key ciphers with multiple intercepted messages, align each message to key position 0 before combining column statistics; concatenating them shifts the key phase. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-24-vigenere-multi-message-key-alignment---vigenere-multi-message-key-alignment)
- Fingerprint a deterministic stream-cipher oracle by encrypting a long repeated plaintext: the ciphertext period reveals the keystream, and a second plaintext distinguishes additive from XOR encryption. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-24-deterministic-stream-cipher-keystream-period-recovery---deterministic-stream-cipher-keystream-period-recovery)
- When an unauthenticated CBC token's first block must become a target value but the original is unknown, try delta = each known candidate XOR target against the IV; only the true source value reaches the target. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-cbc-iv-delta-enumeration-for-an-unknown-first-block---cbc-iv-delta-enumeration-for-an-unknown-first-block)
- When splicing an ECB-encrypted JSON cookie's final field, put the value, closing brace, and trailing spaces in one block and append a separate full PKCS#7 padding block; the original last block's padding will not survive the splice. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-ecb-final-field-splice-needs-a-separate-padding-block---ecb-final-field-splice-needs-a-separate-padding-block)
- When a CTR service uses the same key and nonce across messages and its counter keeps incrementing instead of resetting, recover the shifted keystream windows from a known prefix at each message's start and use the overlapping map to decrypt the earlier ciphertext. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-ctr-counter-increment-shifts-keystream-for-sliding-known-pla---ctr-counter-increment-shifts-keystream-for-sliding-known-plaintext)
- For a custom key exchange, express the shared secret in terms of the published values; if private keys are only used modulo p, the secret may collapse to a public product and make the exchange breakable. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-custom-key-exchange-shared-secret-collapses-to-public-values---custom-key-exchange-shared-secret-collapses-to-public-values)
- For complex/Gaussian-integer RSA with a factored modulus, invert the exponent modulo the unit-group order of Z[i] modulo p^k (p^(2(k-1))(p^2-1) or p^(2(k-1))(p-1)^2 by p mod 4), then apply the complex power map. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-decrypt-complex-rsa-with-the-unit-group-order---decrypt-complex-rsa-with-the-unit-group-order)
- When one RSA factor is a deterministic nondecreasing digit transform of the other, binary-search the factor using n = p*q as the comparator, verify the transform, then decrypt with phi. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-binary-search-a-factor-derived-by-a-monotonic-digit-transfor---binary-search-a-factor-derived-by-a-monotonic-digit-transform)
- If RSA exposes small-exponent encryptions of d and phi, use e*d - 1 = k*phi for small k to write d in terms of phi, substitute into the encrypted-d equation, and take the polynomial gcd with the encrypted-phi equation modulo n to recover phi, then factor n from p+q = n - phi + 1. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-recover-rsa-phi-from-encrypted-d-and-phi-with-a-small-expone---recover-rsa-phi-from-encrypted-d-and-phi-with-a-small-exponent)
- When a hint gives a high-precision approximation to sqrt(p)+sqrt(q), derive an approximate q, treat delta = q_approx - q as a small root of a linear polynomial modulo q, and use Howgrave-Graham/Coppersmith with beta = 0.5 to recover delta; then factor n. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-coppersmith-recovers-a-factor-from-a-scaled-square-root-hint---coppersmith-recovers-a-factor-from-a-scaled-square-root-hint)
- If c = x^(odd+b) * r^(even) mod n, x is a non-residue modulo a factor p, and r is coprime to p, the Legendre symbol of c modulo p equals the exponent parity; factor n, then use the symbol as a one-bit oracle. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-legendre-parity-leaks-a-flag-bit-behind-a-square-mask---legendre-parity-leaks-a-flag-bit-behind-a-square-mask)
- When a service reuses a key and IV across AES modes with full-block CFB (128-bit feedback, not CFB-8 or CFB-64), CFB encryption of all-zero plaintext produces the same AES chain as OFB; use it as a keystream oracle for an OFB-encrypted secret. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-11-25-cfb-with-zero-plaintext-exposes-the-ofb-keystream---cfb-with-zero-plaintext-exposes-the-ofb-keystream)
- For an Enigma key sheet, parse reflector, rotors including Beta/Gamma, positions, rings, and plugboard; use M4 for thin reflectors or Greek rotors and validate with a known vector and coherent plaintext. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-03-enigma-m4-key-sheet-parsing-with-corrected-ciphertext---enigma-m4-key-sheet-parsing-with-corrected-ciphertext)
- For a digit string encoding alternating bit runs, decode with the hinted first bit, group eight bits per byte, and require printable ASCII; for a bottom-read rail fence, fill rails bottom-to-top. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-03-bottom-up-rail-fence-and-first-run-zero-rle-bitstream---bottom-up-rail-fence-and-first-run-zero-rle-bitstream)
- For continued-fraction attacks, initialize convergents as (0,1,1,0) and validate the exact code path used on the target against a synthetic known-answer instance; swapped initialization fails silently while a separate copy can pass. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-04-wiener-convergent-recurrence-must-be-validated-on-the-target---wiener-convergent-recurrence-must-be-validated-on-the-target)
- For a truncated affine LCG with a large multiplier, use the direct-power CVP lattice (rows m*e_i plus (a^i mod m,1), target from the high-bit readings) rather than the local-difference basis, whose z[i+1]-a*z[i] coordinates are not short. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-04-truncated-lcg-seed-recovery-via-direct-power-cvp---truncated-lcg-seed-recovery-via-direct-power-cvp)
- When an ECB suffix oracle bills per 16-byte block, packing up to floor(max_note/16) candidate blocks per note saves requests and note budget but not charged blocks; narrow guesses to the secret's observed alphabet to cut ~257 blocks per byte to ~33 for English bytes. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-04-block-metered-ecb-suffix-oracle-with-alphabet-batching---block-metered-ecb-suffix-oracle-with-alphabet-batching)
- For two added MT19937 streams, trailing 1-bits of each sum give carry-free GF(2) equations; model CPython in-place twist exactly and predict both 624-word blocks. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-23-carry-linear-gf2-state-recovery-for-two-added-mt19937-stream---carry-linear-gf2-state-recovery-for-two-added-mt19937-streams)
- When an RSA verifier compares only the leading bytes of short-hash signatures, combine known signatures multiplicatively and run a 4-list Wagner search on fractional base-256 logs. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-23-multiplicative-subset-product-forgery-for-short-hash-rsa-sig---multiplicative-subset-product-forgery-for-short-hash-rsa-signatures)
- When a verifier commits to an RSA modulus only via CMAC under a public or known key, forge a prime modulus with the target tag by inverting the final CBC-MAC block, then sign the challenge with d = e^{-1} mod (n-1). [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-known-key-cmac-forgery-forges-an-rsa-public-modulus---known-key-cmac-forgery-forges-an-rsa-public-modulus)
- For a Paillier MTA oracle that exposes p,q and beta*G while returning E(m*s+beta), choose m=floor(n/M) so D=M*(beta_pub-y*G+m*Q)-n*Q=(M*q-s)*(n*G) is a bounded DLP for s mod M; combine several 44-bit moduli by CRT and solve one quotient DLP, then verify s*G=Q. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-paillier-mta-oracle-leaks-secret-residues-via-bounded-dlp-an---paillier-mta-oracle-leaks-secret-residues-via-bounded-dlp-and-crt)
- For bcrypt-4.2.0 Merkle node hashes, first test 72-byte truncation: a 99-byte left/right/value string commits to only 4 bcrypt-base64 chars of the value hash (24 bits), so find a ~2^12-per-side birthday collision between a small deposit value and a large claimed value, forge the proof with EMPTY_NODE_HASH siblings, and use a recoverable ECDSA signature selecting the deposited public key x to withdraw the claimed value. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-bcrypt-72-merkle-node-truncation-enables-a-24-bit-birthday-p---bcrypt-72-merkle-node-truncation-enables-a-24-bit-birthday-proof-forgery)
- For reduced-round ChaCha ciphers, map state-word reach first: with one quarter round on (0,4,8,12) and zero constants, nonce words 13..15 only reach keystream bytes 52..63, so the first 44 bytes depend only on the counter; invert out0=rotl12(state8+rotl16(counter)) from a known plaintext prefix and verify the decrypted flag against the oracle. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-one-round-chacha-counter-recovery-decrypts-short-ciphertext---one-round-chacha-counter-recovery-decrypts-short-ciphertext-without-the-nonce)
- For an LWE oracle that leaks absolute error magnitudes with unknown plus-or-minus one signs, eliminate s from A s + diag(mag) t = b mod q using an invertible n-row submatrix, then solve the dense q-ary coset for the sqrt(m)-norm sign vector with a Kannan-embedding CVP and LLL; verify all rows and submit s. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-path-prefix-oracle-plus-signed-lwe-error-magnitudes-falls-to---path-prefix-oracle-plus-signed-lwe-error-magnitudes-falls-to-q-ary-cvp)
- When an AES-like cipher looks standard at block size, test long messages for a ShiftRows negative-index read plus cycled round-key XOR: tail bytes become independent 10-S-box chains and duplicated final bytes reveal round-key differences; use chosen lengths for full lane codebooks, peel chains with a 2^24 three-key MITM table and relative-signature matching, then propagate round-key bytes through the AES key schedule. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-aes-shiftrows-negative-index-plus-cycled-key-xor-exposes-rou---aes-shiftrows-negative-index-plus-cycled-key-xor-exposes-round-key-tails)
- For a 16-round Khafre-style cipher with public S-boxes, run a Biham-Shamir differential: collect chosen-plaintext structures, filter with ROT16 round-10 S-box byte relations for rare right pairs, recover subkey bytes from several right-pair groups, brute-force the last byte, verify on oracle pairs, then invert the target ciphertext. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-16-round-khafre-falls-to-a-low-probability-differential-with---16-round-khafre-falls-to-a-low-probability-differential-with-oracle-pairs)
- For a forged Fiat-Shamir proof whose challenge can be ground to a congruence, choose trivial commitment parameters and degenerate witnesses that remove exponentiations from verification, then grind with batched Jacobian additions plus batch inversion and cache the modulus setup. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-25-trivial-ring-pedersen-and-degenerate-rddh-proofs-speed-up-an---trivial-ring-pedersen-and-degenerate-rddh-proofs-speed-up-an-mpc-cmp-share-leak)
- When a Paillier verifier compares only the last 32 bytes of a mod-n decrypted plaintext, raising a known ciphertext to 1+m*2^256 makes verify a threshold oracle on the hidden hash (passes iff t*h < n); recover the hash in 256 queries, then use SHA-256 length extension to forge the parsed username suffix. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-28-paillier-suffix-check-becomes-threshold-oracle-and-length-ex---paillier-suffix-check-becomes-threshold-oracle-and-length-extension)
- When a C GMP service initializes an mpz over a freed malloc buffer, trace its heap reuse: split or alias limbs through result allocations and large mpz_inp_str inputs can place the secret exponent under the guess digit array, so in-place powm leaks the full exponent and E mod ord(g) passes the DLP gate. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-28-gmp-read-only-mpz-over-freed-chunk-makes-exponent-recoverabl---gmp-read-only-mpz-over-freed-chunk-makes-exponent-recoverable)
- If a CMS/X.509 validator indexes trust roots by raw certificate signatureValue bytes, copy the trusted root's signatureValue onto an attacker certificate whose key you control; it can be accepted as a length-1 trust anchor, skipping certificate signature verification, and a CMS signedAttrs signature from the attacker key then passes hashok/signatureok/certok. [Evidence](../training/lessons/ctf-crypto/lessons.md#ctf-crypto-2026-12-28-cms-trust-anchor-keyed-by-signature-bytes-accepts-forged-cer---cms-trust-anchor-keyed-by-signature-bytes-accepts-forged-cert)
