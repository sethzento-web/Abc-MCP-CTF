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
