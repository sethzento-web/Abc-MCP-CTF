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
