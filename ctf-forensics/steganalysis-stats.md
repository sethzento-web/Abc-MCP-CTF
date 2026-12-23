# Steganalysis Statistics and Detection

Statistical tests that indicate *whether* an LSB-style embedding is likely
present when `zsteg`/`steghide`/ordering guesses are inconclusive. Tests are
heuristics: confirm by extracting the payload and checking its structure.

## Chi-square attack (LSB replacement)

LSB replacement tends to equalize the two values of each pair (2k, 2k+1).
Pool the pixel or channel values and compare observed counts with the expected
equal split:

```python
from collections import Counter

def chi_square(values):
    counts = Counter(values)
    total = 0.0
    for k in range(128):
        n0, n1 = counts.get(2 * k, 0), counts.get(2 * k + 1, 0)
        n = n0 + n1
        if n:
            expected = n / 2
            total += (n0 - expected) ** 2 / expected
            total += (n1 - expected) ** 2 / expected
    return total  # lower = more LSB-like; compare with a clean control
```

- Run per channel on the whole image; much lower values than a clean control
  suggest LSB embedding.
- Blind to encrypted/compressed payloads and to low payload rates.

## RS analysis

- Partition pixels into non-overlapping groups (e.g. 4-tuples).
- Discrimination f = sum |x[i+1] - x[i]|; classify each group as regular (R),
  singular (S), or unstable under the flip masks F1 (toggle LSBs) and F-1
  (inverse flip).
- With no LSB embedding, R and S counts are nearly symmetric between F1 and
  F-1; LSB replacement shifts them. Estimate the payload rate from the shift.
- Works for spatial LSB, not for JPEG DCT or palette tricks.

## JPEG / DCT steganalysis

- DCT histogram and Benford-style checks: F5/JSteg/OutGuess leave non-natural
  histograms and quantization anomalies.
- F5 uses matrix encoding and coefficient shrinkage; test with `stegdetect`
  style checks or a dedicated stego detector.
- JSteg embeds sequentially in non-zero coefficients; look for paired adjacent
  DCT values.
- OutGuess preserves the DCT histogram; try `outguess -r` extraction when a
  passphrase is guessed.
- Double compression and quantization-table anomalies may indicate editing
  rather than stego; check EXIF and thumbnails too.

## Payload-rate hints and tool signatures

- An empty LSB plane, untouched high bitplanes, or a clean image with appended
  data: check `binwalk`, `xxd`, trailers and `exiftool` first.
- `zsteg` enumerates layouts (bits 1-8, MSB/LSB, channel order); `stegsolve`
  lets you inspect bit planes and channel differences visually.
- Steghide-type tools need a passphrase: `steghide info image.jpg` and
  `stegseek image.jpg wordlist.txt` (fast dictionary attack).
- Check format-specific hiding spots: PNG palette-index LSB and unused palette
  entries, alpha channels, BMP bit planes.

## Hidden-text orders to try

- All 8 bit planes; MSB-first vs LSB-first; row vs column order; channel
  permutation (R/G/B/BGR/RGBA); one channel first.
- A 4-byte big-endian length prefix; zlib-compressed payload after extraction;
  UTF-16 text.
- Validate candidates against known structure: magic bytes (`PK`, `\x89PNG`,
  `<!DOCTYPE`, `{}`), language score, or a flag-format match.

## Validation

- Round-trip on a local control image to confirm the tool and settings.
- Keep a positive control (known embedded image) and a negative control
  (untouched) for any statistical threshold.
- Claim a flag only after extracted bytes decode to coherent output; record
  the exact layout and parameters.
