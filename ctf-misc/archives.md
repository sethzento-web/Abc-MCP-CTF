# CTF Misc - Archive Tools and Quirks

Archive-handling quirks (zip, unzip, 7z) used as CTF primitives: symlinks, split volumes, traversal, and re-archiving services.

## Table of Contents
- [Split-ZIP Volume Symlink Read Through a 7-Zip Extractor (DUCTF 2025 dualzip)](#split-zip-volume-symlink-read-through-a-7-zip-extractor-ductf-2025-dualzip)

---

## Split-ZIP Volume Symlink Read Through a 7-Zip Extractor (DUCTF 2025 dualzip)

**Pattern (dualzip):** a Flask app stores an upload at `/tmp/<sha256>.zip`, then either runs `unzip -:` in a random directory and returns `zip -y -r <out>.zip <extractdir>`, or runs `7z x -y` and returns `7z a <out>.zip <extractdir>`. Goal: make the returned archive contain the contents of `/flag`.

**Chain:**
1. Upload a small zip to `/unzip` whose entries use `../` (allowed by `unzip -:`) to write `/tmp/<sha>.z01` (filler, 65536 bytes) and a symlink `/tmp/<sha>.z02 -> /flag` beside the predictable upload path; both survive cleanup because they lie outside the random extraction directory.
2. Upload a 3-volume split ZIP (`z01` header + filler, `z02` supplied by the planted symlink, `zip` padding + central directory + EOCD) to `/un7z`. 7-Zip multivolume extraction reads `/flag` through the `.z02` symlink as member `x`'s stored data.
3. The CRC check fails, but 7-Zip keeps the extracted file and the app ignores the exit status; the following `7z a` re-archives `x` into the returned ZIP.

**Key insight:** modern 7-Zip blocks a symlink entry that escapes directly (dangerous-link check) and `zip -y` stores links instead of following them, but multivolume ZIP support (7-Zip >= 16.00, including Alpine p7zip 16.02) resolves external volumes, so a symlink planted by an earlier request becomes a volume whose target is read as file content. Predictable upload paths plus two extractors let one endpoint plant state for the other.

**Verification:** run the proof locally with an absolute marker path and a negative control without the planted volumes; inspect the returned archive for the marker and check the extractor log for `Multivolume = +`, `Volume Index = 2`, `CRC Failed`.
