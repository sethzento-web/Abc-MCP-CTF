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
- Uncertainty: flag came from the writeup, not an independent solve; address was 356 Coventry Road.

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
- Help: 3 (full writeup; true name was Lia Fail, not the English epithet)
- Rules: added 0; merged 0; rejected 1 (no independent verification)
- Uncertainty: second full-writeup OSINT solve in a row; image-search prerequisite is weak.
