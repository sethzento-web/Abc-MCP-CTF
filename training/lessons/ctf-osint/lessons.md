# ctf-osint lessons

## ctf-osint-2026-11-25-exact-address-verification-for-osint-flags - Exact address verification for OSINT flags
- Date: 2026-11-25
- Challenge type: OSINT identification of a photographed historic building with an address-format flag
- Symptom / obstacle: The image showed a distinctive castle but no readable address. The flag required street number, exact postal code, city, and region, not just the building name.
- What failed and why: Stopping at the building name or reusing a generic city postal code would produce the wrong flag; the example postal code belonged to a different street.
- What worked: Identified the building as Castillo Brunet from its architecture and comparison with reference images, used the Chilean national monuments page for the street and number (<STREET> <HOUSE_NUMBER>), and used local business/map listings for the exact postal code (<POSTAL_CODE>). Preserved the diacritics in <CITY> and <REGION> and formatted street_number_postalcode_city_region.
- Evidence / verification status: unverified; source files not retained, not re-checked (pre-provenance cycle, audited 2026-11-26); observed_output: The national monuments page and local map listing agreed on <STREET> <HOUSE_NUMBER>, <CITY> del Mar <POSTAL_CODE>, and the address mapped to the challenge's required format; no official judge was available.
- Generalizable rule and prerequisites: For an address-format OSINT flag, identify the building first, then verify street number, exact postal code, city, and region from authoritative and local listings; do not stop at the building name or reuse a generic city postal code, and preserve local diacritics.
- Confirmed helpful uses:

## ctf-osint-2026-12-23-modem-audio-osint-dtmf-first-then-1990s-usenet-bbs-lists - Modem audio OSINT - DTMF first then 1990s Usenet BBS lists
- Date: 2026-12-23
- Challenge type: OSINT from a 1995 tape-backup MP3: identify who a modem was calling in Sydney
- Symptom / obstacle: Only a 248 KB MP3 was given, described as 1995 tape audio with a Sydney number and a modem at the other end; no phone number or name was attached.
- What failed and why: Trying to demodulate the full modem handshake stalled and produced no text; searching without a number gave nothing.
- What worked: Ran a Goertzel DTMF detector on the first 1.7 s and decoded seven digits 3693244; treated it as a 7-digit Sydney number -> +61-2-369-3244, then found three 1995 Usenet signatures advertising HotLine BBS with that number and a 1996 BBS list entry (Hotline, Waverley NSW); the residual 2100 Hz answer tone and FSK handshake only corroborated the modem context.
- Evidence / verification status: verified; observed_output: The DTMF detector returned 3693244 from the seven tone bursts; the +61-2-369-3244 Usenet/BBS matches were independent and the answer derived from the board name was accepted (flag not stored). No outside help beyond public Usenet/BBS research.
- Generalizable rule and prerequisites: For dial-up or BBS audio OSINT, decode DTMF digits with a Goertzel detector first, then search the local number in international format against 1990s Usenet signatures and BBS lists to identify the board; treat the rest of the audio as corroboration rather than spending time demodulating the handshake.
- Confirmed helpful uses:
