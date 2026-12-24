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

## ctf-osint-2026-12-24-playwright-google-lens-upload-plus-primary-heritage-sources - Playwright Google Lens upload plus primary heritage sources
- Date: 2026-12-24
- Challenge type: OSINT: historical photograph geolocation and identification of a former cinema's current address
- Symptom / obstacle: The JPEG had no EXIF/GPS metadata and showed a period street scene with a footbridge, picket fence, sign and people; the goal was the movie building's name, street address, and suburb, with a note that old records might use a neighboring street number.
- What failed and why: ExifTool and image structure analysis showed no location metadata; text-only searches were too generic and risked chasing writeups; trusting one heritage article's address without checking current listings/maps was risky because street numbering can differ.
- What worked: Used Playwright to open Google Images, click the Search-by-image control, and upload the local JPEG through the file input; Lens identified the old railway station footbridge. A primary local-history article then identified the former cinema (Cambria Hall) opposite the station and its address, and cross-checking current/next-door street number variants against the challenge oracle confirmed acceptable answers.
- Evidence / verification status: verified; observed_output: Playwright file upload to Google Images search-by-image returned a Lens result naming the railway-station footbridge; primary local-history and cinema-archive pages gave the former cinema name and street address; generated candidate flags matched the workspace flags.sha256 oracle (both 46 and 47 street-number forms present).
- Generalizable rule and prerequisites: For a local-image OSINT challenge with no metadata, use a real browser to upload the file to Google Lens (click the camera/search-by-image control, then set the file input), then corroborate the landmark with primary local-history/registry sources instead of relying on text snippets; treat the final street number cautiously because current numbering may differ from older records, and verify candidate forms with the provided checker or hash oracle. Prerequisites: browser automation with file upload, public research allowed, and an answer oracle when available.
- Confirmed helpful uses:
