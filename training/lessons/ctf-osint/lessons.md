# ctf-osint lessons

## ctf-osint-2026-11-25-exact-address-verification-for-osint-flags - Exact address verification for OSINT flags
- Date: 2026-11-25
- Challenge type: OSINT identification of a photographed historic building with an address-format flag
- Symptom / obstacle: The image showed a distinctive castle but no readable address. The flag required street number, exact postal code, city, and region, not just the building name.
- What failed and why: Stopping at the building name or reusing a generic city postal code would produce the wrong flag; the example postal code belonged to a different street.
- What worked: Identified the building as Castillo Brunet from its architecture and comparison with reference images, used the Chilean national monuments page for the street and number (Iberia 104), and used local business/map listings for the exact postal code (2571409). Preserved the diacritics in Viña and Valparaíso and formatted street_number_postalcode_city_region.
- Evidence / verification status: unverified; source files not retained, not re-checked (pre-provenance cycle, audited 2026-11-26); observed_output: The national monuments page and local map listing agreed on Iberia 104, Viña del Mar 2571409, and the address mapped to the challenge's required format; no official judge was available.
- Generalizable rule and prerequisites: For an address-format OSINT flag, identify the building first, then verify street number, exact postal code, city, and region from authoritative and local listings; do not stop at the building name or reuse a generic city postal code, and preserve local diacritics.
- Confirmed helpful uses:
