# ctf-forensics lessons

## ctf-forensics-2026-11-24-timestamp-ordering-of-shuffled-pcap-payload-chunks - Timestamp ordering of shuffled pcap payload chunks
- Evidence / verification status: verified; observed_output: the seven printable payload chunks in timestamp order reconstructed a complete picoCTF flag, while the other fifteen chunks decoded to non-printable bytes
- Promoted to: [zero-sequence timestamp ordering](../../../ctf-forensics/network.md#zero-sequence-pcap-timestamp-ordering)

## ctf-forensics-2026-11-24-jpeg-magic-bytes-replaced-by-literal-escape-text - JPEG magic bytes replaced by literal escape text
- Evidence / verification status: verified; observed_output: After the two-byte patch, file and identify recognized a valid baseline JPEG and the rendered image displayed the challenge text.
- Promoted to: [literal escape JPEG header](../../../ctf-forensics/stego-image.md#literal-escape-text-jpeg-header-repair)

## ctf-forensics-2026-11-24-image-addition-reveals-split-text - Image addition reveals split text
- Evidence / verification status: verified; observed_output: the pixel-wise sum image rendered the flag text, and the recovered value matched the challenge's expected flag
- Promoted to: [pixel-wise image addition](../../../ctf-forensics/stego-image.md#pixel-wise-image-addition-for-split-text)

## ctf-forensics-2026-11-25-reassemble-bittorrent-piece-messages-by-index-and-begin - Reassemble BitTorrent piece messages by index and begin
- Evidence / verification status: verified; observed_output: The reconstruction matched the reference PDF byte-for-byte, rendered 484 pages, and the page-two image contained the flag; the capture-order and wrong-piece-length attempts produced corrupt documents.
- Promoted to: [BitTorrent piece reassembly](../../../ctf-forensics/network.md#bittorrent-peer-wire-piece-reassembly)
- Confirmed helpful uses:
  - 2026-12-22 | practice drill: reassemble TCP segments by sequence with gap and overlap checks | observed_output: placed payloads by sequence offset and passed the drill grader; a synthetic gap and conflicting overlap were rejected and an identical retransmission was dropped

## ctf-forensics-2026-11-25-ole-package-in-docx-exposes-the-payload-via-ole10native - OLE package in DOCX exposes the payload via Ole10Native
- Evidence / verification status: verified; observed_output: The Ole10Native stream contained a base64 value; base64 decoding followed by ROT13 produced a flag-format string with readable words.
- Promoted to: [OLE DOCX Ole10Native](../../../ctf-forensics/office-document-forensics.md#ole-package-in-docx-ole10native)

## ctf-forensics-2026-11-27-jpeg-appended-rar5-base64-fragment-chain - JPEG-appended RAR5 base64 fragment chain
- Evidence / verification status: verified; observed_output: Observed on the real artifact copied to /tmp/ctf: file size 1486942; JPEG EOI ffd9 at 1386393; RAR5 magic 526172211a070100 at 1386395; carved tail 100547 bytes; unrar 7.23 'RAR 5' lists 5 members and extracts all OK; 7z 25.01 prints ERROR Unsupported Method for Flags/A.png,D.docx,F.pdf,G.pptx, Sub items Errors: 4, outputs 0 bytes, stored G.txt (8 bytes) identical; my base64 decodes [flag fragments redacted]; rendered PNG 122x54 RGBA alpha=255 dark bg, 8 glyph segments, string [base64 fragment redacted] -> [flag fragments redacted], only this case yields valid base64; RAR mtimes D 04:05:26.312 < G 04:07:00.979 < F 04:07:36.521 < A 04:09:58.451; reconstruction reproducible; final flag not recorded; no external acceptance check; ordering inferred.
- Promoted to: [JPEG RAR5 fragment chain](../../../ctf-forensics/steganography.md#jpeg-appended-rar5-base64-fragment-chain)

## ctf-forensics-2026-12-01-dissect-cim-exposes-custom-wmi-class-default-payloads - dissect.cim exposes custom WMI class default payloads
- Evidence / verification status: verified; executed_payload: executed dissect.cim and ilspycmd; the parsed repository exposed the event filter/consumer, and the custom class default decoded to a .NET assembly whose decompiled Main contained the base64 flag argument; the flag value was not stored.
- Promoted to: [dissect.cim class defaults](../../../ctf-forensics/windows.md#dissectcim-custom-wmi-class-defaults)

## ctf-forensics-2026-12-02-recover-chrome-saved-passwords-via-dpapi-and-decrypt-veracry - Recover Chrome saved passwords via DPAPI and decrypt VeraCrypt userspace
- Evidence / verification status: verified; observed_output: cryptsetup tcryptDump reported a VeraCrypt v5 AES-XTS header; the userspace decrypt produced a valid FAT32 boot sector and fsstat/fls listed the volume; the extracted invoice image displayed the flag.
- Promoted to: [DPAPI to VeraCrypt userspace](../../../ctf-forensics/disk-and-memory.md#chrome-dpapi-to-veracrypt-userspace-decrypt)

## ctf-forensics-2026-12-03-smb2-upload-carve-and-net-aes-container - SMB2 upload carve and .NET AES container
- Evidence / verification status: verified; observed_output: 1,150 Write records reconstructed a 75,361,952-byte file with zero gaps and overlaps; AES-CBC decryption produced a PK ZIP header and unzip listed the profile; both Chrome Login Data v10 blobs decrypted after the DPAPI masterkey was cracked.
- Promoted to: [SMB2 upload carve](../../../ctf-forensics/network.md#smb2-upload-write-reassembly-and-net-aes)
- Confirmed helpful uses:
  - 2026-12-22 | practice drill: reassemble TCP segments by sequence with gap and overlap checks | observed_output: enforced zero-gap and zero-overlap coverage and passed the drill grader; a synthetic gap and conflicting overlap were rejected

## ctf-forensics-2026-12-03-win7-memory-triage-with-volatility-3-and-shellbags - Win7 memory triage with Volatility 3 and shellbags
- Evidence / verification status: verified; observed_output: Observed: the hash matched; windows.info showed build 7601 x64 and the SOFTWARE hive showed ProductName Windows 7 Ultimate; the shellbag MRU key and unique env-var diff produced single results; netscan and malfind identified the listener and three VadS/RWX PIDs; per-PID memmap strings contained the masked IOC fragments. Platform answer acceptance was not available.
- Promoted to: [Win7 shellbag triage](../../../ctf-forensics/disk-and-memory.md#win7-memory-triage-with-volatility-3-and-shellbags)

## ctf-forensics-2026-12-03-usbpcap-bulk-transfer-zip-carving - USBPcap bulk-transfer ZIP carving
- Evidence / verification status: verified; observed_output: the carved archive tested clean and yielded a pcap with the hinted 4,588 packets; the downstream ICMP chat, stream reassembly, and binary run produced the final output, confirming the first file was recovered intact.
- Promoted to: [USBPcap ZIP carving](../../../ctf-forensics/peripheral-capture.md#usbpcap-bulk-transfer-zip-carving)

## ctf-forensics-2026-12-03-layered-jpeg-stego-with-morse-steghide-and-watermark - Layered JPEG stego with Morse steghide and watermark
- Evidence / verification status: verified; observed_output: each extracted archive tested clean, the steghide payload opened with the decoy passphrase, the watermark passphrase opened the inner ZIP, and the final archive decrypted to the flag file.
- Promoted to: [layered JPEG steghide chain](../../../ctf-forensics/steganography.md#layered-jpeg-morse-steghide-watermark-chain)

## ctf-forensics-2026-12-03-decrypt-winrm-powershell-remoting-from-a-pcap-with-the-ntlmv - Decrypt WinRM PowerShell remoting from a pcap with the NTLMv2 session key
- Evidence / verification status: verified; observed_output: All 783 request/response pairs of the main WinRM session unwrapped with zero MIC failures after the corrected key derivation. The decrypted CLIXML showed the command sequence (recon, registry hive saves, chunked file downloads, cd to Desktop, note creation) and the corresponding outputs, including a denied SECURITY hive save; the flag-shaped note content was recovered but is not stored here.
- Promoted to: [WinRM NTLM unseal](../../../ctf-forensics/network-advanced.md#winrm-ntlm-session-key-unsealing)

## ctf-forensics-2026-12-04-pcap-cookie-chunks-with-hex-xor-and-base64-layers - PCAP cookie chunks with hex XOR and base64 layers
- Evidence / verification status: verified; observed_output: the regenerated capture yielded six cookie chunks; the hex, XOR 0x07, base64 chain produced a flag-format plaintext identical to the generator fixture, while tshark http.cookie extraction returned nothing and per-frame tcp.payload extraction recovered all chunks
- Promoted to: [cookie chunk XOR chain](../../../ctf-forensics/network-advanced.md#cookie-chunk-hex-xor-base64-pcap)

## ctf-forensics-2026-12-04-tar-pax-user-hex-rows-as-bitmap-text - Tar PAX user hex rows as bitmap text
- Evidence / verification status: verified; observed_output: Rendering the 124-bit rows in mtime order produced legible text lines for all three usernames; width 128 and physical order yielded noise, and each recovered line matched the 12-row text band.
- Promoted to: [tar PAX bitmap rows](../../../ctf-forensics/stego-advanced.md#tar-pax-user-hex-bitmap-rows)

## ctf-forensics-2026-12-04-dns-exfil-stager-chain-with-png-sampled-key-and-time-seeded - DNS exfil stager chain with PNG-sampled key and time-seeded PRNG
- Evidence / verification status: verified; observed_output: observed_output: the DHCP hostname reproduced the stage-2 MD5 gate; both pyc loader stages decrypted and disassembled; the 128-point palette sampling produced a 32-byte value; the brute-forced seed regenerated the exact transmitted nonce; zlib.crc32(ciphertext) matched the e- trailer; unzip -t passed and the extracted ledger contained the flag (not stored).
- Promoted to: [DNS stager PNG/PRNG](../../../ctf-forensics/network-advanced.md#dns-exfil-stager-with-png-key-and-time-seeded-prng)

## ctf-forensics-2026-12-05-fat32-zeroed-chain-deleted-file-reconstruction - FAT32 zeroed-chain deleted-file reconstruction
- Evidence / verification status: verified; observed_output: Observed 428 nonzero free clusters matching the two deleted files' combined cluster count; reconstructed two deleted JPEGs of 183,860 and 35,176 bytes; both decoded in Pillow and ImageMagick identify, with EOI located at 183,858 and 35,174 respectively; the FAT1 and FAT2 entries at the deleted start clusters were zero.
- Promoted to: [FAT32 zeroed-chain reconstruction](../../../ctf-forensics/disk-recovery.md#fat32-zeroed-chain-deleted-file-reconstruction)

## ctf-forensics-2026-12-05-xlsm-veryhidden-worksheet-recovery - XLSM veryHidden worksheet recovery
- Evidence / verification status: verified; observed_output: xl/workbook.xml marked the target sheet state=veryHidden, and the matching worksheet XML contained the off-ledger SPV entity, jurisdiction, authorization reference, status, and allocation value.
- Promoted to: [XLSM veryHidden sheet](../../../ctf-forensics/office-document-forensics.md#xlsm-veryhidden-worksheet-recovery)

## ctf-forensics-2026-12-05-vim-persistent-undo-recovers-lock-time-buffer-state - Vim persistent undo recovers lock-time buffer state
- Evidence / verification status: verified; observed_output: The reconstructed three-part value completed the vault's scrypt work factor and passed AES-256-GCM authentication, decrypting the vault on the first attempt; the plaintext identified the final challenge and its flag (not stored). The v1 calibration vault also decrypted with its preceding undo state, producing a decoy flag (not stored). The collected live file and the active undo branch held different codename and draft values from the state that worked.
- Promoted to: [Vim persistent undo](../../../ctf-forensics/linux-forensics.md#vim-persistent-undo-lock-time-state)

## ctf-forensics-2026-12-05-rendered-pdf-glyphs-beat-text-extraction-when-fonts-remap - Rendered PDF glyphs beat text extraction when fonts remap
- Evidence / verification status: verified; observed_output: Four renderers agreed on the visible word; pdftotext and the content stream gave a different word at the same position; the rendered word was the one required for the vault passphrase that completed scrypt and decrypted the vault on the first attempt (flag not stored).
- Promoted to: [PDF glyph counterexample](../../../ctf-forensics/steganography.md#rendered-pdf-glyphs-vs-text-extraction)

## ctf-forensics-2026-12-05-firefox-metamask-srp-from-createnewvaultandrestore-structure - Firefox MetaMask SRP from createNewVaultAndRestore structured clone
- Evidence / verification status: verified; accepted_submission: The quiz service accepted the extension name, first-visit epoch, extension UUID, account name, SRP, miner binary path, Monero address and image text, then returned its flag.
- Promoted to: [MetaMask SRP structured clone](../../../ctf-forensics/linux-forensics.md#firefox-metamask-srp-structured-clone-recovery)

## ctf-forensics-2026-12-05-deleted-webp-rebuilt-from-noncontiguous-page-cache-pages - Deleted WebP rebuilt from noncontiguous page-cache pages
- Evidence / verification status: verified; accepted_submission: The reconstructed image text was the final quiz answer and the service returned its flag.
- Promoted to: [WebP page-cache rebuild](../../../ctf-forensics/disk-advanced.md#deleted-webp-from-noncontiguous-page-cache-pages)

## ctf-forensics-2026-12-07-udp-checksum-and-ip-id-ordering-for-salted-dns-exfil - UDP checksum and IP ID ordering for salted DNS exfil
- Date: 2026-12-07
- Challenge type: Pcap network forensics with DNS TXT exfiltration, OpenSSL AES-CBC, and faint text hidden in an image
- Symptom / obstacle: The TXT labels decoded to uniform random 30-byte chunks, frame order and timestamps were deliberately jittered, and many decoy queries reused the same sequencing metadata, so neither time nor capture order recovered the stream; the key and the final readable text were also hidden in non-obvious channels.
- What failed and why: Sorting chunks by timestamp, frame number, DNS transaction ID, source port, or label; standard base32 bit-order and affine alphabet variants; common ciphers with the obvious keys; treating every main TXT query as genuine; raw LSB and per-bit-plane rendering of the recovered image.
- What worked: One decoded chunk began with Salted__ and an 8-byte salt, anchoring the start of an OpenSSL file. Checking UDP checksums separated real packets from spoofed copies: exactly one valid-checksum packet existed for each IP ID offset 0..247, while 300 decoys had invalid checksums. IP ID was the sequence number (base value plus index). A lone 26-character label was the short final chunk (16 bytes) needed to make the OpenSSL ciphertext a whole number of AES blocks. The passphrase came from the payload-length channel of ICMP echo requests, whose lengths spelled a leetspeak instruction. PBKDF2-HMAC-SHA256 with 10000 iterations and AES-256-CBC decrypted the stream; the correct KDF was identified by testing candidates against the known first plaintext block (PNG signature plus IHDR length and type). The resulting PNG had valid IHDR, IDAT and IEND CRCs, and fitting and subtracting a low-order per-channel 2D polynomial left a residual in which the embedded flag text was legible.
- Evidence / verification status: verified; observed_output: the valid-checksum chunks ordered by IP ID plus the short final label formed a complete OpenSSL salted stream; AES-256-CBC decryption produced a 7430-byte PNG whose IHDR, IDAT and IEND CRCs all passed and which Pillow opened as a 1000x200 RGB image; polynomial residual rendering of the green channel made the flag text legible. The flag value is not stored.
- Generalizable rule and prerequisites: In a metadata-jittered pcap whose chunks look random, treat valid UDP checksums as the honest-packet filter, read the sequence from the IP ID, and recognize a decoded Salted__ header as an OpenSSL file whose passphrase may arrive through another covert channel; confirm the cipher and KDF against a known plaintext file header before full decryption, and reveal faint text over a smooth image gradient by subtracting a per-channel low-order 2D polynomial fit.
- Confirmed helpful uses:

## ctf-forensics-2026-12-07-ext4-file-slack-openssl-blobs-keyed-by-xattr-suffixes-and-de - Ext4 file slack OpenSSL blobs keyed by xattr suffixes and deleted-file words
- Date: 2026-12-07
- Challenge type: Ext4 disk-image forensics with deleted files, user xattrs, and data past i_size
- Symptom / obstacle: Visible text, strings output, and per-file hex fillers looked innocuous; the payload sat in the unused tail of each file's last 1 KiB block, the passphrase halves were split between deleted captcha PNGs and user xattr values, and only one of the candidate word/suffix pairings decrypted a blob.
- What failed and why: Treating the visible hex fillers as ciphertext or key material; concatenating obvious candidate tokens under EVP_BytesToKey and PBKDF2 default iteration counts; assuming every word/suffix combination would unlock a message; 3DES/Blowfish trials failed silently because the EVP IV length used was 16 bytes instead of 8; padding-only checks produced about the expected false-positive rate (roughly one per 256 trials) and had to be filtered by printable plaintext.
- What worked: icat recovered the deleted PNGs and their captcha words; debugfs ea_list exposed user.suffix values on the containing directories; reading each file's raw 1 KiB block with dd beyond i_size (icat truncates at i_size) exposed a 64-byte Salted__+salt+48-byte-ciphertext blob; PBKDF2-HMAC-SHA256 with 100000 iterations and AES-256-CBC decrypted the single fitting word+suffix passphrase; the plaintext was a flag-format taunt calling the xattr path a decoy, and five sibling blobs stayed undecrypted under extensive paired-token candidates.
- Evidence / verification status: verified; observed_output: observed_output: six 300-byte ext4 files each carried a 64-byte Salted__ blob at block offset 300; one blob decrypted under PBKDF2-HMAC-SHA256 100000 plus AES-256-CBC with a deleted-image captcha word joined by an underscore to an xattr suffix, producing a flag-format plaintext (value not stored); five sibling blobs produced no valid printable plaintext under the same scheme with all tested pairings.
- Generalizable rule and prerequisites: On an ext4 image, inspect each file's last allocated block beyond i_size for appended OpenSSL blobs by dumping the raw block (icat stops at i_size), enumerate user.* xattrs with debugfs ea_list, and when one recovered blob decrypts with an obvious token pair, treat its message as possible bait: test the remaining blobs under the same KDF/cipher and record which pair actually fits. Prerequisites: identify the OpenSSL KDF and cipher (iteration count included) and confirm candidates against readable plaintext or padding.
- Confirmed helpful uses:

## ctf-forensics-2026-12-08-gzip-member-mtime-tag-and-banner-key-openssl-locks - Gzip member MTIME tag and banner-key OpenSSL locks
- Date: 2026-12-08
- Challenge type: Multi-member gzip forensics with gzip-header stego, ASCII-art banner keys, and OpenSSL AES-CBC locks
- Symptom / obstacle: gunzip prints a short log and abandons the file at a PAD! gap that is not part of any gzip member; the meaningful members and five OpenSSL Salted__ blobs are spread across FEXTRA and FCOMMENT fields, the passphrase is not the banner text alone, and one banner glyph can be misread as a letter instead of a digit.
- What failed and why: Treating each banner string as the full passphrase under default or 10000-iteration KDFs; reading the cache banner glyph as lowercase s instead of digit 5; ignoring the MTIME low bytes and the members after the PAD! gap; trying noise-dot, log-number, and deflate-metadata stego; accepting the first decrypted flag-format message without testing the sibling blobs.
- What worked: Parsed all nine gzip members, including the three after the PAD! gap, and extracted the five Salted__ blobs from four FEXTRA CT subfields and the access.log FCOMMENT. The six main members' MTIME low bytes were 0x11,0x22,0x33,0x44,0x55,0x66, forming an index, while the three unmarked ~a/~b/~c members carried low bytes c7,e4,1a that formed the hidden tag. The three ASCII-art banners supplied 12-character keys; the cache banner's third glyph had to be the digit 5, not lowercase s. The accepted passphrase format was <banner>-<tag>; PBKDF2-HMAC-SHA256 with 100000 iterations plus AES-256-CBC decrypted the z.idx blob to the real flag and the access.log comment blob to a bait message, while the other three blobs did not open under the tested keys.
- Evidence / verification status: verified; observed_output: The OpenSSL CLI command with the cache banner string, the hidden MTIME tag, PBKDF2-HMAC-SHA256 100000 and AES-256-CBC decrypted the z.idx blob to flag-format text and the comment blob to a bait plaintext; the MTIME low bytes were read directly from the nine gzip headers. Flag values are not stored.
- Generalizable rule and prerequisites: In a multi-member gzip artifact that gunzip abandons at a non-gzip gap, parse the hidden members, compare the MTIME low bytes of marked and unmarked members to recover a hidden tag, and try OpenSSL PBKDF2/AES-CBC passphrases of the form <extracted-key>-<tag>; validate ambiguous ASCII-art glyphs against a lock that decrypts to a known or bait plaintext.
- Confirmed helpful uses:
  - 2026-12-08 | blank.png palette-PNG locks: transfer of the marked/unmarked low-byte tag technique to private PNG chunks | observed_output: Sorting the eight private tgC chunks by their internal numbers and taking the low bytes of the a-marked chunks produced the tag 9c2e7a exactly as the gzip lesson's marked/unmarked MTIME-low-byte rule suggested; token-tag PBKDF2-SHA256-100000 + AES-256-CBC then decrypted the real ciPh lock to flag-format text (value not stored).

## ctf-forensics-2026-12-08-concatenated-palette-pngs-with-pixel-index-text-and-tag-keye - Concatenated palette PNGs with pixel-index text and tag-keyed OpenSSL locks
- Date: 2026-12-08
- Challenge type: PNG steganography: concatenated PNG streams after IEND, palette-index pixel text, tEXt/zTXt tags, private ciPh chunks carrying OpenSSL salted blobs
- Symptom / obstacle: The file renders as a plain gray rectangle; a normal viewer stops at the first IEND and shows nothing useful. The real text is only visible when the palette indices are treated as binary ink, and the six OpenSSL locks sit in text and private chunks with no obvious key labels.
- What failed and why: Trusting the first IEND or the rendered colors (palette entries differ by one unit and look uniform); treating the visible hex insert as ciphertext; assuming the first fitting ticket pairing unlocked the real flag without checking its taunt; decrypting the other ciPh locks with suffixes built from ticket/description keywords, description text or decoded blob, palette colors and whole PLTE data, tgC 16-bit values and ordering, chunk lengths/offsets/CRCs, salts, hashes, index numbers, and word permutations (all under the confirmed KDF).
- What worked: Parsing every PNG signature and chunk stream in the file exposed three concatenated PNGs. Decompressing each IDAT and rendering palette indices 0/1 as ink revealed three 12-char tokens (one per stream). The file's tEXt Ticket tag and zTXt Description tag plus five private ciPh chunks produced six Salted__ blobs. The single fitting password, formed as token + '-' + the ticket tag value, decrypted the zTXt lock with PBKDF2-HMAC-SHA256 with 100000 iterations and AES-256-CBC into a flag-format plaintext that taunts that the ticket text was bait; the remaining ciPh locks stayed closed under the extensive tested suffix space.
- Evidence / verification status: verified; observed_output: observed_output: three concatenated PNG streams parsed from one 1869-byte file; six 64-byte Salted__ blobs extracted; exactly one blob decrypted with a pixel-index token joined by a hyphen to the tEXt ticket value under PBKDF2-HMAC-SHA256 100000 plus AES-256-CBC, yielding a flag-format plaintext (value not stored); all other tested password families produced no readable plaintext.
- Generalizable rule and prerequisites: In a PNG that looks blank, scan for additional PNG signatures after the first IEND, parse each stream separately, and render palette-index bytes as binary ink because the colors are only a lookup; when text tags or private chunks carry Salted__ blobs, enumerate pixel-found tokens and tag values as password pairs and test them with PBKDF2-HMAC-SHA256-100000 plus AES-256-CBC (and EVP/cipher fallbacks), treating a single fitting flag-format taunt as a candidate flag while confirming sibling blobs remain closed. Prerequisite: chunk CRCs and zlib streams must validate so the parsed tokens/blobs are authentic.
- Confirmed helpful uses:

## ctf-forensics-2026-12-08-marked-low-byte-tag-from-private-chunk-numbers-after-a-bait - Marked low-byte tag from private chunk numbers after a bait tag
- Date: 2026-12-08
- Challenge type: Concatenated palette PNGs with pixel-index tokens, private numeric chunks, and OpenSSL locks keyed by token-tag pairs
- Symptom / obstacle: The visible text tag (Ticket) produced only a self-described bait plaintext, and none of the obvious tag representations, palette values, metadata, or hashes opened the remaining locks. The real tag was not stored as a string; it had to be derived from the private chunk structure.
- What failed and why: Using the visible ticket value or the Description keyword/text/decoded blob as the suffix; using palette colors, whole PLTE bodies, tRNS, chunk lengths/offsets/CRCs, salts, hashes, or index numbers; concatenating the private chunk values or their high bytes; accepting the bait taunt as the final flag.
- What worked: The stream carried eight private tgC chunks, each a 2-byte number plus an a/b marker. Sorting them by the number inside the chunk (the explicit hint) and taking the low bytes of the a-marked chunks in that order gave 9c 2e 7a, i.e. the tag string 9c2e7a. The password formed as the stream's pixel-index token plus '-' plus that tag decrypted a private ciPh lock with PBKDF2-HMAC-SHA256 100000 and AES-256-CBC into flag-format text naming the palette/alpha/chunk trail; the ticket-keyed lock remained the bait.
- Evidence / verification status: verified; observed_output: observed_output: OpenSSL CLI and Python both decrypted the stream-1 ciPh lock with password <pixel-token>-9c2e7a under PBKDF2-HMAC-SHA256 100000 plus AES-256-CBC, yielding a complete flag-format plaintext (value not stored); the visible-tag pairing decrypted only the separate bait lock. This supersedes the earlier same-day lesson that treated the bait taunt as the candidate flag; both records are preserved and the conflict is flagged for correction approval.
- Generalizable rule and prerequisites: When a visible text tag only yields a self-described bait plaintext, derive the real tag from marked private chunks: sort each numeric private chunk by the number stored inside it, hex-encode the low bytes of one marker group (e.g. the a-marked chunks) in that order, and test token-tag passwords with the family KDF (PBKDF2-HMAC-SHA256-100000 plus AES-256-CBC). Prerequisites: the chunk CRCs must validate so the numbers and markers are authentic, and the token must be recovered from the pixel-index plane rather than the rendered colors.
- Confirmed helpful uses:

## ctf-forensics-2026-12-08-wpa-to-rdp-chain-with-plaintext-backdoor-and-manual-tls-keyl - WPA-to-RDP chain with plaintext backdoor and manual TLS keylog
- Date: 2026-12-08
- Challenge type: WiFi pcapng forensics: WPA handshake, plaintext PowerShell backdoor, Mimikatz-exported RDP PKCS12, TLS 1.2 RSA decryption, RDP clipboard channel
- Symptom / obstacle: The pcapng holds only 802.11 management/EAPOL and WPA2-encrypted data; after decryption the meaningful RDP session is TLS-encrypted, the server key had to be recovered from a Mimikatz export inside a plaintext PowerShell backdoor stream, and Wireshark's RSA-keys-list preference could not be set from the command line.
- What failed and why: aircrack-ng rejected the pcapng directly; the obvious story-derived Wi-Fi password guesses failed; Wireshark 4.6 reported tls.keys_list and ssl.keys_list as obsolete preferences, and quoted ssl_keys/tls_keys UAT files were not loaded; importing the PKCS12 key file into PyCryptodome failed until the PKCS12 Bag Attributes header was stripped with openssl pkey.
- What worked: Converted the pcapng to pcap with editcap, cracked the WPA handshake from rockyou with aircrack-ng, and decrypted the capture with airdecap-ng. The decrypted pcap exposed a plaintext reverse-shell stream in which Mimikatz exported the server's Remote Desktop certificate and private key as a base64 PFX; the PFX password was mimikatz. The server certificate in the TLS handshake matched the extracted certificate, the negotiated cipher was TLS_RSA_WITH_AES_256_GCM_SHA384, and there was no extended-master-secret extension. RSA-decrypting the ClientKeyExchange premaster and computing the TLS 1.2 SHA-384 master secret produced CLIENT_RANDOM keylog lines that let tshark decrypt the RDP session (tls.keylog_file). The decrypted RDP clipboard redirection channel then yielded copied UTF-16 texts (email body, case reference, file name, and key content).
- Evidence / verification status: verified; observed_output: observed_output: aircrack-ng reported the WPA key found for the beacon SSID; airdecap-ng decrypted the WPA data; the extracted PFX opened with its default password; the handshake certificate SHA-256 matched the extracted certificate; the derived master secrets decrypted the TLS 1.2 RDP session and exposed the clipboard texts used to answer the room questions. Values are not stored.
- Generalizable rule and prerequisites: For a WiFi pcapng carrying an RDP session, convert to pcap for the aircrack suite first, crack the WPA handshake, decrypt with airdecap, mine plaintext backdoor output for Mimikatz-exported PFX credentials, and when the Wireshark RSA-keys preference is obsolete or UAT loading fails, verify the certificate match, RSA-decrypt the ClientKeyExchange premaster, derive the TLS 1.2 master secret (standard or extended-master-secret as negotiated), and feed CLIENT_RANDOM keylog lines to tshark; inspect the RDP clipboard channel for copied text. Prerequisites: the cipher must use RSA key exchange, and the PKCS12 password must be recovered or defaulted (for Mimikatz exports, try mimikatz).
- Confirmed helpful uses:

## ctf-forensics-2026-12-11-zsteg-stack-overflow-on-tall-png-and-zeroed-blue-lsb-plane - zsteg stack overflow on tall PNG and zeroed blue LSB plane
- Date: 2026-12-11
- Challenge type: Image steganography in a vertically concatenated video image (1280x47520 PNG, 66 frames of 1280x720)
- Symptom / obstacle: zsteg -a aborted with SystemStackError (stack level too deep) inside zpng scan_line on the 18 MB, 47520-pixel-tall PNG, so the standard analyzer never returned results; manual bit-plane scans with the opposite byte order also found nothing.
- What failed and why: Running zsteg on the full file; scanning all RGB bit planes for the flag prefix with LSB-first byte packing; visual review of 38 height-1280 tiles, 66 frame montages, and temporal median/min/max/range/std composites, which showed only the flour-bomb video content.
- What worked: Cropping the first 1280x720 frame to a separate PNG let zsteg -a complete; its b1,b,lsb,xy line returned the hidden text from the blue channel bit 0 at raster offset 0. NumPy extraction confirmed it: all 138 one-bits of the blue LSB plane lie in the first 271 bit positions, the entire remainder of that plane is zero, and packing the first 272 bits MSB-first reproduces the message and newline. zsteg's :lsb byte order fills bytes starting at the MSB, which explains why the same payload read as noise under LSB-first packing.
- Evidence / verification status: verified; observed_output: zsteg on the full 1280x47520 file exited with SystemStackError in the zpng scan_line recursion; zsteg -a on the cropped 1280x720 first frame reported the hidden text in b1,b,lsb,xy; independent NumPy extraction from the original gave the same message bytes at offset 0, with 138 one-bits all inside the first 271 bits and a zeroed remainder of the blue LSB plane.
- Generalizable rule and prerequisites: When a very tall PNG makes zsteg die with a zpng SystemStackError, crop a modest-height tile (start at the top) and rerun zsteg on it, and confirm any hit with direct bit-plane extraction; note that zsteg's lsb byte order packs successive samples starting at the byte MSB.
- Confirmed helpful uses:

## ctf-forensics-2026-12-12-nested-compression-chain-with-misleading-extension-and-lzop - Nested compression chain with misleading extension and lzop literal carve
- Date: 2026-12-12
- Challenge type: File named .pdf that is a GNU shar archive wrapping a chain of nested archives and compressors (ar, cpio, bzip2, gzip, lzip, LZ4, LZMA-alone, lzop, lzip, XZ) ending in hex text
- Symptom / obstacle: The extension was false, each layer used a different format, and no lz4 CLI, lzop binary, or python-lzo module was installed.
- What failed and why: A single fixed decompressor choice stalls after the first layers. The LZ4 layer had no CLI and required the Python lz4.frame binding; the lzop layer had neither the lzop tool nor python-lzo, so no installed tool could decompress it directly.
- What worked: Looped file -b plus one decompressor per detected format, extracting container formats into fresh directories; shar, ar, cpio, bzip2, gzip, lzip, lzma, and xz had local tools, and Python lz4.frame handled the LZ4 frame. The small lzop block stored its payload as literals, exposing the next LZIP magic at offset 54; carving from that magic produced a 198-byte stream that lzip -t accepted, and lzip -dc produced the next XZ layer. The final ASCII layer was hex and xxd -r -p decoded it to the flag text (value not stored).
- Evidence / verification status: verified; observed_output: Each decompressed layer was identified as the next expected format by file -b; the carved 198-byte LZIP stream passed lzip -t and decompressed to a valid XZ stream; the final hex layer decoded to a flag-format string with readable words (value not stored).
- Generalizable rule and prerequisites: When a file's extension lies and each layer is a different compression or archive format, iterate file -b plus the matching decompressor until a text layer, using language bindings when a CLI is missing (Python lz4.frame). If a tiny lzop block has no available decompressor but an inner-format magic is visible, the LZO block stored literals: carve from that magic and accept the carve only when the inner format's own integrity check passes (for example lzip -t), because a genuinely compressed inner stream cannot pass it.
- Confirmed helpful uses:

## ctf-forensics-2026-12-24-ad-explorer-snapshot-with-no-literal-flag-needs-the-challeng - AD Explorer snapshot with no literal flag needs the challenge oracle
- Date: 2026-12-24
- Challenge type: Forensics: Active Directory admin snapshot (AD Explorer .dat artifact) with no explicit question
- Symptom / obstacle: Backup.dat is a win-ad-ob AD Explorer snapshot; the description asks only what can be gleaned, and exhaustive structural parsing found no literal or trivially encoded flag.
- What failed and why: Flag-prefix scans in ASCII/UTF-16LE/BE/UTF-32/EBCDIC and common transforms returned nothing; schema and ACLs are stock; sensitive-attribute checks (KeyCredential, ManagedPassword, passwords, SIDHistory) were empty; only semantic account anomalies exist.
- What worked: Parsed the whole snapshot: 4126 object records, 1498 schema attributes, 269 classes, ACLs and the trailing object tree; confirmed every file section is accounted for and no hidden blob remains, so the blocker is the missing question/oracle rather than an unparsed region (a prior privileged-account candidate did not match the expected format).
- Evidence / verification status: unverified; observed_output: The prefix scan across five encodings returned -1, all 56327 string values and raw blobs decoded to nothing flag-like, and attribute/class counts matched stock AD tables; no oracle was available to validate any semantic candidate.
- Generalizable rule and prerequisites: Before deep-diving a directory-snapshot forensics challenge, establish the exact question and flag oracle: an AD Explorer snapshot can contain no literal flag and expect a semantic answer; validate a candidate only against the oracle or the exact expected format, and report the missing oracle as the blocker.
- Confirmed helpful uses:
