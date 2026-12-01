# ctf-forensics lessons

## ctf-forensics-2026-11-24-timestamp-ordering-of-shuffled-pcap-payload-chunks - Timestamp ordering of shuffled pcap payload chunks
- Date: 2026-11-24
- Challenge type: PCAP payload chunk reassembly where frame order and TCP sequence numbers are unusable
- Symptom / obstacle: The flag was split across several TCP payloads, but the packets were stored in a scrambled order, every TCP sequence number was zero, and most payloads were base64 noise that decoded to non-printable bytes.
- What failed and why: Following the TCP stream or trusting file order assembled the chunks as '{1t_w4spicoCTFnt_th4t...', and concatenating the base64 strings before decoding produced binary junk because of mid-string padding.
- What worked: Extract frame timestamps and TCP payloads with tshark, base64-decode each payload independently, discard chunks whose decoded bytes are not printable ASCII, sort the remaining chunks by frame.time_epoch, and concatenate them in that order. The printable chunks formed a complete, well-formed flag.
- Evidence / verification status: verified; observed_output: the seven printable payload chunks in timestamp order reconstructed a complete picoCTF flag, while the other fifteen chunks decoded to non-printable bytes
- Generalizable rule and prerequisites: When pcap frame order looks shuffled and TCP sequence numbers are zero, treat capture timestamps as the message order: decode each payload independently, drop non-printable noise, then sort the surviving chunks by frame.time_epoch before concatenating.
- Confirmed helpful uses:

## ctf-forensics-2026-11-24-jpeg-magic-bytes-replaced-by-literal-escape-text - JPEG magic bytes replaced by literal escape text
- Date: 2026-11-24
- Challenge type: Corrupted image triage where only the file header is damaged
- Symptom / obstacle: The file was extensionless and the file command reported only data; its first bytes were the ASCII characters backslash and x (hex 5c 78) followed by ff e0, and no ff d8 signature existed anywhere in the file.
- What failed and why: Assuming the file was encrypted or truncated was unnecessary; the JPEG body and ff d9 trailer were intact, and only the two header bytes had been replaced by the two-character text form of an escape sequence.
- What worked: Compare the first bytes with the JPEG signature ff d8 ff e0. A leading 5c 78 is the literal text backslash-x, meaning an escaped byte was saved as text. On a copy, overwrite only the first two bytes with printf '\xff\xd8' piped to dd of=<COPY> bs=1 seek=0 conv=notrunc, then verify with file or identify and render the image.
- Evidence / verification status: verified; observed_output: After the two-byte patch, file and identify recognized a valid baseline JPEG and the rendered image displayed the challenge text.
- Generalizable rule and prerequisites: If a file's leading magic bytes are replaced by their textual escape form (for example 5c 78 standing for a backslash-x byte escape) while the trailer and internal structure remain intact, patch only the header bytes on a copy, then validate with file or identify before assuming deeper corruption.
- Confirmed helpful uses:

## ctf-forensics-2026-11-24-image-addition-reveals-split-text - Image addition reveals split text
- Date: 2026-11-24
- Challenge type: Two noise-like RGB images that combine to reveal a flag
- Symptom / obstacle: Each image looked like random noise, and neither contained readable text, flag-shaped strings, or useful metadata on its own.
- What failed and why: Inspecting either image alone, running strings, and checking metadata did not reveal the message.
- What worked: Loaded both 256x256 RGB images with Pillow, converted them to numpy arrays, added them pixel-wise modulo 256, and saved the result. The summed image displayed the flag text clearly.
- Evidence / verification status: verified; observed_output: the pixel-wise sum image rendered the flag text, and the recovered value matched the challenge's expected flag
- Generalizable rule and prerequisites: When given two same-size noise-like images, try pixel-wise addition modulo 256, subtraction, and XOR; text hidden across the pair may appear only in the combined image.
- Confirmed helpful uses:

## ctf-forensics-2026-11-25-reassemble-bittorrent-piece-messages-by-index-and-begin - Reassemble BitTorrent piece messages by index and begin
- Date: 2026-11-25
- Challenge type: Packet capture of a BitTorrent peer-wire download of a single large PDF, with piece blocks out of capture order
- Symptom / obstacle: The file had to be rebuilt from length-prefixed peer-wire messages. Each block carried a piece index and byte offset, but the piece length was not present in the tracker or Web API traffic, and capture order was not file order.
- What failed and why: Concatenating piece payloads in capture order produced the wrong file. Trying the first candidate piece length that yielded a valid percent-PDF header also failed: only piece zero was placed correctly, while the xref and later streams were corrupt.
- What worked: Reassembled the server-to-client TCP stream by sequence number, skipped the 68-byte handshake, and parsed each four-byte length plus message type. For type-7 messages, placed the payload at index times piece length plus begin. Inferred the piece length from full-piece block coverage and the total file size, wrote the blocks into a zero-filled buffer, and validated the whole document rather than only its magic header.
- Evidence / verification status: verified; observed_output: The reconstruction matched the reference PDF byte-for-byte, rendered 484 pages, and the page-two image contained the flag; the capture-order and wrong-piece-length attempts produced corrupt documents.
- Generalizable rule and prerequisites: To rebuild a BitTorrent download from a pcap, reassemble the server-to-client TCP stream, skip the handshake, parse length-prefixed messages, and place type-7 piece payloads at index times piece length plus begin. Infer the piece length from full-piece coverage and file size, and verify internal structure, not just the file header.
- Confirmed helpful uses:

## ctf-forensics-2026-11-25-ole-package-in-docx-exposes-the-payload-via-ole10native - OLE package in DOCX exposes the payload via Ole10Native
- Date: 2026-11-25
- Challenge type: DOCX with an embedded OLE package object; the flag is encoded in the package payload
- Symptom / obstacle: The document looked normal and its document XML and media images contained no flag. The embedded object was an OLE Compound File with named streams, not a plain text or executable attachment.
- What failed and why: Reading the document XML and extracting the media images did not reveal the flag. Treating the embedded object as a PE or ELF also failed because it is a Compound File with an Ole10Native stream.
- What worked: Unzipped the DOCX, extracted word/embeddings/oleObject1.bin, listed its streams with 7z, and located the Ole10Native stream. Its printable payload was base64; decoding it and applying ROT13 produced a flag-format string.
- Evidence / verification status: verified; observed_output: The Ole10Native stream contained a base64 value; base64 decoding followed by ROT13 produced a flag-format string with readable words.
- Generalizable rule and prerequisites: For an OOXML document with an embedded OLE object, unzip it and inspect word/embeddings/*.bin as a Compound File. The Ole10Native stream contains the original path and embedded payload, which may have base64 or ROT13 layers.
- Confirmed helpful uses:

## ctf-forensics-2026-11-27-jpeg-appended-rar5-base64-fragment-chain - JPEG-appended RAR5 base64 fragment chain
- Date: 2026-11-27
- Challenge type: Steganography/forensics: JPEG carrier with appended RAR5 archive; one base64 fragment per member across mixed types (text, DOCX, PDF, PPTX, PNG); scrambled order; a fragment rendered as image text; trailing-newline base64 outputs
- Symptom / obstacle: No flag in plain strings; archive appended after JPEG EOI invisible in strings; 7z could not extract RAR5-compressed members; fragments split across mixed file types; order scrambled; one base64 fragment rendered as glyphs inside a PNG; base64 outputs carried a trailing newline; fixed prefix/suffix separated from middle pieces.
- What failed and why: strings/grep on raw JPEG found nothing (payload inside compressed RAR); 7z x reported Unsupported Method on the four RAR5-compressed members and left zero-byte outputs (only the stored member extracted); concatenating in filename or archive order produced glued/wrong output; assuming the ordering key was embedded in fragments failed; my first naive PIL template match confused case (U/u, J/j); reading the PNG as pixel stego found nothing. Ordering key itself is INFERRED, not read from any marker, and no official judge was available offline to confirm acceptance; unknown failure causes remain unverified.
- What worked: Carve appended RAR5: find JPEG FFD9 then RAR magic 52 61 72 21 1A 07 01 00 immediately after (no gap), write tail to a copy, extract with unrar (not 7z). Per member locate one base64 string: plain text file raw; OOXML unzip and read word/document.xml <w:t> or ppt/slides/slide1.xml <a:t> (also duplicated in docProps); PDF pdftotext; PNG read rendered 8-char base64 light-on-dark string (threshold, segment 8 glyphs, verify valid base64 + decoded target, not LSB). base64-decode each, strip trailing 0x0A. Fixed envelope: prefix piece + suffix piece; order scrambled middle pieces by archive member mtime (D.docx < G.pptx < F.pdf < A.png in my run; prefix member had the latest timestamp and moved to front). Concatenate; output was a flag-shaped string.
- Evidence / verification status: verified; observed_output: Observed on the real artifact copied to /tmp/ctf: file size 1486942; JPEG EOI ffd9 at 1386393; RAR5 magic 526172211a070100 at 1386395; carved tail 100547 bytes; unrar 7.23 'RAR 5' lists 5 members and extracts all OK; 7z 25.01 prints ERROR Unsupported Method for Flags/A.png,D.docx,F.pdf,G.pptx, Sub items Errors: 4, outputs 0 bytes, stored G.txt (8 bytes) identical; my base64 decodes b'GDG{', b'Puzzle_\n', b'R3Ally_', b'Har5_\n', b'R19ht}'; rendered PNG 122x54 RGBA alpha=255 dark bg, 8 glyph segments, string UjE5aHR9 -> b'R19ht}', only this case yields valid base64; RAR mtimes D 04:05:26.312 < G 04:07:00.979 < F 04:07:36.521 < A 04:09:58.451; reconstruction reproducible; final flag not recorded; no external acceptance check; ordering inferred.
- Generalizable rule and prerequisites: JPEG with appended data after FFD9: carve trailing RAR5 (magic 52 61 72 21 1A 07 01 00) and extract with unrar; 7z can fail 'Unsupported Method' on RAR5-compressed members and leave empty outputs (check sizes). Recover one base64 string per member across mixed types (OOXML XML, PDF text, raw text, rendered-in-PNG; not pixel stego), strip trailing newline, split fixed prefix/suffix, reorder scrambled middle pieces (check archive mtime order as a hypothesis; no explicit marker guarantees it), rebuild flag-shaped output, verify every fragment byte-for-byte; ordering key is inferred unless confirmed. Prerequisites: RAR5 member extraction tool, OOXML zip parsing, PDF text extraction, printable-glyph reading; static analysis only; no flag stored.
- Confirmed helpful uses:

## ctf-forensics-2026-12-01-dissect-cim-exposes-custom-wmi-class-default-payloads - dissect.cim exposes custom WMI class default payloads
- Date: 2026-12-01
- Challenge type: Windows WMI repository forensic artifact set with a custom class payload
- Symptom / obstacle: The WMI persistence was not in the usual autoruns; the event consumer ran only base64 PowerShell, and the final payload was stored in a custom WMI class property default rather than in the consumer itself. The common WMI persistence finder surfaces the event consumer but not the class default.
- What failed and why: The first pass treated the repository as an ESE database, and the dissect.cim PropertyDefaultValues helper read the custom class default as a raw uint32 (76) because of the array/default layout; the class property's default_value held the base64 string. Uninitialized instance properties also had to be skipped.
- What worked: Loaded the repository directory with dissect.cim.CIM.from_directory; enumerated ROOT\subscription and found an __EventFilter bound to a CommandLineEventConsumer; decoded the consumer's -enc UTF-16LE PowerShell, which read a custom ROOT\cimv2 class property named ConfigData; read the property's default_value (base64), raw-DEFLATE decoded it to a .NET assembly, and decompiled it with ilspycmd; the entry point's net user argument base64-decoded to the flag.
- Evidence / verification status: verified; executed_payload: executed dissect.cim and ilspycmd; the parsed repository exposed the event filter/consumer, and the custom class default decoded to a .NET assembly whose decompiled Main contained the base64 flag argument; the flag value was not stored.
- Generalizable rule and prerequisites: For a WMI repository, dissect.cim.CIM.from_directory parses OBJECTS.DATA, INDEX.BTR, and MAPPING*.MAP and exposes both ROOT\subscription event consumers and custom class defaults; read a class default via the class property's default_value (the PropertyDefaultValues helper may return only the array count) and decode custom class values as base64 + raw DEFLATE to recover embedded .NET payloads. This supplements the WMI_Forensics event-consumer view.
- Confirmed helpful uses:
