# CTF Forensics - Office Document Forensics

OOXML/OLE document-structure forensics. For VBA macro payload recovery, see [disk-recovery.md](disk-recovery.md#vba-macro-encoded-binary-recovery-sharif-ctf-2016) and [linux-forensics.md](linux-forensics.md#vba-macro-forensics---excel-cell-data-to-elf-binary-sharif-ctf-2016).

## Table of Contents
- [OLE Package in DOCX (Ole10Native)](#ole-package-in-docx-ole10native)
- [XLSM veryHidden Worksheet Recovery](#xlsm-veryhidden-worksheet-recovery)

---

## OLE Package in DOCX (Ole10Native)

Delta over the VBA-macro material: an OOXML document can also carry an embedded OLE package whose `Ole10Native` stream holds the payload.

- Date: 2026-11-25
- Challenge type: DOCX with an embedded OLE package object; the flag is encoded in the package payload
- Symptom / obstacle: The document looked normal and its document XML and media images contained no flag. The embedded object was an OLE Compound File with named streams, not a plain text or executable attachment.
- What failed and why: Reading the document XML and extracting the media images did not reveal the flag. Treating the embedded object as a PE or ELF also failed because it is a Compound File with an Ole10Native stream.
- What worked: Unzipped the DOCX, extracted word/embeddings/oleObject1.bin, listed its streams with 7z, and located the Ole10Native stream. Its printable payload was base64; decoding it and applying ROT13 produced a flag-format string.
- Format evidence: The embedded part in this example was a Compound File with an `Ole10Native` stream. The Compound File signature is `D0 CF 11 E0 A1 B1 1A E1`; neither a `.bin` name nor that signature proves that this particular stream exists.

[Verified evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-25-ole-package-in-docx-exposes-the-payload-via-ole10native---ole-package-in-docx-exposes-the-payload-via-ole10native).

---

## XLSM veryHidden Worksheet Recovery

Delta over the VBA-macro material: sheet state is separate from macro code, and a `veryHidden` sheet is not exposed by Excel's Unhide UI.

- Date: 2026-12-05
- Challenge type: Office/XLSM document forensics where a sensitive worksheet is hidden from the normal sheet list
- Symptom / obstacle: The workbook's visible sheets looked benign, and the sensitive third sheet was marked state=veryHidden, so Excel's Unhide UI and ordinary sheet enumeration did not expose it; a VBA project and an encrypted embedded OLE object suggested a decryption path instead.
- What failed and why: Treating the VBA comments and the encrypted OLE embedding as the primary path: the documented HKDF/AES-GCM recipe did not validate against the embedded blob using the extracted gateway, DKIM, and volume-GUID values. Whether the blob was random filler/a decoy or the generator diverged from its own comment was unresolved at the time.
- Later verified resolution (2026-12-27): the recipe did validate once the DKIM bh value was treated as truncated (its first 14 hex chars); the AEAD tag confirmed the prefix and lowercase Droid GUID, so the blob was not filler. See [prefix-sweep lesson](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-27-dkim-bh-length-anomaly-prefix-sweep-against-the-aead-tag---dkim-bh-length-anomaly---prefix-sweep-against-the-aead-tag).
- What worked: Unzipped the XLSM and parsed xl/workbook.xml to enumerate every sheet and its state attribute; the target sheet had state=veryHidden. Read the matching xl/worksheets/sheetN.xml directly, which exposed the off-ledger SPV entity, jurisdiction, authorization reference, status, and allocation value.
- Generalizable rule and prerequisites: For XLSM/XLSX files, enumerate sheets from xl/workbook.xml and treat state=veryHidden (and state=hidden) as a data-hiding signal; read the corresponding xl/worksheets/sheetN.xml directly instead of relying on Excel's visible sheet list or Unhide UI. Prerequisites: the OOXML package is intact; inspect VBA comments and embedded OLE objects as separate hypotheses, not as the only path.

[Verified evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-05-xlsm-veryhidden-worksheet-recovery---xlsm-veryhidden-worksheet-recovery).

---

