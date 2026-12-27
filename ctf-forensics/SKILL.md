---
name: ctf-forensics
description: Provides digital forensics and signal analysis techniques for CTF challenges and labs. Use when analyzing disk images, memory dumps, event logs, network captures, cryptocurrency transactions, steganography, PDF analysis, Windows registry, Volatility, PCAP, Docker images, coredumps, side-channel power traces, DTMF audio spectrograms, packet timing analysis, CD audio disc images, or recovering deleted files and credentials.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash, Python 3, and internet access for tool installation.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch
metadata:
  user-invocable: "false"
  author: Lukasz Jagiello
---

# CTF Forensics & Blockchain

## Competition workflow

Read the [shared workflow and forensics checks](../COMPETITION.md#forensics).
Preserve originals, track extraction offsets and time zones, and validate
recovered objects rather than relying on flag-shaped strings alone.

Quick reference for forensics CTF challenges. Each technique has a one-liner here; see supporting files for full details.

## Fast triage (first 60 seconds)

1. Hash and fingerprint: `file`, `exiftool`, `strings -a`, `binwalk -e`,
   `xxd | head`; note metadata and timestamps.
2. Classify the artifact (disk, memory, pcap, image, audio, USB, mobile) and
   open only the matching section.
3. Disk: `mmls`, `fls -r`, `icat` / `tsk_recover`; check deleted files, home
   dirs, browser history, keys.
4. Memory: Volatility `windows.info`, `pslist`, `cmdline`, `netscan`,
   `filescan`; dump process memory and grep it.
5. PCAP: protocol hierarchy → `tshark` fields → export objects; check DNS
   exfil, TLS keys, USB HID.
6. Image/audio: `zsteg`, `stegsolve`, `steghide`, bitplanes, spectrogram,
   DTMF/SSTV; metadata.
7. Scan carved content and blobs for flag patterns and entropy spikes.

See [Quick Start Commands](#quick-start-commands) and [When to Pivot](#when-to-pivot).

Stalled after three tests? Run the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and grep this skill's references for the observed symptom before repeating a probe.

After the exercise: run the [Learning loop](../COMPETITION.md#learning-loop) debrief and record the reusable cue.

## Fast Pattern Map

| Symptom / clue | Try first | Reference |
|---|---|---|
| Unknown file / extension mismatch | `file`, magic bytes, `binwalk -e`, entropy | [steganography.md](steganography.md) |
| Image (PNG/JPEG/GIF/BMP) | `exiftool`, `zsteg`, `stegsolve`, bitplanes, LSB | [stego-image.md](stego-image.md), [stego-advanced-2.md](stego-advanced-2.md) |
| PNG broken or odd dimensions | brute-force width/height against the IHDR CRC | [steganography.md](steganography.md) |
| Audio | spectrogram, FFT, DTMF, SSTV, Morse | [stego-advanced.md](stego-advanced.md) |
| Video | frame diff/averaging, reversed audio, format tricks | [stego-advanced-2.md](stego-advanced-2.md) |
| PCAP with cleartext | `tshark` fields, HTTP objects, DNS, TLS keylog | [network.md](network.md) |
| PCAP covert / timing / custom | timing intervals, covert channels, DNS encoding | [network-advanced.md](network-advanced.md) |
| Disk image | `mmls`, `fls`, `icat`; deleted files | [disk-recovery.md](disk-recovery.md), [disk-advanced.md](disk-advanced.md) |
| Memory dump | Volatility 3 (`pslist`, `cmdline`, `filescan`) | [disk-and-memory.md](disk-and-memory.md) |
| Windows artifacts / event logs / registry | evtx, hives, shellbags, USN, Recycle Bin | [windows.md](windows.md) |
| Office / PDF document | Ole10Native, VBA, hidden sheets, PDF streams | [office-document-forensics.md](office-document-forensics.md) |
| Linux app / browser artifacts | browser history, credentials, Docker, logs | [linux-forensics.md](linux-forensics.md) |
| USB / HID / Bluetooth | keyboard/mouse capture, LED Morse | [peripheral-capture.md](peripheral-capture.md) |
| Hardware signal / device audio | VGA/HDMI decode, UART WAV, CD audio | [signals-and-hardware.md](signals-and-hardware.md) |
| 3D print file | PrusaSlicer G-code, heatshrink | [3d-printing.md](3d-printing.md) |
| Logs cleared / gaps | reconstruct from backups, registry, memory | [windows.md](windows.md) |

| Suspect LSB / need statistics | chi-square, RS analysis, JPEG DCT/F5 checks | [steganalysis-stats.md](steganalysis-stats.md) |
| PCAP needs indexing, beacons, tunnels | index flows, detect beacons/DNS tunnels, Zeek/Suricata | [pcap-triage.md](pcap-triage.md) |
No row matches? Read [Additional Resources](#additional-resources) and grep the reference files before assuming the technique is missing.

## Verification and Pitfalls

- Preserve originals (hash them), work on copies, and track offsets and time zones.
- Validate a candidate against structure: a matching string is not a flag until it is tied to the intended artifact or checked by the provided checker.
- Check both ASCII and UTF-16 strings, trailing data, CRC and headers, and alternative bit planes before concluding "nothing is there".
- Open or parse every extracted object (archive listing, image bounds, decode round-trip) before relying on it.
- Traps: decoy strings in metadata, re-encoded layers, misleading timestamps, and parsers that silently accept corrupted bytes.
- When three extractions add no evidence, re-read the [Hard challenges](../COMPETITION.md#hard-challenges) protocol and pivot; do not repeat the same command.
- Record verified facts, findings, evidence and coverage (including negative results) in `solve/STATE.md` (`python3 scripts/ctf_state.py ...`); a negative result is coverage, never proof the technique is impossible.

## Prerequisites

**Python packages (all platforms):**
```bash
pip install volatility3 Pillow numpy matplotlib scipy librosa scikit-learn opencv-python-headless pymongo impacket brotli exrex stegano heatshrink2
```

**Linux (apt):**
```bash
apt install binwalk foremost libimage-exiftool-perl tshark sleuthkit \
  ffmpeg steghide testdisk john pcapfix
```

**macOS (Homebrew):**
```bash
brew install binwalk exiftool wireshark sleuthkit ffmpeg \
  testdisk john-jumbo
```

**Ruby gems (all platforms):**
```bash
gem install zsteg
```

## Additional Resources

- [3d-printing.md](3d-printing.md) - 3D printing forensics (PrusaSlicer binary G-code, QOIF, heatshrink)
- [windows.md](windows.md) - Windows forensics (registry, SAM, event logs, recycle bin, NTFS alternate data streams, USN journal, PowerShell history, Defender MPLog, WMI persistence, Amcache)
- [office-document-forensics.md](office-document-forensics.md) - OOXML/OLE document forensics: Ole10Native embedded payloads in DOCX, veryHidden worksheet recovery in XLSM/XLSX, and cross-links to VBA macro recovery
- [network.md](network.md) - Network forensics basics (tcpdump, TLS/SSL keylog decryption, TLS master key extraction from coredump, Wireshark, PCAP, port scanning, SMB3 decryption, 5G/NR protocols, WordPress recon, credentials, USB HID steno, BCD encoding, HTTP file upload exfiltration, split archive reassembly via timestamp ordering)
- [network-advanced.md](network-advanced.md) - Advanced network forensics (packet interval timing encoding, NTLMv2 hash cracking, TCP flag covert channel, DNS last-byte steganography, DNS trailing byte binary encoding, multi-layer PCAP with XOR + ZIP and mDNS key, Brotli decompression bomb seam analysis, SMB RID recycling via LSARPC, Timeroasting MS-SNTP hash extraction, dnscat2 reassembly, RADIUS shared secret cracking, RC4 stream identification, ICMP payload byte rotation, ICMP ping time-delay covert channel)
- [peripheral-capture.md](peripheral-capture.md) - USB/HID/Bluetooth peripheral traffic reconstruction (USB HID mouse/pen drawing recovery, USB HID keyboard capture decoding, USB keyboard LED Morse code exfiltration, USB HID keyboard arrow key navigation tracking, Bluetooth RFCOMM packet reassembly)
- [disk-and-memory.md](disk-and-memory.md) - Core disk/memory forensics (Volatility, disk mounting/carving, VM/OVA/VMDK, VMware snapshots, GIMP raw memory dump visual inspection, coredumps, Windows KAPE triage, PowerShell ransomware, Android forensics, Docker container forensics, cloud storage forensics, BSON reconstruction, TrueCrypt/VeraCrypt mounting)
- [disk-advanced.md](disk-advanced.md) - Advanced disk and memory techniques (deleted partitions, ZFS forensics, GPT GUID encoding, VMDK sparse parsing, memory dump string carving, ransomware key recovery, WordPerfect macro XOR, minidump ISO 9660 recovery, APFS snapshot recovery, RAID 5 XOR recovery, HFS+ resource fork recovery, Kyoto Cabinet hash DB forensics, SQLite edit history reconstruction)
- [disk-recovery.md](disk-recovery.md) - Disk recovery and extraction patterns (LUKS master key recovery, PRNG timestamp seed brute-force, VBA macro binary recovery, FemtoZip decompression, XFS filesystem reconstruction, tar duplicate entry extraction, nested matryoshka filesystem extraction, anti-carving via null byte interleaving, BTRFS subvolume/snapshot recovery, FAT16 free space data recovery, FAT16 deleted file recovery via Sleuth Kit fls/icat, ext2 orphaned inode recovery via fsck, corrupted ZIP header repair)
- [steganography.md](steganography.md) - General steganography (binary border stego, PDF multi-layer stego, SVG keyframes, PNG reorder, file overlays, GIF frame diff Morse code, GZSteg + spammimic, spreadsheet frequency recovery, Kitty terminal graphics protocol decoding, ANSI escape sequence steganography, autostereogram solving, two-layer byte+line interleaving, multi-stream video container stego, progressive PNG layered XOR decryption, QR code reconstruction from curved reflection)
- [stego-image.md](stego-image.md) - Image-specific steganography (JPEG unused DQT table LSB, BMP bitplane QR extraction, image puzzle reassembly, F5 JPEG DCT ratio detection, PNG unused palette entry stego, QR code tile reconstruction, seed-based pixel permutation + multi-bitplane QR, JPEG thumbnail pixel-to-text mapping, conditional LSB with pixel filtering, JPEG slack space, nearest-neighbor interpolation stego, RGB parity steganography)
- [stego-advanced.md](stego-advanced.md) - Advanced steganography part 1: audio and signal techniques (FFT frequency domain, DTMF audio, SSTV+LSB, DotCode barcode, custom frequency dual-tone keypad, multi-track audio differential subtraction, cross-channel multi-bit LSB, audio FFT musical notes, audio metadata octal encoding, nested tar whitespace encoding, DeepSound audio stego with password cracking, audio waveform binary encoding, audio spectrogram hidden QR)
- [stego-advanced-2.md](stego-advanced-2.md) - Advanced steganography part 2: video, image transform, and format-specific techniques (video frame accumulation, reversed audio, video frame averaging, JPEG XL TOC permutation steganography, Arnold's Cat Map descrambling, high-resolution SSTV custom FM demodulation, MJPEG FFD9 trailing byte stego, EXIF zlib + Stegano pixel patterns, PDF xref covert channel, C2PA/JUMBF manifest recognition and `exiftool -v3` for unknown APPn segments/private chunks, PDF incremental-update revision recovery, malicious PDF JavaScript/OpenAction/embedded-file triage, ANSI escape code stego, pixel-wise ECB deduplication)
- [linux-forensics.md](linux-forensics.md) - Linux/app forensics (log analysis, Docker image forensics, attack chains, browser credentials, Firefox history, TFTP, TLS weak RSA, USB audio, Git directory recovery, KeePass v4 cracking, Git reflog/fsck squash recovery, browser artifact analysis (Chrome/Chromium/Firefox history, cookies, downloads, local storage, session restore), corrupted git blob repair via byte brute-force, VBA macro Excel cell data to ELF binary extraction, Python in-memory source recovery via pyrasite)
- [signals-and-hardware.md](signals-and-hardware.md) - Hardware signal decoding with decode code (VGA frame parsing, HDMI TMDS symbol decode, DisplayPort 8b/10b + LFSR descrambler), Voyager Golden Record audio, Saleae Logic 2 UART decode, Flipper Zero .sub files, side-channel power analysis (DPA), keyboard acoustic side-channel, CD audio disc image steganography (CIRC de-interleaving + spiral rendering), caps-lock LED Morse code from video, Linux input_event keylogger dump parsing, serial UART from WAV audio, USB MIDI Launchpad grid reconstruction
- [steganalysis-stats.md](steganalysis-stats.md) - Statistical steganalysis: chi-square attack, RS analysis, JPEG DCT/F5/JSteg/OutGuess detection, payload-rate hints, bit-plane ordering, validation with positive/negative controls.
- [tools-mcp.md](tools-mcp.md) - MCP tooling: wired ctftools pcap/volatility/zip/image helpers, external DFIR MCP landscape, safety
- [pcap-triage.md](pcap-triage.md) - PCAP case workflow: hashing, field indexing, stream/object extraction, TLS keys, beacon detection, DNS tunneling heuristics, lateral movement, Zeek/Suricata/Plaso, evidence validation.

---

## When to Pivot

- If you recover an encrypted blob and the hard part becomes RSA, AES, or lattice work, switch to `/ctf-crypto`.
- If the evidence really points to malware staging, beacon config extraction, or packed samples, switch to `/ctf-malware`.
- If the artifact is a web app backup or API dump and the remaining problem is application logic, switch to `/ctf-web`.
- If the forensic evidence is really an encoding puzzle, steganography trick, or esoteric format rather than true forensics, switch to `/ctf-misc`.
- If you need to trace infrastructure, attribute actors, or investigate public records from forensic findings, switch to `/ctf-osint`.
- If the recovered artifact is a compiled binary or firmware that needs disassembly and analysis, switch to `/ctf-reverse`.

## Quick Start Commands

```bash
# File analysis
file suspicious_file
exiftool suspicious_file     # Metadata
binwalk suspicious_file      # Embedded files
strings -n 8 suspicious_file
hexdump -C suspicious_file | head  # Check magic bytes

# Disk forensics
sudo mount -o loop,ro image.dd /mnt/evidence
fls -r image.dd              # List files
photorec image.dd            # Carve deleted files

# Memory forensics (Volatility 3)
vol -f memory.dmp windows.info
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.filescan
```

See [disk-and-memory.md](disk-and-memory.md) for full Volatility plugin reference, VM forensics, and coredump analysis.

## Log Analysis

```bash
grep -iE "(flag|part|piece|fragment)" server.log     # Flag fragments
grep "FLAGPART" server.log | sed 's/.*FLAGPART: //' | uniq | tr -d '\n'  # Reconstruct
sort logfile.log | uniq -c | sort -rn | head         # Find anomalies
```

See [linux-forensics.md](linux-forensics.md) for Linux attack chain analysis and Docker image forensics.

## Windows Event Logs (.evtx)

**Key Event IDs:**
- 1001 - Bugcheck/reboot
- 1102 - Audit log cleared
- 4720 - User account created
- 4781 - Account renamed

**RDP Session IDs (TerminalServices-LocalSessionManager):**
- 21 - Session logon succeeded
- 24 - Session disconnected
- 1149 - RDP auth succeeded (RemoteConnectionManager, has source IP)

```python
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        print(record.xml())
```

See [windows.md](windows.md) for full event ID tables, registry analysis, SAM parsing, USN journal, and anti-forensics detection.

- **NTFS Alternate Data Streams (ADS):** Hidden data attached to files via named NTFS streams. Invisible to `dir`/Explorer. Detect with `fls -r image.dd | grep ":"`, extract with `icat`. See [windows.md](windows.md#ntfs-alternate-data-streams).

## When Logs Are Cleared

If attacker cleared event logs, use these alternative sources:
1. **USN Journal ($J)** - File operations timeline (MFT ref, timestamps, reasons)
2. **SAM registry** - Account creation from key last_modified timestamps
3. **PowerShell history** - ConsoleHost_history.txt (USN DATA_EXTEND = command timing)
4. **Defender MPLog** - Separate log with threat detections and ASR events
5. **Prefetch** - Program execution evidence
6. **User profile creation** - First login time (profile dir in USN journal)

See [windows.md](windows.md) for detailed parsing code and anti-forensics detection checklist.

## Steganography

```bash
steghide extract -sf image.jpg -p ""
zsteg image.png              # PNG/BMP analysis
stegsolve                    # Visual analysis
```

- **Steghide passphrase sweep:** if the passphrase is not obvious, `steghide_cmd(action="sweep", path="image.jpg", hint_text="<challenge text or file>")` derives candidates from the filename, hint words and common defaults, stops on success, and scans the payload for flags. See [steganography.md](steganography.md#quick-tools).
- **Binary border stego:** Black/white pixels in 1px image border encode bits clockwise
- **FFT frequency domain:** Image data hidden in 2D FFT magnitude spectrum; try `np.fft.fft2` visualization
- **DTMF audio:** Phone tones encoding data; decode with `multimon-ng -a DTMF`
- **Multi-layer PDF:** Check hidden comments, post-EOF data, XOR with keywords, ROT18 final layer
- **SSTV + LSB:** SSTV signal may be red herring; check 2-bit LSB of audio samples with `stegolsb`
- **SVG keyframes:** Animation `keyTimes`/`values` attributes encode binary/Morse via fill color alternation
- **PNG chunks:** `IHDR` is first, `IDAT` chunks are consecutive, and `IEND` is last. Indexed-color PNG requires `PLTE` before `IDAT`; ancillary chunks have type-specific ordering rules.
- **File overlays:** Check after IEND for appended archives with overwritten magic bytes
- **Unknown APPn / private PNG chunks:** Plain `exiftool` prints nothing for them; use `exiftool -v3`. C2PA `caBX`/APP11 manifests are usually provenance metadata or decoys. See [stego-advanced-2.md](stego-advanced-2.md#c2pa-jumbf-manifests-and-hidden-appn-segments).
- **APNG frame extraction:** Animated PNG has multiple frames; extract with `apngdis` or parse `fdAT`/`fcTL` chunks. See [steganography.md](steganography.md#apng-animated-png-frame-extraction-icectf-2016).
- **PNG height/CRC manipulation:** Modify IHDR height field, brute-force until CRC matches to reveal hidden rows. See [steganography.md](steganography.md#png-heightcrc-manipulation-for-hidden-content-h4ckit-ctf-2016).
- **Pixel coordinate chain stego:** Linked-list traversal where R=data byte, G/B=next pixel coordinates. See [stego-image.md](stego-image.md#pixel-coordinate-chain-steganography-h4ckit-ctf-2016).
- **AVI frame differential:** XOR consecutive video frames to reveal hidden data in pixel differences. See [stego-image.md](stego-image.md#avi-frame-differential-pixel-steganography-h4ckit-ctf-2016).

- **Custom freq DTMF:** Non-standard dual-tone frequencies; generate spectrogram first (`ffmpeg -i audio -lavfi showspectrumpic`), map custom grid to keypad digits, decode variable-length ASCII
- **JPEG DQT LSB:** Unused quantization tables (ID 2, 3) carry LSB-encoded data; access via `Image.open().quantization` and extract bit 0 from each of 64 values
- **Multi-track audio subtraction:** Two nearly-identical audio tracks in MKV/video; `sox -m a0.wav "|sox a1.wav -p vol -1" diff.wav` cancels shared content, flag appears in spectrogram of difference signal (5-12 kHz band)
- **Packet interval timing:** Identical packets with two distinct interval values (e.g., 10ms/100ms) encode binary; filter by interface, compute inter-packet deltas, threshold to bits

See [steganography.md](steganography.md), [stego-advanced.md](stego-advanced.md), and [stego-advanced-2.md](stego-advanced-2.md) for full code examples and decoding workflows.

## PDF Analysis

```bash
exiftool document.pdf        # Reports metadata values, not independently verified facts
pdftotext document.pdf -     # Extract text
strings document.pdf | grep -i flag
binwalk document.pdf         # Embedded files
```

**Advanced PDF stego (Nullcon 2026 rdctd):** Six techniques -- invisible text separators, URI annotations with escaped braces, Wiener deconvolution on blurred images, vector rectangle QR codes, compressed object streams (`mutool clean -d`), document metadata fields.

**PDF revisions and active content:** More than one non-zero `startxref` means earlier revisions may be recoverable. Cut the raw file after each `startxref N %%EOF` (skip a linearized file's `startxref 0`) *before* `qpdf --qdf` or `mutool clean`, which drop old revisions. Triage `/OpenAction`, `/AA`, `/JS`, `/Launch` and `/EmbeddedFiles` with `pdfid.py`, `pdfinfo -js`, `pdfdetach -saveall` and `pdf-parser.py -O`. See [stego-advanced-2.md](stego-advanced-2.md#pdf-incremental-update-revision-recovery-squ1rrel-ctf-2026).
See [steganography.md](steganography.md) for full PDF steganography techniques and code.

## Disk / VM / Memory Forensics

```bash
# Disk images
sudo mount -o loop,ro image.dd /mnt/evidence
fls -r image.dd && photorec image.dd

# VM images (OVA/VMDK)
tar -xvf machine.ova
7z x disk.vmdk -oextracted "Windows/System32/config/SAM" -r

# Memory (Volatility 3)
vol -f memory.dmp windows.pslist
vol -f memory.dmp windows.cmdline
vol -f memory.dmp windows.netscan
vol -f memory.dmp windows.dumpfiles --physaddr <addr>

# String carving
strings -a -n 6 memdump.bin | grep -E "FLAG|SSH_CLIENT|SESSION_KEY"

# Coredump
gdb -c core.dump  # info registers, x/100x $rsp, find "flag"
```

See [disk-and-memory.md](disk-and-memory.md) for full Volatility plugin reference, VM forensics, and VMware snapshots. See [disk-advanced.md](disk-advanced.md) for deleted partition recovery, ZFS forensics, and ransomware analysis.

## Windows Password Hashes

```bash
# Extract with impacket, crack with hashcat -m 1000
python -c "from impacket.examples.secretsdump import *; SAMHashes('SAM', LocalOperations('SYSTEM').getBootKey()).dump()"
```

See [windows.md](windows.md) for SAM details and [network-advanced.md](network-advanced.md) for NTLMv2 cracking from PCAP.

## Bitcoin Tracing

- Use mempool.space API: `https://mempool.space/api/tx/<TXID>`
- **Peel chain:** Larger outputs and round amounts are heuristics, not rules. Corroborate change-address behavior, script type, transaction history, and the challenge's evidence before following an output.

## Uncommon File Magic Bytes

| Magic | Format | Extension | Notes |
|-------|--------|-----------|-------|
| `OggS` | Ogg container | `.ogg` | Audio/video |
| `RIFF` | RIFF container | `.wav`,`.avi` | Check subformat |
| `%PDF-` | PDF header prefix | `.pdf` | A version follows the hyphen; the prefix alone does not validate the document |
| `GCDE` | PrusaSlicer binary G-code | `.g`, `.bgcode` | See 3d-printing.md |

## Common Flag Locations

- PDF metadata fields (Author, Title, Keywords)
- Image EXIF data
- Deleted files (Recycle Bin `$R` files)
- Registry values
- Browser history
- Log file fragments
- Memory strings

## WMI Persistence Analysis

**Pattern (Backchimney):** Malware uses WMI event subscriptions for persistence (MITRE T1546.003).

```bash
# Tool: https://github.com/davidpany/WMI_Forensics (run against a copy of OBJECTS.DATA)
python WMI_Forensics/PyWMIPersistenceFinder.py OBJECTS.DATA
```

- Look for FilterToConsumerBindings with CommandLineEventConsumer
- Base64-encoded PowerShell in consumer commands
- Event filters triggered on system events (logon, timer)

See [windows.md](windows.md#anti-forensics-detection-checklist) for the WMI repository (OBJECTS.DATA) location and related anti-forensics artifacts.

## Network Forensics Quick Reference

- **TFTP netascii:** Binary transfers corrupted; fix with `data.replace(b'\r\n', b'\n').replace(b'\r\x00', b'\r')`
- **TLS keylog decryption:** Load matching per-session secrets in Wireshark's TLS key-log setting; confirm capture completeness and selected session.
- **TLS weak RSA:** A matching server RSA private key works only with legacy RSA key exchange and the required full handshake, not (EC)DHE or TLS 1.3. See the [Wireshark prerequisites](https://wiki.wireshark.org/TLS).
- **USB audio:** Extract isochronous data with `tshark -e usb.iso.data`, import as raw PCM in Audacity
- **NTLMv2 from PCAP:** Extract server challenge + NTProofStr + blob from NTLMSSP_AUTH, brute-force
- **WPA/WEP WiFi decryption:** `aircrack-ng -w wordlist capture.pcap` cracks WPA handshake; WEP cracked with enough IVs. See [network.md](network.md#wpawep-wifi-decryption-from-pcap-defcamp-ctf-2016).
- **PCAP integrity:** A reconstructed header may make a capture readable. Readability does not verify the original header values, packet checksums, or missing bytes. See [network.md](network.md#corrupted-pcap-repair-with-pcapfix-csaw-ctf-2016).
- **USB HID keyboard decoding:** Extract 8-byte HID reports from USB captures; byte 2 = keycode, byte 0 = modifiers (Shift). See [peripheral-capture.md](peripheral-capture.md#usb-hid-keyboard-capture-decoding-ekoparty-ctf-2016).
- **dnscat2 reassembly:** Decode hex/base32 subdomain labels, strip 9-byte dnscat2 header, deduplicate retransmissions, reassemble payload. See [network-advanced.md](network-advanced.md#dnscat2-traffic-reassembly-from-dns-pcap-bsidessf-2017).
- **USB keyboard LED exfiltration:** Host-to-device HID SET_REPORT packets toggle Caps Lock LED. Timing encodes Morse code. See [peripheral-capture.md](peripheral-capture.md#usb-keyboard-led-morse-code-exfiltration-bitsctf-2017).

See [network.md](network.md) for SMB3 decryption, credential extraction, and [linux-forensics.md](linux-forensics.md) for full TLS/TFTP/USB workflows.

## Browser Forensics

- **Chrome/Edge:** Decrypt `Login Data` SQLite with AES-GCM using DPAPI master key
- **Firefox:** Query `places.sqlite` -- `SELECT url FROM moz_places WHERE url LIKE '%flag%'`

See [linux-forensics.md](linux-forensics.md) for full browser credential decryption code.

## Additional Technique Quick References

- **Docker image forensics:** Inspect config history and every layer; build history may expose commands, and older layers may retain deleted files. Squashing, multi-stage builds, and stripped history can remove evidence. See [linux-forensics.md](linux-forensics.md).
- **Linux attack chains:** Check `auth.log`, `.bash_history`, recent binaries, PCAP. See [linux-forensics.md](linux-forensics.md).
- **RAID 5 XOR recovery:** Two disks of a 3-disk RAID 5 → XOR byte-by-byte to recover the third: `bytes(a ^ b for a, b in zip(disk1, disk3))`. See [disk-advanced.md](disk-advanced.md#raid-5-disk-recovery-via-xor-crypto-cat).
- **GIMP raw memory dump visual inspection:** When Volatility fails, open `.dmp` in GIMP as raw RGB data at monitor width (~1920); scroll to find framebuffer screenshots of user's desktop. See [disk-and-memory.md](disk-and-memory.md#gimp-raw-memory-dump-visual-inspection-inshack-2018).
- **Kyoto Cabinet hash DB forensics:** Recover key ordering from KC hash database with zeroed keys by inserting sequential probe keys and binary-diffing to find which hash slot each overwrites. See [disk-advanced.md](disk-advanced.md#kyoto-cabinet-hash-database-forensics-via-incremental-key-insertion-asis-ctf-2018).
- **PowerShell ransomware:** Extract scripts from minidump, find AES key, decrypt SMTP attachment. See [disk-and-memory.md](disk-and-memory.md).
- **Linux ransomware + memory dump:** If Volatility is unreliable, recover AES key via raw-memory candidate scanning and magic-byte validation; re-extract zip cleanly to avoid missing files/false negatives. See [disk-advanced.md](disk-advanced.md).
- **Deleted partitions:** `testdisk` or `kpartx -av`. See [disk-advanced.md](disk-advanced.md).
- **ZFS forensics:** Reconstruct labels, Fletcher4 checksums, PBKDF2 cracking. See [disk-advanced.md](disk-advanced.md).
- **BSON reconstruction:** Reassemble BSON (Binary JSON) documents from raw bytes; parse with `bson` Python library. See [disk-and-memory.md](disk-and-memory.md#bson-binary-json-format-reconstruction-icectf-2016).
- **TrueCrypt mounting:** Mount TrueCrypt/VeraCrypt volumes with known password using `veracrypt --mount` or `cryptsetup open --type tcrypt`. See [disk-and-memory.md](disk-and-memory.md#truecrypt--veracrypt-volume-mounting-grehack-ctf-2016).
- **Hardware signals:** VGA/HDMI TMDS/DisplayPort, Voyager audio, Saleae UART decode, Flipper Zero. See [signals-and-hardware.md](signals-and-hardware.md).
- **Caps-lock LED Morse from video:** Track caps-lock LED pixel across security camera frames with OpenCV; on/off durations encode Morse code (short=dot, long=dash). See [signals-and-hardware.md](signals-and-hardware.md#caps-lock-led-morse-code-extraction-from-video-stem-ctf-2018).
- **I2C protocol decoding:** Decode I2C bus captures (SDA/SCL lines) to extract data from EEPROM or sensor communications. See [signals-and-hardware.md](signals-and-hardware.md#i2c-bus-protocol-decoding-ekoparty-ctf-2016).
- **Punched card OCR:** Decode IBM-29 punch card images by mapping hole positions to characters using standard encoding grid. See [signals-and-hardware.md](signals-and-hardware.md#ibm-29-punched-card-ocr-ekoparty-ctf-2016).
- **USB HID mouse drawing:** Render relative HID movements per draw mode as bitmap; separate modes, skip pen lifts, scale 5-8x. See [peripheral-capture.md](peripheral-capture.md#usb-hid-mousepen-drawing-recovery-ehax-2026).
- **Side-channel power analysis:** Multi-dimensional power traces (positions × guesses × traces × samples). Average across traces, find sample with max variance, select guess with max power at leak point. See [signals-and-hardware.md](signals-and-hardware.md).
- **Packet interval timing:** Binary data encoded as inter-packet delays in PCAP. Two interval values = two bit values. See [network-advanced.md](network-advanced.md).
- **BMP bitplane QR:** Extract bitplanes 0-2 per RGB channel with NumPy; hidden QR often in bit 1 (not bit 0). See [stego-image.md](stego-image.md#bmp-bitplane-qr-code-extraction--steghide-bypass-ctf-2025).
- **Image puzzle reassembly:** Edge-match pixel differences between piece borders, greedy placement in grid. See [stego-image.md](stego-image.md#image-jigsaw-puzzle-reassembly-via-edge-matching-bypass-ctf-2025).
- **DeepSound audio stego with password cracking:** Extract hash with `deepsound2john.py`, crack with John, retrieve hidden files from WAV; always check both spectrogram and DeepSound. See [stego-advanced.md](stego-advanced.md#deepsound-audio-steganography-with-password-cracking-inshack-2018).
- **QR code reconstruction from curved reflection:** Manually reconstruct QR from glass sphere reflection in video; flip, de-warp, use known plaintext prefix to fix early bytes, high ECC corrects the rest. See [steganography.md](steganography.md#qr-code-reconstruction-from-curved-glass-reflection-in-video-plaidctf-2018).
- **Audio FFT notes:** Dominant frequencies → musical note names (A-G) spell words. See [stego-advanced.md](stego-advanced.md).
- **Audio metadata octal:** Exiftool comment with underscore-separated octal numbers → decode to ASCII/base64. See [stego-advanced.md](stego-advanced.md).
- **G-code visualization:** Side projections (XZ/YZ) reveal text. See [3d-printing.md](3d-printing.md).
- **Git directory recovery:** `gitdumper.sh` for exposed `.git` dirs. See [linux-forensics.md](linux-forensics.md).
- **KeePass v4 cracking:** Standard `keepass2john` lacks v4/Argon2 support; use `ivanmrsulja/keepass2john` fork or `keepass4brute`. Generate wordlists with `cewl`. See [linux-forensics.md](linux-forensics.md).
- **Cross-channel multi-bit LSB:** Different bit positions per RGB channel (R[0], G[1], B[2]) encode hidden data. See [stego-advanced.md](stego-advanced.md).
- **F5 JPEG DCT detection:** Ratio of ±1 to ±2 AC coefficients drops from ~3:1 to ~1:1 with F5; sparse images need secondary ±2/±3 metric. See [stego-image.md](stego-image.md#f5-jpeg-dct-coefficient-ratio-detection-apoorvctf-2026).
- **PNG unused palette stego:** Unused PLTE entries (not referenced by pixels) carry hidden data in red channel values. See [stego-image.md](stego-image.md#png-unused-palette-entry-steganography-apoorvctf-2026).
- **Keyboard acoustic side-channel:** MFCC features from keystroke audio + KNN classification against labeled reference. 10ms window captures impact transient. See [signals-and-hardware.md](signals-and-hardware.md).
- **TCP flag covert channel:** 6 TCP flag bits (FIN/SYN/RST/PSH/ACK/URG) = values 0-63, encoding base64 characters. Nonsensical flag combos on a consistent dest port = covert data. See [network-advanced.md](network-advanced.md).
- **Brotli decompression bomb seam:** Compressed bomb has repeating blocks; flag breaks the pattern at a seam. Compare adjacent blocks to find discontinuity, decompress only that region. See [network-advanced.md](network-advanced.md).
- **Git reflog/fsck squash recovery:** `git rebase --squash` leaves orphaned objects recoverable via `git fsck --unreachable --no-reflogs`. See [linux-forensics.md](linux-forensics.md).
- **DNS trailing byte binary:** Extra bytes (`0x30`/`0x31`) appended after DNS question structure encode binary bits; 8-bit MSB-first chunks → ASCII. See [network-advanced.md](network-advanced.md).
- **Fake TLS + mDNS key + printability merge:** TCP stream disguised as TLS hides ZIP; XOR key from mDNS TXT record; merge two decrypted arrays by selecting printable characters. See [network-advanced.md](network-advanced.md).
- **Seed-based pixel permutation stego:** Deterministic pixel shuffle (Fisher-Yates with known seed) + multi-bitplane interleaved LSB extraction from Y channel → hidden QR code. See [stego-image.md](stego-image.md#seed-based-pixel-permutation--multi-bitplane-qr-l3m0nctf-2025).
- **BTRFS snapshot recovery:** Deleted files persist in BTRFS snapshots/alternate subvolumes. `mount -o subvol=@backup` accesses historical copies. See [disk-recovery.md](disk-recovery.md#btrfs-subvolumesnapshot-recovery-bsidessf-2026).
- **JPEG XL TOC permutation:** JXL's progressive TOC permutation controls tile convergence order during partial decode. Truncate at increasing offsets, measure which tiles converge first → convergence order encodes flag. See [stego-advanced-2.md](stego-advanced-2.md#jpeg-xl-toc-permutation-steganography-bsidessf-2026).
- **Kitty terminal graphics:** `ESC_G` protocol embeds zlib-compressed RGB image data in base64 chunks. Strip escape sequences, concatenate, decompress, reconstruct. See [steganography.md](steganography.md#kitty-terminal-graphics-protocol-decoding-bsidessf-2026).
- **ANSI escape sequence stego:** Flag text interleaved between ANSI color codes and braille characters. Invisible when rendered; extract by stripping escape sequences and non-ASCII. See [steganography.md](steganography.md#ansi-escape-sequence-steganography-in-terminal-art-bsidessf-2026).
- **Autostereogram solving:** Duplicate layer, difference blend, shift horizontally ~100px to reveal hidden 3D text. See [steganography.md](steganography.md#autostereogram--magic-eye-solving-bsidessf-2026).
- **Two-layer byte+line interleaving:** Two files byte-interleaved, then scanlines interleaved. Deinterleave even/odd bytes first (valid images), then even/odd lines. See [steganography.md](steganography.md#two-layer-byteline-interleaving-bsidessf-2026).
- **SMB RID recycling:** Guest auth + LSARPC `LsaLookupSids` with incrementing RIDs enumerates AD accounts from PCAP. See [network-advanced.md](network-advanced.md#smb-rid-recycling-via-lsarpc-midnight-2026).
- **Timeroasting (MS-SNTP):** NTP requests with machine RIDs extract HMAC-MD5 hashes from DC; crack with hashcat -m 31300. See [network-advanced.md](network-advanced.md#timeroasting--ms-sntp-hash-extraction-midnight-2026).
- **Android forensics:** Extract APK with `adb pull`, analyze with `apktool`, check `shared_prefs/` and SQLite databases in `/data/data/<package>/`. See [disk-and-memory.md](disk-and-memory.md#android-forensics).
- **Docker container forensics:** An earlier image layer may retain a file removed by a later layer. Image history may disclose a recorded value; it is not a complete build log. See [disk-and-memory.md](disk-and-memory.md#container-forensics-docker).
- **Cloud storage forensics:** S3/GCP/Azure versioning preserves deleted objects. `list-object-versions` recovers deleted flags. See [disk-and-memory.md](disk-and-memory.md#cloud-storage-forensics-aws-s3--gcp--azure).
- **APFS snapshot recovery:** Copy-on-write filesystem preserves historical file states in snapshots; use `icat` with different XID block offsets to read inodes across transaction IDs. See [disk-advanced.md](disk-advanced.md#apfs-snapshot-historical-file-recovery-srdnlenctf-2026).
- **Windows KAPE triage:** Pre-collected artifact ZIPs; start with PowerShell history → Amcache → MFT → registry hives. See [disk-and-memory.md](disk-and-memory.md#windows-kape-triage-analysis-utctf-2026).
- **WordPerfect macro XOR:** `.wcm` files contain macros with embedded encrypted data; XOR formula `(a+b)-2*(a&b)` = bitwise XOR. See [disk-advanced.md](disk-advanced.md#wordperfect-macro-xor-extraction-srdnlenctf-2026).
- **TLS master key from coredump:** Search coredump for session ID (from Wireshark handshake); read 48 bytes before it as master key. Create Wireshark pre-master-secret log file. See [network.md](network.md#tls-master-key-extraction-from-coredump-plaidctf-2014).
- **Git blob integrity:** An object ID mismatch establishes a mismatch with the expected object, not the cause or extent of damage. See [linux-forensics.md](linux-forensics.md#corrupted-git-blob-repair-via-byte-brute-force-csaw-ctf-2015).
- **Split archive example:** Similar sizes and digest-like filenames suggested fragments in this case; neither establishes archive membership or order. See [network.md](network.md#split-archive-reassembly-from-http-transfers-asis-ctf-finals-2013).
- **Video frame accumulation:** Video with flashing images at various positions; composite all frames (per-pixel maximum) reveals hidden QR code or image. See [stego-advanced-2.md](stego-advanced-2.md#video-frame-accumulation-for-hidden-image-asis-ctf-finals-2013).
- **Reversed audio:** Garbled audio that sounds like speech played backwards; `sox audio.wav reversed.wav reverse` or Audacity Effect → Reverse reveals hidden message. See [stego-advanced-2.md](stego-advanced-2.md#reversed-audio-hidden-message-asis-ctf-finals-2013).
- **Multi-stream video container stego:** MP4/MKV with multiple video streams; default stream is a red herring, flag in secondary stream. `ffprobe -hide_banner file.mp4` to enumerate, `ffmpeg -i file.mp4 -map 0:1 -frames:v 1 flag.jpg` to extract. See [steganography.md](steganography.md#multi-stream-video-container-steganography-bsidessf-2026).
- **FAT16 free space recovery:** Flag hidden in unallocated clusters of FAT16 filesystem. Parse FAT table, enumerate free clusters (entry = 0x0000), read data region. See [disk-recovery.md](disk-recovery.md#fat16-free-space-data-recovery-bsidessf-2026).
- **FAT16 deleted file recovery (fls/icat):** FAT deletion replaces first byte of directory entry with `0xE5` but data remains. `fls -r -d image.img` lists deleted entries, `icat image.img <inode>` recovers by inode. See [disk-recovery.md](disk-recovery.md#fat16-deleted-file-recovery-via-sleuth-kit-metactf-flash-2026).
- **Ext2 orphaned inode recovery:** Inspect with `debugfs`/Sleuth Kit first. If repair is needed, run `e2fsck` on a disposable copy and compare recovered objects; repair is not guaranteed to recover deleted data. See [disk-recovery.md](disk-recovery.md#ext2-orphaned-inode-recovery-via-fsck-bsidessf-2026).
- **Linux input_event keylogger parsing:** 24-byte `struct input_event` binary dump; filter `type==1` (EV_KEY), `value==1` (press), map keycodes via `input-event-codes.h`. See [signals-and-hardware.md](signals-and-hardware.md#linux-input_event-keylogger-dump-parsing-pwn2win-2016).
- **VBA macro cell data to binary:** Excel cells with numeric values; VBA `CByte((val-78)/3)` transforms to ELF bytes. Reimplement in Python, never run the macro. See [linux-forensics.md](linux-forensics.md#vba-macro-forensics---excel-cell-data-to-elf-binary-sharif-ctf-2016).
- **RGB parity steganography:** Sum R+G+B per pixel; even=white, odd=black renders hidden binary bitmap. See [stego-image.md](stego-image.md#rgb-parity-steganography-break-in-2016).
- **Hidden PDF objects:** Unreferenced content stream objects not in `/Kids` array. Add to `/Kids`, increment `/Count`, re-render. See [network-advanced.md](network-advanced.md#unreferenced-pdf-objects-with-hidden-pages-sharifctf-7-2016).
- **Arnold's Cat Map descrambling:** Periodic chaotic transform on square images; iterate forward map until original reappears. Period is the matrix order in `GL(2, Z_N)`. See [stego-advanced-2.md](stego-advanced-2.md#arnolds-cat-map-image-descrambling-nuit-du-hack-2017).
- **Python in-memory source recovery:** Attach `pyrasite-shell` to running Python process, decompile `__code__` objects with `uncompyle6.main.decompile` (Python <=3.8) or `pycdc` (Python 3.9+), dump `globals()` for secrets. See [linux-forensics.md](linux-forensics.md#python-in-memory-source-recovery-via-pyrasite-insomnihack-2017).
- **HFS+ resource fork recovery:** Hidden data in HFS+ Resource Forks invisible to `binwalk`/`foremost`; use HFSExplorer + 010 Editor HFS template to extract extent records. See [disk-advanced.md](disk-advanced.md#hfs-resource-fork-hidden-binary-recovery-confidence-ctf-2017).
- **Serial UART from WAV audio:** Square wave in audio encodes UART serial data; determine baud rate, parse start/stop bits, decode LSB-first byte frames. See [signals-and-hardware.md](signals-and-hardware.md#serial-uart-data-decoding-from-wav-audio-easyctf-2017).
- **High-resolution SSTV demodulation:** Standard SSTV decoders fail on high-sample-rate recordings; use manual FM demodulation via `arccos` + differentiation. See [stego-advanced-2.md](stego-advanced-2.md#high-resolution-sstv-custom-fm-demodulation-plaidctf-2017).
- **Corrupted ZIP header repair:** Fix filename length fields in both Local File Header (offset 26) and Central Directory (offset 28); fallback: brute-force raw deflate at candidate offsets. See [disk-recovery.md](disk-recovery.md#corrupted-zip-repair-via-header-field-manipulation-plaidctf-2017).
- **SQLite edit history reconstruction:** Replay insert/remove diffs from SQLite diff table to reconstruct document at every intermediate state; flag may have been typed then deleted. See [disk-advanced.md](disk-advanced.md#sqlite-edit-history-reconstruction-from-diff-table-google-ctf-2017).
- **MJPEG FFD9 trailing byte stego:** Extra bytes after JPEG EOI marker (FFD9) in MJPEG frames create invisible covert channel; split on FFD8, extract post-FFD9 data. See [stego-advanced-2.md](stego-advanced-2.md#mjpeg-extra-bytes-after-ffd9-steganography-polictf-2017).
- **USB MIDI Launchpad grid reconstruction:** MIDI Note On/Off in USB PCAP maps to 8x8 Launchpad grid (`key = row*16 + col`); reconstruct visual patterns from button press sequences. See [signals-and-hardware.md](signals-and-hardware.md#usb-midi-launchpad-traffic-reconstruction-sthack-2017).

## SMB RID Recycling via LSARPC (Midnight 2026)

Enumerate AD accounts from PCAP by analyzing LSARPC `LsaLookupSids` calls with sequential RIDs after Guest auth. Filter: `dcerpc.cn_bind_to_str contains lsarpc`.

See [network-advanced.md](network-advanced.md#smb-rid-recycling-via-lsarpc-midnight-2026) for full RPC call sequence and Wireshark filters.

## Timeroasting / MS-SNTP Hash Extraction (Midnight 2026)

Extract crackable HMAC-MD5 hashes from MS-SNTP responses by sending NTP requests with machine account RIDs. Crack with `hashcat -m 31300`.

```bash
# Extract NTP payloads, convert to hashcat format, crack
tshark -r capture.pcapng -Y "ntp && ip.src == <DC_IP>" -T fields -e udp.payload
hashcat -m 31300 -a 0 -O hashes.txt rockyou.txt --username
```

See [network-advanced.md](network-advanced.md#timeroasting--ms-sntp-hash-extraction-midnight-2026) for payload parsing script and full attack chain.

## HTTP Exfiltration in PCAP

**Quick path:** `tshark -r capture.pcapng --export-objects http,objects` exports supported HTTP objects. Check reassembly and multipart boundaries; uploads may need manual extraction. See [network.md](network.md#http-file-upload-exfiltration-in-pcap-metactf-2026).

## Common Encodings

```bash
echo "base64string" | base64 -d
echo "hexstring" | xxd -r -p
# ROT13: tr 'A-Za-z' 'N-ZA-Mn-za-m'
```

**ROT18:** ROT13 on letters + ROT5 on digits. Common final layer in multi-stage forensics. See [linux-forensics.md](linux-forensics.md) for implementation.

## Learned rules (agent-maintained)

Before a matching task, read `../training/lessons/ctf-forensics/lessons.md` if present.
Append only eligible evidence-linked rules under the [learning protocol](../training/LESSONS.md); this entire section is limited to 60 lines.
- When pcap frame order looks shuffled and TCP sequence numbers are zero, decode payloads independently, drop non-printable noise, and sort the surviving chunks by frame.time_epoch before concatenating. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-24-timestamp-ordering-of-shuffled-pcap-payload-chunks---timestamp-ordering-of-shuffled-pcap-payload-chunks)
- Literal ASCII `5C 78 38 39` spells `\x89`; it is not the single byte `89`. An intact trailer can support a format hypothesis, but a proposed original header is a reconstruction. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-24-jpeg-magic-bytes-replaced-by-literal-escape-text---jpeg-magic-bytes-replaced-by-literal-escape-text)
- When two same-size images look like noise, combine them pixel-wise with addition mod 256, subtraction, or XOR; hidden text may appear only in the combined image. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-24-image-addition-reveals-split-text---image-addition-reveals-split-text)
- When rebuilding a BitTorrent download from a pcap, place type-7 piece payloads at index*piece_length+begin on the reassembled TCP stream; infer the piece length from full-piece coverage and verify internal file structure, not just the magic header. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-25-reassemble-bittorrent-piece-messages-by-index-and-begin---reassemble-bittorrent-piece-messages-by-index-and-begin)
- A DOCX part named `word/embeddings/*.bin` need not be an OLE Compound File. Distinguish the declared relationship and content type from the observed bytes and streams. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-25-ole-package-in-docx-exposes-the-payload-via-ole10native---ole-package-in-docx-exposes-the-payload-via-ole10native)
- When 7z reports 'Unsupported Method' on RAR5-compressed members (RAR5 method v6...) and leaves empty outputs, extract the archive with unrar instead; stored members can still extract, so check output sizes. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-11-27-jpeg-appended-rar5-base64-fragment-chain---jpeg-appended-rar5-base64-fragment-chain)
- For a WMI repository, dissect.cim.CIM.from_directory parses OBJECTS.DATA, INDEX.BTR, and MAPPING*.MAP and exposes custom class defaults beyond the ROOT\subscription event consumer; read class defaults via the property's default_value and decode base64 + raw DEFLATE .NET payloads. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-01-dissect-cim-exposes-custom-wmi-class-default-payloads---dissectcim-exposes-custom-wmi-class-default-payloads)
- In a Windows triage with Chrome Login Data and the user's Protect masterkey, decrypt the masterkey with the account password, unwrap Local State, and recover saved logins; test the credential with cryptsetup tcryptDump (stdin) and decrypt VeraCrypt userspace when root is unavailable (PBKDF2-HMAC-SHA512 500000, header tweak 0, raw key at decrypted offset 192, data unit = file offset/512). [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-02-recover-chrome-saved-passwords-via-dpapi-and-decrypt-veracry---recover-chrome-saved-passwords-via-dpapi-and-decrypt-veracrypt-userspace)
- When SMB2 traffic carries an upload, reassemble the file by FileId and smb2.file_offset from Write requests using data.data; tshark --export-objects smb2 may yield nothing, so verify gap-free coverage before decrypting. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-03-smb2-upload-carve-and-net-aes-container---smb2-upload-carve-and-net-aes-container)
- For a Windows memory image, dump user hives with windows.registry.hivelist --dump and parse UsrClass.dat BagMRU shellbags with regipy after installing libfwsi-python; attribute IOCs only from windows.memmap --dump of malfind PIDs. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-03-win7-memory-triage-with-volatility-3-and-shellbags---win7-memory-triage-with-volatility-3-and-shellbags)
- For USBPcap pcapng bulk transfers, strip each frame's USBPcap pseudoheader, concatenate URB payloads, carve the archive by magic and EOCD, and validate with unzip -t and any stated packet count. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-03-usbpcap-bulk-transfer-zip-carving---usbpcap-bulk-transfer-zip-carving)
- For layered JPEG stego, use XMP/Morse for the first passphrase, carve after FFD9, try recovered passphrases with steghide, inspect near-white pixels for the next password, and validate each nested archive. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-03-layered-jpeg-stego-with-morse-steghide-and-watermark---layered-jpeg-stego-with-morse-steghide-and-watermark)
- When a pcap carries WinRM/WSMan HTTP multipart-encrypted NTLM traffic and the account password or NT hash is known, verify the NTOWFv2 domain against the captured NTProofStr, derive SessionBaseKey = HMAC_MD5(NTOWFv2, NTProofStr) and the RC4 key-exchanged ExportedSessionKey, then unwrap each MS-WSMV message in per-direction order with pyspnego's NTLMProxy using direction-specific seal/sign keys and RC4 state at sequence zero; decode CLIXML arguments and stream base64 for commands and output. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-03-decrypt-winrm-powershell-remoting-from-a-pcap-with-the-ntlmv---decrypt-winrm-powershell-remoting-from-a-pcap-with-the-ntlmv2-session-key)
- For pcap HTTP exfil hidden in hex cookie values, extract per-frame tcp.payload, concatenate the chunks in capture order, hex-decode, undo a single-byte XOR validated against the base64 layer, then base64-decode. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-04-pcap-cookie-chunks-with-hex-xor-and-base64-layers---pcap-cookie-chunks-with-hex-xor-and-base64-layers)
- For a tar with custom PAX user.* hex records, test them as bitmap rows: use a companion numeric PAX value as width, sort rows by entry mtime, trim to that width, render, and vertically flip to recover hidden text. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-04-tar-pax-user-hex-rows-as-bitmap-text---tar-pax-user-hex-rows-as-bitmap-text)
- For DNS-exfil pcaps with Base32 labels, reverse the downloaded stager statically, reproduce its image-derived key, brute-force a millisecond PRNG seed against the transmitted nonce, then reassemble index-prefixed chunks and verify the ciphertext CRC trailer before decrypting. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-04-dns-exfil-stager-chain-with-png-sampled-key-and-time-seeded---dns-exfil-stager-chain-with-png-sampled-key-and-time-seeded-prng)
- On a FAT image with zeroed deleted-file chains, match free-run cluster totals to the deleted directory-entry sizes and validate candidate segment orders against the file format (JPEG scan progression and EOI at the declared size); do not trust icat's contiguous assumption or an identical zeroed FAT2. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-05-fat32-zeroed-chain-deleted-file-reconstruction---fat32-zeroed-chain-deleted-file-reconstruction)
- For XLSM/XLSX files, enumerate sheets from xl/workbook.xml and treat state=veryHidden (or state=hidden) as a data-hiding signal; read the matching worksheet XML directly instead of trusting Excel's visible sheet list. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-05-xlsm-veryhidden-worksheet-recovery---xlsm-veryhidden-worksheet-recovery)
- When recovering a file value as of a past event from Vim persistent undo, place the undo file in an undodir under the name Vim derives from the copied buffer's full path, traverse all sequences including alt branches, and use the last saved state before the recorded event, calibrated against any earlier weaker container. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-05-vim-persistent-undo-recovers-lock-time-buffer-state---vim-persistent-undo-recovers-lock-time-buffer-state)
- When PDF text extraction disagrees with rendering, render with independent engines and trust the glyph-level text at the annotated or circled coordinates; per-font glyph remapping can make content strings and ToUnicode a decoy. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-05-rendered-pdf-glyphs-beat-text-extraction-when-fonts-remap---rendered-pdf-glyphs-beat-text-extraction-when-fonts-remap)
- When a page-cache file carve decodes only partially and later physical pages hold zeros or non-file data, test neighboring high-entropy 4 KiB pages as the missing file page and validate each rebuilt candidate by decoding and scoring the expected content; page-cache pages are not physically contiguous. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-05-deleted-webp-rebuilt-from-noncontiguous-page-cache-pages---deleted-webp-rebuilt-from-noncontiguous-page-cache-pages)
- When pcap chunks look random and metadata is jittered, select genuine exfil packets by valid UDP checksum, recover their order from the IP ID, and treat a decoded Salted__ header as an OpenSSL file whose passphrase may come from another covert channel; validate the cipher and KDF against known file-header bytes. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-07-udp-checksum-and-ip-id-ordering-for-salted-dns-exfil---udp-checksum-and-ip-id-ordering-for-salted-dns-exfil)
- On ext4 images, dump each file's raw last allocated block beyond i_size (icat truncates at i_size) and enumerate user.* xattrs with debugfs ea_list; if a recovered OpenSSL Salted__ blob decrypts with one obvious token pair, treat it as possible bait and test the remaining blobs under the same KDF/cipher, keeping only the pair with readable plaintext. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-07-ext4-file-slack-openssl-blobs-keyed-by-xattr-suffixes-and-de---ext4-file-slack-openssl-blobs-keyed-by-xattr-suffixes-and-deleted-file-words)
- In multi-member gzip stego where gunzip stops at a non-gzip PAD gap, parse the hidden members and use the MTIME low bytes of unmarked members as a hidden tag; try OpenSSL PBKDF2-SHA256/AES-256-CBC passphrases formed as <banner-key>-<tag>, and validate ambiguous ASCII-art glyphs against a decoy lock that decrypts successfully. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-08-gzip-member-mtime-tag-and-banner-key-openssl-locks---gzip-member-mtime-tag-and-banner-key-openssl-locks)
- When a visible PNG tag only decrypts a self-described bait blob, sort private numeric chunks by the number stored inside each, hex-encode the low bytes of one marker group in that order as the hidden tag, and test token-tag OpenSSL PBKDF2-SHA256-100000/AES-256-CBC passwords against the remaining locks. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-08-marked-low-byte-tag-from-private-chunk-numbers-after-a-bait---marked-low-byte-tag-from-private-chunk-numbers-after-a-bait-tag)
- For a WiFi pcapng carrying RDP, convert to pcap for aircrack/airdecap, recover Mimikatz-exported PFX credentials from plaintext backdoor output, and when Wireshark rejects its obsolete RSA-keys preference, verify the certificate match, derive the TLS 1.2 RSA master secret from the ClientKeyExchange, and decrypt via a CLIENT_RANDOM keylog file; read the RDP clipboard channel for copied text. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-08-wpa-to-rdp-chain-with-plaintext-backdoor-and-manual-tls-keyl---wpa-to-rdp-chain-with-plaintext-backdoor-and-manual-tls-keylog)
- When zsteg aborts with a zpng SystemStackError on a very tall PNG, crop a modest-height tile (start at the top) and rerun zsteg there; a sequential LSB payload can begin at the first pixel, and zsteg's lsb byte order packs bits MSB-first. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-11-zsteg-stack-overflow-on-tall-png-and-zeroed-blue-lsb-plane---zsteg-stack-overflow-on-tall-png-and-zeroed-blue-lsb-plane)
- For a bandwidth-limited NBD/ext4 forensic service, build the generator locally to learn allocation geometry, follow fast symlink targets, fetch only minimal blocks, reconstruct known JPEG headers, and OCR Face7x13 with width 7n-1. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-25-nbd-ext4-symlink-geometry-and-jpeg-ocr-under-read-limits---nbd-ext4-symlink-geometry-and-jpeg-ocr-under-read-limits)
- When a documented KDF/AEAD recipe fails to authenticate, first validate every extracted token against its protocol format (e.g. a DKIM bh should be 44-char base64, not short hex); if a token violates the format, sweep its prefix lengths and the other token's plausible spellings, using the AEAD tag as an exact oracle. [Evidence](../training/lessons/ctf-forensics/lessons.md#ctf-forensics-2026-12-27-dkim-bh-length-anomaly-prefix-sweep-against-the-aead-tag---dkim-bh-length-anomaly---prefix-sweep-against-the-aead-tag)
