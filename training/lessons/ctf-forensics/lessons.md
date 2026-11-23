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
