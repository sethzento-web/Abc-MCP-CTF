# PCAP Case Triage: Index, Query, Beacons, Tunnels

A repeatable workflow for a capture when a quick `tshark` grep does not finish
the challenge. Treat the capture as a small case: hash it, index it, query it,
then prove the finding.

## 1. Hash and profile

```bash
sha256sum capture.pcap
capinfos capture.pcap                        # count, duration, encapsulation, snaplen
tshark -r capture.pcap -q -z io,phs          # protocol hierarchy
tshark -r capture.pcap -q -z conv,tcp        # top TCP conversations
tshark -r capture.pcap -q -z endpoints,ip    # top endpoints
```

- Record the capture time range, encapsulation, and truncation.
- Sketch the host map before chasing strings.

## 2. Index fields into a queryable table

```bash
tshark -r capture.pcap -T fields -E header=y -E separator=, \
  -e frame.number -e frame.time_epoch -e ip.src -e ip.dst \
  -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport \
  -e _ws.col.Protocol -e frame.len -e tcp.stream -e dns.qry.name \
  > flows.csv
```

- Query with Python/SQLite (`csv` + `sqlite3`) or pandas: filter by host,
  port, time window, stream id; pivot on a name or IP.
- For large captures, bound every command with a time window or display filter
  (`-Y 'ip.addr==10.0.0.5'`).

## 3. Reassembly and objects

- Follow a stream: `tshark -r capture.pcap -q -z follow,tcp,ascii,<stream>`.
- Export HTTP objects: `tshark -r capture.pcap --export-objects http,out/`.
- Reassemble streams in Python by `tcp.stream`; preserve direction and
  de-duplicate retransmissions by sequence number (check gaps and overlaps).
- TLS: look for a key log (`SSLKEYLOGFILE`), exported `CLIENT_RANDOM` keys, or a
  private key in the challenge; decrypt in Wireshark/tshark.
- HTTP metadata: Host, method, path, status, content-type, user-agent, cookies.

## 4. Beacon detection

Periodic callbacks show regular inter-arrival times:

- Group packets by (src, dst, dst port) and compute inter-arrival deltas.
- Score by coefficient of variation (std/mean): low CV plus a repeated payload
  size is suspicious; added jitter may hide it (check SNI/JA3/timing instead).
- FFT or autocorrelation of the time series exposes hidden periodicity.
- Check connection counts to rare domains/IPs and consistent request sizes.

## 5. DNS tunneling and exfiltration

Heuristics over `dns.qry.name`, TXT queries and `dns.qry.type`:

- Long labels, high per-label entropy, many unique subdomains under one parent,
  high query frequency, TXT-only queries, base32/base64-looking labels.
- Reconstruct: split labels by position, decode, `zlib`; look for interleaved
  sequence numbers (e.g. `0.<n>.exfil.example`).

## 6. Lateral movement and identity

- Internal connections and service ports: 445 (SMB), 3389 (RDP), 5985/5986
  (WinRM), 22 (SSH), 88/389/636 (Kerberos/LDAP).
- Failed-then-successful auth sequences, NTLMSSP in cleartext protocols,
  repeated logons, unusual share access.
- Combine with host timelines; timestamps are UTC.

## 7. Timeline and tools

- Zeek: `zeek -r capture.pcap local` produces `conn.log`, `dns.log`,
  `http.log`, `files.log`, `ssl.log`; query with `zeek-cut`.
- Suricata: `suricata -r capture.pcap -c suricata.yaml -l out/` writes
  `eve.json` alerts.
- Plaso: `psort.py -o dynamic ...` for a merged timeline of mixed logs.
- YARA over extracted artifacts; `file` and `strings` each exported object.

## 8. Validation

- Reproduce every finding from the original capture with a command or script;
  cite frame numbers, stream ids, and exported file paths.
- A pattern is a hypothesis until it decodes to text or a flag and passes the
  checker; record negative coverage (hosts and streams checked).
- Keep exported artifacts and the exact filters used.
