# Pending proposals

## LEVELS.md (level tracking)

Status: PENDING

Justification: continuous mode requires persisted per-category levels; the current lessons format has no level field.

```diff
--- /dev/null
+++ b/training/LEVELS.md
@@
+# Training levels
+
+Provisional levels based on verified solves and help level. No flags or credentials.
+
+| Category | Level | Evidence | Progress to next |
+|---|---|---|---|
+| ctf-web | L2 | Natas 0-23; redirect/header/session lessons | 0/3 |
+| ctf-crypto | L2 | Krypton 1-7; RSA/Vigenere/stream lessons | 0/3 |
+| ctf-pwn | L2 | Narnia 0-9; Behemoth 0-2; ret2libc/format-string/PATH | 0/3 |
+| ctf-pentest | L2 | verified HTB/THM lessons | 0/3 |
+| ctf-forensics | L1 | pcap/image lessons | 0/3 |
+| ctf-reverse | L1 | Python keygen lesson | 0/3 |
+| ctf-malware | L1 | no verified lesson | 0/3 |
+| ctf-osint | L1 | no verified lesson | 0/3 |
+| ctf-ai-ml | L1 | malicious pth + tensor diagonal | 1/3 |
+| ctf-misc | L1 | pyjail lesson | 0/3 |
```
