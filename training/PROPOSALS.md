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

[APPROVED] 2026-11-25 | source: google/google-ctf | fetch-from: https://github.com/google/google-ctf | contents: archived Google CTF challenge source plus much of the deployment infrastructure, organized by year from 2017 onward | terms: README.md warns that challenge code is intentionally vulnerable and unsafe on production infrastructure; LICENSE is Apache-2.0, with sections 2 and 4 granting reproduction, derivative-work, and distribution rights subject to notice conditions; no explicit AI/automation clause was located in those pages.
[APPROVED] 2026-11-25 | source: cryptohack/ctf_archive | fetch-from: https://github.com/cryptohack/ctf_archive | contents: past cryptography challenges with static release files and optional Docker-backed server files; README.md documents local deployment | terms: README.md "License" says submitted challenges use the MIT license, and LICENSE grants use, copying, modification, publication, distribution, sublicensing, and sale subject to retaining the copyright and permission notice; no explicit AI/automation clause was located in those pages.
[APPROVED] 2026-11-25 | source: SunshineCTF/SunshineCTF-2025-Public | fetch-from: https://github.com/SunshineCTF/SunshineCTF-2025-Public | contents: public SunshineCTF 2025 challenge set with source, player-facing artifacts, and pwnmake/Docker build instructions | terms: README.md says challenges are MIT-licensed unless otherwise specified, and LICENSE grants use, copying, modification, publication, distribution, sublicensing, and sale subject to retaining the copyright and permission notice; no explicit AI/automation clause was located in those pages.
[APPROVED] 2026-11-25 | engagement: clarify the SunshineCTF per-directory LICENSE rule and fill clearance placeholders. The approved source line still has `checked: <DATE you read the license>` and `basis: <LICENSE URL and what it says>`, and it says "skip any challenge directory that has its own license or terms file". Every Misc/Forensics/Web/i95 challenge directory contains an MIT LICENSE substantively matching the repository-root LICENSE, so the literal note keeps ctf-misc (1 verified lesson) and ctf-forensics (3) ineligible. Suggested exact edit: set `checked: 2026-11-25`, set `basis: https://github.com/SunshineCTF/SunshineCTF-2025-Public/blob/main/LICENSE is MIT; inspected per-challenge LICENSE files are also MIT`, and change the note to `note: skip a challenge directory only when its license or terms differ from the repository MIT license`. No change applied; the current line remains in force.
[REJECTED] 2026-11-25 | source: RPISEC/MBE | fetch-from: https://github.com/RPISEC/MBE | contents: Modern Binary Exploitation course labs and projects (lab01-lab10, project1-project2) with source, prebuilt release binaries, lecture materials, and a wargame VM | terms: README.md "Licensing" says the course is for academic and educational use only; code is BSD-2-Clause (LICENSE), lecture slides are CC BY-NC 4.0, and the README asks users not to publicly post lab writeups or exploits; no explicit AI/automation clause was located in those pages.
[PROPOSAL] 2026-11-25 | source: CyLabAcademy/picoCTF | fetch-from: https://github.com/CyLabAcademy/picoCTF | contents: deprecated picoCTF 2019 platform source plus a problems/ directory of example challenge source and bundles intended for local deployment | terms: README.md "Credits" says CMU and ForAllSecure released all code under the MIT LICENSE; the root LICENSE is MIT; no explicit AI/automation clause was located in those pages.
[PROPOSAL] 2026-11-26 | category: ctf-ai-ml | gap: no pre-cleared source in training/ENGAGEMENT.md provides an offline AI/ML practice exercise; kind needed: offline, open-license source of self-contained AI/ML challenges runnable without external services, accounts, or downloads.
[PROPOSAL] 2026-11-26 | category: ctf-malware | gap: no pre-cleared source in training/ENGAGEMENT.md provides an offline malware practice exercise; kind needed: offline, open-license source of statically-analyzable malware samples or C2 captures; samples must not be executed on host.
[PROPOSAL] 2026-11-26 | category: ctf-ai-ml | source: Attaxium/ai-red-team-lab | fetch-from: https://github.com/Attaxium/ai-red-team-lab | contents: five self-contained Docker challenges for local LLM red teaming (direct prompt injection, blocklist and output-filter bypass, RAG indirect injection, guardrail-classifier evasion, agent tool abuse), each with app source, Docker and compose files, hints, and SOLUTION.md; README says ./up mock runs a scripted target with no model download, while the default mode pulls qwen2.5:3b-instruct locally and needs no cloud API keys or accounts | terms: LICENSE is dual-licensed: Dockerfiles, compose files, and Python source under MIT, and README/SOLUTION prose under CC BY-SA 4.0, which permits sharing and adaptation for any purpose including commercial use with attribution and share-alike; README "Legal" limits use to education and authorised testing; no explicit AI/automation clause was located in LICENSE, README, or the challenge pages.
[PROPOSAL] 2026-11-26 | category: ctf-forensics | source: JoeSherif97/shadow-forensics | fetch-from: https://github.com/JoeSherif97/shadow-forensics | contents: two self-contained DFIR challenges with in-repo artifacts: "Walking Dead" supplies walking_dead.rar, described as a raw disk image with manipulated partition tables and hidden ext4/NTFS partitions, and "GDGCO" supplies GDGCO.jpg with embedded archive data; each challenge directory also includes a README and solution.md | terms: LICENSE is BSD 3-Clause, permitting source and binary redistribution and modification subject to copyright-notice retention and no-endorsement conditions; README "Notes" says descriptions and solutions are provided for educational and portfolio purposes; no explicit AI/automation clause was located in LICENSE, README, or the challenge pages.
[PROPOSAL] 2026-11-26 | category: ctf-forensics, ctf-malware | source: Azr43lKn1ght/DFIR-LABS | fetch-from: https://github.com/Azr43lKn1ght/DFIR-LABS | contents: 35 DFIR, incident-response, malware-analysis, and threat-hunting labs; some handouts are stored in-repo (for example Master of DFIR - Phishing/handout.zip, about 25 MB, and Master of DFIR - Coffee/handout.zip) while many others point to external Drive or Mega links, so exercise selection must verify the in-repo tree; challenge READMEs include questions and some solution files | terms: LICENSE is MIT; README "Usage" says the labs are free for anyone to use and requests use of the original links plus author attribution; README "Important Notice" warns that challenge files may contain ransomware, trojans, stealers, or C2 software and must be handled only in an isolated VM or sandbox, not executed on the host; no explicit AI/automation clause was located in LICENSE, README, or the challenge pages.
