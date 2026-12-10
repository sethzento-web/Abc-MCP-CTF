# Local skill hardening audit

> Historical record, superseded by AGENTS.md.

Date: 2026-11-20

Upstream: <https://github.com/ljagiello/ctf-skills>

Base commit: `20d182d9377f0467830f314bb0f843cae4dbf55e`

Source checkout: `/home/neo/.config/opencode/ctf-skills`

Installed library: `/home/neo/.config/opencode/skills/ctf-library`

Practice set: `/home/neo/.config/opencode/ctf-practice/2026`

## Scope and improvements

Reviewed all 13 skill entrypoints, their routing, the existing evaluation design,
and selected supporting references for concrete errors. Added
[COMPETITION.md](../../COMPETITION.md), linked from every skill, with evidence logs,
attack prerequisites, category-specific validation, and durable learning.

| Skill | Main improvement |
|---|---|
| solve-challenge | Evidence-based budgets, current-model compatibility, concrete case files, training entrypoint |
| ctf-crypto | Correct RSA root/inverse conditions; removed nonfunctional Boneh-Durfee placeholders and unsupported performance claims |
| ctf-web | Evidence-derived accounts/candidates, positive session validation, correct base64url decoding, corrected callback examples |
| ctf-pwn | Runtime/ABI checks, accurate PIE/NX implications, ret2csu and CET conditions, register and synchronization caveats |
| ctf-reverse | Full-evidence triage with legitimate previews; original-checker validation and exact byte semantics |
| ctf-forensics | Correct TLS prerequisites, evidence-preserving repairs, sequence-aware reassembly, qualified attribution heuristics |
| ctf-malware | Explicit cipher-state/direction and key/IV assumptions; static decode and evidence validation |
| ctf-osint | Source corroboration and date tracking; hash length treated as a clue rather than proof |
| ctf-ai-ml | Correct LoRA scaling/layout, deterministic merge comparison, distinct inversion objectives |
| ctf-misc | Bounded non-destructive extraction, runtime-specific jail analysis, corrected vm2 reference |
| ctf-similar-search | Available-tool fallback, full event/year queries, complete returned extraction text, failure exit status |
| ctf-writeup | Reproducible inputs/commands, explicit verification status, honest unknown metadata and lessons |
| ctf-learning | Post-lab debrief skill: evidence capture, novelty check, verified promotion, regression, and growth log |

Removed the fixed model ladder and missing router-helper dependency from the
solver reference. Corrected the reverse behavioral evaluation so it measures
recovery beyond a preview rather than banning preview commands.

Relabeled existing brute-force/LLL smoke tests to avoid presenting them as
full Boneh-Durfee, HNP, NTRU, or modular small-root attack validation.

Primary sources consulted for technical corrections:

- [Wireshark TLS](https://wiki.wireshark.org/TLS)
- [PEFT LoRA](https://huggingface.co/docs/peft/developer_guides/lora)
- [jvdsn Boneh-Durfee implementation](https://github.com/jvdsn/crypto-attacks/blob/master/attacks/rsa/boneh_durfee.py)
- [mimoo Herrmann-May implementation](https://github.com/mimoo/RSA-and-LLL-attacks/blob/master/boneh_durfee.sage)

## Measured results

| Check | Result |
|---|---|
| Original repository suite | 110 passed, 8 skipped |
| Hardened repository suite | **156 passed, 8 skipped** |
| Added end-to-end drill cases | 9 categories × 3 seeds = 27 passing cases |
| Added negative/control cases | 11 passing cases |
| Added installer safety cases | 4 passing cases |
| Added lesson-note cases | 4 passing cases |
| Generated seed-2026 reference run | **9/9 correct answers** |
| Crypto Python-fence syntax | 359 syntax-valid, 9 Sage fences skipped, 0 syntax failures |
| Changed non-crypto Python fences | Parsed successfully |
| New Python modules | Parsed successfully |
| Skill frontmatter and rule-case YAML | Parsed successfully |
| Modified JavaScript assertions | `node --check` passed |
| Patch whitespace | `git diff --check` passed |

The crypto checker reports 368 fences and also marks 51 oracle/network fences
as execution-skipped. They overlap with syntax-checked fences; no technique
fences were executed by that syntax-only run.

Commands used:

```bash
python3 -m pytest tests/ -q -ra
python3 scripts/verify_crypto_examples.py --json
node --check evals/lib/assertions.js
git diff --check
python3 training/drills.py generate --out ../ctf-practice/2026 --seed 2026
python3 training/reference_solvers.py --work ../ctf-practice/2026 --out ../ctf-practice/2026/reference-answers.json
python3 training/drills.py grade --work ../ctf-practice/2026 --answers ../ctf-practice/2026/reference-answers.json
python3 scripts/sync_skills.py --dry-run
python3 scripts/sync_skills.py
```

The generation/reference commands intentionally refuse existing output paths.
Use a new destination when repeating them.

## Remaining coverage and environment gaps

- Six existing tests skipped because `fpylll` is unavailable, one for `galois`,
  and one for `pwntools` (`pwn` import). These are untested coverage, not passes.
- `gdb`, `checksec`, `gmpy2`, and `z3` were also unavailable in the inspected
  environment. Prepare the relevant category runtime before an event that
  depends on these tools.
- `hashcat`, `john`, `tshark`, `exiftool`, `binwalk`, `file`, `strings`, and `xxd`
  were found on PATH. Presence alone is not a functional tool smoke test.
- Full Transformers/PEFT inference, real binary exploitation, kernel work,
  realistic large lattices, live web targets, and real-world OSINT were not
  validated by these local drills.
- Provider-backed promptfoo evaluations and held-out model comparisons were
  not run. These measurements do not establish a model solve-rate improvement.
- The repository's hundreds of historical technique examples have not all
  received mathematical or end-to-end runtime verification. The shared workflow
  requires checking each technique's prerequisites against the actual challenge.

## Next training step

Run the [practice protocol](../README.md) without opening the reference answers,
then choose unseen real challenges matching the upcoming CTF. Track time,
evidence, hints, failures, and fresh-run reproducibility. Promote a lesson into
the skill library only after verifying it and recording when it does not apply.
