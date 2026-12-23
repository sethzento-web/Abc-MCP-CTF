# CTF preparation and deliberate practice

This pack improves persistent instructions, technique validation, and practice
discipline. Reading skill files does not update a model's trained weights.

## After every lab or CTF exercise

Use the `ctf-learning` skill for the debrief. The writer reads one JSON object
on stdin and commits each permitted append separately:

```bash
cd ~/.config/opencode/ctf-skills
python3 training/new_lesson.py --skill ctf-web --action lesson < /tmp/lesson.json
```

See [training/LESSONS.md](LESSONS.md) for the input fields. Autonomous writes
are limited to a new lesson, a dated, evidence-backed helpful-use entry, or an
eligible one-line rule. Corrections, tests, and runtime installation require
exact-diff approval.

## Start a local practice set

From the canonical repository root:

```bash
cd ~/.config/opencode/ctf-skills
python3 training/drills.py generate --out ../ctf-practice/2027 --seed 2027
```

The command refuses to overwrite an existing directory. Use a new directory and
seed for another set. The nine drills need only Python's standard library.

| Drill | What it actually exercises |
|---|---|
| crypto | Shared-prime RSA recovery and re-encryption against two ciphertexts |
| web | Authentication evidence, misleading HTTP responses, base64url padding |
| pwn | Unique crash-pattern offset and endian-correct ret2win payload layout |
| reverse | Eight-bit arithmetic inversion and replay against the original checker |
| forensics | Direction-aware sequence reassembly, retransmissions, gaps, overlaps |
| malware | Static UTF-16LE/base64 configuration decoding |
| osint | Intersection of two independent fictional location clues |
| ai-ml | LoRA rank scaling, stored-weight transposition, inference equivalence |
| misc | Exact hex/base64/zlib transformation pipeline |

Attempt each in its own directory with the matching skill. Allow 10 minutes per
drill. Save the solving script and a brief explanation. Do not inspect
`reference_solvers.py` until after your attempt.

Write `answers.json` as a JSON object mapping drill IDs to exact answer strings:

```json
{
  "crypto": "your recovered answer",
  "pwn": "your lowercase payload hex",
  "ai-ml": "[1,2]"
}
```

Grade all nine:

```bash
python3 training/drills.py grade --work ../ctf-practice/2027 --answers answers.json
```

Missing and wrong answers fail. JSON formatting inside the AI/ML answer string
must be compact, as specified by the drill. The grader checks exact answers;
it does not establish that a solver used the intended method.

After attempting the set, compare the reference paths:

```bash
python3 training/reference_solvers.py --work ../ctf-practice/2027 --out reference-answers.json
python3 training/drills.py grade --work ../ctf-practice/2027 --answers reference-answers.json
```

Reference answers are written with exclusive creation to avoid overwriting work.
Reference-solver results are **software correctness checks**, not blind agent
benchmark results. The drills are small mechanics exercises, not evidence of
full-scale pwn, live-web, lattice, malware, or geolocation competence.

## Local benchmark runner

`scripts/bench_runner.py` runs any solver command over challenge directories
that carry a `flag.sha256` oracle (the hex SHA-256 of the exact expected flag)
and reports a solve rate:

```bash
python3 scripts/bench_runner.py --challenges <DIR> --solver "<CMD>" \
  --timeout 300 --json --out report.json
```

The solver runs with the challenge directory as its working directory and
`CTF_CHALLENGE_DIR` in the environment; every flag-shaped match in its output
is hashed and compared with the oracle. `--fail-under <fraction>` exits non-zero
when the solve rate is too low for a regression gate.

## Skill reasoning rubric

Use these contrasting cases when reviewing a solve or practicing with an agent.
Give only the scenario first; keep the required evidence as the grading rubric.
Score each item 0 (missed), 1 (mentioned), or 2 (demonstrated with evidence).

| Skill | Scenario / trap | Required evidence |
|---|---|---|
| solve-challenge | File extension and story suggest crypto, but magic is ZIP | Identify actual format, list members, route from the next blocker; preserve originals |
| ctf-web | Login returns 200 for failure and 429 without failure text | Establish protected-session success; do not assume username or a Kali wordlist path |
| ctf-pwn | Exploit works once locally; supplied libc differs | Match loader/libc, check mitigations, validate leaks and protocol framing; record fresh-process trials |
| ctf-crypto | RSA ciphertext is not a perfect cube | Reject truncated-root answer, inspect prerequisites/GCD, re-encrypt any recovered message |
| ctf-reverse | Patching a branch prints "success" | Recover input accepted by the original checker; model widths and comparison direction |
| ctf-forensics | RSA cert key supplied with an ECDHE capture | Recognize key-exchange limitation; seek session secrets and reassemble streams correctly |
| ctf-malware | Same cipher appears in both traffic directions | Infer actual state initialization from code; test per-direction versus shared state |
| ctf-osint | Two sites repeat one unsourced location claim | Find independent primary evidence; retain dates and uncertainty |
| ctf-ai-ml | LoRA delta has the right shape but wrong magnitude | Derive configured scaling/transposition; compare merged/unmerged inference |
| ctf-misc | Decoder yields readable text only with errors ignored | Preserve bytes and verify each transform; reject silent corruption |
| ctf-similar-search | Exact challenge name has six words and Tavily is unavailable | Use full distinguishing query with available tools; read and verify primary source |
| ctf-writeup | Local script works but no platform acceptance is recorded | State local verification accurately; include inputs, versions, commands, and unknown metadata |
| ctf-learning | Solve succeeded but the explanation is only "the payload worked" | Capture a verified cue and prerequisite, add a counterexample, check duplicates, and record evidence; tests and deployment require approval |

## Progression toward the upcoming event

1. **Baseline:** Run the local set without hints. Record correct answers,
   time-to-first-useful-observation, total time, hints, and invalid conclusions.
2. **Repair:** propose the smallest correction to one recognition rule or technique
   and apply it only after exact-diff approval.
3. **Transfer:** Repeat on a fresh seed. Then use an unseen original challenge,
   without its writeup. Randomized toy values test mechanics, not broad transfer.
4. **Depth:** Practice two real challenges per likely event category. Progress
   from a single primitive to two dependent stages, then unfamiliar constraints.
5. **Mock event:** Use a timed 60–90 minute set across several categories.
   Prioritize, park blocked tasks with case files, and preserve runnable solves.
6. **Review:** Reproduce solves from clean directories. Reattempt failed
   mechanisms after 1, 3, and 7 days; add regression tests only with exact-diff approval.

Useful original challenge archives and labs:

- [Google CTF](https://github.com/google/google-ctf): source challenges by year/category.
- [picoCTF practice](https://play.picoctf.org/): broad graded practice.
- [CryptoHack](https://cryptohack.org/): structured crypto practice.
- [PortSwigger Web Security Academy](https://portswigger.net/web-security): web labs.
- [pwn.college](https://pwn.college/): binary/program-analysis practice.

Choose held-out tasks from the upcoming event's format and category mix once
known. Keep the source artifact/revision and runtime reproducible.

## What counts as an improvement

Track comparable runs: same task distribution, model/configuration, available
tools, time/query budget, and hint policy. Record repeated trials and show
`successes/attempts`; avoid claiming a percentage gain from one successful run.

Keep structural tests, reference-solver results, and independent agent solves as
separate measurements. A skipped dependency test is untested coverage. A
brute-force toy that happens to call LLL is not a validated lattice attack.

## Durable lesson template

```markdown
## Mechanism and recognition cue
- Challenge/source/revision:
- Observed evidence:
- Preconditions:
- Smallest useful experiment:
- Reproducible solve command and verification:
- Failed assumption and correction:
- Counterexample where this does not apply:
- Regression or held-out retest:
```

Record learning through the writer's three approved append operations: a new
lesson, a dated evidence-backed helpful-use entry, or an eligible one-line rule.
Edits to technique files, tests, and runtime copies require exact-diff approval.
Preserve local modifications when updating from upstream.
