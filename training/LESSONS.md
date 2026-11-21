# Post-lab learning loop

Use the `ctf-learning` skill after every lab, CTF exercise, or challenge you
solve or fail. The goal is to turn **verified evidence** into reusable guidance,
not to accumulate notes.

## 1. Capture the raw lesson

Create one note per new mechanism:

```bash
cd ~/.config/opencode/ctf-skills
python3 training/new_lesson.py \
  --skill ctf-web \
  --title "JWT header confusion" \
  --source "PortSwigger lab / 2026-11-20"
```

Fill `training/lessons/<date>-<skill>-<slug>.md` from the actual commands and
outputs. Keep flags, credentials, tokens, and private target data out of the
lesson.

## 2. Separate evidence from interpretation

Write these as distinct fields:

- **Observed:** what the artifact or service actually returned.
- **Inferred:** what you think it means.
- **Tested:** the experiment that could have falsified the inference.
- **Verified:** the result that proved the reusable step.

If the inference was not tested, leave the lesson as `draft`.

## 3. Verify before promoting

A lesson is promotable only when:

- the smallest useful step reproduces from a clean directory;
- success has a positive check, not just absence of an error;
- versions, prerequisites, and limits are recorded;
- the technique was distinguished from a plausible lookalike;
- the wording does not depend on one challenge's flag or theme.

## 4. Choose where it belongs

| Finding | Destination |
|---|---|
| New recognition cue | Add a one-line entry to the relevant `SKILL.md` |
| Detailed commands or edge cases | Add a section to the relevant technique `.md` |
| Failure mode of an existing technique | Add a counterexample or prerequisite check |
| Reusable code | Add a tested snippet or script, with a regression test |
| Challenge-specific story | Writeup only; do not bloat `SKILL.md` |
| Unverified hunch | Keep in the lesson inbox as `draft` |

If the lesson merely repeats an existing technique, improve that entry's
counterexample or verification step instead of adding a duplicate.

## 5. Promote with a reviewable diff

Ask the agent to promote the note explicitly:

```text
Promote ~/.config/opencode/ctf-skills/training/lessons/<file>.md into
ctf-crypto. Add the recognition cue, prerequisites, one counterexample, and a
regression test if code changed. Do not add the flag or challenge narrative.
```

Review the diff before accepting it. The update should be small enough to read.

## 6. Validate and install

```bash
cd ~/.config/opencode/ctf-skills
python3 -m pytest tests/ -q
python3 scripts/sync_skills.py --dry-run
python3 scripts/sync_skills.py
```

Mark the lesson `Status: promoted` and record the target file/section. If the
lesson fails validation, keep it as `draft` and write down the exact blocker.

## 7. Revisit

- Retest promoted lessons after 1 day and after 1 week.
- Revisit a `draft` when new evidence appears; otherwise leave it alone.
- After three uses, merge duplicate lessons and remove challenge-specific noise.
- If a promoted rule caused a wrong turn, add the counterexample immediately.

## What not to add

- Live flags, passwords, API keys, or session cookies.
- One-off challenge stories inside `SKILL.md`.
- “Always” rules without prerequisites or counterexamples.
- Commands you did not run successfully.
- Claims copied from a writeup without testing against your artifact.
- Huge exploit dumps; link to the writeup or keep the minimal primitive.

## Review questions

1. What would make a future solver recognize this in under a minute?
2. What must be true before the technique applies?
3. What result proves it worked?
4. What is the closest technique that looks similar but is wrong here?
5. Can a teammate reproduce it without reading the original challenge?
