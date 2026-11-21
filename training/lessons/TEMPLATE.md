# {{TITLE}}

- **Date:** {{DATE}}
- **Skill:** `{{SKILL}}`
- **Source:** {{SOURCE}}
- **Status:** draft
- **Verified:** no

## Context

What was the lab/CTF objective? Keep this short.

## Evidence

Commands, files, offsets, requests, responses, or outputs that support the conclusion.
Do not include live flags, credentials, tokens, or private target data.

## Transferable lesson

One or two sentences a future solver can apply to a different challenge.

## Recognition cue

What should make someone think of this technique? Include likely false positives.

## Prerequisites

Runtime, tool/library versions, access, input format, limits, and assumptions.

## Exact steps

1. State the reproducible step.
2. Include the smallest working command or code path.

## Verification

How was success proven? Include a negative control, re-encryption, replay against the
original checker, or an independent check where possible.

## Failure modes and counterexample

When does this technique not apply? What failed, and what did that failure rule out?

## References

Primary writeup, source, documentation, CVE, or tool revision.

## Promotion checklist

- [ ] Reproduced from a clean directory
- [ ] Added to the correct `SKILL.md` or technique reference
- [ ] Added or updated a regression test or practice drill
- [ ] `python3 -m pytest tests/ -q` passes
- [ ] `python3 scripts/sync_skills.py --dry-run` passes
- [ ] No secrets, live flags, or credentials
