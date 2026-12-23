# CTF and lab learning protocol

The global AGENTS.md invariants govern this workflow. This document supersedes
older broad promotion, dated-inbox capture, and automatic growth-log instructions.
Changes to this protocol or its enforcement code require exact-diff approval.

## Storage and retrieval

Use the existing source repository at `~/.config/opencode/ctf-skills`.
Store one file at `training/lessons/<category>/lessons.md`, created only when
the first actual lesson is written.

Categories: `ctf-web`, `ctf-pwn`, `ctf-crypto`, `ctf-forensics`, `ctf-reverse`,
`ctf-malware`, `ctf-osint`, `ctf-misc`, `ctf-ai-ml`, and `ctf-pentest`.

Before a matching task, read that file if present and the category SKILL.md
Learned rules section. State which lessons apply. During the task, focus on
solving rather than writing notes.

## Completion and evidence

Run the learning loop when the target's final objective is met (final flag
accepted or lab objective demonstrably met), the user says done/solved/skip, or
the task is abandoned; an intermediate flag or a failed command alone is not
completion.

Reflect on novelty, significant time costs, successes, and failures. Label each
finding `verified` or `unverified`. Verified claims require actual accepted
submission, executed-payload, or observed-output evidence supporting that claim.
Execution proves execution, not necessarily success. Unknown failure causes
remain explicitly unverified. Hypothetical examples are not real lab evidence.

## Authority and deduplication

Autonomous operations are limited to:
- Appending a new lesson.
- Appending a dated, evidence-backed helpful-use entry to an existing lesson.
- Appending an eligible one-line rule inside the final Learned rules section.

Everything else requires approval of the exact diff, including corrections,
merges, deletions, verification-status changes, other skill sections, frontmatter,
instructions, commands, scripts, templates, and redaction rules.

Search for semantic duplicates before writing. An existing entry that needs
improvement requires a proposed correction, not a duplicate workaround.
For a contradiction, preserve the old record, append the new evidence with a
reference to the conflict, and flag it to the user. Do not promote a contested rule.

## Rule eligibility

All of these must hold:
1. Hard evidence confirms the claim.
2. The claim is not already covered in that SKILL.md or any other lesson/rule,
   except the lesson supporting the proposed rule.
3. It generalizes beyond the single task, states necessary prerequisites, and
   fits on one line.
4. The line links to the supporting lesson containing detail and evidence.

The writer checks structure and literal duplication. The agent must also review
meaning, prerequisites, contradictions, and whether evidence supports the claim.

## Redaction and limits

Autonomous lessons and rules never contain flags, including practice flags.
Never store credentials or target IPs. Replace sensitive command values with
clearly marked placeholders such as `<TARGET>`, `<TOKEN>`, and `<PASSWORD>`.
Put the technique in lessons, not the box or room name.
The [writeup rule](../ctf-writeup/SKILL.md#redaction-rule-user-owned) governs writeups.

Redact before submitting input to the writer. Its pattern gate is conservative
and may reject benign text; it cannot identify every unknown or encoded secret.
Do not weaken or bypass the checker autonomously.

The checker rejects exactly 32-character hexadecimal runs, case-insensitively,
with no adjacent hexadecimal characters, and `*.htb` hostnames. MD5-style values
must be written as `<HASH>`; replace target hostnames with `<TARGET>`.

**Remaining detection gaps:** The checker does not reliably detect:
- Flags in other formats.
- Split or encoded flags not recognized by its existing decoding and patterns.
- Numeric-only brace bodies with unknown prefixes, unless another rule catches
  them (for example, an exactly 32-character hexadecimal run).
- Hostnames with other suffixes.
- Box names in titles.

Blanket numeric-body rejection would also reject valid regex syntax such as
`a{3}`, so a checker pass is not permission to store a flag. Review the task's
actual flag format and redact every recovered flag manually before calling the
writer.

Stop before exceeding 250 active lines in a category lessons.md or 60 lines
in a Learned rules section, including its heading and guidance. Promoted
entries shortened to an anchor stub (heading, evidence line, helpful-use
field, and `Promoted to:` link) do not count toward the 250-line limit, so
long-term detail lives in reference files without consuming the inbox budget.
Propose consolidation rather than creating another store or increasing limits.

## Writer interface

From the source root:

```bash
python3 training/new_lesson.py --skill ctf-web --action lesson
python3 training/new_lesson.py --skill ctf-web --action use
python3 training/new_lesson.py --skill ctf-web --action rule
python3 training/new_lesson.py --list
python3 training/new_lesson.py --candidates
```

Each write command reads one JSON object from stdin:
- `lesson`: title, challenge_type, obstacle, failed, worked, status, evidence,
  general_rule; optional date and evidence_kind.
- `use`: id, task, evidence_kind, evidence; optional date.
- `rule`: id and text.

Dates use YYYY-MM-DD and default to today. Evidence kinds are
`accepted_submission`, `executed_payload`, and `observed_output`.
Verified lessons and helpful-use records require one of those kinds.
Put prerequisites and counterexamples in general_rule; label unknown failure
causes unverified in failed. Use the [entry template](lessons/TEMPLATE.md).
Shortened promoted entries may omit the `- Confirmed helpful uses:` field; the
writer adds it at the end of the entry when a `use` record is appended.
`--candidates` lists unpromoted lessons with at least two dated helpful-use
records; those have proven themselves in reuse and are promotion candidates.

## Commit isolation

Require a clean worktree and index before each operation. Stop and ask if
uncommitted changes exist, including changes to the intended target.
Never stash, discard, include, or amend unrelated work automatically.

Every operation commits one exact path:
- `lesson: <category> <short title>`
- `lesson: <category> reuse <ID>`
- `rule: <category> <short title>`

Never use `git add -A` or `git commit -a`. On failure, stop and inspect the
reported state; do not retry with broader permissions or staging.

## Consolidation and deployment

"consolidate lessons" and `/consolidate-lessons` invoke the approved consolidation
procedure. Show the full proposed diff and wait before saving any consolidation.
Preserve both sides of conflicts and deduplicate helpful-use records.

Canonical lessons/rules are read directly on later tasks. Runtime installation
is a separate reviewed deployment. Do not automatically copy changes to
protected behavior files merely because they exist in the source tree.

End each debrief with:
`lessons added=N; rules added=N; lessons reused=N; uncertainty=<none or details>`.
