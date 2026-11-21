# Category lessons

Extend this store with one `<category>/lessons.md` file per category, created
only on its first actual lesson. Do not pre-create empty lesson files.

Follow the [learning protocol](../LESSONS.md) and [entry template](TEMPLATE.md).
The global AGENTS.md requires reading matching lessons before a task; the files
are not automatically loaded merely because they exist.

Use `training/new_lesson.py` from the canonical source root. It accepts JSON
on stdin and commits each permitted append separately. `--list` lists existing
category files without requiring a category argument.

Autonomous lessons and rules never contain flags, including practice flags.
Never store credentials or target IPs. Preserve command syntax with marked
placeholders and retain only sanitized evidence.

Writeups follow the single
[redaction rule](../../ctf-writeup/SKILL.md#redaction-rule-user-owned): they are
redacted by default; the only flag exception is a practice-lab flag explicitly
requested by the user. Live and competition flags remain excluded.

Preserve contradictory findings and flag their relationship. Corrections,
merges, removals, and verification-status changes require exact-diff approval.
Stop before exceeding the file or Learned rules limits and propose consolidation.
