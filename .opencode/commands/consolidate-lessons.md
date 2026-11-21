---
description: Propose evidence-backed lesson consolidation and wait for exact-diff approval.
subagent: false
---

Consolidate the CTF learning library under ~/.config/opencode/ctf-skills.
Read AGENTS.md and training/LESSONS.md first.

1. Inspect existing training/lessons/<category>/lessons.md files and Learned
   rules sections. Do not create empty category files.
2. Identify clear duplicates, preserving distinct prerequisites, counterexamples,
   evidence, stable references, and helpful-use records.
3. Flag suspected outdated or contradicted entries with the evidence supporting
   that assessment. Preserve both sides of contradictions; contradiction alone
   is not permission to erase an entry.
4. Propose merges and any evidence-supported removals. Update affected links in
   the proposed diff. Do not silently rewrite or correct existing records.
5. Propose one-line rules only when all eligibility conditions in the learning
   protocol hold. Unverified findings are not eligible.
6. Before showing anything, set `sys.dont_write_bytecode = True`, load `training/new_lesson.py` with `importlib.util.spec_from_file_location`, and call `reject_sensitive` on every proposed text. Then show the complete file-by-file diff, reasons, resulting line counts, and intended exact commit paths, and stop and wait for approval.
7. After approval, stop if unrelated uncommitted changes exist. Apply only the approved changes, committing each learning edit separately with the message `consolidate: <category> <short title>` and its exact path. Never use broad staging or automatic commit inclusion.
8. Validate affected links and limits. Report the commits and remaining
   conflicts. Runtime installation requires its own reviewed deployment diff.

Optional scope: $ARGUMENTS
