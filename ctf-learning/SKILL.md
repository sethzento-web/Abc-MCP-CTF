---
name: ctf-learning
description: Converts completed labs and CTF exercises into verified, reusable skill updates. Use after a solve or failed attempt to reconstruct evidence, check for existing coverage, capture one lesson, promote durable guidance into the correct ctf-* skill, add a regression test or drill, and synchronize the runtime library. Do not use during an active solve unless the user asks to pause and debrief; use the category skill for the technique itself.
license: MIT
compatibility: Requires filesystem-based agent with bash, Python 3, and write access to the local ctf-skills source and OpenCode config.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch Skill
metadata:
  user-invocable: "true"
  argument-hint: "[lab-name-or-lesson-file]"
  author: Local
---

# CTF Skill Learning

You are the librarian for this CTF skill collection. Your job is to turn a lab
result into a small, verified improvement that helps a future solve. Do not
reward volume: a new sentence is not progress unless it changes a decision.

Read the [post-lab protocol](../training/LESSONS.md) and use the
[lesson template](../training/lessons/TEMPLATE.md).

## Workflow

### 1. Reconstruct the lab

Record the objective, artifacts, exact commands, observed outputs, result, and
remaining uncertainty. Preserve the original files and hashes. Distinguish what
happened from what you think it means.

### 2. Check whether the lesson already exists

Read the relevant `SKILL.md` and the most likely technique file. Search for the
recognition cue, command, and failure mode. If the mechanism is already covered:

- improve its prerequisites, verification, or counterexample;
- do not add a duplicate section;
- record why the existing guidance was insufficient.

### 3. Extract at most three durable deltas

Choose only findings that transfer to another challenge:

- a recognition cue;
- a prerequisite or precondition;
- a decision rule between two lookalike techniques;
- a minimal command or code path;
- a verification method;
- a counterexample or failure mode.

A challenge story, one-off flag format, or unexplained payload is not a delta.

### 4. Capture the lesson

From the CTF source root:

```bash
python3 training/new_lesson.py \
  --skill <ctf-skill> \
  --title "<short mechanism>" \
  --source "<lab or event / date>"
```

Fill every section from actual evidence. Keep flags, credentials, tokens, and
private target data out. Mark `Status: draft` until verification succeeds.

### 5. Verify before promotion

Require all of the following:

- the smallest step reproduces from a clean directory;
- success has a positive check rather than merely no error;
- runtime, tool, and input prerequisites are stated;
- the closest lookalike technique is ruled out;
- the claim does not depend on the original challenge's story.

### 6. Promote into the source skill

Edit the canonical source under the CTF source root's `<skill>/` directory, never
the installed runtime copy. Add:

1. one recognition cue to `SKILL.md`;
2. detailed commands and edge cases to the relevant technique `.md`;
3. a counterexample where the technique fails;
4. a regression test or practice drill if code changed.

Keep `SKILL.md` as a router, not a textbook.

### 7. Validate and synchronize

```bash
# From the CTF source root:
python3 -m pytest tests/ -q
python3 scripts/sync_skills.py --dry-run
python3 scripts/sync_skills.py
```

If tests fail, keep the lesson as `draft`, record the exact blocker, and do not
install a broken update.

### 8. Record growth

Update [the growth log](../training/GROWTH.md) with one row: date, lab/source,
skill, new capability, evidence, and test/drill. Mark the lesson
`Status: promoted` and add its destination section.

## Definition of a stronger skill

A skill is stronger when it helps make a **correct decision faster**, not when
it contains more text. Useful changes:

- a new cue that selects the right technique;
- a prerequisite that prevents a false start;
- a counterexample that stops a known wrong turn;
- a tested command that reduces setup time;
- a smaller search space or a verified oracle.

Weak changes:

- “always” rules without conditions;
- copied writeup prose;
- duplicate techniques with different names;
- unverified claims or flags;
- large exploit dumps with no explanation.

## If nothing new was learned

Say so and stop. Do not inflate the library. A failed lab can still produce a
useful negative lesson: state the exact blocker and what evidence would resolve
it, but keep it as a draft unless it is reusable.

## Report

After a debrief, report:

```text
Lesson: <path>
Status: draft|promoted
New capability: <one sentence>
Destination: <skill file and section>
Verification: <command and result>
Tests: <passed/skipped>
Remaining uncertainty: <none or exact blocker>
```

$ARGUMENTS
