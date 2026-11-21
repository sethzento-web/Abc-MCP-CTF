---
name: ctf-learning
description: Captures reusable learning after solved, failed, or abandoned CTF challenges and labs, and handles requests to consolidate lessons. Use for evidence classification, deduplication, bounded lesson updates, helpful-use records, and evidence-linked learned rules. Autonomous writes are limited to the approved append operations; corrections and behavior changes require approval of the exact diff. Use category skills for active solving.
license: MIT
compatibility: Requires filesystem-based agent with bash, Python 3, and write access to the local ctf-skills source and OpenCode config.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch Skill
metadata:
  user-invocable: "true"
  argument-hint: "[lab-name-or-lesson-file]"
  author: Local
---

# CTF Skill Learning

Read the [learning protocol](../training/LESSONS.md) and follow the global
AGENTS.md invariants. This workflow supersedes the previous broad promotion
permissions. All learning changes target the canonical source repository.

## Workflow

1. Reconstruct the completed, failed, or abandoned task from actual observations.
   Reflect on new mechanisms, significant time costs, successes, and failures.
2. Classify each finding as verified or unverified. Evidence must support the
   stated claim; execution alone does not establish successful exploitation.
3. Search existing skills and category lessons. Request approval to correct,
   merge, or rewrite existing text. Preserve both sides of contradictions.
4. Redact before writing. Autonomous lessons and rules never contain flags,
   credentials, or target IPs, including practice flags.
5. Use `training/new_lesson.py` from the source root for each permitted append:
   a new lesson, a dated, evidence-backed helpful-use entry, or an eligible
   one-line rule. Stop if the repository is dirty, a limit would be exceeded,
   or a check fails.
6. Append a rule only when all eligibility conditions in the protocol hold.
   Keep it on one line inside `## Learned rules (agent-maintained)` and link
   to the supporting lesson. Detail stays in the category lesson file.
7. Commit every update separately using its exact path. Do not edit other skill
   sections, descriptions, scripts, instructions, or redaction rules without
   approval of the exact diff.

## Reuse and consolidation

Before the next matching task, read its canonical category lessons and learned
rules, and state which lessons apply. Record helpful reuse only when it
materially helped and observed evidence supports the recorded benefit.

For "consolidate lessons", follow the approved consolidation command. Show the
full diff and wait before any merge, removal, correction, or consolidation write.
Do not treat a contradiction as permission to erase the earlier finding.

## Report

If nothing useful emerged, do not create an empty lesson. End with:

`lessons added=N; rules added=N; lessons reused=N; uncertainty=<none or details>`

Canonical lessons/rules are read directly on future tasks. Runtime installation
is a separate reviewed deployment; it is not permission to copy unreviewed
behavior changes.

$ARGUMENTS
