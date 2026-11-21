---
name: ctf-writeup
description: Generates a standardized submission-style writeup for a solved CTF challenge or lab when documentation is requested. Document reproducible solution steps, tools, and redacted verification evidence. Use ctf-learning for reusable lesson maintenance rather than invoking this skill solely for a debrief.
license: MIT
compatibility: Requires filesystem-based agent (Claude Code or similar) with bash and Python 3.
allowed-tools: Bash Read Write Edit Glob Grep Task WebFetch WebSearch Skill
metadata:
  user-invocable: "true"
  argument-hint: "[challenge-name]"
  author: Lukasz Jagiello
---

# CTF Write-up Generator

## Redaction rule (user-owned)

Never store credentials or target IPs; autonomous lessons and rules never contain flags; writeups omit flags unless the user explicitly requests a practice-lab flag, and never include live or competition flags; preserve command syntax with clearly marked placeholders.

## Competition workflow

Read the [shared workflow and writeup checks](../COMPETITION.md#writeup).
Include artifact hashes, exact commands, actual verification status, and one
reusable lesson. Mark missing metadata as unknown instead of inventing it.

Generate a standardized submission-style CTF writeup for a solved challenge.

Default behavior:

- During an active competition, optimize for speed, clarity, and reproducibility
- Keep writeups short enough that a teammate or organizer can validate the solve quickly
- Always produce a `submission`-style writeup
- Prefer one complete solve script from challenge data to final flag

## Workflow

### Step 1: Gather Information

Collect the following from the current session, challenge files, and user input:

1. **Challenge metadata** — name, CTF event, category, difficulty, points, flag format
2. **Solution artifacts** — exploit scripts, payloads, screenshots, command output
3. **Timeline** — key steps taken, dead ends, pivots

```bash
# Scan for exploit scripts and artifacts
find . -name '*.py' -o -name '*.sh' -o -name 'exploit*' -o -name 'solve*' | head -20
# Locate candidate evidence files without printing their sensitive contents
grep -rlE '(flag|ctf|eno|htb|pico|thm)\{' . 2>/dev/null
```

### Step 2: Generate Write-up

Write the writeup file as `writeup.md` (or `writeup-<challenge-name>.md`) using the submission template below.

### Step 3: Capture reusable learning

Follow the global AGENTS.md and [learning protocol](../training/LESSONS.md).
If this task has already been debriefed, check its existing lesson before
proposing another update. Use `/ctf-learning` when needed.

Autonomous changes are limited to the approved append operations. Corrections,
merges, other skill edits, and behavior changes require exact-diff approval.
Preserve contradictory findings and flag them to the user.

---

## Templates

### Submission Format

```markdown
---
title: "<Challenge Name>"
ctf: "<CTF Event Name>"
date: YYYY-MM-DD
category: web|pwn|crypto|reverse|forensics|osint|malware|misc|ai-ml
difficulty: easy|medium|hard
points: <number>
flag_format: "<format only; no recovered value>"
author: "<your name or team>"
---

# <Challenge Name>

## Summary

<1-2 sentences: what the challenge was and the core technique. Keep it direct.>

## Solution

### Step 1: <Action>

<Explain the key observation in 3-8 short lines. Keep it direct.>

\`\`\`python
<one complete solving script from provided challenge data to printing the final flag>
\`\`\`

### Step 2: <Action> (optional)

<Only add this when a second short step genuinely helps readability, such as separating the core observation from final verification.>

### Step 3: <Action> (optional)

<Use only if the challenge really needs it. Keep the total number of steps small.>

## Verification

<State observed acceptance or demonstrated objective completion; redact sensitive output.>
If the user explicitly requested a practice-lab flag, include it here; otherwise omit it.
```

Guidance:

- Prefer 1-3 short steps total
- Keep code to the smallest complete solving script
- Do not split "recover secret", "derive key", and "decrypt flag" into separate partial snippets
- The script should start from the challenge data and end by printing the flag
- Avoid long background sections
- Avoid dead ends unless they explain a key pivot
- Avoid multiple alternative solves; pick one clean path
- Apply the single redaction rule above to all prose, code, and output

---

## Best Practices Checklist

Before finalizing the writeup, verify:

- [ ] **Metadata complete** — title, CTF, date, category, difficulty, points, author all filled
- [ ] **Redaction checked** — all content follows the single redaction rule above
- [ ] **Reproducible steps** — a reader can follow your writeup and reproduce the solution
- [ ] **Code is reproducible** — imports and variable names are correct; required placeholder substitutions are documented
- [ ] **No sensitive data** — no real credentials, API keys, or private infrastructure details
- [ ] **Length stays concise** — the writeup is short enough for fast review
- [ ] **Tools and versions noted** — mention specific tool versions if behavior depends on them
- [ ] **Proper attribution** — credit teammates, referenced writeups, or tools that were essential
- [ ] **Grammar and formatting** — consistent heading levels, code blocks have language tags

## Quality Guidelines

**DO:**
- Explain just enough for fast verification
- Include one complete solving path, not multiple alternative routes
- Include one complete script that goes all the way to the final flag
- Show redacted observed output and distinguish acceptance from local verification
- Tag code blocks with language (`python`, `bash`, `sql`, etc.)
- Keep the main path front-loaded so a reader can validate it quickly

**DON'T:**
- Copy-paste raw terminal dumps without explanation
- Paste several partial snippets that force the reader to reconstruct the final solve
- Leave unexplained placeholders; explicitly identify redacted values
- Include irrelevant tangents that don't contribute to the solution
- Assume the reader knows the specific challenge setup

## Challenge

$ARGUMENTS
