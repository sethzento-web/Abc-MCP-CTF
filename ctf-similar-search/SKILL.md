---
name: ctf-similar-search
description: Searches for related CTF challenges, labs, and primary writeups using available search tools, GitHub, local notes, or optional Tavily. Use for reference solutions when the user requests them; a solve blocker alone does not authorize a search.
license: MIT
compatibility: Requires available web search/fetch tools or local references. Optional Tavily helper requires Python 3, requests, and TAVILY_API_KEY.
allowed-tools: Bash Read Write Glob Grep Skill WebFetch WebSearch
metadata:
  user-invocable: "true"
  argument-hint: "<challenge-name-or-clues>"
  author: Lukasz Jagiello
---

# CTF Similar Challenge Search

## Competition workflow

Read the [shared workflow and search checks](../COMPETITION.md#similar-search).
Find transferable mechanisms with matching prerequisites; a search result is
not a verified solution.

## Workflow

1. Write the exact blocker: missing primitive, unknown format, version-specific
   behavior, or mathematical condition.
2. For a user-requested reference search permitted by event rules, use only query terms allowed by the [engagement policy](../training/ENGAGEMENT.md#outside-searches).
   When the user gives a writeup URL to learn from, fetch only that page; do not search for other sources.
3. If no exact match exists, search the observed mechanism plus a distinguishing
   constraint, such as runtime version, oracle response, or unusual constant.
4. Prefer organizer source and original author writeups. Read the actual page,
   not only the search engine or AI-generated summary.
5. Compare assumptions: inputs, version, key size, protections, exposed
   operations, and objective. Record what differs in the current challenge.
6. Reproduce one relevant primitive locally before adapting a complete solution.
7. Save source URL, revision/date, the useful observation, and the validation
   result in the challenge notes.

## Search tools

Use the search/fetch tools provided by the active harness first. Search local
notes with grep, or use GitHub's repository/code search when available. If one
provider fails or returns no results, try a different source or refine the query.
A missing Tavily key does not block the workflow.

Example queries:

```text
"PlaidCTF" "challenge name" 2025 writeup
"def encrypt_flag" "unusual_constant"
"vm2" "exact version" "Promise species"
site:github.com "event name" "challenge name"
```

## Optional Tavily helper

The bundled helper calls the HTTP API with `requests`; it does not need a
separate Tavily SDK package.

```bash
python3 -m pip install requests
# TAVILY_API_KEY must already be set in the environment.
# Run from this skill directory, or use the absolute path returned by the skill tool.
bash search.sh search '"event name" "challenge name" 2026 writeup'
bash search.sh extract 'https://example.com/writeup'
```

Search results include URLs and previews. Extraction prints returned content;
read relevant sections with the harness's file or web tools when output is long.
Authentication, network failure, or an empty response are tooling outcomes,
not evidence that the challenge has no solution.

## When to Pivot

- Once the mechanism is identified, return to the relevant category skill.
- For public-source investigation itself, use `ctf-osint`.
- After a verified solve, use `ctf-writeup` only if the user requests documentation; cite the useful source in that writeup.

## Success criteria

- The cited source actually supports the proposed mechanism.
- Its prerequisites match, or differences are explicitly accounted for.
- The next experiment is concrete, bounded, and checks the current artifact.
- A copied flag or untested payload is never presented as a recovered answer.

$ARGUMENTS
