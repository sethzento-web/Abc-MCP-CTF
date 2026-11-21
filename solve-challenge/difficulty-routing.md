# Evidence-based difficulty and prioritization

Use observed structure to choose the next experiment. Points, labels, elapsed
time, and repeated failure are weak evidence of technical difficulty.
Use the current configured model; change models only at the user's explicit
request. Apply the active harness's delegation rules.

## Signals

| Evidence | Consequence |
|---|---|
| A standard encoding and exact decode path | Run the short deterministic solve |
| A verified leak/oracle/controlled write | Build the smallest dependent next step |
| Source code and reproducible baseline | Trace the relevant data/control flow |
| Multiple confirmed dependent stages | Split into testable stages and preserve outputs |
| Version-specific mitigation or custom protocol | Reproduce the runtime/protocol first |
| Missing artifact, credential, or service | State the missing input; continue independent work |
| No new evidence after several tests | Revisit assumptions or switch mechanism |

Do not label a challenge "hard" because an unsupported payload failed. Do not
label it "easy" until the remaining path is actually justified.

## Default experiment budgets

Adapt these to the user's deadline and competition format.

- First pass: about 5 minutes to classify artifacts, establish baseline behavior,
  and identify the best-supported mechanism.
- One hypothesis: about 10–15 minutes with a specific expected observation.
- After three no-progress tests: summarize what was eliminated and make one
  evidence-backed pivot. If required input is missing, ask for it.
- A productive deterministic computation may continue within its measured bound.
  Estimate time/memory before starting a large brute force or lattice run.
- For a multi-challenge event, compare expected points and remaining work. Park a
  blocked task with an actionable case file rather than discarding its progress.

These are planning defaults, not arbitrary failure deadlines. A new verified
fact, a working primitive, a smaller search space, or a falsified hypothesis
counts as progress. Rewording the same explanation does not.

## Case file

Keep one small Markdown or JSON record per challenge:

```text
CHALLENGE
Name/category/objective/flag format:
Original artifacts and SHA-256:
Runtime and dependency versions:
Target endpoint and query/submission limits:

VERIFIED FACTS
- observation -> command, file offset, or request/response

EXPERIMENTS
- mechanism -> control/probe -> result -> conclusion

WORKING PRIMITIVES
- exact reproduction and known limitations

REJECTED HYPOTHESES
- reason; new evidence needed before retrying

NEXT EXPERIMENT
- hypothesis, expected signal, time/query budget

BLOCKER
- precise missing fact or input

RESULT
- candidate, derivation, local check, platform acceptance if observed
```

## Candidate validation

1. Reproduce from original artifacts with an explicit script or command sequence.
2. Check exact flag syntax against the event's published format.
3. Validate with the actual checker or an independent constraint when available.
4. Record platform acceptance only when it was observed.
5. Log rejected candidates and remaining attempts. Change a candidate only when
   new evidence supports the change, not by arbitrary case/wrapper permutations.

## Submission bounds

Apply this section to timed competitions, CTF events, and any platform that penalizes or limits wrong submissions; check the event's own rules each time. Exempt: self-hosted labs and standing practice platforms where wrong submissions carry no penalty. If unsure whether a platform penalizes wrong submissions, treat it as in scope and ask me. Record the event's remaining attempts before every submission. If the remaining count is unknown or unpublished for an in-scope event, treat it as three or fewer.

- One submission per evidence-backed derivation; never submit cosmetic variants.
- With ten or fewer attempts remaining, require an independent consistency check.
- With three or fewer, also require explicit user approval.
- After two rejected candidates, stop until new evidence justifies another try.
- Record each rejected value and the platform response exactly, in session notes only; never write a rejected value to a lesson, a rule, a writeup, or a commit message.

## Training

Follow [the practice protocol](../training/README.md). Keep training examples
separate from held-out challenges, record hints and source access, and measure
time-to-first-primitive as well as correct answers. A script passing its own
toy vectors is not evidence of a model's competition solve rate.
