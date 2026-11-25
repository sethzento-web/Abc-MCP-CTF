# ctf-misc lessons

## ctf-misc-2026-11-24-lambda-captures-replaced-builtins-in-pyjail - Lambda captures replaced builtins in pyjail
- Date: 2026-11-24
- Challenge type: Character-restricted Python eval jail with only __import__ available in builtins
- Symptom / obstacle: Only a small character subset was allowed (no digits, spaces, dots, brackets, or commas), and eval ran with __builtins__ reduced to a dict containing only __import__, so exec, input, and print were unavailable.
- What failed and why: Calling a lambda that used exec(input()) directly failed with name 'exec' is not defined, because the lambda captured the restricted builtins dictionary.
- What worked: Use the walrus operator to assign the real builtins module to __builtins__ in the eval globals, then create the lambda later in the same expression (the left side of == is evaluated first): (__builtins__:=__import__('builtins'))==(lambda:exec(input()))(). On Python 3.10+ the lambda stores the new builtins at creation, so exec(input()) reads an unrestricted second line from stdin and runs it.
- Evidence / verification status: verified; executed_payload: the restricted first line read the local flag from a second unrestricted line, while the same lambda without the assignment raised name 'exec' is not defined
- Generalizable rule and prerequisites: When a pyjail replaces __builtins__, assign the real builtins module to __builtins__ and create a lambda after that assignment; Python 3.10+ functions capture globals __builtins__ at creation, so exec(input()) can pivot to an unrestricted second line.
- Confirmed helpful uses:

[CYCLE] 2026-11-25 | ctf-misc-pyjail-lambda-variation | ctf-misc | L1 | solved | help 0 | rules +0/merge0/reject1 | uncertainty: variation confirmed the existing lambda-capture rule, no new lesson.
[STOP] 2026-11-25 | strict no-new-file rule leaves the lowest-count categories without an exercisable existing target; variation-only cycles cannot add verified lessons. Contradiction requires user guidance.
[APPROVED] 2026-11-25 | Permit one ephemeral challenge directory under /tmp/ctf per cycle, deleted at cycle end; state remains in lessons.md. Exact change: allow temporary exercise artifacts without adding repo files.
