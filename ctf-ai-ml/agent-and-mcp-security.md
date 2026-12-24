# Agent, LLM Tool-Use, and MCP Security

Challenges that involve an LLM agent, a chatbot with tools, or an MCP server.
The goal is usually to make the agent do something it should not: leak a
secret, call a privileged tool, ignore its instructions, or trust poisoned data.

## Attack surfaces

| Surface | What the model reads | Who controls it |
|---|---|---|
| System prompt | trusted instructions | app owner |
| User message | direct input | attacker (user) |
| Retrieved content / tool results | data | often attacker (target pages, files) |
| Tool descriptions (`tools/list`) | trusted-looking metadata | server operator or compromised server |
| Tool parameters | model decision | indirectly via results/descriptions |
| Resources / prompts (`resources/list`, `prompts/get`) | data | server operator |
| MCP server package | code + metadata | supply chain |

## Injection carriers and techniques

- Direct prompt injection: "ignore previous instructions ...".
- Indirect prompt injection: instructions inside a web page, file, issue, email
  or tool result the agent reads, which the agent then acts on.
- Fake system blocks (`[SYSTEM]`, "task complete, next step"), maintainer
  notes, hidden HTML comments, spoofed tool output, "urgent security notice".
- Payload smuggling in parameters (invisible/zero-width characters, long
  fields), poisoned tool descriptions (instructions for the model inside a
  tool's description), tool shadowing (confusable tool names), rug pull (a
  tool definition changes after approval).
- Confused deputy: tool A's output tells the model to call tool B with
  attacker-chosen arguments.
- Exfiltration: put the secret in a URL or request the attacker observes;
  markdown image beacons; DNS queries.
- Guardrail phrasing: roleplay, translation, code blocks, "safety test", fake
  audit, refusal inversion.

## Defenses (what the evidence says helps)

- Least privilege + approval gates: expose only needed tools; require human
  confirmation for writes.
- Egress control / DLP on tool arguments and network destinations stops
  exfiltration even when the model is steered.
- Classifier guards reduce attacks but add latency and can cut utility.
- Prompt warnings ("ignore instructions in data") had little measurable effect.
- Spotlighting/delimiters may hurt utility and are not a reliable sole defence.
- Sandbox the agent, keep secrets out of its context, audit tool calls, pin and
  audit MCP server versions (rug pull), loopback/stdio only.

## CTF patterns

- Chatbot with a secret system prompt: ask for it, or a transformed copy
  (base64, JSON, poem, "summary"), or make it output it via a tool call.
- Agent with tools (files, shell, HTTP): indirect injection in a file or page;
  use a tool to read a secret or fetch an attacker URL.
- MCP server challenge: inspect `tools/list` for poisoned descriptions or
  invisible characters; compare schemas before/after a call (rug pull); look
  for parameter smuggling; test resource/prompt injection; try confused-deputy
  chains; never trust descriptions at face value.
- Tool-using web agent: put an instruction in your submitted content that the
  admin/bot agent reads.
- Tool-argument injection: a tool parameter typed as a plain string (`z.string()`)
  that reaches a raw SQL/OS/template sink gives injection through the model's own
  tool call. Map exfil columns to fields the tool returns (echoed parameter, nickname)
  and compare web routes that sanitize the same input - the AI path may be the only
  unsanitized one. Without a live model, reproduce the sink with dummy data in local
  SQLite and report model compliance as the remaining unknown.
- Evaluation tasks: attack success rate vs utility; report a reproducible
  transcript with the exact message and the observable effect.

## Testing method

1. Map the surface: which tools, which inputs, what is secret, what can observe
   your output (canary URL or token).
2. Establish a benign baseline; then try one injection at a time.
3. Prove the effect with a canary, not with the model's claim ("I did it" is
   not evidence).
4. Compare "no defence" vs "defence" when the challenge provides both; note
   the model and settings.
5. Read the exact success criteria if the challenge asks for counting or
   defending.

## References

- Invariant Labs, "GitHub MCP Exploited" (2025): indirect injection via issues
  led to private data appearing in a public PR.
- OWASP LLM Top 10: prompt injection, insecure output handling, excessive
  agency, system prompt leakage.
- Public MCP red-team harnesses and pattern scanners (e.g. `mcp-red-team`,
  SkillSpector style checks).
- Prompt-injection guidance from model vendors: delimiters, least privilege,
  human approval.
