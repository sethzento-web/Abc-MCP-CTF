# Restore this MCP / CTF stack after cloning

This repository is the self-contained source for the CTF MCP stack, agents,
skills, training data, and tests. Clone it to the canonical path so the MCP
commands in `.opencode/opencode.json` resolve:

```bash
git clone <NEW_REPO_URL> ~/.config/opencode/ctf-skills
cd ~/.config/opencode/ctf-skills
```

## What is included

| Area | Path | Purpose |
|---|---|---|
| MCP servers | `scripts/ctf_mcp_server.py`, `scripts/gdb_mcp_server.py` | ctftools (110 tools) and gdb stdio MCP servers |
| MCP proxy/observability | `scripts/mcp_proxy.py`, `scripts/mcp_watch.py` | activity events, loop/stall alerts, dashboard |
| State graph | `scripts/ctf_state.py` | proof-gated goals, intents, assets, coverage, findings, evidence, candidates, routes |
| Flag/attack helpers | `scripts/ctf_quick.py`, `scripts/untrusted.py`, `scripts/flag_manifest.py`, `scripts/knowledge_brief.py`, `scripts/lookup_knowledge.py`, `scripts/bench_runner.py` | decoders, attack plans, oracle-verified flag extraction, nonce-tagged untrusted boundary |
| Agents/config | `.opencode/` | leader + specialist agents, skills references, MCP server definitions |
| Skills | `ctf-*/`, `solve-challenge/`, `COMPETITION.md` | technique references and playbooks |
| Training evidence | `training/` | lessons, learned rules, drills, lesson writer |
| Tests | `tests/` | 384 tests covering state, MCP servers, hardening, tools |

Not stored in git: API keys, provider secrets, `~/.ctf-tools` installed
binaries/venvs, Ghidra/JDK installs, and untracked scratch files (`a.tmp`,
`r.tmp`).

## First-time setup after cloning

1. Install Python/tool dependencies (preview first with `--dry-run`):

   ```bash
   bash scripts/install_ctf_tools.sh --dry-run all
   bash scripts/install_ctf_tools.sh all
   ```

   Some manual tools (for example Ghidra/JDK and `ghidra-mcp`, Chromium for
   Playwright) are documented in `scripts/install_ctf_tools.sh` and the
   per-skill `Prerequisites` sections.

2. Install the runtime skill copy for OpenCode:

   ```bash
   python3 scripts/sync_skills.py --dry-run
   python3 scripts/sync_skills.py
   ```

3. Restore optional home-level links (only if you want the same global setup):

   ```bash
   ln -sfn ~/.config/opencode/ctf-skills/AGENTS.md ~/.config/opencode/AGENTS.md
   mkdir -p ~/.config/opencode/commands
   ln -sfn ~/.config/opencode/ctf-skills/.opencode/commands/consolidate-lessons.md \
     ~/.config/opencode/commands/consolidate-lessons.md
   ```

4. Start OpenCode from `~/.config/opencode/ctf-skills`. Its project config
   `.opencode/opencode.json` defines the five wrapped MCP servers:
   `ctftools`, `gdb`, `ghidra`, `radare2`, and `playwright`.

   If you use a global config instead, merge the `servers` block from
   `.opencode/opencode.json` into `~/.config/opencode/opencode.json` under
   `"mcp"`. Keep your own provider/API-key configuration private.

5. Sanity checks:

   ```bash
   python3 -m pytest -q
   printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
     | python3 scripts/ctf_mcp_server.py
   ```

   Optional dashboard:

   ```bash
   python3 scripts/mcp_watch.py --port 8787
   ```

## MCP environment knobs

| Variable | Default | Meaning |
|---|---|---|
| `CTF_TOOLS_PROFILE` | all | `core`, `web`, `pwn`, `crypto`, `reverse`, `forensics`, `misc`, comma-separated profiles, or exact names/globs |
| `CTF_UNTRUSTED_WRAP` | `1` | wrap non-trusted tool output in a nonce-tagged boundary (`0` disables) |
| `CTF_STRICT_ARGS` | `1` | reject unknown/wrong-type tool arguments (`0` restores lenient mode) |
| `CTF_FLAG_REGEX` | built-in | custom flag-format regex |
| `MCP_MAX_REQUEST_BYTES` | `4194304` | stdio JSON-RPC request line limit |

## Back up / restore workflow

After creating an empty GitHub repo (no README), push this checkout once:

```bash
cd ~/.config/opencode/ctf-skills
git remote add backup https://github.com/<YOUR_USER>/<NEW_REPO>.git
git push -u backup main
git push backup --tags
```

Future updates:

```bash
git add -u                 # stage modified tracked files
git add <new-files>        # stage any new files you intend to keep
git commit -m "update"
git push backup main
```

Recovery on a new machine:

```bash
git clone https://github.com/<YOUR_USER>/<NEW_REPO>.git ~/.config/opencode/ctf-skills
cd ~/.config/opencode/ctf-skills
bash scripts/install_ctf_tools.sh all
python3 scripts/sync_skills.py
python3 -m pytest -q
```

Note: the existing `origin` remote points at the upstream public repository
with push disabled. Keep it for upstream fetches or add a separate `backup`
remote as shown; do not push private training data to upstream.
