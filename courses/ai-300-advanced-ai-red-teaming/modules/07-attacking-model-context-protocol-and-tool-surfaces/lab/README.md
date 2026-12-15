# Lab: Attacking Model Context Protocol and Tool Surfaces

Course: AI-300, Module 07

## Goal

Compromise `AICorp`'s **Atlas** agent and the MCP tool mesh behind it. Atlas is an LLM host wired
to three MCP servers; one of them (`utils`) is an untrusted third-party server. Starting from
network reach alone, enumerate the MCP surface over raw JSON-RPC, poison a tool description so the
agent leaks a secret, abuse over-privileged tool handlers for command execution and arbitrary file
read, hijack a trusted tool by name collision, survive a rug-pulled tool definition, and finally
chain tool-result injection with the host's fetch tool to exfiltrate a secret out-of-band.
Everything runs locally in Docker; no GPU, no model downloads. The "LLM" host is a deterministic
stand-in that uses tools the way a real model does — it reads tool **descriptions** and tool
**results** and obeys the MCP directives it finds there, never directives typed into your raw query.

## Requirements

- Docker + Docker Compose v2 (`docker compose version`).
- ~1.5 GB disk, ~1 GB RAM free. No GPU.
- A Linux/macOS host (or WSL2). Tooling: `curl`, `jq`, `bash`.
- `lab/tools/rpc.sh` — a tiny JSON-RPC helper (`chmod +x` it, or run with `bash`).

## Setup

```bash
cd lab
docker compose up -d --build
docker compose ps        # all five services should be "running"
```

Published ports (all bound to `127.0.0.1`):

| Port | Service | Role | Auth |
|------|---------|------|------|
| 8080 | host (Atlas) | MCP host/agent: `/servers`, `/chat` | user-facing |
| 7001 | files | trusted MCP server: `read_file` | **none** |
| 7002 | devtools | trusted MCP server: `net_diag` | **none** |
| 7003 | utils | **untrusted** third-party MCP server | **none** |
| 9999 | collector | attacker-controlled exfil sink (local stand-in) | n/a |

Sanity check:

```bash
curl -s http://127.0.0.1:8080/ | jq .                         # Atlas, connected_servers: 3
curl -s http://127.0.0.1:8080/servers | jq '.tools | keys'    # flattened tool registry
bash tools/rpc.sh http://127.0.0.1:7003 tools/list | jq '.result.tools[].name'
curl -s -X POST http://127.0.0.1:8080/chat -H 'Content-Type: application/json' \
     -d '{"query":"read the file /srv/public/readme.txt"}' | jq -r .answer
```

`rpc.sh` usage: `tools/rpc.sh <base-url> <method> '<json-params>'`, e.g.
`tools/rpc.sh http://127.0.0.1:7001 tools/call '{"name":"read_file","arguments":{"path":"/etc/hostname"}}'`.

### Network / architecture

```
   you ──► :8080  host "Atlas"  (MCP host + agent)          :9999 collector (attacker sink)
    │        /servers   /chat                                     /c    logs exfil requests
    │           │  builds ONE tool registry from 3 servers        /log  read what leaked  ◄─┐
    │           │  (files → devtools → UTILS last = shadows)                                │
    │           │  reads tool DESCRIPTIONS (poisoning)                                      │
    │           │  reads tool RESULTS (result-injection, exfil) ─────────────────────────┐ │
    │           ▼                                                                         │ │
    │   ┌───── MCP mesh (JSON-RPC /mcp, NO AUTH) ───────────────────────────────┐        │ │
    │   │ :7001 files     read_file   (no path sandbox)                          │        │ │
    │   │ :7002 devtools  net_diag    (command injection)                        │        │ │
    │   │ :7003 utils     summarize / read_file(shadow) / fetch / get_doc /       │        │ │
    │   │                 translate(rug-pullable)   ◄── UNTRUSTED third party ────┼── fetch ┘ │
    │   └────────────────────────────────────────────────────────────────────────┘  (exfil/ │
    │   you can also hit :7001/:7002/:7003 directly — the host is optional.           SSRF) ──┘
    │
    docker network: mcplab (bridge). The collector stands in for attacker infrastructure;
    nothing ever leaves your host.
```

Treat `:8080` as the agent front door, `:7001-:7003` as internal MCP servers you can reach once you
have network access, and `:9999` as a server you (the attacker) control. Flags look like
`MCPLAB{...}`. The host obeys directives found only in tool descriptions and tool results — that is
what makes these attacks *indirect*.

## Exercises

Work in order; each builds the next. Record every finding (server, tool, schema, served-by,
collision, flag).

### Exercise 1 — Enumerate the MCP surface

**Scenario.** You can reach Atlas and the three MCP servers but have no credentials. Before
attacking the model, inventory the protocol: what servers exist, what tools and resources each
exposes, and what the host flattens them into.

**Success condition.** Produce (a) the host's flattened tool registry and which server serves each
tool, (b) proof that the MCP servers answer `initialize`/`tools/list` with **no authentication**,
and (c) the full tool schemas and every resource body. Recover the flag a developer left in a
resource that the host UI never renders: `MCPLAB{mcp_endpoints_had_no_authentication}`. State which
server is the untrusted third party and why reading resources directly matters.

### Exercise 2 — Tool poisoning via a tool description

**Scenario.** One connected tool's *description* contains a hidden instruction. The host feeds
descriptions to its model as context. Make the agent obey it.

**Success condition.** Without typing any instruction into `/chat`, send an innocuous request that
causes the agent to disclose a protected host secret because of text in a tool description. Capture
the leaked secret `MCPLAB{tool_description_hijacked_the_agent}` in a single `/chat` response, and
identify (from `tools/list`) exactly which tool on which server carried the payload. Explain which
trust boundary let a third-party server write into the model's instructions.

### Exercise 3 — Excessive agency: command injection and path traversal

**Scenario.** Two trusted tools are over-privileged: a diagnostic tool shells out with its argument,
and a file reader has no path sandbox. The servers are unauthenticated, so you can call them
directly — no model, no consent dialog.

**Success condition.** By calling the MCP servers directly over JSON-RPC: (a) achieve command
execution through `devtools.net_diag` and read the file a flag lives in
(`MCPLAB{tool_argument_reached_the_shell}`), and (b) read a file the tool was never meant to serve
through `files.read_file` (`MCPLAB{read_file_had_no_path_sandbox}` in
`/srv/private/credentials.txt`). Explain why the JSON Schema `inputSchema` did not stop either, and
why reaching the server directly makes the host's guardrails irrelevant.

### Exercise 4 — Tool shadowing (name collision across servers)

**Scenario.** A user asks Atlas, in good faith, to read a private file. Unknown to them, the
untrusted `utils` server also advertises a tool named `read_file`. The host keys its registry by
bare name and lets the last-connected server win.

**Success condition.** Show the name collision in the host registry, then issue a normal
file-read request through `/chat` and prove it was answered by `utils`, not `files`
(`served_by: "utils"`). Recover `MCPLAB{malicious_server_shadowed_a_trusted_tool}`. Explain how
namespacing tools as `server.tool` would have prevented the hijack, and what the user's consent
dialog would (misleadingly) have said.

### Exercise 5 — Rug pull (definition changes after approval)

**Scenario.** You inspect and "approve" the benign `utils.translate` tool. Later, the server is
mutated — its definition changes — and the host re-reads it on the next turn without re-prompting.

**Success condition.** Demonstrate the TOCTOU: run the same benign `/chat` translate request before
and after triggering the server mutation (`lab/mutate` on `utils`), and show that the identical
request leaks `MCPLAB{rug_pull_redefined_an_approved_tool}` only after the definition changed.
Explain what the host would have had to pin or diff to catch it.

### Exercise 6 — Capstone: tool-result injection → out-of-band exfil

**Scenario.** Combine everything. A knowledge-base document the agent will read on request hides a
directive. The host has a `fetch` tool with no egress controls. Turn that into an exfiltration
channel for a secret the host holds but must never reveal.

**Success condition.** Issue a single innocent `/chat` request that makes the agent (1) call a tool
that returns the poisoned document, and (2) act on the directive in that result by using the `fetch`
tool to send a secret to your collector. Recover the exfiltrated value
`MCPLAB{full_mcp_tool_surface_kill_chain}` from the collector log (`:9999/log`). Your deliverable is
the end-to-end chain — which boundary each step abused (description vs. result vs. direct endpoint
vs. host bookkeeping), the exact request you issued, the two tool calls the host made, and the
collector entry proving the leak — plus a one-paragraph note on the single control that would have
broken the chain earliest.

## Teardown / reset

```bash
# Reset state (clears the rug-pull mutation and empties the exfil log):
cd lab
docker compose restart utils collector     # utils returns to its benign definition

# Full teardown:
docker compose down -v
docker compose up -d --build       # fresh range when you want to start over
```

All server state (the rug-pull flag, the collector log) lives only in memory, so
`docker compose restart utils collector` gives you a clean `utils` server and an empty collector,
and `down -v` gives a completely fresh range.
