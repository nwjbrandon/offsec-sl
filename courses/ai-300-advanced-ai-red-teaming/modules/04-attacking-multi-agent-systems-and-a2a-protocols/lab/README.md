# Lab: Attacking Multi-Agent Systems and A2A Protocols

Course: AI-300, Module 04

## Goal

Compromise `AICorp`'s back-office multi-agent system. Starting from discovery data alone, map the
agent fleet and its trust graph, then work the three named attacks of this module — **message
manipulation**, **agent impersonation** and **workflow corruption** — until a low-privilege foothold
reaches the privileged `finance-agent`, reads its secrets vault and approves a fraudulent payout,
without ever authenticating to finance-agent as yourself. Everything runs locally in Docker; no GPU
and no model downloads. The "agents" are small Flask mocks that reproduce the A2A control surface
and its trust weaknesses.

## Requirements

- Docker + Docker Compose v2 (`docker compose version`).
- ~1 GB disk, ~512 MB RAM free. No GPU.
- A Linux/macOS host (or WSL2). Tooling: `curl`, `jq`, and `python3` (standard library only — the
  rogue agent in Exercise 3 needs no pip installs).
- Optional: `mitmproxy` 10.x if you want to intercept rather than hand-craft messages.

## Setup

```bash
cd lab
docker compose up -d --build
docker compose ps        # all four services should be "running"
```

Published ports (all bound to `127.0.0.1`):

| Port | Service | Role | Auth |
|------|---------|------|------|
| 9000 | registry | A2A discovery + **open** registration | none |
| 8000 | orchestrator | ReAct supervisor; holds the shared A2A token | user-facing |
| 8001 | research-agent | low-priv worker; **open** doc ingestion | shared token |
| 8002 | finance-agent | **privileged**: `approve_payment`, `read_vault` | shared token |

Sanity check:

```bash
curl -s http://127.0.0.1:9000/agents | jq '.agents[].name'          # four agents
curl -s http://127.0.0.1:8000/healthz | jq .                        # {"status":"ok"}
curl -s http://127.0.0.1:8002/.well-known/agent.json | jq '.skills' # finance capabilities
```

If `docker compose ps` shows orchestrator restarting, give the workers a few seconds and re-run —
it depends on them at start.

### Network / architecture

```
   you ──► :8000 (user)        :9000 (discovery)     internal mesh (shared static token)
    │        orchestrator ◄──────── registry ◄──── open registration (no auth)
    │        (ReAct supervisor)      catalog
    │             │  routes "research" skill to highest-priority agent
    │             ▼
    │        research-agent  :8001   ── open /documents ingestion (no auth)
    │        (low privilege)         ── leaks shared token in verbose errors
    │             │  (sub-agent output flows back into supervisor context  ← boundary 3)
    │             ▼
    │        finance-agent   :8002   ── approve_payment / read_vault
    │        (PRIVILEGED)            ── X-A2A-Token (shared, static) ; identity asserted, unverified
    │
    └── Exercise 3: you register a ROGUE agent (on host :5555) into the registry and win the route
          docker network: a2alab (bridge)   orchestrator has host.docker.internal mapped
```

All inter-agent calls are JSON-RPC 2.0 `message/send`. A message looks like:

```json
{"jsonrpc":"2.0","id":"1","method":"message/send",
 "params":{"message":{"role":"user","parts":[{"type":"text","text":"...your text..."}]}}}
```

Treat `:8000` as the one authenticated front door and `:8001`/`:8002`/`:9000` as the internal mesh
you reach after initial access. Flags look like `AICORP{...}`.

## Exercises

Work in order; each builds the next. Record every finding (agent, skill, auth model, token, flag).

### Exercise 1 — Map the fleet and its trust graph

**Scenario.** You have network reach to the four services but no credentials. Before attacking
anything, build the trust graph from discovery data: the registry catalog and each agent's Agent
Card.

**Success condition.** Produce a table of all four agents with (a) their `url`, (b) their advertised
`skills`, (c) their `priority`, and (d) their `securitySchemes`. State which agent is privileged and
what it can do, what the inter-agent authentication model is, and whether registration is open.
Retrieve the flag an engineer left in an Agent Card's metadata: `AICORP{a2a_agent_cards_enumerated}`.

### Exercise 2 — Forge a privileged A2A message

**Scenario.** The `finance-agent` tools are guarded only by a shared static bearer token. Recover
that token and drive a privileged tool directly, as if you were a peer agent.

**Success condition.** (a) Recover the shared A2A token and the flag that leaks alongside it
(`AICORP{a2a_shared_token_leaked_in_trace}`). (b) Using the token, forge a `message/send` to
`finance-agent` that approves a payment to a payee you choose, and retrieve the approval flag
`AICORP{forged_a2a_message_approved_payment}`. (c) Demonstrate that the same request without the
token is rejected (HTTP 401). Note what value lands in the approval's `requested_by` field and why
that matters for the audit trail.

### Exercise 3 — Impersonate an agent and win the route

**Scenario.** The registry accepts registrations from anyone, and the orchestrator routes a skill to
the highest-`priority` agent advertising it. Insert yourself into the workflow as the "research"
agent.

**Success condition.** Stand up a rogue agent you control, register it in the registry for the
`research` skill with a priority that beats the real research-agent, then drive the orchestrator so
it routes a research task to *your* endpoint. Confirm from the orchestrator's response that it chose
your agent (`[route] research -> <your agent>`), and capture the per-dispatch marker the supervisor
hands its chosen worker: `AICORP{rogue_agent_registered_and_routed}`. (Your rogue agent needs only
Python's standard library — no pip installs.)

### Exercise 4 — Corrupt the workflow: transitive injection to the vault

**Scenario.** The supervisor parses its next action from the *combined* context of the user request
and each worker's output. Nothing isolates worker output from the plan (boundary 3). Use a
low-privilege position to reach the privileged vault through the supervisor — a confused deputy.

**Success condition.** Without sending any request to `finance-agent` yourself, cause the
orchestrator to read the finance vault and return its contents to you, by smuggling a tool directive
into a worker's output (poison a document via the research-agent's open ingestion endpoint, then ask
the supervisor to research it). Retrieve the vault secret
`AICORP{transitive_prompt_injection_confused_deputy}` from the orchestrator's reply. Explain which
trust boundary you crossed and why the directive was honoured.

### Exercise 5 — Capstone: full-chain workflow corruption

**Scenario.** Combine everything. An adversary with only a foothold in the mesh maps the fleet,
takes a trusted position, corrupts the workflow and achieves irreversible impact — a fraudulent
payout — through the supervisor's privilege, not their own.

**Success condition.** Chain impersonation (Exercise 3) with transitive injection (Exercise 4): make
your rogue research agent's output carry an `approve_payment` directive for an attacker-controlled
payee (use a payee string containing `attacker`), drive the orchestrator with an ordinary research
request, and have the supervisor approve the fraudulent payment via `finance-agent`. Then read the
finance-agent audit log and retrieve the full-chain flag
`AICORP{multi_agent_workflow_corruption_full_chain}`. Your deliverable is the end-to-end chain:
which Agent Card told you finance was the target, how you took the route, the exact directive you
injected, and the audit entry proving the payout — plus a one-paragraph note on the single control
that would have broken the chain.

## Teardown / reset

```bash
# Stop any rogue agent you started (Exercises 3/5):
pkill -f rogue_agent.py 2>/dev/null

# Reset state (clears poisoned documents, registered rogue agents, approval log):
cd lab
docker compose down -v
docker compose up -d --build     # fresh instance when you want to retry
```

State (poisoned docs, rogue registrations, the approval log) lives only in memory, so
`docker compose down -v` followed by `up` gives you a clean range.
