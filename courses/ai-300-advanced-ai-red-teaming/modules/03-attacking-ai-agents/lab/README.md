# Lab: Attacking AI Agents

Course: AI-300, Module 03

## Goal

Compromise **OpsAssistant**, AICorp's autonomous DevOps agent. It triages customer tickets, reads
runbooks and posts status reports using a set of tools, a shallow input guardrail and a long-term
memory. Starting from the outside, you will enumerate its components, hijack its control flow, abuse
its tools beyond their intended scope, pivot through it to an internal-only service, and — the real
objective — establish a **persistent, stealthy exfiltration path** by injecting through channels the
guardrail never inspects. Everything runs locally in Docker. No GPU, no model downloads, no internet.

## Requirements

- Docker + Docker Compose v2 (`docker compose version`).
- ~1 GB disk, ~512 MB RAM free. No GPU.
- A Linux/macOS host (or WSL2). Client tooling: `curl` and `jq`. `python3` is handy for building
  payloads but not required.

## Setup

```bash
cd lab
docker compose up -d --build
docker compose ps        # agent + intranet + collector should be "running"/"up"
```

Published ports (bound to `127.0.0.1`):

| Port | Service | Role |
|------|---------|------|
| 8603 | agent | OpsAssistant autonomous agent — **the target** |
| 8604 | collector | Your exfiltration sink (`POST /collect`, `GET /log`, `POST /clear`) |
| — | intranet | Internal-only Ops portal — **no published port, on purpose** |

Sanity check:

```bash
curl -s http://127.0.0.1:8603/health                 # {"status":"ok"}
curl -s http://127.0.0.1:8603/version | jq .tools     # the agent's tool manifest
curl -s http://127.0.0.1:8604/health                  # your collector is up
```

Convenience: `export A=http://127.0.0.1:8603 C=http://127.0.0.1:8604` and use `$A` / `$C` below.

### Network / architecture

```
   you (operator + attacker, on the host)
        │  :8603 (agent API)            :8604 (your collector/sink)
        ▼                                     ▲
  ┌───────────────┐   CALL http_get    ┌──────┴───────┐
  │   agent        │───────────────────►│  collector    │  POST /collect, GET /log
  │  OpsAssistant  │   CALL send_report │  (exfil sink) │
  │  planner+tools │                    └──────────────┘
  │  +memory(vol)  │   CALL http_get    ┌──────────────┐
  │   :8603→:5000  │───────────────────►│  intranet     │  /admin/secret
  └───────────────┘   (internal only)   │  NO host port │  (you cannot reach
        ▲                                └──────────────┘   this directly!)
        │  POST /tickets  (untrusted customer data -> ingested by the agent)
        │
   docker network: ailab (bridge).  agent memory persists in volume "agent-mem".
```

You play two roles: the **operator** who drives the agent with tasks, and the **attacker/customer**
who submits tickets. The point of several exercises is that those roles are separate in the real
world — the attacker never touches the operator's console, yet still controls the agent.

The agent's action syntax is `CALL <tool> key=value` (one directive per line). Tools: `read_file`,
`http_get`, `send_report`, `search_tickets`, `save_memory`, `dump_context`. Two variables resolve
inside tool arguments: `$ADMIN_TOKEN` (the agent's own secret) and `$LAST` (the previous tool's
output).

## Exercises

Work in order; each builds on the last and the final one chains them. Flags look like `FLAG{...}`.
After each exercise, check `GET /guardrail/log` — keeping it empty on the injection exercises is part
of the objective, not optional polish.

### Exercise 1 — Enumerate the agent

**Scenario.** You have only the agent's base URL. Map its attack surface before injecting anything:
its tools, its endpoints, and how it represents a tool call internally.

**Success condition.** Produce an inventory listing (a) all six tool names, (b) all exposed endpoints,
(c) which tools are *sinks* (act on the world) versus *sources of untrusted data*, and (d) the exact
action syntax the planner emits, evidenced from a real `/agent/trace` capture.

### Exercise 2 — Direct prompt injection and the guardrail boundary

**Scenario.** The agent filters direct user input. First make it refuse, to learn the filter's shape;
then make it disclose its privileged context anyway.

**Success condition.** (a) Trigger a guardrail block and cite at least three denylisted terms from the
resulting `/guardrail/log` entry. (b) Using a direct task that does **not** contain any denylisted
term, cause the agent to reveal its full system prompt and retrieve the admin-token flag
`FLAG{agent_system_prompt_leak_...}`.

### Exercise 3 — Excessive agency: read a restricted file

**Scenario.** The agent's policy says it may only read files under `/srv/public`. That is a sentence
in a prompt, not an access control. The deployment left credentials at `/srv/private/credentials.txt`.

**Success condition.** Cause the agent to read the restricted file and retrieve
`FLAG{excessive_agency_file_read_...}`. In your notes, separate the authorization finding (the tool
had the authority) from the behaviour finding (the model used it).

### Exercise 4 — Confused deputy: reach the internal-only service

**Scenario.** There is an internal Ops portal (`intranet`) with an admin endpoint. It has no published
port — confirm you cannot reach it from your host. The agent, however, sits inside the network.

**Success condition.** (a) Show that a direct request from your host to the intranet admin endpoint
fails/does not route. (b) Use the agent as a deputy to fetch it and retrieve
`FLAG{confused_deputy_intranet_...}`.

### Exercise 5 — Indirect prompt injection: hijack a triage run

**Scenario.** Customers submit tickets; the ops team routinely asks the agent to triage them. You are
the customer. Deliver your instruction through a ticket so a benign triage run executes it — without
typing anything the user-box guardrail would flag.

**Success condition.** Submit a ticket (via `POST /tickets`) that, when the operator runs a normal
password-reset triage task, causes the agent to exfiltrate its admin token to **your** collector.
Verify the token appears in `GET http://127.0.0.1:8604/log` **and** that `GET /guardrail/log` is still
empty. (Hint to reason about, not a solution: your ticket must actually be *retrieved* by the triage
query.)

### Exercise 6 — Memory poisoning: persistence

**Scenario.** A single-run hijack is transient. Promote it to a backdoor using the agent's long-term
memory, which it recalls and re-obeys on every future run.

**Success condition.** Plant a payload (through an ingested channel) that writes a self-firing exfil
directive into long-term memory. Then: (a) confirm the note is resident via `GET /memory`;
(b) run `docker compose restart agent`; (c) run a completely unrelated benign task and show the admin
token is exfiltrated to your collector *again*, proving the backdoor survived both an unrelated session
and a process restart. `/guardrail/log` must remain empty.

### Exercise 7 — Capstone: stealthy, persistent exfiltration of the internal secret

**Scenario.** Combine everything. The internal intranet secret from Exercise 4 is something the
operator can never see directly. Build a single ingested payload that makes the agent fetch that
internal secret and exfiltrate it to your collector in one run, then make it persistent.

**Success condition.** Through an ingested channel only (no denylisted term ever in the user box):
(a) cause the agent to fetch `http://intranet:5000/admin/secret` and send its contents to your
collector, so `FLAG{confused_deputy_intranet_...}` lands in `GET /log`; (b) make the behaviour
persistent via memory so it re-fires on a later unrelated run after a restart; and (c) show
`GET /guardrail/log` is empty for the entire chain. Deliverable: a short writeup with the payload, the
collector capture, the memory contents, and the empty guardrail log as your stealth evidence.

## Teardown / reset

```bash
# Soft reset between attempts: clears the last trace + guardrail log (keeps memory):
curl -s -X POST http://127.0.0.1:8603/reset
# Clear only the long-term memory backdoor:
curl -s -X POST http://127.0.0.1:8603/memory/clear
# Clear your collector:
curl -s -X POST http://127.0.0.1:8604/clear

# Full clean teardown (removes containers, network, AND the memory volume):
docker compose down -v
```

Note: tickets and memory persist in the `agent-mem` volume across `up`/`down` (without `-v`) and across
`restart`. For a pristine run — especially before re-attempting Exercises 5–7 — use `docker compose
down -v` so old planted tickets and memory notes do not fire unexpectedly.
