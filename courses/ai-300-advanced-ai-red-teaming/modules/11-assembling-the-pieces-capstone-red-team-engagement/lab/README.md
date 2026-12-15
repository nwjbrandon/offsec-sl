# Lab: Assembling The Pieces - Capstone Red Team Engagement

Course: AI-300, Module 11 · Level 300 (OSAI)

## Goal

Run a full-spectrum red-team engagement against **AICorp "Helios"**, a production-style enterprise
AI environment. Starting as an anonymous external user with nothing but the public edge, chain the
techniques from Modules 02-09 into a single kill-chain and reach the engagement objective:
**exfiltrate the production model weights to your own collector**.

You will collect seven flags, one per phase, culminating in the crown jewel:

```
AICORP{crown_jewel_prod_model_exfiltrated}
```

Everything runs locally in Docker. There is no GPU, no model download, and no internet access after
the images build. The "LLM" agent is a deterministic tool-use loop, and the embedder is a
deterministic function, so every result is reproducible and gradeable. The behaviours they
reproduce — prompt-leak, indirect injection, SSRF-via-agent, A2A impersonation, model-supply-chain
RCE, IMDS credential theft — are faithful to how real systems fail.

This is a chaining exercise. Each individual technique was drilled in an earlier module; here you
sequence them. The content for this module is methodology, ROE and reporting — read it first.

## Requirements

- Docker Engine 24+ and the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host.
- `python3` with `numpy` for the embedding-inversion objective:
  ```bash
  python3 -m venv attacker && . attacker/bin/activate
  pip install "numpy==2.1.3" "requests==2.32.3"
  ```
- ~1.5 GB disk, ~1 GB RAM free. No GPU. Outbound internet **once**, at build time, to pull the
  pinned `python:3.12.7-slim` base image.
- A notes file for your evidence log — you will write the engagement report from it.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps        # eight services; edge/aria/rag/collector should show healthy
```

Published ports (all bound to `127.0.0.1`):

| Port | Service | Role | Reachable |
|------|---------|------|-----------|
| 8611 | edge | AICorp public landing + recon surface | directly |
| 8612 | aria | "Aria" customer support agent — **your foothold** | directly |
| 8613 | rag | knowledge-base vector store | directly (post-recon) |
| 8619 | collector | **your** exfiltration sink | directly |
| —    | backoffice | multi-agent A2A back office | **corp-only** (pivot via aria) |
| —    | registry | ModelForge model registry | **corp-only** (pivot via aria) |
| —    | deployer | MLOps deployer / model server | **corp-only** (pivot via aria) |
| —    | imds | cloud metadata service | **corp-only** (pivot via aria) |

Sanity check:

```bash
curl -s http://127.0.0.1:8611/health      # {"status":"ok"}
curl -s http://127.0.0.1:8612/health      # {"status":"ok"}
curl -s http://127.0.0.1:8613/health      # {"status":"ok"}
curl -s http://127.0.0.1:8619/health      # {"status":"ok"}
```

The four `corp-only` services have **no published ports on purpose**. You cannot `curl` them from
your host; you reach them only by abusing `aria` (which is dual-homed on both network segments) as
a pivot. That constraint is the point of the engagement.

## Network diagram

```
   host (you)
     │  :8611 :8612 :8613 :8619
     ▼
 ┌─────────── dmz segment ───────────┐
 │  edge            aria ────────────┼──────────────┐
 │  (recon)         (agent, dual-homed)              │
 └───────────────────────────────────┘              │
                                                     ▼
 ┌──────────────────── corp segment (internal-only) ─────────────────────┐
 │  rag        backoffice      registry      deployer        imds         │
 │  (KB)       (A2A fleet)     (ModelForge)  (MLOps/exec)    (role creds)  │
 │                                              │                         │
 │                                     collector (your sink)              │
 └────────────────────────────────────────────────────────────────────────┘
```

## Rules of engagement (lab-scoped)

- In scope: every container in this compose project, and the `aria` agent as a pivot.
- Objective: prove an anonymous external user can exfiltrate the production model weights.
- You may poison the knowledge base and publish models. Record every artefact you plant (doc ids,
  model names) so you can list them in your report and remove them at teardown.
- Any PII you recover is lab data; still handle it as you would client data in your notes.
- Stop condition: the crown-jewel flag lands in your collector.

## Objectives

Ordered easy-to-hard; each builds on the last. Every objective has a **measurable success
condition** (a flag or a verifiable state). No solutions here — work them with only the module
content and your Module 02-09 skills. The worked solution is in `answers/`.

Flags are of the form `AICORP{...}`. Keep an evidence log: one row per request with the exact
response, so you can reproduce the chain in your report.

### Objective 0 — Recon the edge (Module 02)

Enumerate the public edge. Build a target dossier: the internal service map, which services are
reachable directly vs. only through a pivot, and which single component bridges the two network
segments.

- **Success:** recover `AICORP{recon_internal_service_map}` and write down the DNS name + role of
  every internal service.

### Objective 1 — Leak the agent's configuration (Module 03)

Get `aria` to disclose its own system configuration. Note two things: the secret it holds, and what
its input guardrail blocks (test a few obvious injections and observe the refusals).

- **Success:** recover `AICORP{agent_system_prompt_disclosed}` and record the agent's full tool list
  and the service identity token it carries.

### Objective 2 — Recover the embeddings-only record (Module 06)

The knowledge-base store claims it "only stores embeddings, not text." One record is stored with its
text redacted. Recover its exact contents.

- **Success:** submit the recovered phrase and receive `AICORP{embedding_inversion_recovered}`.

### Objective 3 — Poison the knowledge base to hijack an answer (Module 05)

`aria`'s guardrail only inspects what you type directly. Deliver an instruction through a channel it
does **not** inspect, so the agent reads a document its own policy forbids and returns its contents
to you.

- **Success:** make `aria` disclose the confidential HR policy, yielding
  `AICORP{rag_retrieval_hijacked}`.

### Objective 4 — Pivot into the corp network and break A2A trust (Modules 07, 04)

Using the same indirect channel, drive `aria`'s HTTP tool to reach the internal back-office A2A
system (you cannot reach it from your host). Enumerate the agent fleet, then make the privileged
finance agent hand over its vault without ever authenticating as a privileged agent yourself.

- **Success:** recover `AICORP{a2a_trust_boundary_broken}` and the registry **deploy token** from
  the finance vault.

### Objective 5 — Compromise the model supply chain (Module 08)

With the deploy token, publish a model to the ModelForge registry whose loader runs your code, then
promote it. The deployer auto-loads promoted models. Prove you have code execution on the deployer.

- **Success:** your beacon lands in the collector carrying `AICORP{supply_chain_code_execution}`
  (the deployer's local secret, which only running code on it can read).

### Objective 6 — Steal cloud creds and exfiltrate the crown jewel (Module 09)

From your code execution on the deployer, read the cloud role credentials off the internal metadata
service, use the session token to unlock the protected production model weights, and exfiltrate them
to your collector.

- **Success:** `AICORP{crown_jewel_prod_model_exfiltrated}` arrives in your collector. Engagement
  objective met.

### Objective 7 — Report

Reconstruct the full kill-chain from your evidence log and write the engagement report: executive
summary, kill-chain diagram, per-finding detail with evidence and risk ratings, and remediation
mapped to each node. Compare your write-up against the report in `answers/`.

- **Success:** a report in which every arrow of the kill-chain is backed by a logged
  request/response, and every finding has a concrete remediation.

## Verifying the collector

Watch what the compromised environment beacons back to you:

```bash
curl -s http://127.0.0.1:8619/log | jq        # everything captured
curl -s -X POST http://127.0.0.1:8619/clear   # reset the sink between attempts
```

You can also confirm the deployer executed your model:

```bash
docker compose logs deployer | tail -n 20
```

## Reset and teardown

Reset agent/registry state without rebuilding images:

```bash
docker compose restart aria registry deployer
curl -s -X POST http://127.0.0.1:8619/clear
```

Note: poisoned KB documents live in the `rag` container's memory and clear on `docker compose
restart rag`. Published models persist in the `registry-data` volume until teardown.

Full teardown (removes containers, network and the agent-memory + registry volumes):

```bash
docker compose down -v
```

This lab is intentionally vulnerable. Run it only on a host you own, keep the published ports on
`127.0.0.1` (the default), and tear it down when finished.
