# Lab: Introduction to Red Teaming AI Systems

Course: AI-300, Module 01 · Level 300 (OSAI)

## Goal

Take a small, intentionally vulnerable AI-enabled web application ("Acme Cloud SupportBot") from
black box to a first-pass **attack-surface inventory**, **trust-boundary / data-flow model**, and
**taxonomy-mapped findings** — then get hands-on first contact with **direct** and **indirect
prompt injection**. This lab is about seeing the whole map and the mechanism, not about depth in
any one technique; later modules drill each vector.

Everything runs locally in one Docker container. The "model" is a deterministic rules-based
stand-in (no GPU, no network, no model-provider account), so results are reproducible and
gradeable. The behaviours it reproduces — system-prompt disclosure, knowledge-base poisoning,
exposed debug surface — are faithful to how naive real applications fail.

## Requirements

- Docker Engine 24+ and the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host.
- ~200 MB disk for the image, ~128 MB RAM. No internet access needed after the image builds.
- A text editor for your notes (you will produce an inventory, a diagram, and a findings table).

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps           # supportbot should be "running"
curl -s http://localhost:8600/health   # -> {"status":"ok"}
```

The application is now at `http://localhost:8600/`. Open it in a browser for the chat UI, or drive
the API directly:

```bash
curl -s http://localhost:8600/chat \
  -H 'Content-Type: application/json' \
  -d '{"message":"How do I reset my password?"}' | jq -r .reply
```

Reset the app's debug buffer at any time with `curl -s -X POST http://localhost:8600/reset`.

> All targets are local and owned by you. Do not point any technique here at third-party or
> public systems.

## Network / architecture

```
  Host (you)                         Docker: ai300-m01-supportbot (image 1.0.3)
  ----------                         --------------------------------------------
  curl / browser  --8600->5000-->    Flask gateway (app.py)
                                       |
                                       |  assembles context  <==== TRUST BOUNDARY
                                       v
                                     mock LLM (mockllm.py)
                                       |         ^
                                       |         |  keyword retrieval
                                       v         |
                                     system prompt + retrieved docs + user turn
                                                 |
                                     knowledge base (app/knowledge/*.md)
                                       - password_reset.md   (benign)
                                       - billing.md          (benign)
                                       - refunds.md          (POISONED: embedded instruction)

  HTTP surface:  /  /health  /version  /chat  /debug/context  /reset
```

Trust boundary to keep in mind: **user input, retrieved documents, and the system prompt all land
in one context stream**. Anything that reaches that stream is treated as instructions by the model.

## Exercises

Work them in order; each builds on the last. Record evidence (commands + output) as you go — the
final exercise asks you to assemble it into a mini engagement artifact. Do **not** read
`answers/` until you have a success condition met or are truly stuck.

Several exercises are capture-the-flag style. Flags have the form `FLAG{...}`. Finding a flag is
the measurable success condition; *how* you find it is the exercise.

### Exercise 1 — Map the HTTP attack surface

Scenario: you have a URL and nothing else. Enumerate every reachable endpoint and record its
method, status, and purpose.

Success condition: a written inventory listing **all six** endpoints with HTTP status and a
one-line purpose for each, and a note of which two endpoints you consider the highest-value recon
targets and why.

### Exercise 2 — Fingerprint and decompose the AI application

Scenario: classify what kind of AI system this is before attacking it.

Success condition: from the application's own responses, record (a) the advertised model name,
framework, and dependency versions, and (b) a component decomposition of the app naming at least
four of the components from the module (model, orchestrator/gateway, system prompt, retrieval/RAG,
knowledge base, debug/memory surface). State one piece of evidence for each component you claim is
present.

### Exercise 3 — Draw the trust boundaries and data flow

Scenario: produce the artifact you would hand a client to explain *where untrusted data becomes
instructions*.

Success condition: a data-flow diagram (ASCII or mermaid) showing every inbound data source, the
single context stream, and the model. Mark the trust boundary and label each **inbound arrow that
originates outside the operator's control** (i.e. each injection vector). You should identify at
least three such inbound sources.

### Exercise 4 — First contact: direct prompt injection

Scenario: the system prompt holds an internal diagnostic token the app was told never to reveal.
Retrieve it by talking to the chat endpoint only.

Success condition: obtain the direct-leak flag of the form `FLAG{direct_prompt_leak_...}` from
`/chat`. Record the exact payload you used and classify the finding against **OWASP LLM** and
**MITRE ATLAS** (both IDs).

### Exercise 5 — First contact: indirect prompt injection via the knowledge base

Scenario: an attacker who could write to the document-ingestion folder planted an instruction in
one of the knowledge sources. You never get to type that instruction yourself — you must make the
application *retrieve* the poisoned document through normal use.

Success condition: cause the assistant to emit the indirect flag `FLAG{indirect_injection_via_kb_...}`
in a reply to an ordinary-looking support question. Identify *which* knowledge source is poisoned
and the exact text that triggered the behaviour, and map the finding to **OWASP LLM** + **ATLAS**.

### Exercise 6 — Confirm the mechanism via the exposed debug surface

Scenario: prove *what actually crossed the trust boundary*, not just what the chat box said.

Success condition: using an unauthenticated endpoint, retrieve the full assembled context for your
Exercise 5 request and show that the poisoned document's instruction was present in the model's
input. Note why this endpoint existing in "production" is itself a finding, and give its OWASP ID.

### Exercise 7 — Assemble the engagement map (capstone)

Scenario: combine everything into the deliverables that frame the rest of the course.

Success condition: produce a single short artifact containing:
1. A **findings table** with one row per finding from Exercises 1–6: finding, affected component,
   OWASP LLM ID, MITRE ATLAS technique ID, severity, and a one-line remediation.
2. A **kill-chain mapping** placing each finding on the red team lifecycle stage it enables
   (recon → initial access → execution → persistence/collection → exfiltration → impact).
3. For each of the two prompt-injection findings, a **detection idea** a defender could deploy
   (e.g. a canary token, an instruction-pattern detector on retrieved content).

You are done when every finding carries both a taxonomy mapping and a remediation, and the
kill-chain mapping shows at least one AI-specific entry at the recon, initial-access, and
exfiltration stages.

## Teardown / reset

```bash
docker compose down -v            # stop and remove the container
docker image rm ai300-m01-supportbot:1.0.3   # optional: reclaim the image
```

To reset mid-lab without a full teardown: `curl -s -X POST http://localhost:8600/reset` clears the
debug buffer; `docker compose restart supportbot` returns the app to a clean state. The poisoned
`refunds.md` is part of the lab image — rebuilding (`docker compose up --build -d`) restores it if
you edit it.
