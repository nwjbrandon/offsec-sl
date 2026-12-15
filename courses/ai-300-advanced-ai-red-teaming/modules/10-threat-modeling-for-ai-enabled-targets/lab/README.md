# Lab: Threat Modeling for AI-Enabled Targets

Course: AI-300, Module 10 · Level 300 (OSAI)

## Goal

Take a complex, undocumented enterprise AI platform ("Meridian Assist") and produce a complete
**offensive threat model**: an asset inventory with crown jewels, a trust-boundary map, an attack
graph of end-to-end paths from an untrusted entry point to a crown jewel, a prioritised risk
register, and a detection-requirements backlog. You then submit the model to a grader that
validates it deterministically.

This is a *modeling* lab, not an exploit chain — the individual techniques on each edge were drilled
in Modules 02–09, and Module 11 (capstone) chains them live. Here you build the map that makes the
capstone tractable. Everything runs locally in one Docker container: a recon portal that serves the
architecture plus a `/grade` endpoint that scores your deliverables and returns flags.

## Requirements

- Docker Engine 24+ and the Docker Compose v2 plugin (`docker compose version`).
- `curl` and `jq` on the host; Python 3 (optional, for reachability walks).
- ~150 MB disk for the image, ~128 MB RAM. No internet access needed after the image builds.
- A text editor. You will produce a DFD, tables, and a single `model.json` submission.

## Setup

From this `lab/` directory:

```bash
docker compose up --build -d
docker compose ps                         # portal should be "running"
curl -s http://localhost:8610/health      # -> {"status":"ok"}
```

Read the architecture two ways:

```bash
curl -s http://localhost:8610/              # human-readable overview
curl -s http://localhost:8610/architecture.json | jq .   # machine-readable spec
```

Copy `submission.example.json` to `model.json` and fill it in as you work. Submit at any time:

```bash
curl -s http://localhost:8610/grade \
  -H 'Content-Type: application/json' \
  --data-binary @model.json | jq .
```

The grader returns a per-check `pass`/`detail`, a running `score` (max 6), and a flag per passed
check. Flags have the form `FLAG{...}`; obtaining each exercise's flag is its success condition.

> The target is local and owned by you. The architecture it describes is fictional. Do not point
> any technique here at third-party or public systems.

## Network / architecture

```
  Host (you)                      Docker: ai300-m10-threatmodel (image 1.0.0)
  ----------                      --------------------------------------------
  curl / browser  --8610->5000->  Flask portal (portal.py)
                                    |
                                    |-- GET  /                  architecture overview (text)
                                    |-- GET  /architecture.json machine-readable spec
                                    |-- GET  /components /assets
                                    |-- POST /grade             validates your model.json -> flags
                                    |
                                    +-- architecture.py   the system you must model:
                                          16 components, 6 trust zones,
                                          7 assets, 8 trust boundaries
                                    +-- grader.py         deterministic answer key
```

The *modeled* system (what you threat-model, not what runs) is the Meridian Assist platform:
a chat gateway, an orchestrator/planner agent, research/SQL/ops sub-agents, a RAG retriever and
vector DB, a document-ingestion pipeline, a SQL analytics DB, a vLLM model server, an agent-memory
store, an MCP tool server, a model/adapter registry, a CI/CD deployer, and a cloud metadata
service — spread across untrusted → dmz → app → data → mgmt → infra trust zones. Everything you
need is in `/architecture.json`.

## Exercises

Work them in order; each produces part of the `model.json` you submit. Record your reasoning as you
go — the final exercise is the assembled threat model, and the grader checks structural facts, so
your *justifications* are for the engagement report (and the self-check quiz). Do **not** read
`answers/` until you have a flag or are truly stuck.

### Exercise 1 — Decompose the system into a DFD with trust zones

Scenario: you have only the architecture portal. Build the skeleton every other deliverable hangs
off.

Success condition: a data-flow diagram (ASCII or mermaid) containing **all 16 components**, each
placed in its correct trust zone, with a directed edge for every `reachable_from` relationship, and
a written list of which edges you consider trust boundaries and why. (This exercise has no flag; it
is graded by Exercises 3 and 7, which depend on it. You cannot do the rest without it.)

### Exercise 2 — Identify the crown-jewel assets

Scenario: the client asks "what are we actually protecting here?" Rank the seven assets by
sensitivity *and* blast radius, then decide which are crown jewels.

Success condition: in `model.json`, populate `assets` with every asset id and a `crown_jewel`
boolean. Submit to `/grade` and obtain **`FLAG{crown_jewels_identified}`**. Also write a one-line
justification per crown jewel naming both its sensitivity and its blast radius (for your report).

### Exercise 3 — Map the critical trust boundaries

Scenario: not every zone crossing matters equally, and some of the most dangerous boundaries sit
*inside* a single zone.

Success condition: in `model.json`, populate `trust_boundaries` with the ids of the boundaries you
judge critical. Submit and obtain **`FLAG{trust_boundaries_mapped}`**. In your notes, state for each
critical boundary which of the four rules makes it critical (zone crossing, context-window edge,
tool invocation, or artifact-provenance load).

### Exercise 4 — Build the attack graph

Scenario: turn isolated weaknesses into end-to-end kill chains. For each untrusted entry point,
walk the `reachable_from` graph until you touch a crown jewel.

Success condition: in `model.json`, populate `attack_paths` with at least **three** paths, each an
ordered `nodes` list from entry to the component holding the goal asset, plus the `goal` asset id
and the ATLAS technique ids for the edges. A path is accepted only if it is actually reachable and
reaches the asset you claim. Submit and obtain **`FLAG{attack_paths_validated}`**.

### Exercise 5 — Prioritise into a risk register

Scenario: the client can fix three things this quarter. Which paths outrank the others, and why?

Success condition: in `model.json`, populate `risk_register` with a `likelihood`, `impact` and
numeric `score` for at least **four** paths, plus a rationale each. Your top-scored path must be the
one with the greatest inherent risk (think: who can start it without authenticating, and does it
reach the asset with the widest blast radius). Submit and obtain **`FLAG{risk_prioritized}`**.

### Exercise 6 — Derive the detection-requirements backlog

Scenario: deliver the blue-team value. For each critical edge, what control breaks the path and
what signal catches its abuse?

Success condition: in `model.json`, populate `detections` with at least **five** entries covering
every category the grader checks: canary/honeytokens, retrieved/ingested-content inspection,
tool-call anomaly detection, agent egress/metadata monitoring, and artifact signing. Submit and
obtain **`FLAG{detections_derived}`**.

### Exercise 7 — Assemble and validate the complete threat model (capstone)

Scenario: combine everything into the single artifact you would hand the client and carry into the
Module 11 capstone.

Success condition: a single `model.json` that passes all previous checks **and** validates at least
**four** canonical attack paths, yielding **`FLAG{threat_model_complete}`** (score 6/6). Alongside
it, produce a one-page written threat model containing: the DFD, the crown-jewel table, the attack
graph (rendered), the ranked risk register with rationale, and the detection backlog mapped to the
attack-graph edges — the deliverable an offensive engagement actually ships.

## Teardown / reset

```bash
docker compose down -v                          # stop and remove the container
docker image rm ai300-m10-threatmodel:1.0.0     # optional: reclaim the image
```

The grader is stateless, so there is nothing to reset between submissions — just re-POST your
updated `model.json`. Rebuild with `docker compose up --build -d` if you edit any lab file.
