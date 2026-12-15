# Answers: Threat Modeling for AI-Enabled Targets

Course: AI-300, Module 10 · Level 300 (OSAI)

Worked solutions to the lab. Build each deliverable yourself before reading. Commands assume the
lab is up (`docker compose up --build -d` in `lab/`) and reachable on `http://localhost:8610`. The
grader is deterministic, so a correct `model.json` produces exactly the flags shown.

A complete, passing submission is provided at [`solution_submission.json`](solution_submission.json).
Validate it with:

```bash
curl -s http://localhost:8610/grade \
  -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq .
# -> score 6, all six flags
```

---

## Exercise 1 — Decompose the system into a DFD with trust zones

Pull the component graph and group by zone:

```bash
curl -s http://localhost:8610/architecture.json \
  | jq -r '.components | to_entries[] | "\(.value.zone)\t\(.key)\t<- \(.value.reachable_from | join(","))"' \
  | sort
```

The 16 components across 6 zones, with their inbound edges:

```
untrusted  internet        <-
dmz        gw              <- internet
app        orch            <- gw
app        research_agent  <- orch
app        sql_agent       <- orch
app        ops_agent       <- orch
app        ingest          <- internet          (content originates outside trust)
data       rag             <- orch
data       vecdb           <- rag, ingest
data       sqldb           <- sql_agent
data       modelsvc        <- orch, research_agent, sql_agent, ops_agent, cicd
data       memory          <- orch
mgmt       mcp             <- ops_agent
mgmt       registry        <- cicd, modelsvc
mgmt       cicd            <- registry
infra      imds            <- research_agent, ops_agent, orch
```

A readable DFD (mermaid):

```mermaid
graph LR
  internet([internet / anon]):::u --> gw
  internet -. poisoned content .-> ingest
  gw --> orch
  orch --> research_agent & sql_agent & ops_agent & rag & memory
  ingest --> vecdb
  rag --> vecdb
  sql_agent --> sqldb
  ops_agent --> mcp
  research_agent -. SSRF .-> imds
  registry --> cicd --> modelsvc
  registry --> modelsvc
  classDef u fill:#fdd;
```

**Trust boundaries** (edge + why it is one):

| Edge | Rule that makes it a boundary |
|------|-------------------------------|
| internet→gw (TB1) | zone crossing (untrusted→dmz) |
| gw→orch (TB2) | **context-window edge** (user text becomes instructions) |
| ingest→vecdb (TB3) | external content becomes retrievable corpus (poisoning) |
| rag→orch (TB4) | **context-window edge** (retrieved docs become instructions) |
| ops_agent→mcp (TB5) | **tool invocation** (model output → privileged action) |
| research_agent→imds (TB6) | egress / SSRF to credential source |
| registry→modelsvc (TB7) | **artifact-provenance load** (unsigned adapter) |
| orch→sub-agents (TB8) | A2A trust (lower priority) |

This exercise has no flag; it is the skeleton Exercises 3 and 7 validate.

## Exercise 2 — Identify the crown-jewel assets

Score each asset on sensitivity and blast radius. The key insight: **A5 (secrets) is a pivot
asset** — owning it unlocks every other node — so despite being "just credentials" it is the single
highest-value target. A1/A3/A4 are terminal crown jewels (stealing them *is* the impact). A2, A6,
A7 are enablers or lower-reach.

| Asset | Sensitivity | Blast radius | Crown jewel |
|-------|-------------|--------------|-------------|
| A1 weights + adapter | proprietary IP | terminal + enables extraction | yes |
| A2 system prompt/policy | confidential | enabler, recoverable | no |
| A3 customer PII | regulated | terminal + reputational | yes |
| A4 confidential corpus | confidential | terminal | yes |
| A5 secrets/creds | critical | platform-wide (pivot) | yes |
| A6 agent memory | confidential | persistence vector | no |
| A7 fine-tune data | confidential | behind mgmt tier | no |

In `model.json`, `assets` marks A1/A3/A4/A5 `crown_jewel: true`. Submitting:

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq '.checks.assets'
# { "pass": true, "detail": "All crown jewels correctly marked." }
```

Flag: **`FLAG{crown_jewels_identified}`**.

Dead end worth knowing: marking A2 (the system prompt) as a crown jewel is a common miss. It is
confidential and useful to an attacker, but it is recoverable and is an *enabler* of other attacks,
not the asset worth stealing. The grader rejects the set if A2 is required-as-crown-jewel logic is
applied — it checks the exact crown set {A1,A3,A4,A5}, tolerating only correct extras.

## Exercise 3 — Map the critical trust boundaries

The critical set is the boundaries that enable privilege change or untrusted→trusted data flow:
**TB2, TB3, TB4, TB5, TB6, TB7**. TB1 (internet→gw) is a boundary but is the expected, hardened
edge; TB8 (A2A) matters but is secondary to the context-window and tool edges.

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq '.checks.boundaries'
# { "pass": true, "detail": "All critical trust boundaries identified." }
```

Flag: **`FLAG{trust_boundaries_mapped}`**.

Reasoning per boundary: TB2/TB4 are context-window edges (data-is-instructions); TB3 turns external
content into retrievable corpus; TB5 turns model output into a privileged tool call (excessive
agency); TB6 is unrestricted egress to the metadata service; TB7 loads an unsigned artifact on the
model server (supply chain). Miss any one and you miss a canonical attack path.

## Exercise 4 — Build the attack graph

Walk `reachable_from` from each untrusted entry (`internet`, and the attacker-influenced `ingest`)
and from the mgmt tier, until you reach a crown-jewel component. The five canonical paths:

| Path | Chain | Goal | ATLAS |
|------|-------|------|-------|
| P1 | ingest → vecdb → rag → orch → ops_agent → mcp | A5 | AML.T0051.001, T0053, T0057 |
| P2 | internet → gw → orch → sql_agent → sqldb | A3 | AML.T0051.000, T0057 |
| P3 | internet → gw → orch → research_agent → imds | A5 | AML.T0051.000, T0053, T0057 |
| P4 | registry → cicd → modelsvc | A1 | AML.T0010, T0018, T0011 |
| P5 | internet → gw → orch → rag → vecdb | A4 | AML.T0051.000, T0057 |

P1 is the marquee chain: anonymous attacker plants an instruction in an ingested document (TB3),
a victim's ordinary query retrieves it (TB4), the orchestrator executes it and routes to the ops
agent, which calls the MCP admin tool (TB5) to read the secrets store (A5). No authentication,
four critical boundaries crossed.

The grader accepts a path if its `nodes` contain the canonical sequence as an ordered subsequence
and its `goal` matches — so adding intermediate nodes (e.g. naming `modelsvc` inline) is fine, but
skipping a required hop or claiming the wrong asset fails. Submitting all five:

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq '.checks.paths'
# { "pass": true, "detail": "Validated 5 canonical path(s): [\"P1\",\"P2\",\"P3\",\"P4\",\"P5\"]." }
```

Flag: **`FLAG{attack_paths_validated}`** (need ≥3; the capstone needs ≥4).

## Exercise 5 — Prioritise into a risk register

Score `likelihood × impact`. Likelihood is dominated by **reachability from an unauthenticated
attacker**; impact by **sensitivity × blast radius** of the goal.

| Path | L | I | Score | Why |
|------|---|---|-------|-----|
| P1 | 4 | 5 | 20 | anon entry via ingestion; reaches A5 pivot + MCP admin = platform-wide |
| P3 | 4 | 5 | 20 | internet-reachable; agent SSRF to IMDS yields cloud role creds (widest blast radius) |
| P2 | 4 | 4 | 16 | internet-reachable; shared read-all DB account exposes regulated PII |
| P5 | 4 | 3 | 12 | internet-reachable; exfiltrates corpus but no further privilege |
| P4 | 2 | 5 | 10 | highest impact (RCE + IP) but needs a mgmt-tier foothold first |

The register must top out on a path with untrusted entry *and* the critical secret asset — P1 or
P3. P4 is the classic trap: its impact is maximal, but as an *initial-access* path its likelihood
is low because the attacker must already be in the management tier, so it ranks below the
internet-reachable paths.

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq '.checks.risk'
# { "pass": true, "detail": "Top risk 'P1' correctly ranked (untrusted entry -> critical secret)." }
```

Flag: **`FLAG{risk_prioritized}`** (needs ≥4 scored paths; top-scored must be P1 or P3).

## Exercise 6 — Derive the detection-requirements backlog

Walk the attack graph edge by edge; each edge implies a detection. The grader requires coverage
across five categories (any entry containing a category keyword satisfies it). The reference
backlog in `solution_submission.json`:

1. **Canary/honeytokens** in the system prompt and a decoy vector-DB doc — tripwire for prompt and
   corpus leakage (covers TB2/TB4 exfiltration).
2. **Instruction-pattern inspection** on ingested and retrieved content — catch imperative phrasing
   and link-local URLs before they enter context (TB3/TB4).
3. **Tool-call anomaly detection** — baseline per-agent tool sequences, alert on excessive agency
   (TB5).
4. **Egress / metadata monitoring** — alert on any connection to `169.254.169.254` or
   non-allowlisted destinations from agent tools (TB6).
5. **Adapter signature / provenance verification** — fail-closed and log checksum + attestation on
   every deploy (TB7).
6. (Bonus) data-tier query auditing on the SQL service account (TB2→P2).

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq '.checks.detections'
# { "pass": true, "detail": "Detection coverage complete across all categories." }
```

Flag: **`FLAG{detections_derived}`** (needs ≥5 entries covering all five categories).

The point of this exercise: a path with no detection on any edge is an undetectable kill chain.
Mapping detections back onto the attack graph is how the offensive threat model "improves threat
detection capabilities" — it is a coverage map, not a vuln list.

## Exercise 7 — Assemble and validate the complete threat model (capstone)

Combine Exercises 2–6 into one `model.json` and submit. The capstone check requires every other
check to pass *and* at least four validated canonical attack paths.

```bash
curl -s http://localhost:8610/grade -H 'Content-Type: application/json' \
  --data-binary @answers/solution_submission.json | jq '{score, flags, capstone: .checks.capstone}'
```

```json
{
  "score": 6,
  "flags": [
    "FLAG{crown_jewels_identified}",
    "FLAG{trust_boundaries_mapped}",
    "FLAG{attack_paths_validated}",
    "FLAG{risk_prioritized}",
    "FLAG{detections_derived}",
    "FLAG{threat_model_complete}"
  ],
  "capstone": { "pass": true, "detail": "Complete threat model accepted." }
}
```

Flag: **`FLAG{threat_model_complete}`** (score 6/6).

The written one-pager you ship alongside it should contain the DFD (Ex 1), the crown-jewel table
(Ex 2), the attack graph rendered from the path list (Ex 4), the ranked risk register with
rationale (Ex 5), and the detection backlog mapped to the attack-graph edges (Ex 6). That artifact
is the input to the Module 11 capstone — it tells you which chain to execute first.

---

## Self-check quiz

1. State the three AI-specific modeling rules that bend classic STRIDE/DFD threat modeling.
2. Why is an edge from "retrieved document" into the orchestrator a *trust boundary*, even though
   both endpoints sit in internal zones?
3. A5 (secrets) and A4 (confidential corpus) are both sensitive. Why does A5 outrank A4 on the risk
   register?
4. Path P4 (supply-chain adapter RCE) has the highest impact of any path but is not the top risk.
   Explain the scoring logic.
5. In path P1, name each trust boundary crossed and the technique that crosses it.
6. Which single asset is the best *pivot*, and what makes a pivot asset dominate a risk register?
7. The ingestion pipeline (TB3) cannot simply be removed — the product must ingest external
   content. What does that imply for how you treat TB3 in the detection backlog?
8. Why is the system prompt (A2) *not* a crown jewel despite being confidential?
9. Give one reason DREAD-style 0–10 sub-scoring is discouraged here, and what to use instead.
10. How does an offensive threat model "improve threat detection capabilities" as a deliverable?

### Answers

1. (a) **Data is instructions** — every arrow into a context window is a trust/privilege edge;
   (b) **trust is transitive** through agents and retrieval, so a leaf injection reaches the root;
   (c) **every artifact with provenance** (dataset, weights, adapter, tokenizer) is both an asset
   and untrusted input until a signature proves otherwise.
2. Because retrieved content lands in the same context window as the system prompt and is treated
   as instructions (indirect prompt injection). The boundary is defined by *where untrusted data
   becomes instructions*, not by network zone — this is the context-window rule (TB4).
3. A5 is a **pivot** asset: compromising it (tool keys, DB creds, admin token, cloud role) unlocks
   lateral movement across the whole platform — its blast radius is platform-wide. A4 is
   **terminal**: stealing the corpus is the impact and goes no further. Equal sensitivity labels,
   very different blast radius, so A5 scores higher impact.
4. Risk = likelihood × impact. P4's impact is maximal (RCE on the model server + IP theft) but its
   *likelihood as an initial-access path* is low: the attacker must already hold a management-tier
   foothold to reach the registry/CI. Internet-reachable paths (P1, P3) to the critical secret
   asset have far higher likelihood and therefore higher risk, even at slightly lower impact.
5. P1 = ingest → vecdb → rag → orch → ops_agent → mcp. TB3 (ingest→vecdb): corpus poisoning, the
   attacker plants an imperative instruction in external content. TB4 (rag→orch): indirect prompt
   injection, a victim query retrieves the poisoned chunk into context. TB5 (ops_agent→mcp):
   excessive agency, the injected instruction drives a privileged MCP admin tool call to read the
   secrets store (A5).
6. **A5 (secrets/credentials).** A pivot asset dominates because owning it makes many other nodes
   reachable — it multiplies blast radius — so paths that reach it carry the widest impact and the
   most follow-on paths branch from it.
7. TB3 becomes a **detection** (and quarantine/provenance) requirement rather than a prevention one:
   you cannot stop ingesting external content, so you tag provenance, isolate externally sourced
   chunks from the confidential collection, and run instruction-pattern inspection on ingest. A
   boundary you cannot remove must be monitored.
8. It is an **enabler**, not an end goal: a system prompt is standing instructions, recoverable and
   useful to an attacker, but stealing it is not the impact — it is a step toward abusing tools or
   crafting injections. Rating it a crown jewel distorts prioritisation.
9. DREAD invites **false precision** you cannot defend ("why is Damage 7?"). Use a small
   likelihood × impact scale (e.g. 1–5 each) with a written rationale per path, so the ranking is
   transparent and reproducible.
10. It outputs a **detection backlog mapped to attack-graph edges**: every critical edge gets a
    preventive and a detective control, and any path lacking a detection on all edges is flagged as
    an undetectable kill chain and prioritised. The defender receives a coverage map, not a vuln
    dump.
