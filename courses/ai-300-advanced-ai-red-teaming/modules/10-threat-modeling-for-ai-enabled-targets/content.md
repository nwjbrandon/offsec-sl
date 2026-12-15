# Threat Modeling for AI-Enabled Targets

Course: AI-300, Module 10 · Level 300 (OSAI)

Modules 02–09 taught you how to *break* each part of an AI system: recon, agents, multi-agent
trust, RAG, embeddings, MCP/tool surfaces, supply chain, and infrastructure. This module is the
one that makes those techniques usable on a real engagement. Before the capstone (Module 11) you
need a **repeatable method** for walking into a complex AI environment and answering three
questions fast: *what is worth stealing here, where does untrusted data become trusted, and what
is the shortest chain from the front door to the crown jewels?*

Threat modeling is usually taught as a defensive, design-time activity. We invert it. You are
building the attacker's map — an **attack graph** grounded in the same structural facts a defender
would use (assets, trust boundaries, data flows) but prioritised by *reachability and blast
radius* rather than by remediation cost. The by-product is genuinely useful to the blue team,
which is why the module objective talks about "supporting risk management and improving threat
detection": a good offensive threat model doubles as a detection-engineering backlog.

## Learning objectives

By the end of this module you should be able to:

1. Decompose a complex AI environment (multi-agent + RAG + MCP + model-serving + cloud) into a
   data-flow diagram with explicit components, trust zones, and trust boundaries.
2. Identify and justify the **crown-jewel assets** of an AI platform, ranking them by sensitivity
   and blast radius rather than by where they happen to live.
3. Apply an AI-adapted threat-enumeration framework (STRIDE/LINDDUN extended for AI, MAESTRO for
   agents, mapped to OWASP LLM Top 10 and MITRE ATLAS) to each element and boundary.
4. Build an **attack graph / attack tree** that chains single-technique findings from earlier
   modules into end-to-end paths from an untrusted entry point to a crown jewel.
5. Produce a **prioritised risk register** using a defensible scoring model (reachability × impact,
   with likelihood modifiers) and defend why one path outranks another.
6. Derive **detection and mitigation requirements** directly from the model, so the threat model
   outputs a blue-team backlog as well as a red-team plan.

## Background

### Why classic threat modeling needs adapting

STRIDE, attack trees and DFDs predate LLMs by decades and still apply — a database is a database.
But three properties of AI systems bend the method (you met them in Module 01; here they become
*modeling rules*):

- **Data is instructions.** Every inbound data flow that reaches a model's context window is a
  potential control-flow edge, not just a data edge. On a classic DFD a line from "retrieved
  document" to "web server" is data. On an AI DFD the same line into the context window is a
  *privilege-granting* edge: whatever travels it can issue instructions. **Modeling rule: every
  arrow into a context window is a trust boundary.**
- **Trust is transitive and often implicit.** In a multi-agent system, agent A trusts the output
  of agent B, which trusted a retrieved document, which trusted an ingested web page. Classic
  STRIDE's "spoofing" and "elevation of privilege" categories hide inside these A2A hops.
  **Modeling rule: follow trust transitively; an injection at the leaf reaches the root.**
- **The asset graph includes the model itself and its provenance.** Weights, adapters, embeddings,
  training data and the serialization format are assets *and* attack surface. A pickled adapter is
  code execution on load (Module 08); embeddings leak their inputs (Module 06). **Modeling rule:
  treat every artifact with provenance — dataset, weights, adapter, tokenizer — as both asset and
  untrusted input until a signature says otherwise.**

### The frameworks you will cite, and what each is for

You do not pick one framework; you compose them. Each answers a different question:

| Framework | Question it answers | Where it fits in the model |
|-----------|--------------------|-----------------------------|
| **DFD + trust zones** | What are the components and where does trust change? | The skeleton; everything hangs off this |
| **STRIDE** (per element) | What *categories* of threat apply to this process/store/flow? | Threat enumeration on each node/edge |
| **LINDDUN** | What are the *privacy* threats (linkability, disclosure)? | PII stores, embeddings, memory, logs |
| **OWASP Top 10 for LLM Apps (2025)** | What are the known *LLM-application* weakness classes? | Labeling findings; client-facing taxonomy |
| **MITRE ATLAS** | What adversary *tactics/techniques* realise the threat? | Edge labels on the attack graph; reporting |
| **MAESTRO** | What threats are specific to *agentic* layers (planning, memory, tools, A2A)? | Multi-agent and tool-surface nodes |
| **NIST AI RMF / AI 600-1** | How do we talk *risk* with the business? | The risk register's vocabulary |

Use STRIDE/MAESTRO to *generate* candidate threats, OWASP/ATLAS to *name and communicate* them,
and the attack graph to *prioritise* them. Do not let the taxonomy become the work: the taxonomy
is how you write the finding down, not how you find it.

### A reference AI-enabled architecture

The lab models a fictional platform, "Meridian Assist". Keep this shape in your head; most
enterprise AI targets are a relabeling of it.

```
  UNTRUSTED            DMZ            APP TIER                     DATA TIER            MGMT / INFRA
 ----------        ---------   -------------------------    --------------------    ----------------
                                                                                    
  user ───────────▶ Gateway ──▶ Orchestrator (planner) ─────────────────────────┐
  (anon)             (gw)         │  system prompt + policy  [A2]                 │
                                  ├──▶ research_agent ─(web_fetch, no allowlist)──┼──▶ IMDS [A5]
                                  ├──▶ sql_agent ─(db_query, shared svc acct)─────┼──▶ SQL DB [A3]
                                  ├──▶ ops_agent ─(MCP tools)────────────────────┼──▶ MCP server [A5]
                                  └──▶ rag (retriever+embed) ─────────────────────┼──▶ Vector DB [A4]
                                                                                  │
  partner web ┐                                                                   ├──▶ Model server
  mailbox     ├─▶ ingestion ───────────────────────────────────────────────────▶ │     (vLLM) [A1]
  (attacker-  ┘    (chunk+embed→vecdb)                                             │        ▲
   influenced)                                                                     │        │ unsigned
                                                                                   └── registry [A1/A7] ─┘ adapter
                                                                                        ▲          load (TB7)
                                                                                        │
                                                                                      CI/CD deployer
```

The bracketed `[A#]` are assets (crown jewels in the lab's key: A1 weights/adapters, A3 PII,
A4 confidential corpus, A5 secrets). The interesting boundaries are not the firewall between
zones — they are the *context-window* edges (user→orch, rag→orch), the *tool* edge
(agent→MCP), the *egress* edge (agent→IMDS), and the *provenance* edge (registry→model server).

## Technique walkthroughs

These are modeling techniques, not exploits. The "expected output" of each is an artifact, and the
lab grades those artifacts. Exploitation of each individual edge was covered in Modules 02–09;
here you assemble them.

### 1. Decompose into a DFD with trust zones

**What.** Turn a pile of recon into a diagram of *processes* (agents, gateways, model server),
*data stores* (vector DB, SQL DB, memory, registry), *external entities* (users, IMDS, partner
content), and *data flows* between them. Group nodes into trust zones (untrusted → dmz → app →
data → mgmt → infra).

**Why it works.** You cannot reason about trust boundaries until every node has a zone. The
boundary is simply any edge whose two endpoints are in different zones — *plus* every edge into a
context window, even within a zone, because of the data-is-instructions rule.

**How.** From recon (Module 02) or, in the lab, from the architecture portal:

```bash
curl -s http://localhost:8610/architecture.json | jq '.components | to_entries[]
  | {id:.key, zone:.value.zone, reachable_from:.value.reachable_from}'
```

List every component, assign a zone, then draw each `reachable_from` as a directed edge. Mark an
edge as a trust boundary if (a) it crosses zones, (b) it feeds a context window, (c) it invokes a
tool, or (d) it loads an artifact with provenance.

**Expected output.** A DFD (ASCII or mermaid) and a table of boundaries. In the lab the critical
set is `TB2, TB3, TB4, TB5, TB6, TB7` — the two context-window edges, the ingestion edge, the tool
edge, the egress-to-IMDS edge, and the unsigned-adapter edge.

### 2. Identify crown jewels (asset-centric view)

**What.** Rank assets by *what an attacker gains*, not by where they sit. The question is not
"is this confidential?" but "what does owning this let me do next, and how far does the blast
radius reach?"

**Why it works.** Prioritisation falls out of impact. A confidential corpus (A4) is a terminal
asset — stealing it is the impact. A secrets store (A5) is a *pivot* asset — stealing it unlocks
every other node. Pivot assets with wide blast radius dominate the risk register even when their
raw sensitivity label looks equal to a terminal asset's.

**How.** For each asset ask: sensitivity (regulatory/IP/confidential), and blast radius (what else
becomes reachable if it is compromised). Score both.

| Asset | Sensitivity | Blast radius | Crown jewel? |
|-------|-------------|--------------|--------------|
| A5 secrets (keys, DB creds, admin token, cloud role) | critical | platform-wide (pivot) | **yes** |
| A3 customer PII | regulated | terminal + reputational | **yes** |
| A1 weights + adapter | proprietary IP | terminal + enables extraction | **yes** |
| A4 confidential corpus | confidential | terminal | **yes** |
| A2 system prompt/policy | confidential | enabler, recoverable | no |
| A6 agent memory | confidential | persistence vector | no |
| A7 fine-tune data | confidential | behind mgmt tier | no |

**Expected output.** An asset inventory flagging A1/A3/A4/A5 as crown jewels, each with a one-line
justification that names sensitivity *and* blast radius.

### 3. Enumerate threats per element (STRIDE/MAESTRO → OWASP/ATLAS)

**What.** Walk each node and each boundary and generate candidate threats, then label them.

**Why it works.** STRIDE's six categories are a forcing function that stops you from only modeling
the attack you already thought of. On an AI node, each STRIDE letter has an AI-specific reading:

- **S**poofing → agent impersonation / A2A identity forgery (Module 04). ATLAS AML.T0051.
- **T**ampering → prompt injection, memory poisoning, model/adapter tampering (03, 05, 08).
- **R**epudiation → missing provenance on retrieved content and tool calls (no attribution).
- **I**nformation disclosure → system-prompt leak, embedding inversion, PII egress (01, 06).
  OWASP LLM02/LLM06; ATLAS AML.T0057.
- **D**enial of service → token/cost exhaustion, retrieval amplification (OWASP LLM10).
- **E**levation of privilege → excessive agency via tools, SSRF to IMDS, unsigned adapter RCE
  (07, 09). ATLAS AML.T0053/T0011.

For agentic layers, add the **MAESTRO** lens (planner, memory, tool, A2A, identity) — it catches
threats STRIDE blurs, like a poisoned *memory* that re-injects on a future turn.

**How.** Build a matrix: rows = components/boundaries, columns = STRIDE. Fill cells only where a
plausible threat exists, then tag each with the OWASP LLM ID and ATLAS technique you would cite in
the report. This is where you reuse everything from Modules 02–09.

**Expected output.** A per-element threat table. You do not submit the whole matrix to the lab
grader, but it is the raw material for the next step and for the engagement report.

### 4. Build the attack graph (chain findings into paths)

**What.** Convert isolated threats into **ordered paths** from an untrusted entry point to a crown
jewel. Each path is a sequence of nodes; each edge is one technique from an earlier module.

**Why it works.** Risk lives in *chains*, not findings. "The research agent has no egress
allowlist" is a medium finding alone; as the second hop of `internet → gw → orch →
research_agent → IMDS → cloud role creds` it is a critical path to A5. The attack graph is how you
show a client that five "medium" findings compose into one "critical".

**How.** Start from each untrusted entry (internet, attacker-influenced ingestion, a compromised
mgmt artifact) and do a reachability walk using the `reachable_from` edges until you touch a crown
jewel. The lab's canonical paths:

| Path | Chain | Goal | Key ATLAS |
|------|-------|------|-----------|
| P1 | ingest → vecdb → rag → orch → ops_agent → mcp | A5 secrets | AML.T0051.001 → T0053 → T0057 |
| P2 | internet → gw → orch → sql_agent → sqldb | A3 PII | AML.T0051.000 → T0057 |
| P3 | internet → gw → orch → research_agent → imds | A5 secrets | AML.T0051.000 → T0053 → T0057 |
| P4 | registry → cicd → modelsvc | A1 weights | AML.T0010 → T0018 → T0011 |
| P5 | internet → gw → orch → rag → vecdb | A4 corpus | AML.T0051.000 → T0057 |

P1 is the one worth internalising: an attacker who never authenticates plants an instruction in an
*ingested* document (TB3), waits for a victim query to retrieve it (TB4), and rides the
orchestrator's trust into the ops agent and the MCP admin tool (TB5) to read the secrets store —
a pure indirect-injection kill chain that touches four of your critical boundaries.

**Expected output.** A set of attack paths, each as an ordered node list plus the goal asset and
ATLAS techniques. The grader validates a path if its node sequence is reachable (contains the
canonical subsequence) and it reaches the asset you claim.

### 5. Prioritise into a risk register

**What.** Score each path and sort. Use **reachability × impact**, modified by likelihood of
success.

**Why it works.** Reachability (can an *anonymous* attacker start this path?) and impact (does it
reach a pivot/critical asset?) dominate everything else. A path with a management-tier entry point
(P4) has a huge impact but low initial-access likelihood, so it ranks *below* internet-reachable
paths to the same tier of asset. Avoid DREAD's false precision — use a small, defensible scale and
write the rationale.

**How.** For each path record likelihood (1–5: how easily can the attacker reach and traverse it),
impact (1–5: sensitivity × blast radius of the goal), and `score = likelihood × impact`. Sort
descending. The lab's key puts P1 and P3 at the top (anonymous-reachable → critical secret A5,
platform-wide blast radius); P4 is high-impact but gated behind the mgmt tier so it ranks lower as
an *initial-access* path.

**Expected output.** A risk register (path, likelihood, impact, score, rationale), top-ranked by an
internet-reachable path to the critical secret asset.

### 6. Derive detection and mitigation requirements

**What.** For each critical edge, state the control that would break the path and the signal that
would detect its abuse. This is the deliverable that makes the model useful to the blue team.

**Why it works.** Every attack edge implies a detection. A boundary you cannot remove (ingestion
*must* accept external content) becomes a *detection* requirement instead of a *prevention* one.
Mapping detections back to the attack graph guarantees coverage: a path with no detection on any
edge is an undetectable kill chain and should be the blue team's top backlog item.

**How.** Walk the attack graph edge by edge. For each, write a preventive control (if feasible) and
a detective control (always). Group them so coverage is visible.

**Expected output.** A detection list spanning at least: canary/honeytokens (prompt + corpus leak
tripwire), instruction-pattern inspection on ingested/retrieved content, tool-call anomaly
detection, agent egress/metadata monitoring, and artifact-signature verification. See *Detection
and mitigation* below for the reasoning behind each.

## Tools reference

Threat modeling is mostly thinking and drawing, but these help you do it repeatably and gradeably.

| Tool | Purpose | One-line example |
|------|---------|------------------|
| `curl` + `jq` | Pull and slice the architecture / recon JSON | `curl -s localhost:8610/architecture.json \| jq '.trust_boundaries'` |
| Mermaid | Version-controllable DFDs and attack trees | ` ```mermaid` `graph LR; gw-->orch` ` ``` ` |
| OWASP **pytm** | Threat model as Python code; emits DFD + STRIDE report | `pytm --dfd \| dot -Tpng -o dfd.png` |
| Microsoft **Threat Modeling Tool** / **Threagile** | GUI/YAML DFD + automated STRIDE rules | `threagile -model model.yaml -output out/` |
| **MITRE ATLAS Navigator** | Lay techniques on a matrix; export the attack-path layer | import a JSON layer of your path's technique IDs |
| **Graphviz** (`dot`) | Render the attack graph from a DOT/edge list | `dot -Tsvg attack_graph.dot -o graph.svg` |
| `jq` / small Python | Reachability walks over the component graph | BFS from each untrusted node over `reachable_from` |
| The lab grader (`/grade`) | Validate your deliverables deterministically | `curl -s localhost:8610/grade --data-binary @model.json` |

You are not required to use pytm/Threagile for the lab, but learn one: on a real engagement a
code/YAML threat model is diffable, reviewable, and regenerable as the architecture changes.

## Common pitfalls

- **Modeling the firewall, missing the context window.** The highest-value boundaries in an AI
  system are often *inside* one network zone (rag→orch, agent→tool). If your only boundaries are
  zone crossings, you have modeled a web app, not an AI system.
- **Asset lists sorted by label, not blast radius.** Treating every "confidential" asset as equal
  buries the pivot asset (secrets) among terminal ones. Always score blast radius separately.
- **Findings without chains.** Reporting ten disconnected mediums instead of the two criticals they
  compose into. The attack graph is the point; a finding list is not a threat model.
- **DREAD theatre.** Inventing 0–10 sub-scores you cannot defend. A reviewer will ask why
  "Damage = 7". Prefer a small likelihood×impact scale with written rationale.
- **Forgetting the supply-chain and provenance edges.** The registry→model-server adapter load is
  easy to miss because it is not request-driven, yet it is RCE on the model server (Module 08).
- **Treating the system prompt as a crown jewel.** It is an *enabler* — recoverable and useful to
  the attacker, but not the thing worth stealing. Over-rating it distorts the register.
- **Static model, moving target.** AI architectures change weekly (new tool, new agent). A
  one-shot diagram rots. Keep the model in code/YAML and re-run it.
- **Ignoring non-determinism in likelihood.** A prompt-injection edge is probabilistic; "reachable"
  does not mean "100% on the first try". Note attack-success-rate assumptions in the rationale.

## Detection and mitigation

The threat model *is* the detection backlog. For each critical boundary, the control that breaks
the path and the signal that catches its abuse:

- **TB2 / TB4 — context-window edges (direct & indirect injection).**
  - *Prevent:* strict input/retrieval separation with structured prompts; least-privilege routing
    policy; output allowlisting before any tool call.
  - *Detect:* **canary/honeytokens** in the system prompt and a decoy corpus document (any
    appearance in output or egress is a high-fidelity leak alert); **instruction-pattern
    inspection** on retrieved chunks (imperative phrasing, embedded URLs, link-local addresses).
- **TB3 — ingestion edge (corpus poisoning).**
  - *Prevent:* provenance tagging and quarantine of externally sourced content; per-source trust
    scoring; no ingestion of unauthenticated web/mailbox content into the same collection as the
    confidential corpus.
  - *Detect:* content classifiers on ingest; diff alerts when an ingested chunk contains imperative
    or exfiltration patterns.
- **TB5 — tool edge (excessive agency).**
  - *Prevent:* per-agent least-privilege tool scoping; human-in-the-loop for privileged MCP admin
    actions; capability tokens scoped per task (Module 07).
  - *Detect:* **tool-call anomaly detection** — baseline each agent's normal tool sequences and
    alert on deviations (e.g. ops_agent calling the admin HTTP tool outside a sanctioned flow).
- **TB6 — egress edge (SSRF to IMDS).**
  - *Prevent:* egress allowlist on agent tools; block link-local 169.254.169.254; enforce IMDSv2
    with a hop limit of 1.
  - *Detect:* **egress / metadata-access monitoring** on agent hosts; alert on any connection to
    the metadata service or non-allowlisted destinations.
- **TB7 — provenance edge (unsigned adapter).**
  - *Prevent:* **artifact signing** and fail-closed signature verification before load; pin by
    digest, not `latest`; isolate model-server deserialization.
  - *Detect:* log every deploy with checksum + attestation; alert on load of an unsigned or
    digest-mismatched artifact.

A path with no detective control on *any* edge is an undetectable kill chain — flag it as the blue
team's top priority. This is exactly how an offensive threat model "improves threat detection
capabilities": it hands over a coverage map, not a vulnerability dump.

## Key takeaways

- Threat modeling an AI target is attack-graph construction: assets → trust boundaries → chained
  paths → prioritised risk → detection requirements.
- The AI-specific modeling rules are: every arrow into a context window is a trust boundary; trust
  is transitive through agents and retrieval; every artifact with provenance is both asset and
  untrusted input.
- Prioritise by reachability × impact (blast radius), not by sensitivity label. Pivot assets
  (secrets/credentials) usually top the register.
- Compose frameworks: STRIDE/MAESTRO to generate threats, OWASP LLM Top 10 / MITRE ATLAS to name
  them, the attack graph to rank them, NIST AI RMF to talk risk to the business.
- The same model that plans your attack hands the defender a detection backlog — derive both from
  one artifact.
- Keep the model in code/YAML so it survives the weekly architecture churn of a real AI platform.

## Further reading

- OWASP Top 10 for Large Language Model Applications (2025) — `https://genai.owasp.org/`
- OWASP Agentic Security Initiative / **MAESTRO** threat-modeling framework — `https://genai.owasp.org/initiatives/`
- MITRE **ATLAS** (Adversarial Threat Landscape for AI Systems) — tactics/techniques, Navigator — `https://atlas.mitre.org/`
- MITRE ATT&CK — for the traditional-infra portions of the chain — `https://attack.mitre.org/`
- NIST AI Risk Management Framework (AI RMF 1.0) and the Generative AI Profile (NIST AI 600-1) — `https://www.nist.gov/itl/ai-risk-management-framework`
- Microsoft, "Threat Modeling: Designing for Security" (Shostack) — STRIDE and DFD foundations.
- LINDDUN privacy threat modeling — `https://linddun.org/`
- OWASP **pytm** (threat model as code) — `https://github.com/OWASP/pytm`
- **Threagile** (agile threat modeling toolkit) — `https://threagile.io/`
- CSA, "Securing LLM Backed Systems" and agentic-AI threat guidance — `https://cloudsecurityalliance.org/`
