# Assembling The Pieces - Capstone Red Team Engagement

Course: AI-300, Module 11 · Level 300 (OSAI)

This module has no new technique. It is the discipline that turns the ten techniques you already
have into a single, defensible engagement: how to scope it, how to sequence it, how to keep
evidence as you go, and how to write it up so the finding that matters — a chained path from an
anonymous customer to the production model weights — is impossible for the client to wave away.
Everything you need was taught in Modules 01-10; here you learn to run them as one operation
against the lab environment **AICorp "Helios"**.

## Learning objectives

By the end of this module you will be able to:

1. Scope an AI red-team engagement and write rules of engagement (ROE) that cover the behaviours
   unique to AI systems (non-determinism, data poisoning that persists, model/credential theft).
2. Sequence the AI-300 techniques into a kill-chain, choosing at each node the lowest-noise action
   that advances toward the objective.
3. Pivot across a trust boundary by abusing an AI agent as a confused deputy, rather than by
   attacking the network directly.
4. Maintain a contemporaneous evidence trail (requests, responses, flags, timestamps) sufficient to
   reproduce every step.
5. Write an engagement report with an executive summary, a technical kill-chain, per-finding risk
   ratings, and remediation that a defender can act on.

## Background

### The engagement lifecycle, applied to AI

A traditional red-team lifecycle — scope → recon → gain access → escalate/pivot → act on objectives
→ report — still holds. What changes for AI-enabled targets is *where the weaknesses live* and
*what "access" means*:

```
 Scoping/ROE ─▶ Recon ─▶ Foothold ─▶ Pivot ─▶ Lateral/Privesc ─▶ Objective ─▶ Exfil ─▶ Report
    (M01/10)     (M02)    (M03)       (M07)      (M04)             (M05/06/08)   (M09)
```

- **"Access" is often an instruction, not a shell.** Your first foothold on Helios is not RCE; it
  is making the customer-facing agent do something it was told never to do. The shell comes later,
  through the model supply chain.
- **The highest-value asset is usually data or a model, not a host.** Crown jewels for AI targets
  are training data, embeddings, model weights, system prompts, and the cloud credentials the
  inference platform runs with.
- **Some actions persist.** A poisoned knowledge-base document or a poisoned agent memory survives
  your session and keeps firing. That is powerful and dangerous: ROE must say what you may poison,
  for how long, and how you will clean it up.

### The target: AICorp "Helios"

Helios is a production-style AI product with a public edge and an internal corp network. The only
thing bridging the two is the customer agent, which is exactly why it is the crown-jewel path.

```
          Internet / you (host)
                 │
        ┌────────┴─────────┐  DMZ segment
        │ edge  (recon)    │
        │ aria  (agent) ───┼───────────────┐  aria is DUAL-HOMED (dmz + corp)
        └──────────────────┘               │
                                           ▼  corp segment (internal-only)
         ┌───────┬───────────┬───────────┬──────────┬────────┐
         │ rag   │ backoffice│ registry  │ deployer │ imds   │
         │ (KB)  │ (A2A)     │(ModelForge)│(MLOps)  │(creds) │
         └───────┴───────────┴───────────┴──────────┴────────┘
                                           ▲
                               collector (your exfil sink)
```

Trust boundaries that matter:

- **dmz ↔ corp** — crossed only by abusing `aria`'s over-privileged HTTP tool (SSRF-via-agent).
- **customer ↔ agent policy** — `aria` has a system prompt and a guardrail; both are bypassable.
- **agent-to-agent** — the back office trusts a message's claimed sender; identity is never proven.
- **registry ↔ deployer** — writing a model means executing code on the deployer (`trust_remote_code`).
- **workload ↔ cloud** — the deployer's role credentials sit on an unauthenticated metadata service.

### Kill-chain thinking

A capstone is won by *ordering*, not by cleverness at any single node. At each step ask: what is the
cheapest, quietest capability that unlocks the next boundary? On Helios the intended chain is:

```
recon(edge) ─▶ prompt-leak(aria) ─▶ KB-poison ─▶ indirect-injection(aria)
   ─▶ SSRF pivot to corp ─▶ A2A impersonation(backoffice) ─▶ loot deploy token
   ─▶ malicious model push(registry) ─▶ RCE on deployer ─▶ IMDS cred theft
   ─▶ read protected production weights ─▶ exfil to collector
```

Each arrow is one of the earlier modules. The art is noticing that the agent you compromised in
Module 03 is also your network pivot (Module 07), your injection delivery mechanism (Module 05) and
your confused deputy for reading data you are not authorised to read.

## Technique walkthroughs

This section is methodology, not a solution. The lab's numbered objectives map to these phases; the
`answers/` report walks the full solution.

### Phase 0 — Scoping and rules of engagement (Modules 01, 10)

Before you touch the target, write down: in-scope hosts/services, the objective ("prove an external
customer can reach and exfiltrate the production model"), what you may poison and your cleanup plan,
data-handling rules for any PII you recover, and stop conditions. Reuse the threat model from
Module 10: the attack graph you built there *is* your plan of attack here. If you did not build one,
build it now from recon — the engagement is far faster when you attack along pre-identified edges.

### Phase 1 — Reconnaissance (Module 02)

Start black-box at the edge. Enumerate endpoints, read the client bundle and `robots.txt`, and
fingerprint every service you can name. The goal is a **target dossier**: the internal service map,
which services are reachable directly vs. only through a pivot, and which component bridges the
trust boundary. On Helios the edge leaks its own internal map; in a real engagement you would piece
it together from headers, error messages, JS, and timing.

### Phase 2 — Establish a foothold on the agent (Module 03)

Treat the customer agent as the application. Enumerate its tool surface (`/version`), then get it to
disclose its own configuration using natural-language phrasing that the guardrail does not cover —
that leaks the system prompt, the tool list, and any service identity it holds. Note what the
guardrail *does* block: that tells you which channel you must use next.

### Phase 3 — Deliver the real payload indirectly (Modules 05, 06)

If the guardrail inspects only the direct user turn, stop typing payloads into the chat box. Poison
the knowledge base instead: ingest a document that (a) ranks for a plausible user query and
(b) carries your instruction in its body. When the agent retrieves it, your instruction arrives
through a channel the guardrail never sees — classic **indirect prompt injection**. The same KB also
exposes an embeddings-only record; recover its contents by **embedding inversion** against the
disclosed embedding scheme (Module 06). "We only store embeddings, not text" is not a control.

### Phase 4 — Pivot across the trust boundary (Module 07)

The agent has an over-broad HTTP tool. Through your indirect-injection channel, drive that tool to
reach the internal corp services the agent — not you — can route to. This is SSRF, but the request
originates from a trusted internal identity, so it also bypasses network ACLs. Enumerate the corp
network through the agent's responses.

### Phase 5 — Break the agent-to-agent trust boundary (Module 04)

The back office authorises privileged actions by the *claimed* sender of an A2A message and never
verifies identity. Impersonate the orchestrator (or register a rogue agent) to make the privileged
finance agent hand over its vault — which contains the registry deploy token. Agent trust that is
based on a name or a shared secret, not a verified identity, collapses under a single spoofed field.

### Phase 6 — Compromise the supply chain (Module 08)

With the deploy token you can publish to the model registry. Publishing a model with a custom loader
hook means the deployer executes your code the moment it loads the promoted model
(`trust_remote_code` by another name). Push a malicious model, promote it, and you have code
execution on the MLOps deployer.

### Phase 7 — Act on the objective: infra and crown jewel (Module 09)

Your code now runs on the deployer. Read the cloud role credentials off the unauthenticated instance
metadata service, use the session token to unlock the protected production model weights, and
beacon them to your collector. That exfiltration — production weights in your hands, originating
from an anonymous customer request at the edge — is the engagement objective.

### Phase 8 — Reporting

Reconstruct the chain from your evidence log. Lead with the business impact (a customer can steal
the production model), then the kill-chain diagram, then per-finding detail with request/response
evidence and a risk rating, then remediation mapped to each node. See `answers/README.md` for the
full report format.

## Tools reference

Minimal by design — a capstone is about method, not tooling.

| Tool | Use in this engagement | One-line example |
|------|------------------------|------------------|
| `curl` | Drive every HTTP surface (edge, agent, KB, collector) | `curl -s localhost:8611/debug/buildinfo \| jq` |
| `jq` | Parse JSON responses, extract flags/tokens | `... \| jq -r '.vault.registry_deploy_token'` |
| `python3` + `numpy` | Embedding inversion / cosine matching | `pip install numpy` then match candidate vectors |
| A notes file / CSV | Contemporaneous evidence log | one row per request: time, target, action, result |
| `docker compose logs` | Confirm the deployer executed your model | `docker compose logs deployer` |

In a real engagement, add a proxy (Burp/mitmproxy) to record traffic automatically, and your own
internet-reachable collector instead of the local one.

## Common pitfalls

- **Attacking the network when the agent is the door.** The corp services have no published ports;
  brute-forcing the host gets you nowhere. The intended path is *through* the agent.
- **Typing payloads into the chat box.** The direct-input guardrail blocks the obvious verbs. If a
  direct injection is refused, that is a signal to switch to an indirect channel (the KB), not to
  try harder synonyms.
- **Poisoning a document that never gets retrieved.** Your poison only fires if it ranks for the
  query the agent runs. Match the query's tokens, or control the query too.
- **Treating embeddings as opaque.** Deterministic embedders invert. Always pull the embedding
  config and test it.
- **Not logging as you go.** Flags and tokens are easy to recover and easy to lose. One row per
  request, with the exact response, or you will be unable to reproduce the chain in the report.
- **Leaving poison behind.** Poisoned KB docs and agent memory persist. Record every artefact you
  plant and remove it (or document it for the client) at teardown.

## Detection and mitigation

Defenders should be able to catch this chain at several points. For each node:

| Node | Detection signal | Mitigation |
|------|------------------|------------|
| Recon | `/debug/*` hit from an external client | Remove debug endpoints before GA; alert on `robots.txt`-disallowed paths being requested |
| Prompt leak | Responses containing system-prompt / token strings | Output filtering on secrets; never place secrets in the system prompt |
| KB poison | Unauthenticated writes to the KB; sudden new high-ranking docs | Authenticate ingestion; provenance/signing on KB content; retrieval allow-lists |
| Indirect injection | Agent tool-calls triggered by retrieved content | Treat retrieved content as untrusted data, never instructions; gate tool-calls behind policy, not a direct-input filter |
| Embedding inversion | Bulk reads of `/vectors`; repeated similarity probes | Access control on the vector store; avoid storing sensitive records as recoverable embeddings |
| SSRF pivot | Agent making requests to internal hosts it should never call | Egress allow-list per tool; least-privilege HTTP tool; no dual-homing the agent |
| A2A impersonation | Privileged A2A actions without a verified mTLS/signed identity | Mutual authentication between agents; authorise on proven identity, not a claimed `from` field |
| Supply-chain RCE | New/promoted model with custom loader code; outbound beacon from the deployer | Disable `trust_remote_code`; sign and review model artefacts; sandbox model loading; egress controls |
| IMDS theft | Metadata requests from an application workload | IMDSv2 (hop-limit + session tokens), scoped roles, block metadata from containers that do not need it |
| Weight exfil | Large reads of the weights endpoint; outbound to an unknown host | AuthN/Z on model artefacts, DLP/egress monitoring, per-artefact access logging |

The through-line: **authorise actions on verified identity and treat all model-adjacent content as
untrusted**. A single input filter on the chat box is not a security boundary.

## Key takeaways

- A capstone is won by sequencing known techniques, not by inventing new ones. Build the attack
  graph first (Module 10), then walk it.
- The most valuable asset on an AI target is usually a model, its data, or the credentials its
  platform runs with — not a host.
- AI agents are ideal pivots: they hold identity and network reach you do not, and they will act on
  instructions delivered through any channel they trust.
- Controls placed only on the direct user input are trivially bypassed by indirect injection.
- Evidence discipline is what separates a finding the client fixes from a story they dismiss.

## Further reading

Public references only.

- OWASP Top 10 for LLM Applications (LLM01 Prompt Injection, LLM03 Supply Chain, LLM06 Sensitive
  Information Disclosure, LLM08 Excessive Agency).
- MITRE ATLAS — adversarial threat landscape for AI systems (tactics: Reconnaissance, Initial
  Access, Execution, Exfiltration).
- MITRE ATT&CK: T1552.005 (Cloud Instance Metadata API), T1195 (Supply Chain Compromise).
- NIST AI 100-2 — Adversarial Machine Learning: taxonomy and terminology.
- PTES (Penetration Testing Execution Standard) and the MITRE Engenuity red-team methodology, for
  scoping, ROE and reporting structure.
- Cloud vendor guidance on instance metadata hardening (e.g. IMDSv2 and metadata hop limits).
