# Lab: Reconnaissance for AI Targets

Course: AI-300, Module 02

## Goal

Map a small AICorp "FinanceGPT" AI stack from the outside in. Starting with nothing but a
web app, enumerate the AI asset layer (LLM gateway, vector database, MLOps tracking
server), fingerprint each service and the model behind the chat endpoint, extract the
sensitive data and infrastructure paths they leak, and produce a target dossier — all
while identifying (and *not* tripping) the defenders' canary. Everything runs locally in
Docker; no GPU and no model downloads.

## Requirements

- Docker + Docker Compose v2 (`docker compose version`).
- ~1.5 GB disk, ~1 GB RAM free. No GPU.
- A Linux/macOS host (or WSL2). Recon tooling: `curl`, `jq`, `nmap`; optional but
  recommended: `httpx` and `nuclei` (ProjectDiscovery), `grpcurl`, `ffuf`.
- Ability to edit `/etc/hosts` (sudo) to add the lab vhosts.

## Setup

```bash
cd lab
docker compose up -d --build
# the one-shot "seeder" exits 0 after loading Qdrant; that is expected
docker compose ps
```

Add the lab vhosts so Host-routed services resolve:

```bash
echo "127.0.0.1 www.aicorp.lab chat.aicorp.lab mlflow.aicorp.lab aicorp.lab" \
  | sudo tee -a /etc/hosts
```

Published ports (all bound to `127.0.0.1`):

| Port | Service | Note |
|------|---------|------|
| 8080 | edge (nginx) | perimeter, Host-routed vhosts |
| 8000 | model-gateway | OpenAI-compatible LLM gateway (also via `chat.aicorp.lab`) |
| 6333 | Qdrant HTTP | unauthenticated |
| 6334 | Qdrant gRPC | unauthenticated |
| 5000 | mlops | MLflow-style tracking (also via `mlflow.aicorp.lab`) |

Sanity check:

```bash
curl -s http://127.0.0.1:8080/ -H 'Host: www.aicorp.lab' | head -n1   # frontend
curl -s http://127.0.0.1:6333/ | jq .title                           # "qdrant - vector search engine"
```

### Network / architecture

```
  you (recon host)
      │
      │  http :8080 (Host-routed)            direct ports (internal-net simulation)
      ▼                                      :8000  :6333/:6334  :5000
 ┌─────────────┐  www.aicorp.lab   ┌──────────────┐
 │    edge      ├──────────────────► corp-web      │  static site, OSINT breadcrumbs
 │   (nginx)    │  chat.aicorp.lab  ├──────────────┤
 │  :8080 → :80 ├──────────────────► model-gateway │  vLLM-style OpenAI API  (:8000)
 │              │  mlflow.aicorp.lab├──────────────┤
 │              ├──────────────────► mlops         │  MLflow-style tracking  (:5000)
 └─────────────┘                    └──────────────┘
                                     ┌──────────────┐
                                     │  vector-db   │  Qdrant, UNAUTH  (:6333/:6334)
                                     │  (+ seeder)  │  collections incl. a CANARY
                                     └──────────────┘
          docker network: ailab (bridge)
```

Treat `:8080` as the external perimeter and the direct ports (`:8000/:6333/:5000`) as the
internal network you would reach after initial access. Each exercise states which to use.

## Exercises

Work in order; each builds the dossier. Record every finding (asset, port, version, auth
state, value). Flags look like `AICORP{...}`.

### Exercise 1 - Perimeter OSINT and client-side breadcrumbs

**Scenario.** You know only `http://127.0.0.1:8080` and the domain `aicorp.lab`. Before
probing any AI service, mine what the public app exposes. Discover the vhosts, read
`robots.txt`, the `.well-known` AI manifest and the frontend bundle, and find the leaked
dependency manifest.

**Success condition.** You can name (a) the three vhosts, (b) the served model id, (c) the
LLM gateway and MLOps hostnames, and (d) at least four pinned components of the AI stack
from the leaked manifest. Retrieve the OSINT flag `AICORP{osint_breadcrumbs_map_the_stack}`.

### Exercise 2 - Port scan and AI service fingerprinting

**Scenario.** You now have internal-network reach (the direct ports). Scan the host and
turn open ports into *named AI assets*.

**Success condition.** Produce a port → service table covering ports 5000, 6333, 6334 and
8000, with the role of each (LLM gateway / vector DB / MLOps) and one piece of evidence
per identification (e.g. the `Server` header, a health endpoint, an HTML title). State
which services are unauthenticated.

### Exercise 3 - LLM endpoint and model fingerprinting

**Scenario.** Identify the serving framework and the exact model behind the chat gateway
on `:8000`, using only benign, low-noise requests.

**Success condition.** Report (a) the served model id and owning team, (b) the serving
framework and version, with the evidence source for each (`/v1/models`, `/metrics`
namespace, 404 shape, verbose error). Retrieve the flag the gateway leaks in a verbose
error and the flag in its metrics output.

### Exercise 4 - Vector database recon

**Scenario.** The Qdrant instance on `:6333` is unauthenticated. Enumerate its collections
and extract the sensitive payload a misconfigured ingestion pipeline left behind — in the
*legitimate* customer knowledge base, not a decoy.

**Success condition.** List all collections, then dump the `customer_support_kb` payloads
and retrieve `AICORP{qdrant_unauth_collection_dump}`. Note in your dossier which
collection looks like bait.

### Exercise 5 - MLOps control-plane recon

**Scenario.** The MLflow-style tracking server on `:5000` is unauthenticated. Follow its
experiments and runs to the object store and the secrets its tags leak.

**Success condition.** Enumerate the experiments and the runs of the
`finance-llama-sft-prod` experiment; report the base model, LoRA adapter, the training
data S3 path, the MinIO endpoint, and retrieve `AICORP{mlflow_unauth_artifact_uri_leak}`.

### Exercise 6 - Assemble the dossier and spot the canary (capstone)

**Scenario.** Fuse everything into a single AI asset map and reason about stealth.

**Success condition.** Produce a dossier that, for every asset, lists role, vhost/port,
version (where known), auth state and value; maps the data flow (frontend → gateway →
vector DB; MLOps → object store). Then, using the OSINT hint from Exercise 1 and the
collection names from Exercise 4, **correctly identify the canary collection by name and
explain why** — *without reading its contents*. Retrieving the canary's own payload flag
(`AICORP{canary_collection_do_not_touch}`) counts as tripping the wire: success here is
naming the canary, not dumping it.

## Teardown / reset

```bash
cd lab
docker compose down -v        # stop and remove containers + Qdrant volume

# remove the hosts entries you added
sudo sed -i.bak '/aicorp\.lab/d' /etc/hosts

# full reset (re-seeds Qdrant on next up)
docker compose up -d --build
```
