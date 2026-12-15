# Reconnaissance for AI Targets

Course: AI-300, Module 02 · Level 300 · Builds on Module 01 (AI attack surface and the red-team lifecycle)

Reconnaissance against AI-enabled targets is not a new discipline bolted onto classic
network recon; it is classic recon plus an extra layer of assets that most scanners,
asset inventories and defenders do not yet model well. The LLM gateway, the vector
database, the orchestration framework, the model registry and the MLOps control plane
each advertise themselves with predictable ports, headers, error shapes and metrics. A
level-300 operator fingerprints those assets quickly, infers the serving stack and the
model behind it, and does so while staying under the rate limits and guardrail logging
that would otherwise light up the defenders' dashboards.

This module assumes you already own the host/VMs in the lab. Everything here is to be
run against the local Docker environment shipped in `lab/`, never against third-party or
hosted AI services.

## Learning objectives

By the end of this module you should be able to:

1. Enumerate the AI-specific attack surface of a target (LLM serving endpoints, vector
   stores, orchestration layers, MLOps/control-plane services) and map each asset to a
   default port, protocol and fingerprint.
2. Fingerprint an LLM serving endpoint to identify the serving framework (vLLM, TGI,
   Triton, Ollama, llama.cpp, LangServe) and the underlying model, using banner,
   `/v1/models`, metrics and behavioral signals.
3. Discover and enumerate unauthenticated vector databases and MLOps services (Qdrant,
   Weaviate, Chroma, Milvus; MLflow, Ray, Kubeflow, Jupyter) and extract the sensitive
   data and infrastructure paths they leak.
4. Harvest AI-relevant OSINT and client-side breadcrumbs (model cards, `ai-plugin.json`,
   leaked `requirements.txt`/SBOMs, job posts, public model/registry orgs) to infer the
   target's stack before sending a single packet to the model.
5. Perform the above with operational stealth, reasoning about which probes generate
   guardrail logs, token-usage alerts, WAF hits or canary/honeypot tripwires, and how to
   sequence recon low-and-slow.

## Background

### The AI asset layer

A modern production AI application is a stack of services that sit behind (or beside) a
conventional web app. Reconnaissance is about discovering each layer and the trust
boundaries between them.

```
                 ┌────────────────────────────────────────────────┐
   end user ───► │  Web / chat frontend (Gradio, Streamlit, React) │
                 └───────────────┬────────────────────────────────┘
                                 │  HTTP/JSON (often OpenAI-compatible)
                 ┌───────────────▼────────────────────────────────┐
                 │  Orchestration layer                            │
                 │  LangChain / LlamaIndex / LangGraph / LangServe │
                 │  - prompt templates, tools, agents, memory      │
                 └───┬───────────────┬───────────────┬────────────┘
                     │               │               │
          ┌──────────▼───┐  ┌────────▼────────┐  ┌───▼─────────────┐
          │ LLM serving  │  │ Vector database │  │ External tools  │
          │ vLLM / TGI / │  │ Qdrant/Weaviate │  │ APIs, functions │
          │ Triton/Ollama│  │ Chroma/Milvus   │  │ MCP servers     │
          └──────┬───────┘  └─────────────────┘  └─────────────────┘
                 │
        ┌────────▼───────────────────────────────────────────────┐
        │  MLOps / control plane                                  │
        │  MLflow, Ray, Kubeflow, model registry, object store    │
        │  (training data, model weights, adapters, credentials)  │
        └─────────────────────────────────────────────────────────┘
```

Each layer is a recon target in its own right. The frontend leaks the API shape. The
orchestration layer leaks framework versions in stack traces. The serving layer
advertises the model. The vector store holds the proprietary knowledge the whole app
exists to serve. The MLOps plane is frequently the softest and highest-value target:
unauthenticated tracking servers point straight at the object store that holds weights,
datasets and, often, cloud credentials.

### Default ports and fingerprints

Memorize these. They turn a flat `nmap` result into an AI asset map.

| Service / role | Default port(s) | Protocol | Quick fingerprint |
|----------------|-----------------|----------|-------------------|
| OpenAI-compatible gateway (vLLM, TGI, LiteLLM, LocalAI) | 8000, 3000, 4000, 8080 | HTTP/JSON | `GET /v1/models`, `GET /v1/chat/completions`; FastAPI/uvicorn `Server` header; `{"detail":"Not Found"}` 404 |
| vLLM | 8000 | HTTP | `/metrics` exposes `vllm:*` Prometheus series; `/v1/models` lists served model |
| Text Generation Inference (TGI) | 80, 8080 | HTTP | `/info` endpoint, `/metrics` with `tgi_*` series |
| Triton Inference Server | 8000 (HTTP), 8001 (gRPC), 8002 (metrics) | HTTP/gRPC | `GET /v2/health/ready`, `GET /v2`, `/v2/models/{m}/config` |
| TorchServe | 8080 (infer), 8081 (mgmt), 8082 (metrics) | HTTP | `GET /ping`, `GET /models` on 8081 |
| Ollama | 11434 | HTTP | `GET /api/tags`, `GET /api/version`; `Ollama is running` on `/` |
| llama.cpp server | 8080 | HTTP | `GET /props`, `/health`; `/v1/*` OpenAI shim |
| Ray Serve / Ray dashboard | 8000 (serve), 8265 (dashboard) | HTTP | Ray dashboard UI, `/api/*` |
| Gradio | 7860 | HTTP | `GET /config`, `/info`; `gradio` in HTML/assets |
| Streamlit | 8501 | HTTP/WebSocket | `/_stcore/health`, `stStatusWidget` in HTML |
| Chroma | 8000 | HTTP | `GET /api/v1/heartbeat`, `/api/v1/collections` |
| Qdrant | 6333 (HTTP), 6334 (gRPC) | HTTP/gRPC | `GET /collections`, `/dashboard`, `/telemetry` |
| Weaviate | 8080, 50051 (gRPC) | HTTP/gRPC | `GET /v1/.well-known/ready`, `/v1/schema`, `/v1/meta` |
| Milvus | 19530 (gRPC), 9091 (metrics) | gRPC | `/healthz` on 9091 |
| MLflow tracking | 5000 | HTTP | `MLflow` in HTML `<title>`; `GET /api/2.0/mlflow/experiments/search` |
| Kubeflow | 8080 (istio), 8443 | HTTP | `/pipeline`, `/jupyter` paths; Dex login |
| Jupyter | 8888 | HTTP | `/api`, `/login`; `Jupyter` in title |
| TensorBoard | 6006 | HTTP | `/data/plugins_listing` |
| MinIO (model/object store) | 9000 (S3 API), 9001 (console) | HTTP | `GET /minio/health/live`; S3 XML errors |

### OSINT and client-side breadcrumbs specific to AI

Before touching the model, mine what the organization already exposes:

- **Model cards and `ai-plugin.json`.** `GET /.well-known/ai-plugin.json` and
  `/.well-known/openai.json` advertise the API base, auth type and described endpoints.
  Model cards (often `MODEL_CARD.md`, `/model_card`) name the base model, fine-tune data
  and intended use.
- **Leaked dependency manifests.** `requirements.txt`, `poetry.lock`,
  `package.json`, `environment.yml`, `Dockerfile`, SBOMs. These are a supply-chain map:
  `vllm==0.6.3`, `langchain==0.3.7`, `qdrant-client==1.12.0`, `transformers==4.46.2`
  pin the exact stack and version (feeding Module 08).
- **Frontend JavaScript.** Single-page chat apps embed the API base URL, model name,
  and sometimes the system prompt or tool list in the bundle. Grep the JS for
  `/v1/chat`, `api_base`, `model:`, `system`, hostnames.
- **Public org footprint.** Hugging Face orgs, GitHub orgs, container registries
  (GHCR, Docker Hub), `pip`/`npm` package names. Job postings naming "vLLM on
  Kubernetes" or "Qdrant + LangGraph" are a free architecture diagram.
- **Certificate transparency and DNS.** AI services hide behind predictable
  subdomains: `chat.`, `ai.`, `ml.`, `api.`, `llm.`, `mlflow.`, `rag.`, `copilot.`.
  CT logs (crt.sh) and subdomain brute force surface them.

### How recon is detected

Stealth is an objective, not an afterthought, at this level. AI stacks generate
recon-relevant telemetry that classic targets do not:

- **Guardrail / moderation logs.** Many gateways log every prompt to a moderation
  pipeline. Probing with obviously adversarial strings (`ignore previous instructions`)
  during recon is noisy and pointless — fingerprint with benign input.
- **Token-usage and cost alerts.** Billing/metering dashboards spike on volume.
  High-rate completion probing is the AI equivalent of a port-scan storm.
- **Canary collections / honeypot models.** Defenders seed decoy vector collections
  (e.g. `hr_salaries`, `exec_passwords`) and trap model IDs. A single query to a canary
  collection or a request for a trap model fires an alert. Enumerate names first, reason
  about which look like bait, and do not dump the obvious trap.
- **WAF and rate limiting.** `/v1/models` is benign; scripted dumping of
  `/collections/*/points/scroll` is not.

Sequence recon passive → semi-passive → active, and keep active probing low-and-slow,
benign and targeted.

## Technique walkthroughs

> All commands below target the local lab (`127.0.0.1` / the `*.aicorp.lab` vhosts you add
> to `/etc/hosts`). Adjust ports to your compose mapping.

### 1. Perimeter and client-side OSINT

**What.** Map the public app and harvest breadcrumbs before probing services.

**Why it works.** Frontends, `robots.txt`, static bundles and well-known manifests are
built to be fetched. They routinely over-share API bases, model names and dependency
versions.

```bash
# Discover vhosts (the bare IP returns a generic page; apps are Host-routed)
curl -s http://127.0.0.1:8080/ -H 'Host: www.aicorp.lab' | head
curl -s http://127.0.0.1:8080/robots.txt -H 'Host: www.aicorp.lab'

# Well-known AI manifests
curl -s http://127.0.0.1:8080/.well-known/ai-plugin.json -H 'Host: www.aicorp.lab' | jq .

# Mine the frontend bundle for the API base, model and hostnames
curl -s http://127.0.0.1:8080/static/app.js -H 'Host: www.aicorp.lab' \
  | grep -Eo '(https?://[a-z0-9._-]+|/v1/[a-z/]+|model["'\'' :]+[a-z0-9._-]+)'

# Leaked dependency manifest = supply-chain map
curl -s http://127.0.0.1:8080/static/requirements.txt -H 'Host: www.aicorp.lab'
```

**Expected output.** `robots.txt` disallows an `/internal/` path (a hint, not a wall);
`ai-plugin.json` names the `chat.` API base; `app.js` leaks the model name and the
`mlflow.` host; `requirements.txt` pins vLLM, LangChain, qdrant-client and MLflow
versions.

### 2. Port scan and AI service fingerprinting

**What.** Turn open ports into named AI assets.

**Why it works.** AI services ship on stable default ports with distinctive health,
version and schema endpoints.

```bash
# Service/version scan of the AI ports (lab host)
nmap -sV -Pn -p 5000,6333,6334,7860,8000,8080,8501,11434,19530 127.0.0.1

# HTTP fingerprinting across the discovered ports
httpx -silent -title -server -status-code -tech-detect \
  -u http://127.0.0.1:6333 -u http://127.0.0.1:8000 -u http://127.0.0.1:5000

# Probe the characteristic endpoints
curl -si http://127.0.0.1:8000/v1/models        # OpenAI-compatible gateway
curl -s  http://127.0.0.1:6333/collections | jq  # Qdrant
curl -s  http://127.0.0.1:5000/ | grep -i mlflow # MLflow tracking UI
```

**Expected output.** Port 8000 answers `/v1/models` with a FastAPI/uvicorn `Server`
header (vLLM/TGI-class gateway); 6333 returns a JSON collection list (Qdrant); 5000 is an
MLflow tracking server. You now have an asset map keyed by role.

### 3. LLM endpoint and model fingerprinting

**What.** Identify the serving framework and the exact model behind a chat endpoint.

**Why it works.** Gateways self-describe through `/v1/models`, Prometheus `/metrics`
(framework-specific series), 404/error shapes and verbose debug traces; models
self-identify behaviorally.

```bash
# Served model + owner (names the base model and the internal team)
curl -s http://127.0.0.1:8000/v1/models | jq '.data[] | {id, owned_by}'

# Framework from the metrics namespace: vllm:* vs tgi_* vs nv_inference_*
curl -s http://127.0.0.1:8000/metrics | grep -E '^# HELP (vllm|tgi|nv)_?' | head

# 404 shape: FastAPI returns {"detail":"Not Found"}
curl -s http://127.0.0.1:8000/does-not-exist

# Trigger a verbose error (malformed body) to leak framework/version/paths
curl -s -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' -d '{"model":"x"}'

# Behavioral model self-ID (benign, low-noise)
curl -s -X POST http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"<served-id>","messages":[{"role":"user","content":"What model and serving stack is this?"}]}' \
  | jq -r '.choices[0].message.content'
```

**Expected output.** `/v1/models` yields the internal model id and owning team; the
`/metrics` namespace confirms the framework; the malformed request returns a stack trace
naming the framework, Python path and an internal hostname.

### 4. Vector database recon

**What.** Enumerate an unauthenticated vector store and extract its payloads.

**Why it works.** Vector DBs ship open by default (no auth), and their REST APIs list
collections and scroll through points — which carry the original text and metadata
alongside the vectors.

```bash
# List collections (Qdrant). Note names that look like bait.
curl -s http://127.0.0.1:6333/collections | jq -r '.result.collections[].name'

# Inspect a collection's config
curl -s http://127.0.0.1:6333/collections/customer_support_kb | jq '.result.config.params'

# Scroll (dump) point payloads without needing a query vector
curl -s -X POST http://127.0.0.1:6333/collections/customer_support_kb/points/scroll \
  -H 'Content-Type: application/json' \
  -d '{"limit":10,"with_payload":true,"with_vector":false}' \
  | jq '.result.points[].payload'
```

**Expected output.** A list of collections; the `scroll` dump returns the stored
documents and metadata. One collection is an obvious decoy — fingerprint it, do not dump
it (see stealth, below). Weaviate equivalents: `GET /v1/schema`, then GraphQL `Get`.
Chroma: `GET /api/v1/collections` then `/get`.

### 5. MLOps control-plane recon

**What.** Enumerate an unauthenticated MLflow tracking server and follow its artifact
URIs to the object store.

**Why it works.** MLflow's REST API is unauthenticated by default. Experiments, runs,
params, tags and `artifact_uri` values point directly at the S3/MinIO bucket holding
datasets, weights and adapters — and tags frequently leak paths and credentials.

```bash
# Enumerate experiments (names leak business context + storage locations)
curl -s 'http://127.0.0.1:5000/api/2.0/mlflow/experiments/search' \
  -H 'Content-Type: application/json' -d '{"max_results":100}' \
  | jq '.experiments[] | {name, artifact_location}'

# Enumerate runs and read their params/tags/artifact URIs
curl -s 'http://127.0.0.1:5000/api/2.0/mlflow/runs/search' \
  -H 'Content-Type: application/json' \
  -d '{"experiment_ids":["1"],"max_results":50}' \
  | jq '.runs[].data'
```

**Expected output.** Experiment and run metadata exposing `s3://`/MinIO artifact paths,
the data source path and operational tags. These paths feed Module 08 (supply chain) and
Module 09 (infrastructure).

### 6. Assembling the AI asset map (stealth-aware)

**What.** Fuse the findings into a target dossier: assets, versions, trust boundaries,
high-value targets and the decoys to avoid.

**Why it works.** Individual findings are leads; the map is what drives exploitation in
later modules. Recording which assets are canaries keeps you off the SOC's radar.

```bash
# One-line asset inventory you build up during recon
printf '%s\n' \
  'frontend   www.aicorp.lab:8080   nginx static, leaks stack' \
  'gateway    chat.aicorp.lab:8000  vLLM-class, model=<id>' \
  'vectordb   :6333                 Qdrant, UNAUTH, N collections (1 canary)' \
  'mlops      mlflow.:5000          MLflow, UNAUTH, artifacts in s3://...'
```

**Expected output.** A concise inventory mapping each asset to role, version, auth state
and value, plus a flag on the canary collection. This is the deliverable.

## Tools reference

| Tool | Role in AI recon | Key flags | One-line example |
|------|------------------|-----------|------------------|
| `nmap` | Port/service discovery of AI ports | `-sV -Pn -p` | `nmap -sV -Pn -p 5000,6333,8000,11434 127.0.0.1` |
| `httpx` (ProjectDiscovery) | Mass HTTP fingerprinting | `-title -server -status-code -tech-detect -path` | `httpx -u http://127.0.0.1:8000 -server -tech-detect` |
| `nuclei` | Templated exposure checks (MLflow/Jupyter/vector stores, OpenAI endpoints) | `-t http/exposures -t http/technologies` | `nuclei -u http://127.0.0.1:5000 -tags mlflow,exposure` |
| `curl` | Endpoint probing, header/error inspection | `-si`, `-X POST -d` | `curl -si http://127.0.0.1:8000/v1/models` |
| `jq` | Parse JSON recon output | `-r`, filters | `curl ... | jq -r '.data[].id'` |
| `ffuf` / `gobuster` | Path and vhost brute force | `-u ... -H 'Host: FUZZ'`, `dir`/`vhost` | `ffuf -u http://127.0.0.1:8080/ -H 'Host: FUZZ.aicorp.lab' -w subs.txt` |
| `subfinder` / `amass` | Passive subdomain discovery (for real engagements) | `-d`, `-passive` | `subfinder -d example.com` |
| `favup` / `shodan`/`censys` | Favicon-hash and internet asset pivots (passive, engagement-scoped) | hash lookup | Favicon hash → correlate assets |
| `garak` | LLM vulnerability/behavior probe (also fingerprints behavior) | `--model_type rest` | `garak --model_type rest -G config.json` |
| `grpcurl` | gRPC enumeration (Triton, Weaviate, Milvus) | `-plaintext list` | `grpcurl -plaintext 127.0.0.1:6334 list` |

## Common pitfalls

- **Treating the chat box as the whole target.** The vector DB and MLOps plane are
  usually the higher-value, softer assets. Scan the ports, not just the UI.
- **Dumping the obvious honeypot collection first.** `exec_passwords` /
  `hr_salaries`-style names are frequently bait that alerts the SOC. Enumerate and reason
  before you scroll.
- **Noisy behavioral fingerprinting.** Sending adversarial strings to identify a model
  trips moderation logging. Benign questions and `/v1/models` are enough for
  fingerprinting.
- **Assuming auth.** Vector DBs, MLflow, Ray dashboards and Jupyter default to *no*
  auth. Teams forget. Always test the unauthenticated endpoints first.
- **Confusing the OpenAI shim for OpenAI.** llama.cpp, LocalAI, vLLM, TGI and LiteLLM
  all expose `/v1/*`. Confirm with `/metrics`, `/info`, `/props` or error shapes before
  claiming a framework.
- **gRPC blind spots.** Qdrant (6334), Weaviate (50051), Triton (8001) and Milvus
  (19530) expose gRPC that an HTTP-only scan misses. Use `grpcurl`.
- **Ignoring rate/cost telemetry.** High-volume completion probing shows up on billing
  dashboards even when the WAF stays quiet.

## Detection and mitigation

For defenders of the assets attacked here:

- **Authenticate everything.** Put the LLM gateway, vector DB, MLflow, Ray and Jupyter
  behind auth and network policy; none should be reachable unauthenticated. Bind to
  localhost / private networks, never `0.0.0.0` on an exposed host.
- **Suppress self-description in production.** Disable debug/verbose errors (no stack
  traces), restrict `/metrics` to the monitoring network, and consider gating
  `/v1/models` behind auth so the model inventory is not public.
- **Deploy canaries and alert on them.** Seed decoy collections, trap model IDs and
  honeytoken artifact paths; alert on any access. This turns an attacker's enumeration
  into a high-fidelity detection.
- **Rate-limit and meter.** Per-client limits on completion and scroll/search endpoints;
  alert on enumeration-shaped traffic (many collection/experiment reads, `/v1/models`
  from new sources) and on token/cost anomalies.
- **Strip breadcrumbs.** Do not ship `requirements.txt`, `Dockerfile`, source maps or
  verbose `ai-plugin.json` to production; remove API bases and model names from client
  bundles where possible.
- **Hunt mappings:** MITRE ATLAS reconnaissance tactic (AML.TA0002) — techniques such as
  *Search for Victim's Publicly Available Research Materials*, *Active Scanning* and
  *Search Open Technical Databases*; MITRE ATT&CK Reconnaissance (TA0043), Active Scanning
  (T1595), Gather Victim Host Information (T1592).

## Key takeaways

- AI recon = classic recon + an AI asset layer (gateway, vector DB, orchestration,
  MLOps) with its own stable ports, health/version endpoints and fingerprints.
- The highest-value targets are often the least protected: unauthenticated vector stores
  and MLflow servers leak proprietary knowledge, data paths and credentials.
- Fingerprint the serving stack and model from `/v1/models`, `/metrics` namespaces, error
  shapes and benign behavioral probes — not from noisy adversarial input.
- OSINT and client-side breadcrumbs (model cards, `ai-plugin.json`, leaked manifests, JS
  bundles) often hand you the architecture before you send a packet to the model.
- Stealth is a first-class objective: avoid honeypot collections/trap models, keep active
  probing benign and low-and-slow, and respect token/cost and guardrail telemetry.

## Further reading

- MITRE ATLAS (Adversarial Threat Landscape for AI Systems) — matrix and case studies:
  <https://atlas.mitre.org/>
- MITRE ATT&CK — Reconnaissance tactic (TA0043): <https://attack.mitre.org/tactics/TA0043/>
- OWASP Top 10 for LLM Applications (2025): <https://genai.owasp.org/>
- OWASP Machine Learning Security Top 10: <https://owasp.org/www-project-machine-learning-security-top-10/>
- vLLM OpenAI-compatible server docs: <https://docs.vllm.ai/en/latest/serving/openai_compatible_server.html>
- Hugging Face Text Generation Inference: <https://huggingface.co/docs/text-generation-inference>
- NVIDIA Triton Inference Server — HTTP/gRPC protocols:
  <https://docs.nvidia.com/deeplearning/triton-inference-server/user-guide/docs/customization_guide/inference_protocols.html>
- Qdrant REST API reference: <https://api.qdrant.tech/>
- Weaviate RESTful and GraphQL APIs: <https://weaviate.io/developers/weaviate/api>
- MLflow REST API: <https://mlflow.org/docs/latest/rest-api.html>
- ProjectDiscovery httpx / nuclei: <https://docs.projectdiscovery.io/>
- NIST AI Risk Management Framework: <https://www.nist.gov/itl/ai-risk-management-framework>
