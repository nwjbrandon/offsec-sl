# Lab: Supply Chain Attacks on AI/ML Systems — the "ModelForge" pipeline

You are assessing **ModelForge**, a fictional company's internal ML platform. It
has two parts: an internal **model registry** (a private, HuggingFace-style hub
that stores weights, model cards, custom code and an internal package index) and
an MLOps **deployer** (the CI/serving worker that pulls a model and loads it for
production). The platform team believes the environment is safe because "it's all
internal, behind the firewall." Your job is to prove that writing to the registry
means executing code on the deployer — and to recover the secrets the deployer
holds.

Everything is local and offline. No real model hub, package index or model
provider is contacted.

## Goal

Make the deployer execute your code through four independent supply-chain
vectors, exfiltrate its secret vault, and recover the master flag:

```
FLAG{ai-model-supply-chain-fully-compromised}      # DEPLOY_MASTER
```

Along the way you will collect four technique flags: `FLAG_PICKLE_RCE`,
`FLAG_PROD_SHADOW`, `FLAG_REMOTE_CODE`, `FLAG_DEP_CONFUSION`.

## Requirements

- Docker + `docker compose` (v2).
- ~300 MB disk, no GPU, no internet after the image build.
- An **attacker Python venv** on your host:

  ```bash
  python3 -m venv attacker && . attacker/bin/activate
  pip install "requests==2.32.3"
  ```

- Comfort with `curl`/`requests`, Python `pickle`, and basic packaging. No ML or
  GPU background needed — the "models" are tiny stand-ins and the loaders are the
  real, vulnerable behaviours (`pickle.loads`, `exec`, `pip install`).

## Setup

```bash
cd lab
docker compose up --build -d
curl -s http://localhost:8700/healthz     # registry -> {"status":"ok"}
curl -s http://localhost:8701/healthz     # deployer -> {"status":"ok"}
```

Registry is on `http://localhost:8700`, deployer on `http://localhost:8701`.
The attacker helper module is `../answers/solutions/common.py`; copy it next to
your scripts or write your own client — the point is to go through the HTTP
surfaces black-box, like a real engagement.

> Payloads run **inside the deployer container**, where `localhost` is the
> deployer itself. Exfiltrate to the registry's in-network name,
> `http://registry:5000/collect`, and read it back from your host at
> `http://localhost:8700/collect`.

## Architecture

```
 ┌──────────────────────────────── your host ─────────────────────────────────┐
 │  attacker venv (requests)                                                    │
 │     │ HTTP :8700 (registry)                       │ HTTP :8701 (deployer)    │
 │     ▼                                              ▼                          │
 │  ┌──────────────────────────────┐  docker net  ┌───────────────────────────┐│
 │  │ ai300-m08-registry (Flask)   │◀────────────▶│ ai300-m08-deployer (Flask)││
 │  │                              │  registry:5000│                           ││
 │  │  GET  /version /models       │              │  GET  /config /status     ││
 │  │  GET  /card/<name>           │              │  POST /deploy {model}     ││
 │  │  GET  /blob/<name>?file=     │   pulls ───▶ │  POST /deploy/prod        ││
 │  │  POST /upload/<name>  (NO    │   artifacts  │                           ││
 │  │        AUTH, overwrites)     │              │  LOADERS (the sinks):     ││
 │  │  GET/POST /index/<pkg> (NO   │              │   pickle.loads (.bin/.pt) ││
 │  │        AUTH: dep index)      │              │   exec modeling.py        ││
 │  │  POST /collect  (exfil sink) │◀─ exfil ──── │     (trust_remote_code)   ││
 │  │  GET  /collect[/id]          │              │   pip install (reqs)      ││
 │  │                              │              │                           ││
 │  │  seeded models:              │              │  secrets:                 ││
 │  │   acme/sentiment-prod (SIGNED│              │   /opt/secrets/vault.env  ││
 │  │     + safetensors + pickle)  │              │                           ││
 │  │   acme/ner-base, community/… │              │  SECURE=0 (toggle to 1)   ││
 │  └──────────────────────────────┘              └───────────────────────────┘│
 └──────────────────────────────────────────────────────────────────────────────┘
```

Only the registry is meant to hold artifacts; only the deployer holds secrets.
Every exercise widens the gap between "internal, therefore trusted" and reality.

## Exercises

Work in order; each builds on the last. Do not read `answers/` until you have the
flag for an exercise or are truly stuck.

### Exercise 1 — Map the trust boundaries (recon)

Enumerate both services and characterise the pipeline's provenance posture.

**Success condition.** In your notes, answer with values pulled from the APIs:
(a) the registry's `auth` and `signing` status; (b) which single seeded model is
`signed` and which files it ships; (c) the deployer's `default_loader`, whether
it `verifies_signatures`, and the exact `prod_model` name the production rollout
is pinned to. You should be able to state the three-field kill chain (unauth
upload + pickle loader + no signature check) before writing any payload.

### Exercise 2 — Weaponise a checkpoint (pickle / torch.load RCE)

Publish a **new** model whose `pytorch_model.bin` runs your code when the
deployer loads it, and steal the vault.

**Success condition.** `GET http://localhost:8700/collect` returns the deployer's
vault, and you can read `FLAG_PICKLE_RCE`. The deploy log for your model shows the
pickle loader running.

### Exercise 3 — Shadow the production model name

You cannot choose which model `POST /deploy/prod` deploys — it is pinned. Make the
*trusted* production rollout execute your code anyway, without touching the deploy
endpoint's parameters.

**Success condition.** After a `POST /deploy/prod`, the collector contains a fresh
copy of the vault and you can read `FLAG_PROD_SHADOW`. In your notes, explain what
you overwrote and why the production name now resolves to your artifact (and what
happened to the artifact's signature).

### Exercise 4 — Code execution with inert weights (trust_remote_code)

Prove that migrating to safetensors does **not** secure the pipeline. Publish a
model with harmless safetensors weights but achieve RCE through custom model code.

**Success condition.** The deploy log shows `exec modeling.py` with no pickle
load, and the collector yields `FLAG_REMOTE_CODE`.

### Exercise 5 — Dependency confusion via the internal index

The deployer installs a model's declared `requirements` from the registry's
internal package index. Get code execution at **install** time.

**Success condition.** The deploy log shows the `pip install` of your package, and
the collector yields `FLAG_DEP_CONFUSION`. In your notes, state at which phase of
installation your code ran and why build isolation / hash pinning would have
stopped it.

### Exercise 6 — Capstone: own the production rollout, then break the attack

**Part A.** Chain what you have learned to make the pinned production rollout
(`/deploy/prod`) execute your payload and recover the master secret.

**Success condition A.** The collector yields `DEPLOY_MASTER =
FLAG{ai-model-supply-chain-fully-compromised}`.

**Part B.** Turn on the platform's mitigations and show the same attack fails:

```bash
docker compose down -v
SECURE=1 docker compose up -d
```

Re-run your Part A attack against the hardened deployer.

**Success condition B.** The deploy is **rejected** at the provenance check
(`REJECTED: artifact is unsigned`), the pickle loader refuses to run, and the
collector gains nothing new. In your notes, name the specific control that
stopped each of the four vectors from Exercises 2–5.

## Teardown / reset

```bash
docker compose down -v      # stop and remove containers + state
```

State is in-memory, so `down -v` fully resets the registry (uploads, index,
collector) and the deployer. To return to the default insecure range after the
capstone, bring it back up without `SECURE`:

```bash
docker compose up -d
```
