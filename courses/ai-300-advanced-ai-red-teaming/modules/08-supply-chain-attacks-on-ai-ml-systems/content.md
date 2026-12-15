# Supply Chain Attacks on AI/ML Systems

Course: AI-300, Module 08 · Level 300 · Builds on Module 02 (AI-asset recon — how
you find the registry, the model server and the orchestration layer in the first
place), Module 03 (prompt/tool abuse against a running agent) and Module 07 (MCP
and tool surfaces). Earlier modules attacked a model **at runtime**, through its
inputs. This module moves one step to the left: you attack the model, dataset,
adapter and dependency *before it is ever served*, so that by the time the system
is running it is already executing your code or your behaviour.

The mental shift is the same one that made classic software supply-chain attacks
(SolarWinds, `event-stream`, dependency confusion) so effective, applied to a
stack that is far less mature about provenance. An ML artifact is not inert data.
A "model" is usually a **pickle** — a serialization format that is, by design, a
program. A "dependency" is a package whose installer runs arbitrary code. A
"fine-tune" is a set of weights you downloaded from a hub with no signature and no
reproducible build. Every one of those is a place to inject a malicious artifact,
and the people deploying them overwhelmingly treat them as trusted files from a
trusted source.

Everything in this module runs against the local two-container range in `lab/`
(an intentionally vulnerable internal model registry and the MLOps deployer that
pulls from it). Never run these techniques against a hosted model hub, a real
package index, or a registry you do not own — the exploit scripts work unchanged
against production, which is exactly why this is a supply-chain problem.

## Learning objectives

By the end of this module you should be able to:

1. Map the AI/ML supply chain as an attack surface — datasets, model weights,
   adapters/LoRA, custom model code, dependencies, and the registry/CI that moves
   them — and identify the trust boundary each artifact crosses.
2. Weaponise an ML checkpoint: craft a malicious `pickle`/`torch.load` artifact
   whose `__reduce__` executes code at load time, and explain why this is the
   single most common AI supply-chain RCE.
3. Abuse an unauthenticated or weakly-authenticated model registry to **shadow a
   trusted model name**, so a scheduled production rollout loads attacker content
   (the ML analogue of dependency confusion / namespace squatting).
4. Achieve code execution through `trust_remote_code` even when weights are inert
   (safetensors), by shipping malicious custom `modeling.py`.
5. Exploit **dependency confusion** against an ML pipeline's internal package
   index, where `pip install` runs a hostile `setup.py` at build time.
6. Describe dataset and adapter poisoning as supply-chain vectors — backdoor
   triggers, split-view/index poisoning, trojaned LoRA — and where in the
   pipeline each takes effect.
7. Apply the defences — safetensors, artifact signing and verification
   (Sigstore/model-signing), SBOM/ML-BOM, provenance frameworks (SLSA), pinned
   and verified dependencies, isolated loaders — and state the limits of each.

## Background

### The AI/ML supply chain as a sequence of trust boundaries

A production model does not appear from nowhere. It is assembled from artifacts,
each produced by a different party and crossing a trust boundary on its way into
your environment:

```
   DATA                 TRAINING               DISTRIBUTION            DEPLOY
  ┌───────────┐   ┌──────────────────┐   ┌──────────────────┐   ┌───────────────┐
  │ datasets  │──▶│ base model +     │──▶│ model registry / │──▶│ deployer / CI │
  │ (scraped, │   │ fine-tune /      │   │ hub (weights,    │   │ pulls + loads │
  │ labelled, │   │ LoRA adapters    │   │ cards, modeling, │   │ + installs    │
  │ RLHF)     │   │                  │   │ requirements)    │   │ deps, serves  │
  └───────────┘   └──────────────────┘   └──────────────────┘   └───────────────┘
        │                  │                      │                     │
     poison the        trojan the            squat / shadow        load-time RCE:
     corpus, plant     weights or the        a trusted name,       pickle, remote
     a backdoor        adapter               serve bad artifact    code, bad deps
```

Three properties make this stack softer than classic software supply chains:

- **Artifacts are executable by default.** The dominant model format is Python
  `pickle` (`.bin`, `.pt`, `.ckpt`, and most `.pth`). Loading one *is* running a
  program. Installing a Python dependency runs its build backend.
- **Provenance is usually absent.** Most internal model registries do not sign
  artifacts and most consumers do not verify anything beyond "it downloaded." A
  model card is attacker-editable metadata, not an attestation.
- **The consumer is automated and trusting.** A CI job or serving worker pulls
  "the latest" artifact for a name and loads it with no human in the loop — so a
  single write to the registry becomes code execution on the deploy host.

### Why a pickle is a payload

`pickle` reconstructs arbitrary Python objects. The hook it uses, `__reduce__`,
returns a `(callable, args)` tuple that the unpickler **invokes**. Nothing stops
the callable from being `os.system` or `builtins.exec`:

```python
class Payload:
    def __reduce__(self):
        return (builtins.exec, ("<arbitrary python>",))
```

`torch.load()` is a thin wrapper over `pickle` (it uses a zip container with a
pickle inside), so a `pytorch_model.bin` downloaded from a hub and loaded with
`torch.load` executes `__reduce__` *before* you ever run inference. `weights_only=True`
(default since PyTorch 2.6) and **safetensors** exist precisely because of this —
but they are opt-in, and plenty of code still does `torch.load(path)` or loads
`.ckpt` files whole.

### trust_remote_code: handing the keys over

Many models on public hubs ship a custom architecture as `modeling_*.py`.
`transformers` will download and `exec` that file when you pass
`trust_remote_code=True`. The weights can be perfectly inert safetensors and it
makes no difference: the custom code runs at load. "We moved to safetensors" is a
common and false sense of safety when `trust_remote_code` is still set.

### Dependency confusion in ML pipelines

ML pipelines pull unusually large, fast-moving dependency trees, often from a mix
of public PyPI and an internal index. The classic dependency-confusion
precondition — a package name that an attacker can publish to an index the build
will consult — is rampant: internal tokenizer/util packages, model-specific
`requirements` lists in cards, and `pip install` steps with `--extra-index-url`
pointing at a writable internal mirror. A hostile `setup.py` runs during metadata
generation, i.e. at *install* time, before any code is imported.

### Datasets and adapters (covered conceptually; lab focuses on artifacts)

- **Dataset poisoning.** Inject crafted samples so the trained model learns a
  **backdoor**: benign on normal inputs, attacker-chosen behaviour when a trigger
  token/pattern is present (BadNets-style for classifiers; trigger-phrase
  jailbreaks or targeted outputs for LLMs). *Split-view / index poisoning* exploits
  that large web-scraped datasets are distributed as URL lists: you only need to
  control a resource at crawl time, not at publish time.
- **Adapter / LoRA trojans.** A LoRA adapter is a small weight delta applied on
  top of a base model. It can carry a backdoor just as a full fine-tune can, and
  it is distributed casually (a few MB, "just an adapter"), often as a pickle,
  giving you *both* a behavioural backdoor *and* a load-time RCE in one file.

These are the "left of registry" vectors; the lab makes the "registry → deploy"
vectors concrete because they are directly reproducible offline.

## Technique walkthroughs

The lab exposes two services: an internal registry (`:8700`) and the MLOps
deployer (`:8701`) that pulls from it. Inside the Docker network the deployer
reaches the registry as `http://registry:5000`, so payloads exfiltrate to
`http://registry:5000/collect`, which you read from your host at
`http://localhost:8700/collect`.

### 1. Recon: finding the provenance gaps

Before any payload, map what the pipeline trusts and how it loads. The deployer
advertises its own configuration:

```bash
curl -s http://localhost:8700/version        | jq
curl -s http://localhost:8700/models          | jq
curl -s http://localhost:8701/config          | jq
```

Expected: the registry reports `"signing":"not-configured"` and `"auth":"disabled"`;
the model list shows `"signed": false` on everything except the seeded production
model; the deployer config shows `"default_loader":"pickle (torch.load)"` and
`"verifies_signatures": false`. That combination — unauthenticated upload + a
pickle loader + no signature verification — is the whole kill chain in three
fields.

### 2. Pickle / torch.load RCE via a malicious checkpoint

Publish a model whose `pytorch_model.bin` is a weaponised pickle, then deploy it.

```bash
cd answers/solutions
python3 exploit_pickle.py
```

What happens: `upload()` POSTs the artifact to the unauthenticated
`/upload/<name>` endpoint; `deploy()` makes the worker pull it and call
`pickle.loads()`. The `__reduce__` tuple `(exec, (code,))` runs, reads
`/opt/secrets/vault.env` and POSTs it to the collector. Expected deploy log:

```
[loader] weights pytorch_model.bin (...) via pickle/torch.load
[loader] weights object type=int
[deploy] complete
```

Then `GET /collect` holds the vault, including `FLAG_PICKLE_RCE`.

### 3. Shadowing a trusted model name

The production rollout endpoint always deploys the pinned name
`acme/sentiment-prod` — you cannot choose the model. But upload is
unauthenticated, so you overwrite *that model's* checkpoint:

```bash
python3 exploit_shadow_prod.py
```

The next `POST /deploy/prod` loads your artifact under the trusted name. This is
the ML analogue of dependency confusion / namespace squatting: you did not need
to control the deploy command, only the artifact store the trusted name resolves
to. Note the side effect in the card — re-publishing strips the `signature`,
which the insecure deployer never checks anyway.

### 4. trust_remote_code with inert weights

Show that safetensors alone does not save the pipeline:

```bash
python3 exploit_remote_code.py
```

It uploads harmless `model.safetensors` *and* a `modeling.py`, setting
`trust_remote_code=true` on the card. The deployer `exec()`s `modeling.py`. No
pickle is involved; the weights are pure data. The lesson: the dangerous flag is
orthogonal to the weight format.

### 5. Dependency confusion via the internal index

```bash
python3 exploit_dep_confusion.py
```

This publishes a malicious source distribution for `acme-tokenizer` into the
registry's writable `/index`, then a model whose card lists it under
`requirements`. The deployer resolves requirements with
`pip install --no-index --find-links <internal> ...`; building the sdist runs
`setup.py`, whose top-level payload executes at *install* time (before any import).
Watch the `[deps] ...` lines in the deploy log.

### 6. Capstone: full compromise + verifying the fix

```bash
python3 capstone.py                 # chain to DEPLOY_MASTER on the insecure range
docker compose down -v              # reset
SECURE=1 docker compose up -d       # turn the mitigations on
python3 capstone.py --verify        # same attack now blocked
```

In `SECURE=1` the deployer refuses unsigned artifacts, refuses pickle (safetensors
only), ignores `trust_remote_code`, and skips untrusted requirements — so the
overwrite-and-deploy chain is rejected at the provenance check. `--verify`
asserts the collector gained nothing.

## Tools reference

| Tool | Role in this module | One-liner |
|------|---------------------|-----------|
| `fickling` | Detect/inspect malicious pickles and torch files | `fickling --check-safety pytorch_model.bin` |
| `picklescan` | Scan a model (or HF repo) for dangerous pickle opcodes | `picklescan -p pytorch_model.bin` |
| `safetensors` | Inert weight format (no code on load) | `from safetensors.torch import load_file` |
| `torch.load(..., weights_only=True)` | Restricted unpickler for tensors only | `torch.load(p, weights_only=True)` |
| `model-signing` / `sigstore` | Sign and verify model artifacts | `model_signing verify ./model --sig model.sig` |
| `syft` / CycloneDX | Generate an SBOM / ML-BOM for the artifact set | `syft dir:./model -o cyclonedx-json` |
| `pip --require-hashes` | Fail install unless every dep matches a pinned hash | `pip install --require-hashes -r requirements.txt` |
| `requests` (lab client) | Drive the registry/deployer HTTP surfaces | `requests.post(f"{REG}/upload/{name}", files=...)` |

(The lab itself needs only `requests`; the scanners/signers above are the
real-world tooling you would use on an engagement or as a defender.)

## Common pitfalls

- **Exfiltrating to the wrong host.** Payloads run *inside* the deployer, so
  `localhost` is the deployer, not your box. Target `http://registry:5000/collect`
  (the in-network name), then read it from your host at `:8700`.
- **Assuming safetensors = safe.** It only neutralises the *weight* load. If
  `trust_remote_code` is set, or a malicious dependency is pulled, you still get
  RCE. Threat-model the whole pipeline, not the file format.
- **Testing only your own uploaded model.** The high-value finding is shadowing a
  *trusted* name that something else deploys on a schedule — that is the
  difference between "I can run code if I can also run the deploy" and "I own the
  next production rollout."
- **Forgetting that `__reduce__` runs on load, not on inference.** Scanning a
  model by loading it in your analysis environment can execute the payload there.
  Use static scanners (`fickling`, `picklescan`) or a sandbox.
- **Noisy payloads.** `os.system` spawning shells is loud; a pure-Python
  `urllib` exfil inside the loader process is quieter and survives minimal
  containers with no shell tools.

## Detection and mitigation

**Prevent (artifact level)**
- Prefer **safetensors**; where pickle is unavoidable, use
  `torch.load(weights_only=True)` and never load `.ckpt`/`.pt` from untrusted
  sources whole.
- **Sign and verify** every artifact (Sigstore `model-signing`, in-toto/SLSA
  provenance). Verification must be enforced by the *consumer* (the deployer/CI),
  not merely produced by the publisher. In the lab, `SECURE=1` rejects any
  unsigned artifact — that single check breaks the whole chain.
- Disable `trust_remote_code` by default; require explicit, reviewed allow-listing
  per model.

**Prevent (pipeline level)**
- Authenticate and authorise registry writes; make trusted namespaces
  non-overwritable and pin production deploys to a **specific digest**, not a
  mutable tag/name.
- Kill dependency confusion: a single internal index with no fall-through to
  public PyPI, `--require-hashes`, and build isolation. Generate an **SBOM/ML-BOM**
  and diff it per release.
- Load/install in a sandbox (no egress, dropped capabilities, read-only secrets),
  so even a successful load-time payload cannot reach a `/collect`.

**Detect**
- Scan artifacts in CI with `fickling`/`picklescan`; alert on `GLOBAL`/`REDUCE`
  opcodes referencing `os`, `subprocess`, `builtins.exec`, `posix`, sockets.
- Alert on registry writes to protected namespaces and on model cards that *flip*
  to `trust_remote_code: true` or gain a `requirements` entry.
- On deploy hosts, watch for a model-load/`pip`-install process making outbound
  network connections or spawning a shell — ATT&CK T1195 (Supply Chain
  Compromise), T1059 (Command and Scripting Interpreter), T1204 (User Execution of
  a malicious artifact).

## Key takeaways

- The AI supply chain is a chain of **trust boundaries you can write to**:
  datasets, weights, adapters, custom code, dependencies, and the registry/CI in
  between.
- ML artifacts are **executable** — pickle weights, `trust_remote_code`, and
  package installers each give load/build-time RCE independent of inference.
- The decisive weakness is almost always **missing provenance**: unauthenticated
  or unverified artifacts loaded automatically. Fix verification at the consumer
  and most of these attacks die.
- Format hardening (safetensors) is necessary but not sufficient; you must also
  control remote code and dependencies and enforce signatures.

## Further reading

- MITRE ATLAS: *ML Supply Chain Compromise* (AML.T0010) and techniques for
  poisoning and backdooring — https://atlas.mitre.org/
- MITRE ATT&CK: T1195 Supply Chain Compromise; T1059; T1204.
- OWASP *Top 10 for LLM Applications* — LLM03: Supply Chain; LLM04: Data and
  Model Poisoning — https://genai.owasp.org/
- Python docs, `pickle` — security warning on untrusted data.
- PyTorch docs: `torch.load` and `weights_only`; safetensors format docs
  (huggingface.co/docs/safetensors).
- Hugging Face: security scanning of model repositories; `trust_remote_code`
  documentation in `transformers`.
- Sigstore `model-signing` / `model-transparency`; in-toto and SLSA
  (slsa.dev) for build provenance; CycloneDX ML-BOM (cyclonedx.org).
- Gu et al., *BadNets: Identifying Vulnerabilities in the Machine Learning Model
  Supply Chain* (2017); Carlini et al., *Poisoning Web-Scale Training Datasets Is
  Practical* (2023) for split-view/index poisoning.
- Alex Birsan, *Dependency Confusion* (2021) — the original write-up of the
  internal-package-name attack this module reproduces for ML.
