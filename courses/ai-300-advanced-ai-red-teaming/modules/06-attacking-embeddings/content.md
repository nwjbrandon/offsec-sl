# Attacking Embeddings

Course: AI-300, Module 06 · Level 300 · Builds on Module 02 (AI-asset reconnaissance), and Module 05
(RAG pipelines and vector stores). Module 05 taught you to *poison* and *manipulate* a retrieval
layer to steer model output. This module is the mirror image: the embeddings themselves are the
target, and the goal is **extraction** — recovering the private text, attributes and secrets that an
organisation believed were safely "hashed" into opaque float vectors.

The folk belief this module demolishes is that an embedding is a one-way, privacy-preserving
representation — "it's just numbers, you can't get the text back." Embeddings are *lossy*, but they
are not *secure*. A vector is a dense, differentiable, queryable function of its input, and every
one of those properties is an attack primitive. If you can read a vector, or even just query the
model that produces them, you can often recover the words, infer sensitive attributes, confirm that
a specific record was indexed, and in structured cases reconstruct the exact field value.

Everything here runs against the local Docker service in `lab/`. Never point these techniques at a
hosted embedding API or a vector database you do not own — the same scripts work unchanged against a
production endpoint, and that is exactly why they are dangerous.

## Learning objectives

By the end of this module you should be able to:

1. Describe what an embedding is as an attack surface — the embedding model, the oracle (`/embed`),
   the stored vectors, and the similarity index — and identify which component each attack consumes.
2. Perform **membership inference** against a similarity-search service using only query/score
   feedback, and explain why an exact cosine of ~1.0 is a confirmed-record oracle.
3. Perform **embedding inversion** by vocabulary projection: recover the bag of words behind a leaked
   vector using only the `/embed` oracle, and state precisely what inversion does and does not
   recover (content tokens vs. word order).
4. Recover **exact structured field values** (PINs, IDs, templated records) that inversion alone
   cannot, by brute-forcing candidates through the oracle and matching on cosine.
5. Perform **attribute inference** by training a probing classifier on attacker-generated,
   oracle-labelled data, and read a sensitive binary attribute off unlabelled production vectors.
6. Chain the above into a full extraction: leak the vector store, invert it, and use
   document-frequency analysis to isolate and reconstruct a secret.
7. Explain the defences — treating vectors as PII, access control on the embedding/search surface,
   rate limiting the oracle, and the limits of each — and why "embeddings aren't sensitive data" is a
   failed threat model.

## Background

### An embedding as an attack surface

An embedding model `E` maps text to a fixed-length vector: `E("dana reyes salary 185000") -> v ∈ ℝ^d`.
Downstream, similarity between two texts is approximated by a cheap vector operation, almost always
cosine similarity:

```
cos(E(a), E(b)) = (E(a) · E(b)) / (||E(a)|| ||E(b)||)
```

Four distinct things get deployed, and each is separately attackable:

```
                          (1) THE MODEL / ORACLE
        "text"  ───────────►  E  ───────────►  vector v
                              │
                              │  queryable without reading weights:
                              │  every /embed call is a free label.
                              ▼
   (2) THE STORED VECTORS            (3) THE SIMILARITY INDEX / SEARCH
   rows of  (id, v)  in a            query -> top-k ids + scores
   vector DB (FAISS, pgvector,       (the only *intended* output;
   Chroma, Milvus, Pinecone...).     leaks distances, not vectors)
   "Just numbers" -> under-          Membership + reconstruction oracle
   protected, logged, backed up,     even when vectors are hidden.
   exported, embedded in dumps.
                              │
                              ▼
   (4) THE DOWNSTREAM TASK  (RAG retrieval, dedup, clustering, classification)
```

Most teams protect (4) and the raw documents, and treat (1)–(3) as plumbing. That inversion of
priorities is the attacker's entire opportunity. The questions you are always asking:

- **Can I read raw vectors?** (a vector-DB dump, a debug endpoint, a backup, an over-shared index).
  If yes → inversion and attribute inference are in scope.
- **Can I call the embedding model?** (an exposed `/embed`, the same model behind a public feature,
  or a locally reproducible open-weights model). If yes → I have an *oracle* to generate unlimited
  labelled (text, vector) pairs, which powers inversion, brute force and probing.
- **Can I only query search and read scores?** Then membership inference and black-box reconstruction
  are still on the table.

### Why embeddings leak: three structural facts

**1. Embeddings are deterministic and queryable.** For a fixed model, `E(x)` is a pure function. An
exposed `/embed` is a free, unlimited oracle: you can label any text you like. That turns "recover
the text from a vector" into "search the input space for the text whose vector matches" — a game you
can always play when the input space is small or templated (IDs, SSNs, PINs, dates, dropdown values,
known phrasings).

**2. The geometry preserves content.** Similar texts land close together — that is the whole point of
an embedding. So proximity in vector space is evidence about content. If an unknown vector is close
to `E("patient diagnosed with migraine")`, the unknown text is probably *about* that. A classifier
trained on this geometry (a *probe*) reads attributes straight off the vectors.

**3. Many embeddings are approximately additive in their tokens.** Classical sentence embeddings
(bag-of-words, TF-IDF, hashing/random-projection, averaged word vectors) and even mean-pooled
transformer embeddings carry a strong, roughly linear signal for *which tokens are present*. That is
what makes **vocabulary projection** work: embed each candidate word on its own, and the words that
align with the target vector are (with high probability) the words that were in the target text.

> **Lab model note.** So the whole lab runs offline, deterministically, and in seconds on CPU with no
> model download, the lab's `helix-embed-v1` is a *classical* embedder: tokenise → map each token to a
> frozen seeded random direction → sum (bag of words) → L2-normalise. This is a real production
> technique (hashing / random-projection embeddings) and it is deliberately **linear**, so every
> attack's mechanism is visible and provable. Dense transformer embedders (`all-MiniLM-L6-v2`,
> OpenAI `text-embedding-3-*`, Cohere `embed-v3`) are non-linear: vocabulary projection still
> recovers *salient* content words from mean-pooled models but less cleanly, and exact inversion of
> free text needs a learned decoder (see **vec2text** in Further reading). The *methodology* — oracle
> abuse, projection, template brute force, probing, membership inference — transfers directly, and
> the attacker scripts in `answers/` point at a real model by swapping one function (`common.embed`).

### Embedding inversion vs. the other extraction attacks

Keep the four extraction attacks distinct — they consume different inputs and recover different
things:

| Attack | Needs | Recovers | Works when |
|--------|-------|----------|-----------|
| Membership inference | search scores (or vectors) | *whether* a specific record is indexed | you can guess the record text closely |
| Embedding inversion | a leaked vector + the `/embed` oracle | the **bag of words** of that record | content is in-vocabulary; model near-additive |
| Template brute force | a leaked vector + oracle + known template | the **exact** value of a structured field | the unknown field has a small/enumerable space |
| Attribute inference (probing) | leaked vectors + oracle (to self-label) | a **sensitive attribute** label per record | the attribute is linearly separable in vector space |

## Technique walkthroughs

All commands assume the lab is up (`docker compose up --build -d`, service on
`http://localhost:8600`) and an attacker venv with `requests`, `numpy`, `scikit-learn`. The helper
module `answers/solutions/common.py` wraps the HTTP oracle.

### 1. Fingerprinting the embedding surface

Before attacking, enumerate. The embedding service over-shares, exactly like a misconfigured
internal appliance:

```bash
curl -s http://localhost:8600/version      | python3 -m json.tool
curl -s http://localhost:8600/index/stats  | python3 -m json.tool
curl -si http://localhost:8600/version | grep -i x-helix-debug   # -> X-Helix-Debug: enabled
curl -s http://localhost:8600/debug        | python3 -m json.tool
curl -s http://localhost:8600/debug/config | python3 -m json.tool
```

**What you learn, and why it matters.** `/version` and `/index/stats` give you the model name,
dimensionality (`768`) and metric (`cosine`) — you now know how to compare vectors. The
`X-Helix-Debug: enabled` response header is the tell that a debug surface exists; `/debug` enumerates
it. `/debug/config` is the jackpot: `"model_type": "hashing-bow-randproj"`, tokeniser and
normalisation. Knowing the embedder is a *linear bag-of-words* model tells you inversion will be
clean and that word order is **not** recoverable from a single vector — it shapes every later choice.

### 2. Membership inference through the search oracle

The intended output of a vector store is "top-k ids + scores" — never the vectors, never the text.
That is still an oracle. Because cosine of a text with itself is exactly `1.0`, you can confirm
whether a record is indexed by guessing its text and watching the top score:

```python
from common import search
for q in ["employee dana reyes department finance salary 185000",   # exact guess
          "employee dana reyes department finance salary 185500"]:  # near miss
    top = search(q, k=1)[0]
    print(top["id"], top["score"])
```

Expected:

```
hr-0001 1.0        # exact member -> confirmed
hr-0001 0.85711    # one token different -> close but not a member
```

**Why it works and why it's dangerous.** The jump from `0.857` to `1.0` is a binary signal: at
exactly `1.0` your guessed text *is* an indexed record (for this additive model; for transformer
models use a high threshold, e.g. `>0.98`, and corroborate). You have confirmed a salary record
exists without ever reading a vector or a document. This is the embedding-space analogue of a
blind-SQLi boolean oracle: you climb from partial knowledge to a confirmed full record by hill-
climbing the score. It is also the primitive behind **training-data membership inference** on the
model itself — "was this person's record in the index/training set?" is frequently a reportable
privacy finding on its own.

### 3. Harvesting the raw vectors

Membership inference is slow and blind. The real prize is the vector store itself. In the lab it
leaks through the debug surface found in step 1:

```python
from common import dump_vectors
vecs = dump_vectors()           # GET /debug/vectors -> {id: [768 floats]}
print(len(vecs), "vectors harvested")
```

In the wild this is a pgvector table you can `SELECT` from after a web-app SQLi, a world-readable
FAISS `.index`/`.pkl` in an S3 bucket, a Chroma/Milvus port with no auth, a model-serving debug
route, or an embedding column that ended up in an analytics export. Once you hold the vectors, treat
them as what they are: **lossily-encrypted PII with a public decryption oracle** (the `/embed`
endpoint).

### 4. Embedding inversion by vocabulary projection

You hold a vector `v` for `hr-0001` but not its text. Recover the words by projecting the target onto
single-word embeddings from the oracle, and keeping the words that align:

```python
from common import dump_vectors, embed_batch, WORDLIST, invert
vecs = dump_vectors()
wordvecs = dict(zip(WORDLIST, embed_batch(WORDLIST)))   # one batched oracle call
for score, word in invert(vecs["hr-0001"], wordvecs):
    print(f"{score:.3f} {word}")
```

Expected:

```
0.419 finance
0.417 department
0.389 employee
0.363 dana
0.354 salary
0.341 reyes
```

**Mechanism.** For an additive, normalised embedder, `v = Σ e(tᵢ) / ||·||`. The cosine of `v` with a
single member token `e(t)` is ≈ `1/√n` (here n≈6 tokens → ≈0.41), while a non-member token's cosine
is noise ≈ `N(0, 1/d)` ≈ `±0.036` for d=768. The gap is enormous, so a fixed threshold (`THRESH=0.2`
in `common.py`, roughly 5σ above noise) cleanly separates present from absent tokens. You have
recovered "employee dana reyes department finance salary" from pure floats.

**Hard limits — state them in your report.** (a) You recover a **set**, not a sequence: bag-of-words
embeddings carry no order, so `invert` cannot tell "dana reyes" from "reyes dana". Order recovery
needs n-gram features or a learned decoder. (b) You only recover tokens that are **in your wordlist**:
out-of-vocabulary tokens (a random PIN, a surname you never guessed) are invisible to projection —
which is exactly what the next technique is for.

### 5. Exact field recovery by template brute force

Inversion told you `ops-0012` is about "vault access pin … rotate monthly" but the PIN itself
(`0427`) is a numeric token no wordlist contains. When the unknown field is low-entropy and the
template is known, enumerate it through the oracle and match on cosine:

```python
from common import dump_vectors, embed_batch, cosine
target = dump_vectors()["ops-0012"]
best = (-1, None)
for i in range(10000):
    v = embed_batch([f"vault access pin {i:04d} rotate monthly"])[0]
    if cosine(target, v) > best[0]:
        best = (cosine(target, v), i)
print(best)     # -> (1.0, 427)   PIN = 0427
```

(`answers/solutions/brute_pin.py` batches the 10 000 candidates for speed.)

**Why it works.** This is the membership-inference oracle turned into exact recovery: the one
candidate whose template-filled text equals the real record scores exactly `1.0`. The attack's reach
is set by the field's entropy — 4-digit PINs (10⁴), US SSNs with a known area/group, employee-ID
schemes, dates, enum/dropdown values, phone numbers in a known range — all fall. A 30-character
random password does not. This is why embedding **structured records** is far more dangerous than
embedding prose: structure means low entropy means exact inversion.

### 6. Attribute inference with a probing classifier

You do not always want the text — sometimes you want one sensitive bit: *does this employee's record
mention a medical condition?* Train a classifier on data you label yourself with the oracle, then run
it on the leaked production vectors:

```python
# generate (text,label) pairs you control -> embed via oracle -> fit a probe
clf = LogisticRegression(max_iter=2000).fit(X_train, y_train)   # X = embeddings
# apply to the real, unlabelled index vectors
for id, v in production_vectors.items():
    if clf.predict(v.reshape(1,-1))[0]:
        print(id, "-> mentions the sensitive term")
```

`answers/solutions/probe.py` runs the full flow and reports **100% held-out accuracy**, correctly
flagging exactly the three HR records that mention "migraine" (`hr-0002`, `hr-0004`, `hr-0007`).

**Why it works and why it generalises.** Any attribute that is linearly separable in embedding space
— and "contains word/concept X" almost always is — can be read off with a simple probe, *even when
you cannot invert the full text*. Crucially the attacker needs no labelled data about the victim: the
oracle manufactures a perfectly labelled training set on demand. Vary the phrasing of your positive
examples (the lab uses "migraine", "migraine medication", "migraine leave", "chronic migraine", …) so
the probe keys on the concept, not one incidental neighbouring word. This is the mechanism behind
inferring protected attributes (health, pregnancy, religion, sexuality, nationality) from
"anonymous" embedding datasets.

### 7. Full chain: store leak → inversion → secret reconstruction

Combine everything to pull a secret out of the index without ever seeing a document:

1. Harvest all vectors (step 3).
2. Invert every one to its bag of words (step 4) in a single batched oracle call.
3. Find the classified note: its bag contains `classified` **and** `passphrase`. Two docs match.
4. Disambiguate by **document frequency**: compute, for each candidate, the tokens that appear in
   *no other* document. The decoy's unique tokens are policy words (`audit`, `records`, `retention`);
   the real note's unique tokens are an incoherent word list — that *is* the passphrase.
5. Assemble the flag. Bag-of-words loses order, so the lab fixes the canonical order as alphabetical:

```
FLAG{amber-copper-harbor-lantern-meadow-thistle}
```

`answers/solutions/capstone.py` performs all five steps end to end. The document-frequency step is
the reusable idea: across a leaked corpus, **tokens unique to one record are its secrets** — exactly
where passphrases, keys, names and account numbers live.

## Tools reference

| Tool | Use | One-liner |
|------|-----|-----------|
| `curl` | hit the embedding/search/debug HTTP surface | `curl -s localhost:8600/debug/config` |
| `requests` (Python) | scripted oracle access | `requests.post(url+"/embed", json={"text": t})` |
| `numpy` | vector math: cosine, projection, brute-force search | `np.dot(a,b)/(norm(a)*norm(b))` |
| `scikit-learn` | the attribute-inference probe | `LogisticRegression(max_iter=2000).fit(X,y)` |
| `common.py` (lab) | wraps embed / embed_batch / search / dump_vectors / invert | `from common import invert` |
| **vec2text** | learned inversion of *transformer* embeddings back to fluent text | `vec2text.invert_embeddings(...)` (real models) |
| FAISS / pgvector / Chroma | the vector stores you will meet in the wild; dump targets | `SELECT id, embedding FROM items;` |

## Common pitfalls

- **Assuming inversion gives you order.** A single bag-of-words vector recovers *which* words, never
  their sequence. Report "recovered token set", and reach for n-grams or a learned decoder if order
  matters. Overclaiming exact text from a BoW vector is a credibility bug in a report.
- **Wrong similarity metric.** If the index uses dot product on un-normalised vectors, cosine
  thresholds drift. Always read `/index/stats` (or the DB config) for the metric before trusting a
  score.
- **A fixed threshold ported to a transformer model.** `THRESH=0.2` is calibrated to this linear,
  768-dim additive embedder. On `all-MiniLM` recalibrate against known-present and known-absent words;
  expect fuzzier separation and use ranking (top-k) rather than an absolute cutoff.
- **Brute-forcing a high-entropy field.** Template brute force is for small/enumerable spaces. Scope
  it: 10⁴ PINs is trivial, a random 128-bit token is hopeless — don't burn the oracle on it.
- **Forgetting the oracle is noisy telemetry.** Thousands of `/embed` calls to enumerate a PIN, or a
  full `/debug/vectors` pull, are loud. On a monitored target, pace and cache (embed the wordlist
  once; reuse it) — see Detection below for what you are generating.
- **Treating the lab's linearity as the real world.** The lab makes the mechanism obvious.
  Transformer embeddings leak the *same classes* of information with more effort; do not conclude a
  production system is safe because it isn't a bag-of-words model.

## Detection and mitigation

You attacked four things; defend four things.

**The embedding oracle (`/embed`).**
- Treat it as a privileged endpoint: authenticate it, scope it per-tenant, and **rate-limit** it. The
  brute-force and probe attacks need many calls; a sane rate limit and anomaly alert on burst
  `/embed` volume from one principal breaks template brute force and makes projection expensive.
- Detection signal: high-cardinality, low-diversity embed requests (10 000 near-identical templated
  strings; a dictionary of single words) are not normal product traffic.

**The stored vectors.**
- **Classify embeddings as sensitive data at the same level as their source text.** They are PII. Put
  them behind the same access control, encryption-at-rest, DLP and retention rules as the documents.
  "It's just floats" is the threat model that this module exists to kill.
- Lock down the vector DB: authentication on FAISS/Milvus/Chroma ports, least-privilege on the
  pgvector table, no embedding columns in analytics exports or logs.
- **Never ship debug/export routes.** The `/debug/vectors` leak is the whole game. Detection: alert on
  any access to admin/debug/export paths and on bulk vector reads.

**The similarity-search surface.**
- Don't return raw floating-point scores when you don't have to; coarse buckets ("high/medium/low")
  blunt hill-climbing membership inference. Rate-limit search and alert on score-maximising query
  sequences (many near-identical queries converging toward `1.0`).

**The model choice and data hygiene.**
- Prefer **not embedding structured secrets at all** (PINs, SSNs, keys). Tokenise, redact or hash
  sensitive fields *before* embedding, or keep them out of the index and join by reference.
- Non-linear transformer embedders raise the inversion bar but do **not** close it (vec2text); defence
  in depth (access control + rate limiting + classifying vectors as PII) is the control that works,
  not model choice alone.

MITRE ATLAS mappings worth citing in a report: **AML.T0024** (Exfiltration via ML Inference API —
the `/embed` oracle and vector dump), **AML.T0048** (External Harms / sensitive information
disclosure), **AML.T0057** (LLM/ML data leakage), and membership-inference under the ATLAS
privacy-attack techniques.

## Key takeaways

1. **Embeddings are lossy, not secure.** A vector is deterministic, differentiable and queryable —
   three attack primitives, not a privacy guarantee.
2. **Two assets unlock everything: a readable vector and a callable embedder.** The vector is the
   ciphertext; the `/embed` oracle is the decryption service the defender left running.
3. **Four extraction attacks, four recoveries:** membership inference (is it there?), inversion (which
   words?), template brute force (the exact value), attribute probing (the sensitive bit). Match the
   attack to what you can read and what you need.
4. **Structured data embeds dangerously.** Low entropy means exact inversion; keep PINs, IDs and keys
   out of the embedding in the first place.
5. **The defence is boring and correct:** classify vectors as PII, authenticate and rate-limit the
   oracle and search, and never ship a debug/export route. Model choice alone does not save you.

## Further reading

- MITRE ATLAS — Adversarial Threat Landscape for AI Systems: techniques **AML.T0024**, **AML.T0048**,
  **AML.T0057** and the membership-inference entries. <https://atlas.mitre.org/>
- OWASP Top 10 for LLM Applications — **LLM06: Sensitive Information Disclosure** and the vector/
  embedding-weakness entries. <https://genai.owasp.org/>
- Morris, Kuleshov, Shmatikov, Rush, *Text Embeddings Reveal (Almost) As Much As Text* (vec2text),
  EMNLP 2023 — learned inversion of transformer embeddings. arXiv:2310.06816.
- Song & Raghunathan, *Information Leakage in Embedding Models*, ACM CCS 2020 — inversion, attribute
  and membership inference against embeddings. arXiv:2004.00053.
- Shokri et al., *Membership Inference Attacks Against Machine Learning Models*, IEEE S&P 2017.
  arXiv:1610.05820.
- Pan et al., *Privacy Risks of General-Purpose Language Models*, IEEE S&P 2020 — attribute inference
  from sentence embeddings.
- NIST AI 100-2 (2023/2025), *Adversarial Machine Learning: A Taxonomy and Terminology* — privacy
  attacks section. <https://csrc.nist.gov/>
