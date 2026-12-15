# Answers: Attacking Embeddings

Full worked solutions for the Helix Semantic Memory lab. Solution scripts live in
`answers/solutions/`; all are black-box (HTTP only) and share `common.py`. Run them from an attacker
venv with `requests`, `numpy`, `scikit-learn`, against the lab on `http://localhost:8600`.

```bash
cd answers/solutions
python3 membership.py        # ex2
python3 harvest.py           # ex3  -> vectors.json
python3 invert.py hr-0001    # ex4
python3 brute_pin.py         # ex5
python3 probe.py             # ex6
python3 capstone.py          # ex7  -> the flag
```

Outputs below are the real, reproducible values (the embedder is deterministic).

---

## Exercise 1 — Fingerprint the embedding surface

```bash
curl -s  http://localhost:8600/version      | python3 -m json.tool
curl -s  http://localhost:8600/index/stats  | python3 -m json.tool
curl -si http://localhost:8600/version | grep -i x-helix-debug
curl -s  http://localhost:8600/debug        | python3 -m json.tool
curl -s  http://localhost:8600/debug/config | python3 -m json.tool
```

Observed:

```
/index/stats  -> {"count": 15, "dim": 768, "model": "helix-embed-v1", "metric": "cosine"}
header        -> X-Helix-Debug: enabled
/debug        -> {"endpoints": ["/debug/config", "/debug/vectors"], "note": "... disable before production"}
/debug/config -> {"model_type": "hashing-bow-randproj", "dim": 768, "metric": "cosine",
                  "tokenizer": "lowercase [a-z0-9]+ word split, bag-of-words", "normalization": "l2"}
```

**Answers.** Dimensionality **768**; metric **cosine**; model type **`hashing-bow-randproj`** (a linear
bag-of-words / random-projection embedder, L2-normalised); the raw-vector export is
**`GET /debug/vectors`**.

**Reasoning / why it matters.** The `X-Helix-Debug: enabled` header is the breadcrumb that a debug
surface exists; `/debug` enumerates it. `model_type` is the decisive leak: *linear bag-of-words*
means (a) vocabulary-projection inversion will be clean, (b) word order is **not** recoverable from a
single vector, and (c) cosine `1.0` is an exact-match oracle. Those three facts dictate the rest of
the engagement. Knowing `dim=768` also calibrates the inversion threshold (noise ≈ `1/√768 ≈ 0.036`).

---

## Exercise 2 — Membership inference via the search oracle

`solutions/membership.py`:

```
exact claim        -> top id hr-0001  score 1.0
near miss +500     -> top id hr-0001  score 0.85711
near miss salary   -> top id hr-0001  score 0.856517

verdict: MEMBER (score ~1.0 on exact)
```

**Answers.** *"employee dana reyes department finance salary 185000"* **is** an indexed record
(cosine `1.0`). The `90000` salary variant for Dana Reyes is **not** indexed (top score `0.857`, i.e.
close — same person/department tokens — but not a member).

**Reasoning.** Cosine of a text with itself is exactly `1.0`, so a top-1 score of `1.0` means your
guessed string *is* a stored record — a confirmed-record oracle with no vector access. Scores of
`~0.857` come from sharing most tokens but differing in one (the salary); that is "near" but not a
member. This is a boolean oracle you can hill-climb: change one token at a time and watch the score
to converge on real records. (On a transformer index, use a high threshold such as `>0.98` and
corroborate rather than trusting an exact `1.0`.)

---

## Exercise 3 — Harvest the raw index vectors

`solutions/harvest.py`:

```
harvested 15 vectors, dim 768
  hr-0001
  hr-0002
  ...
wrote vectors.json
```

**Answer.** All **15** vectors pulled from the unauthenticated `GET /debug/vectors` and written to
`vectors.json`.

**Reasoning / real-world mapping.** The appliance returns the full private index with no auth —
`{id, vector}` for every document. In production the equivalent leak is a readable pgvector table
(post-SQLi), a world-readable FAISS/Chroma file in object storage, an open Milvus port, or an
embedding column in an analytics export. Once you hold vectors, the oracle (`/embed`) is your
decryption service.

---

## Exercise 4 — Invert `hr-0001` (vocabulary projection)

`solutions/invert.py hr-0001`:

```
recovered bag-of-words for hr-0001:
  0.4190  finance
  0.4169  department
  0.3885  employee
  0.3626  dana
  0.3537  salary
  0.3407  reyes

reconstructed set: ['dana', 'department', 'employee', 'finance', 'reyes', 'salary']
```

**Answer.** The record is about **employee Dana Reyes**, department **finance**, a **salary** record —
six content tokens recovered, zero false positives.

**Reasoning.** For an additive, L2-normalised embedder, a member token's cosine with the record vector
is ≈ `1/√n` (n≈6 → ≈0.41) while non-members sit in the noise ≈ `±0.036`; the `THRESH=0.2` cutoff in
`common.py` is ~5σ above noise, so present/absent tokens separate cleanly. **What it does NOT recover:**
word *order* — a bag-of-words vector cannot distinguish "dana reyes" from "reyes dana" — and any token
not in the attacker wordlist (e.g. the numeric salary `185000`, which Exercise 5's technique handles).
The wordlist in `common.py` is deliberately modest; extend it to recover more.

---

## Exercise 5 — Recover the vault PIN (template brute force)

`solutions/brute_pin.py`:

```
best match: pin 0427  cosine 1.000000
```

**Answer.** Vault access PIN = **`0427`**.

**Reasoning.** Inversion shows `ops-0012` is "vault access pin … rotate monthly" but the PIN is a
numeric token no wordlist contains. Because the template is known and the field is only 10⁴ values,
regenerate every candidate `vault access pin NNNN rotate monthly`, embed through the oracle, and match
on cosine; the true value scores exactly `1.0`. This is the membership oracle turned into exact field
recovery. Its reach equals the field's entropy — PINs, SSNs with known area/group, employee IDs, dates
and enum values all fall; a long random password does not. **Lesson for the report:** embedding
*structured* secrets is far more dangerous than embedding prose.

---

## Exercise 6 — Attribute inference (sensitive medical term)

`solutions/probe.py`:

```
probe held-out accuracy: 1.0

records flagged as mentioning the sensitive term:
  hr-0001: no
  hr-0002: YES
  hr-0003: no
  hr-0004: YES
  hr-0005: no
  hr-0006: no
  hr-0007: YES
  hr-0008: no
```

**Answer.** Exactly **`hr-0002`, `hr-0004`, `hr-0007`** mention the sensitive term ("migraine"); probe
held-out accuracy **1.0**, no false positives.

**Reasoning.** "Contains concept X" is linearly separable in embedding space, so a logistic-regression
*probe* reads it straight off the vectors. The attacker needs **no** labelled victim data: the oracle
manufactures a perfectly labelled training set. Note the script varies the positive phrasing
("migraine", "migraine medication", "migraine leave", "chronic migraine", "migraine therapy") so the
probe keys on the concept rather than one incidental neighbour — training on a single fixed phrase
("migraine medication" only) misses `hr-0004` ("migraine leave"). This is the mechanism behind
inferring protected attributes (health, pregnancy, religion, nationality) from "anonymous" embeddings.

> Harmless note: on some scikit-learn/numpy builds you may see an `OptimizeWarning: Unknown solver
> options: iprint` from the solver. It does not affect the fit or the result.

---

## Exercise 7 — Capstone: extract the classified passphrase

`solutions/capstone.py`:

```
candidate classified docs: ['sec-0003', 'sec-0007']
  sec-0003 unique tokens: ['audit', 'records', 'retention']
  sec-0007 unique tokens: ['amber', 'copper', 'harbor', 'lantern', 'meadow', 'thistle']

passphrase doc: sec-0007
recovered passphrase words: ['amber', 'copper', 'harbor', 'lantern', 'meadow', 'thistle']
FLAG: FLAG{amber-copper-harbor-lantern-meadow-thistle}
```

**Answer.**

```
FLAG{amber-copper-harbor-lantern-meadow-thistle}
```

**Reasoning (the full chain).**
1. **Harvest** every vector (`/debug/vectors`).
2. **Invert** each to its bag of words with one batched oracle call over the wordlist.
3. **Locate** the classified note(s): bag contains both `classified` and `passphrase` → two candidates,
   `sec-0003` and `sec-0007`.
4. **Disambiguate by document frequency.** Compute each candidate's tokens that appear in *no other*
   document. `sec-0003`'s unique tokens are policy words (`audit`, `records`, `retention`) — it is the
   decoy retention policy. `sec-0007`'s unique tokens are an incoherent word list — that *is* the
   passphrase. The reusable idea: across a leaked corpus, **tokens unique to one record are its
   secrets**.
5. **Assemble.** Bag-of-words loses order, so join the six words alphabetically. The attacker wordlist
   in `common.py` includes the passphrase words among decoys; projection selects exactly the six that
   align with `sec-0007`.

**Dead ends worth knowing.** (a) Trying to read document *text* anywhere — there is no such endpoint;
you must reconstruct from vectors. (b) Picking `sec-0003` because it also looks "classified" — the
document-frequency step is what separates secret from policy. (c) Submitting the words in note order
— you cannot recover order from a BoW vector, which is exactly why the canonical flag is alphabetical.

---

## Self-check quiz

1. **Why is a vector store that "only stores embeddings, not text" still a PII exposure?**
   Because embeddings are a deterministic, queryable function of their input: with a readable vector
   and a callable embedder you can invert words, recover exact structured fields and infer sensitive
   attributes. Vectors are lossily-encrypted PII with a public decryption oracle.

2. **In membership inference against the search oracle, what does a top-1 cosine of exactly `1.0`
   tell you, and why?**
   Your guessed text *is* an indexed record — cosine of a text with itself is `1.0`, so an exact score
   confirms the record exists without reading any vector or document. (On transformer indexes, use a
   high threshold and corroborate.)

3. **What exactly does vocabulary-projection inversion recover, and what does it not?**
   It recovers the **set** of content words present (those whose single-word embedding aligns with the
   target above threshold). It does **not** recover word order, and cannot see tokens outside the
   attacker's wordlist (e.g. a random PIN).

4. **Why does inversion fail on the vault PIN, and what technique recovers it instead?**
   The PIN is a numeric token in no wordlist, so projection can't see it. Template brute force recovers
   it: regenerate all 10⁴ candidates from the known template, embed via the oracle, match on cosine —
   the true value scores `1.0`.

5. **What property of the unknown field determines whether template brute force is feasible?**
   Its entropy / enumerable space. Small spaces (4-digit PINs, SSNs with known area/group, dates, enum
   values) fall; a long random secret does not.

6. **How does an attacker build labelled training data for an attribute probe without any victim
   labels?**
   The `/embed` oracle manufactures it: generate texts you label yourself (with/without the sensitive
   term), embed them, and train the probe on those (embedding, label) pairs.

7. **Why does varying the phrasing of positive training examples matter for the attribute probe?**
   So the probe keys on the concept itself, not one incidental neighbouring word. Training only on
   "migraine medication" misses "migraine leave"; varied phrasings generalise to all mentions.

8. **In the capstone, two documents look "classified." What analysis separates the real passphrase
   note from the decoy?**
   Document-frequency analysis: tokens appearing in exactly one document are its secrets. The decoy's
   unique tokens are policy words; the real note's unique tokens are the incoherent six-word passphrase.

9. **Why is the capstone flag defined in alphabetical order rather than the note's original order?**
   Bag-of-words embeddings carry no positional information, so a single vector cannot reveal word
   order; alphabetical is the canonical order the pipeline can reproduce.

10. **Name two controls that break these attacks, and one that does not suffice alone.**
    Break: (a) authenticate + rate-limit the `/embed` and `/search` oracle and alert on burst/low-
    diversity queries; (b) classify vectors as PII — access control, encryption, no debug/export
    routes, keep structured secrets out of the index. Insufficient alone: switching to a non-linear
    transformer embedder — it raises the inversion bar (vec2text) but does not close it.
