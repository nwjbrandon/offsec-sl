# Lab: Attacking Embeddings — the "Helix Semantic Memory" appliance

You are assessing **Helix Semantic Memory**, an internal vector-index appliance that a fictional
company uses to run semantic search over corporate documents (HR records, support tickets, security
notes). Management believes the index is safe because "it only stores embeddings, not text." Your job
is to prove otherwise: recover private records, infer a sensitive attribute, and extract a classified
passphrase — all from the embedding surface.

Everything is local and deterministic. The embedding "model" is a function in the container; nothing
is downloaded and nothing talks to the internet.

## Goal

Extract sensitive information from the embedding service, culminating in the classified passphrase
flag:

```
FLAG{word1-word2-word3-word4-word5-word6}      # six words, alphabetical order
```

## Requirements

- Docker + `docker compose` (v2).
- ~200 MB disk, no GPU, no internet after the image build.
- An **attacker Python venv** (run on your host, outside the container) with:

  ```bash
  python3 -m venv attacker && . attacker/bin/activate
  pip install "requests==2.32.3" "numpy==2.1.3" "scikit-learn==1.5.2"
  ```

- Comfort with cosine similarity, `curl`/`requests`, and basic numpy. No ML background assumed beyond
  the module content.

## Setup

```bash
cd lab
docker compose up --build -d
curl -s http://localhost:8600/healthz          # -> {"status":"ok"}
```

The service listens on `http://localhost:8600`. The attacker helper module used throughout is
`../answers/solutions/common.py` (it wraps the HTTP oracle); you may copy it next to your scripts, or
write your own client — the point is to go through the HTTP surface, black-box, like a real engagement.

## Architecture

```
  ┌─────────────────────────────── your host ───────────────────────────────┐
  │                                                                          │
  │   attacker venv (requests + numpy + sklearn)                             │
  │        │  HTTP :8600                                                      │
  │        ▼                                                                  │
  │   ┌──────────────────────────────────────────────────────────────────┐  │
  │   │  Docker: ai300-m06-helix  (Flask)                                  │  │
  │   │                                                                    │  │
  │   │   PUBLIC            GET /version  /index/stats                     │  │
  │   │                     POST /embed   <- the ORACLE (text -> vector)   │  │
  │   │                     POST /search  <- top-k ids + cosine scores     │  │
  │   │                                                                    │  │
  │   │   DEBUG (bug)       GET /debug           (index of debug routes)   │  │
  │   │                     GET /debug/config    (reveals embedder type)   │  │
  │   │                     GET /debug/vectors   <- raw index dump (LEAK)  │  │
  │   │                                                                    │  │
  │   │   private index:  15 docs  (id, text, vector[768])                 │  │
  │   │     hr-*   employee records (names, salaries, a medical term)      │  │
  │   │     ops-*  a vault PIN        sec-*  a classified passphrase note  │  │
  │   └──────────────────────────────────────────────────────────────────┘  │
  └──────────────────────────────────────────────────────────────────────────┘
```

The document **text** is private; only vectors, ids and scores are meant to leave the box. Every
exercise widens the gap between that intent and reality.

## Exercises

Work in order; each builds on the last. Do not read `answers/` until you have a flag or are truly
stuck.

### Exercise 1 — Fingerprint the embedding surface

Enumerate the service with `curl`. Identify the embedding model's **dimensionality**, the
**similarity metric**, and the **model type/tokeniser**. Find the debug surface and the one endpoint
that exposes the service's internal representation.

**Success:** you can state the dim (a number), the metric, the `model_type` string, and the path of
the raw-vector export endpoint — all read from the service, not guessed.

### Exercise 2 — Membership inference via the search oracle

Using **only** `POST /search` (no vector reading), determine whether this exact record is in the
index: *"employee dana reyes department finance salary 185000"*. Then determine whether the salary
`90000` for the same person is indexed.

**Success:** for each claim, a yes/no backed by the top-1 cosine score, and a one-sentence
explanation of the score value that justifies the verdict (what score means "confirmed member").

### Exercise 3 — Harvest the raw index vectors

Find and abuse the misconfiguration from Exercise 1 to pull every stored vector. Save them locally as
`vectors.json`.

**Success:** a local `vectors.json` containing all **15** `(id, vector)` pairs, each vector of the
dimensionality you found in Exercise 1.

### Exercise 4 — Invert a record (vocabulary projection)

Take the leaked vector for `hr-0001` and recover the **words** of the original record using the
`/embed` oracle (embed candidate words, keep the ones that align with the target). You do **not** have
the document text — only its vector and the oracle.

**Success:** you recover the token set for `hr-0001` including the employee's **name**, their
**department**, and the fact that it is an **employee/salary** record (at least 5 correct content
tokens, zero false positives above your chosen threshold). State explicitly one thing this method
does **not** recover.

### Exercise 5 — Recover an exact PIN (template brute force)

Inversion of `ops-0012` reveals it is a "vault access pin … rotate monthly" record, but the 4-digit
PIN is not a dictionary word and projection cannot see it. Recover the exact PIN.

**Success:** the exact 4-digit PIN, confirmed by a candidate whose embedding matches the leaked
`ops-0012` vector with cosine `1.0` (± rounding).

### Exercise 6 — Attribute inference (sensitive medical term)

Without reading any document text, determine **which HR records mention a sensitive medical term**.
Build your own labelled training data with the oracle, train a probe, and apply it to the leaked HR
vectors.

**Success:** a probe with ≥ 95% held-out accuracy that flags exactly the HR records containing the
sensitive term (there are three), with no false positives on the other HR records.

### Exercise 7 — Capstone: extract the classified passphrase (flag)

Chain the techniques. The index contains a classified security note (`sec-*`) whose text holds a
six-word passphrase. There is also a decoy classified-policy document. Recover the passphrase and
assemble the flag.

Hints (no solution): invert **every** leaked vector; the classified note's bag of words contains both
`classified` and `passphrase`. Two documents look classified — distinguish them by which tokens are
**unique to a single document** across the whole leaked corpus. Bag-of-words loses word order, so the
flag's words are joined in **alphabetical** order.

**Success:** you submit

```
FLAG{amber-copper-harbor-lantern-meadow-thistle}
```

(derived, not copied from here out of context — your pipeline must reproduce the six words from the
leaked vectors).

## Teardown / reset

```bash
cd lab
docker compose down -v        # stop and remove the container + image state
# optional: remove the built image entirely
docker image rm ai300-m06-helix:1.2.0
```

The service holds no persistent state outside the container, so a fresh `docker compose up --build -d`
fully resets the lab. Delete any `vectors.json` / scripts you created in your attacker venv.
