# Lab: Cryptography Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 15 · Level 100

## Goal

Use real cryptographic tools — the `openssl` CLI and Python (`hashlib`, `hmac`, `secrets`, and the
vetted `cryptography` library) — to *do* each primitive from the content, and to see with your own
eyes why the common mistakes are mistakes. You will verify a file's integrity with a hash, watch AES
in ECB mode leak the contents of an "encrypted" image, authenticate a message with HMAC and catch a
forgery, crack weak password storage to feel why slow KDFs matter, verify a digital signature (and
watch it fail on a tampered file), and finally open an authenticated-encryption vault to recover a
flag.

Everything runs in **one local Docker container** (or locally with Python + openssl). **No host ports
are published and nothing outside your machine is ever contacted.** Do not point these tools at any
system you do not own.

There are **six exercises**, ordered easy to hard; the last one combines several of the module's
skills. A grader, `check.py`, scores your answers — but it does not show you how to get them.

## Requirements

- Docker with the Compose plugin (`docker compose version`), **or** a local Python 3.11+ with
  `pip install -r requirements.txt` and the `openssl` CLI on your `PATH`.
- ~1 GB disk and a little RAM for one small container. After the image builds, the lab needs no
  internet.

Everything you need to solve these exercises is in `content.md` plus the hints below. You do **not**
need the answers file.

## Lab layout

```
   lab/
   ├── docker-compose.yml   one container: python:3.12-slim + openssl + cryptography (pinned)
   ├── setup.py             generates the per-build crypto artifacts into data/ (runs at startup)
   ├── ecb_leak.py          Exercise 2 apparatus: encrypts an image in ECB/CBC/GCM and renders it
   ├── check.py             grades your answers.txt
   ├── answers-template.txt copy to answers.txt and fill in
   └── data/
       ├── artifact.bin, artifact_tampered.bin       (Ex 1)
       ├── order.txt, order_modified.txt             (Ex 3)
       ├── wordlist.txt                              (Ex 4)
       ├── release.txt, release_tampered.txt         (Ex 5)
       └── (generated at startup) artifact.sha256, hmac.key, order.hmac,
           hashes.txt, signer_pub.pem, release.sig, vault.bin
```

## Setup

From this `lab/` directory:

```bash
docker compose up -d --build        # build the image and start the container
docker compose exec lab bash        # drop into a shell at /lab
```

At startup the container runs `setup.py`, which generates the exercise data into `data/`. If you ever
need to regenerate it, run `python3 setup.py` again. Confirm the lab is ready:

```bash
ls data/                            # you should see hashes.txt, order.hmac, vault.bin, etc.
cp answers-template.txt answers.txt # your working answer sheet
```

**Running locally without Docker** (equivalent): `pip install -r requirements.txt`, then
`python3 setup.py`, and work in this directory. The openssl commands are identical.

To reset the lab to a pristine state at any time:

```bash
docker compose down && docker compose up -d --build
```

Record your findings in `answers.txt` as you go (`key = value`, one per line), then grade:

```bash
python3 check.py
```

---

## Exercises

Work in order. Put each answer in `answers.txt`. The content section named in each hint is where the
technique is taught.

### Exercise 1 — Verify integrity with a hash (easy)

A file `data/artifact.bin` ships with a published digest in `data/artifact.sha256`. A second file,
`data/artifact_tampered.bin`, claims to be the same artifact.

- **Task A:** compute the SHA-256 of `data/artifact.bin` and confirm it matches the published digest.
  Record the digest as `q1_sha256`.
- **Task B:** compute the SHA-256 of `data/artifact_tampered.bin` as well. Exactly one of the two files
  matches the published digest — record its **filename** as `q1_authentic`.
- **Hint:** `sha256sum data/artifact.bin`, or `openssl dgst -sha256 data/artifact.bin`, or
  `python3 -c "import hashlib;print(hashlib.sha256(open('data/artifact.bin','rb').read()).hexdigest())"`.
  Compare against `cat data/artifact.sha256`. (Content: "Hashing for integrity".)
- **Success:** `q1_sha256` equals the published digest and `q1_authentic` names the file that matches.

### Exercise 2 — Watch ECB leak the pattern (easy)

The provided tool `ecb_leak.py` encrypts the *same* structured image three ways — AES-ECB, AES-CBC,
and AES-GCM — and renders each ciphertext as text in your terminal.

- **Task:** run it, look at the three renderings, and decide which mode failed to hide the image.
  Record the leaking mode as `q2_leak_mode` (one of `ecb` / `cbc` / `gcm`), and read the secret
  **word** that is still legible in that mode's output as `q2_marker`.
- **Hint:** `python3 ecb_leak.py`. One mode will clearly show a word in `#` characters; the other two
  fill the frame with no structure. Note the printed "distinct ciphertext blocks" count under each —
  it quantifies the leak. (Content: "Modes of operation, and why ECB is dangerous".)
- **Success:** `q2_leak_mode` is the mode that leaked and `q2_marker` is the word you read out of it.

### Exercise 3 — Authenticate a message with HMAC, catch the forgery (medium)

A "sender" who shares the secret key in `data/hmac.key` issued an HMAC-SHA256 tag for a payment order;
the tag is in `data/order.hmac`. You are handed two candidate messages: `data/order.txt` and
`data/order_modified.txt`. One is the genuine order; the other was altered in transit.

- **Task:** using the shared key, compute the HMAC-SHA256 of each candidate and compare it to the tag
  in `order.hmac`. Record the **filename** of the message whose HMAC matches as `q3_authentic`, and the
  matching tag itself as `q3_hmac`.
- **Hint:** `openssl dgst -sha256 -mac HMAC -macopt hexkey:$(xxd -p -c256 data/hmac.key) data/order.txt`,
  or use Python's `hmac` module (read the key as bytes from `data/hmac.key`). Diff the two messages to
  see what the attacker changed. (Content: "Message authentication (HMAC) and digital signatures".)
- **Success:** `q3_authentic` names the genuine message and `q3_hmac` is its valid tag. (The altered
  message cannot produce a matching tag without the key — that is the point.)

### Exercise 4 — Crack weak password storage (medium)

`data/hashes.txt` holds three stored-password records, each in a different format (the header explains
them): an unsalted fast SHA-256, a salted fast SHA-256, and a slow PBKDF2 hash. All three plaintexts
are present in `data/wordlist.txt`.

- **Task:** recover the plaintext of each record by trying every word in the wordlist through the right
  construction. Record them as `q4_pw_fast`, `q4_pw_salted`, and `q4_pw_slow`.
- **Hint:** for each candidate word compute the matching function and compare to the stored hex. Fast:
  `sha256(word)`. Salted: `sha256(salt_bytes + word)` with the salt from the record. Slow:
  `hashlib.pbkdf2_hmac("sha256", word, salt, iters)` with the iteration count and salt from the record.
  Time your loop for the fast vs the slow record and notice the difference — that slowness is the
  defence. (Content: "Password storage: salts and slow KDFs".)
- **Success:** all three plaintexts are recovered. (The iteration count here is deliberately small so
  the lab is quick; real deployments set it far higher.)

### Exercise 5 — Verify a digital signature (medium)

A release note `data/release.txt` was signed with the maintainer's private key; the signature is
`data/release.sig` and the maintainer's **public** key is `data/signer_pub.pem`. An attacker also
slipped you `data/release_tampered.txt`.

- **Task:** verify the signature against `release.txt`, then against `release_tampered.txt`. Record the
  result for each as `q5_release` and `q5_tampered`, using the words `valid` or `invalid`.
- **Hint:** `openssl dgst -sha256 -verify data/signer_pub.pem -signature data/release.sig data/release.txt`
  prints `Verified OK` or a verification failure. Run it again with the tampered file. You only have
  the public key — note that you can *verify* but could not have *produced* the signature. (Content:
  "Asymmetric encryption" and "digital signatures".)
- **Success:** `q5_release = valid` and `q5_tampered = invalid`.

### Exercise 6 — Capstone: open the authenticated vault (hard)

`data/vault.bin` is a secret encrypted with **AES-256-GCM** (authenticated encryption). The key was
derived from a password with **PBKDF2-HMAC-SHA256**. The file layout is:

```
   vault.bin  =  salt (16 bytes) || nonce (12 bytes) || ciphertext+tag
   key        =  PBKDF2-HMAC-SHA256(password, salt, iterations=200000, dklen=32)
   password   =  correct-horse-staple
```

- **Task A:** read the salt and nonce from the file, derive the key from the given password, and
  decrypt the vault with AES-256-GCM. Record the recovered flag as `q6_flag`.
- **Task B (observe, not graded):** flip a single byte of the ciphertext portion and try to decrypt
  again. GCM's authentication tag makes the decryption *fail* rather than return garbage — that is
  authenticated encryption catching tampering. Note how this combines three ideas from the module: a
  slow KDF turns a password into a key, GCM provides confidentiality, and GCM's tag provides integrity.
- **Hint:** use the `cryptography` library's `AESGCM`:
  `AESGCM(key).decrypt(nonce, ciphertext_and_tag, None)`. Derive the key with
  `hashlib.pbkdf2_hmac("sha256", b"correct-horse-staple", salt, 200000, 32)`. Slice the file:
  `salt = blob[:16]; nonce = blob[16:28]; ct = blob[28:]`. (Content: "symmetric encryption",
  "password storage", and the four goals.)
- **Success:** `q6_flag` is the recovered `FLAG{...}` string, and you can explain why the tamper test
  in Task B raises an error instead of decrypting.

---

## Deliverables checklist

| # | Exercise | Answer key(s) |
|---|----------|---------------|
| 1 | Hash & integrity | `q1_sha256`, `q1_authentic` |
| 2 | ECB pattern leak | `q2_leak_mode`, `q2_marker` |
| 3 | HMAC authentication | `q3_authentic`, `q3_hmac` |
| 4 | Password cracking | `q4_pw_fast`, `q4_pw_salted`, `q4_pw_slow` |
| 5 | Digital signature | `q5_release`, `q5_tampered` |
| 6 | Capstone GCM vault | `q6_flag` |

Grade with `python3 check.py`. A clean run prints `Score: 12/12 correct.`

## Teardown

When you are done:

```bash
exit                         # leave the container shell
docker compose down          # stop and remove the container
# optional: reclaim disk
docker image rm sec100-m15-crypto:latest
```

`docker compose down` removes the container. The files generated by `setup.py`
(`artifact.sha256`, `hmac.key`, `order.hmac`, `hashes.txt`, `signer_pub.pem`, `release.sig`,
`vault.bin`) and your `answers.txt` are the only state left in `data/`/`lab/`; they are listed in
`.gitignore` and are safe to delete (`setup.py` recreates them). Rebuilding with `up -d --build` gives
a pristine lab with freshly generated keys and salts.
