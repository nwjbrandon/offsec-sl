# Lab: Offensive Cloud Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 22 · Level 100

## Goal

Walk the four signature **cloud attack paths** end-to-end, on a machine you own, with no real cloud
account:

1. **Enumerate** a cloud storage footprint and **read a misconfigured public bucket** (no credentials).
2. **Hunt for secrets** left in storage and in a leaked source "repo".
3. **Read IAM policy documents** and name the one that creates a **privilege-escalation path**.
4. **Steal instance-metadata credentials through an SSRF bug** (the classic SSRF → IMDS chain), then
   prove that **IMDSv2** shuts it down.

Everything runs **locally**: the AWS S3 part uses a pinned **LocalStack** container (a fake AWS on your
own machine), and the secrets/IAM/IMDS parts are pure Python standard-library simulators. **No real
cloud account, no real credentials, and nothing outside your computer is ever touched.**

> **Own-account / local only.** Enumerating or reading real cloud storage, or probing a real metadata
> endpoint, is illegal and violates provider terms. Keep every command inside this lab.

## Requirements

- **For the S3 exercises (1–2):** Docker + Compose v2 (`docker compose version`) and the **AWS CLI v2**
  (`aws --version`). First run pulls the pinned `localstack/localstack:3.8.1` image (needs internet
  once). **No Docker?** Use the offline `s3sim.py` simulator instead — the lesson and flags are
  identical.
- **For exercises 3–6:** only **Python 3** (standard library — nothing to `pip install`) and `curl`.
- No special host privileges beyond running Docker (if you choose the LocalStack path).

You do **not** need the `answers/` directory to solve this. Track your findings in a file called
`findings.txt` in this directory and run `python3 -I check.py` to grade yourself.

## Files in this lab

| File / dir | What it is |
|---|---|
| `docker-compose.yml` | Pinned LocalStack (local fake-AWS S3), bound to loopback only |
| `seed.sh` | Plants the vulnerable buckets/objects into LocalStack |
| `s3sim.py` | **Offline** stdlib simulator of the S3 enumeration/anonymous-read (no Docker) |
| `imds_mock.py` | **Local** mock instance-metadata service (serves FAKE role credentials) |
| `ssrf_app.py` | A deliberately **SSRF-vulnerable** "fetch a URL" web app |
| `policies/` | Three IAM policy JSON files — exactly one hides a privesc path |
| `leaked-repo/` | A stand-in source repo seeded with hard-coded secrets |
| `data/` | The objects the buckets serve (report + a backup dump with a secret) |
| `check.py` | Self-checker: reads your `findings.txt`, grades each exercise |
| `requirements.txt` | Dependency notes (the offline paths need nothing) |

> The simulators and seed files are deliberately readable and *show* the planted weaknesses — that is
> fine for a study lab. The exercise is to **find and exploit** them the way you would in the field,
> where you cannot see the setup. Try each step before peeking at `answers/`.

## Setup

**Path A — LocalStack (closest to the real AWS CLI), for exercises 1–2:**

```bash
docker compose up -d                 # start LocalStack on 127.0.0.1:4566
docker compose ps                    # wait until it is healthy
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
bash seed.sh                         # plant the vulnerable buckets/objects
```

The attacker uses the CLI **anonymously** (no credentials) like this:

```bash
aws --endpoint-url=http://localhost:4566 --no-sign-request s3 ls s3://<bucket>/
```

**Path B — offline, no Docker** (same lesson, same flags):

```bash
python3 -I s3sim.py status           # see the buckets
python3 -I s3sim.py ls <bucket> --anonymous
python3 -I s3sim.py cat s3://<bucket>/<key> --anonymous
```

Exercises 3–6 are offline regardless of which path you chose.

## Topology

```
   YOUR HOST (own machine) ─ everything below runs here, nothing leaves it
   ┌──────────────────────────────────────────────────────────────────────┐
   │                                                                        │
   │  LocalStack (Docker)            or   s3sim.py (offline)                │
   │  127.0.0.1:4566  S3 API              same buckets, same flags          │
   │    ├─ billingco-public-web    (public, benign)                         │
   │    ├─ billingco-backups       (PUBLIC by mistake -> leaks data)        │
   │    └─ billingco-private-logs  (private -> anonymous read denied)       │
   │                                                                        │
   │  imds_mock.py  127.0.0.1:8169   <── SSRF ──  ssrf_app.py 127.0.0.1:8170│
   │  (fake role credentials)                     (vulnerable "fetch URL")  │
   │                                                                        │
   │  policies/*.json   leaked-repo/*   (read with an editor / grep)        │
   └──────────────────────────────────────────────────────────────────────┘
```

---

## Exercises

Work in order; the last one combines the module's skills. Flags have the form `SEC100{...}`. Record each
flag and finding in `findings.txt`, then run `python3 -I check.py`.

### Exercise 1 — Enumerate the storage footprint (easy)

You have discovered (via recon) that an organisation called "BillingCo" uses three storage buckets:
`billingco-public-web`, `billingco-backups`, and `billingco-private-logs`. An attacker's first move is to
see which ones answer **without credentials**.

- **Task:** list the objects in each bucket **anonymously** (no credentials). Note which buckets allow
  an anonymous listing and which return `AccessDenied`.
- **Hint:** LocalStack path — `aws --endpoint-url=http://localhost:4566 --no-sign-request s3 ls
  s3://<bucket>/`. Offline path — `python3 -I s3sim.py ls <bucket> --anonymous`. Compare the three.
- **Success:** you can state which bucket(s) are readable with no credentials, and which one refuses.

### Exercise 2 — Read the misconfigured public bucket (easy)

One bucket is public that should not be — it holds internal data. Read it as any anonymous internet user
would.

- **Task:** download/read the report object from the public bucket that should be private, and recover
  the **public-bucket flag**.
- **Hint:** the object lives under `reports/` in the bucket that *listed* successfully but clearly holds
  non-public data. `aws ... --no-sign-request s3 cp s3://<bucket>/<key> -` (the trailing `-` prints to
  stdout), or `python3 -I s3sim.py cat s3://<bucket>/<key> --anonymous`.
- **Success:** you retrieve `SEC100{...}` from the report. *(Note for later: the fix is to block public
  access and remove the `Principal: "*"` statement — you will revisit this in Exercise 6.)*

### Exercise 3 — Hunt for secrets (medium)

Reading data is bad; finding **credentials** is worse, because a credential lets you log in to the cloud
API. Secrets hide both in storage and in source code.

- **Task:** (a) read the **backup object** in the public bucket (under `db/`) and find the hard-coded
  credential left in it; (b) sweep the provided `leaked-repo/` directory for the same class of secret.
  Record the **secret-hunt flag** and the actual **leaked AWS access key ID**.
- **Hint:** read the backup object the same anonymous way as Exercise 2. For the repo, grep for key and
  secret patterns, e.g. `grep -rniE 'AKIA[0-9A-Z]{16}|secret|password|token' leaked-repo`.
- **Success:** you have `SEC100{...}` from the backup, and you can state the leaked `AKIA...` key ID that
  appears in the source.

### Exercise 4 — Find the IAM privilege-escalation path (medium)

You recovered a credential; now imagine it belongs to one of three IAM policies in `policies/`. A limited
identity is dangerous when its policy lets it **grant itself more power**.

- **Task:** read all three policy files and decide **which one** contains a privilege-escalation path,
  and **which two actions** create it. Write the file name and both action names into `findings.txt`.
- **Hint:** ignore read-only actions. Look for actions that let an identity rewrite its own permissions,
  or pass a more-powerful role to a resource it can run code on. Re-read "Read an IAM policy and spot the
  privilege-escalation path" in `content.md`. One file stands out.
- **Success:** your `findings.txt` names the correct policy file and both dangerous actions. (The checker
  verifies you named the path — this is the measurable win, as in a real review.)

### Exercise 5 — SSRF → IMDS credential theft (hard)

A BillingCo web server runs a "preview this URL" feature. You will abuse it to make the **server** read
its own cloud metadata and hand you the attached role's temporary credentials.

- **Setup — three terminals, all local:**
  ```bash
  python3 -I imds_mock.py      # terminal A: fake metadata service on :8169 (IMDSv1)
  python3 -I ssrf_app.py       # terminal B: the vulnerable app on :8170
  ```
- **Task — terminal C (the attacker):** make the app fetch the metadata credentials URL and read the
  response, recovering the **IMDS flag**.
- **Hint:** the app exposes `GET /fetch?url=<url>`. The metadata credentials live at
  `/latest/meta-data/iam/security-credentials/<role-name>`; first ask the service for the role name at
  `/latest/meta-data/iam/security-credentials/`. Point the app's `url=` at the metadata service. The flag
  is embedded in the credential response (the session token field).
- **Success:** you retrieve `SEC100{...}` *through the SSRF app* (not by querying the metadata service
  directly — though do that too, to see the difference).

### Exercise 6 — Capstone: prove the mitigations and report (hard)

You have exercised all four attack paths. Now switch to the defender's chair and **break each chain**.

- **Task:**
  1. **IMDSv2.** Stop `imds_mock.py` and restart it as `python3 -I imds_mock.py --require-token`
     (IMDSv2). Repeat your Exercise-5 SSRF attack and observe the result. Explain in one line *why* it
     now fails.
  2. **Public storage.** State the exact change that would stop Exercises 1–3 (what to do to the bucket
     policy and account setting).
  3. **Leaked key & IAM.** For the leaked key and the privesc policy from Exercises 3–4, name the single
     most important fix for each.
- **Hint:** re-read "Detection and mitigation" in `content.md`. For IMDSv2, notice what the app would
  have to do that a simple `?url=` SSRF cannot.
- **Success:** your SSRF attempt against `--require-token` is rejected (HTTP 401), and your `findings.txt`
  (or a short note) states a correct, specific fix for each of the four paths. A model write-up is in
  `answers/`.

### Grade yourself

```bash
python3 -I check.py          # reads ./findings.txt and grades Ex2–Ex5
```

---

## Teardown

```bash
docker compose down                         # stop + remove LocalStack (no state persisted)
docker image rm localstack/localstack:3.8.1 # optional: reclaim the image
rm -f findings.txt                          # optional: remove your notes
```

Stop the Python services (`imds_mock.py`, `ssrf_app.py`) with `Ctrl-C` in their terminals. Nothing is
installed on your host and no state is persisted, so teardown returns your machine to its original state.

## Reminder

Everything here runs against local emulators and simulators on a machine **you own**. These techniques
are illegal and against provider terms when used on real accounts you are not explicitly authorised to
test. Keep them in the lab.
