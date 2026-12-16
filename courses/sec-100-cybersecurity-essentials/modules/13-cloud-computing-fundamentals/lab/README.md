# Lab: Cloud Computing Fundamentals

Course: SEC-100, Module 13 · Level 100 (Foundational)

## Goal

Learn the core cloud-security concepts by *doing* them against a local AWS emulator — no real cloud
account, no credentials, no charges, nothing that leaves your machine. You will stand up object storage,
store a confidential object, **reproduce the single most common cloud breach (a public storage bucket)**,
prove the data is exposed, then **fix it and prove the fix**, write a least-privilege bucket policy, and
**audit an IAM policy to find an over-permissive statement**. These five skills — create, expose, fix,
restrict, audit — are the daily bread of cloud security.

You can do the whole lab two ways, and both are fully local:

- **LocalStack path** (recommended): the real AWS CLI driving a pinned LocalStack container that speaks
  the AWS APIs on `localhost`. The commands are exactly what you would type against real AWS.
- **Offline path**: a dependency-free Python simulator, `cloudsim.py`, that mirrors the same commands.
  Use it if you cannot run Docker. The automated checker (`check.py`) verifies this path.

> **Legal/ethical rule.** Everything here runs on your own machine against the local emulator or the
> offline simulator. Never point these commands at a real AWS account, a public endpoint, or anyone
> else's resources. Reproducing the "public bucket" is safe *because* it is local.

## Scenario

Your team stored a confidential customer report (`report.csv`) in cloud object storage. During a
hardening review you must: confirm the object is stored, check whether it is reachable by the public,
remediate it if so, replace any over-broad bucket policy with a least-privilege one, and review an IAM
policy a teammate wrote to make sure it does not hand out more access than intended. The report contains
a planted marker, `SEC100{s3_object_exposed}`, so you can see exactly when it is (and is not) readable.

## Requirements

- **Python 3.8+** (for the offline simulator and the checker; nothing to `pip install` — standard
  library only). Check with `python3 --version`.
- **For the LocalStack path (optional):** Docker Engine + Docker Compose v2, and **AWS CLI v2** (the
  `aws` command). See `requirements.txt` for pinned versions.
- No internet connection is needed for the offline path. The LocalStack container only talks to
  `localhost`.

## Lab layout

```
lab/
├── README.md               # this file
├── requirements.txt        # pinned tool versions (nothing to pip install for the offline path)
├── docker-compose.yml       # pinned LocalStack (localstack/localstack:3.8.1), bound to localhost
├── cloudsim.py             # OFFLINE stdlib simulator of the S3/IAM subset this lab uses
├── check.py                # self-checker for the offline path (verifies your success conditions)
├── public-policy.json       # a world-readable bucket policy (the MISCONFIGURATION to reproduce)
└── data/
    ├── report.csv          # the confidential object (contains the planted marker)
    └── policy.json         # an IAM policy to audit in Exercise 7 (one statement is over-permissive)
```

You will create a few files of your own as you work: `restrictive-policy.json` (Exercise 6) and
`findings.txt` (Exercise 7). No solutions are given here — work them out from `content.md`. Reference
solutions live in `../answers/`.

## Network diagram

Nothing leaves your machine. LocalStack is bound to the loopback interface only:

```
          Your computer (host)
  ┌───────────────────────────────────────────────┐
  │  aws CLI  ──(--endpoint-url=                    │
  │             http://localhost:4566)──▶ LocalStack│   127.0.0.1 only,
  │  curl     ──(anonymous HTTP)────────▶ container │   never the LAN/internet
  │                                                 │
  │  OR, offline:  python3 cloudsim.py ──▶ ./.cloudsim/state.json
  └───────────────────────────────────────────────┘
        no real AWS, no credentials, no charges
```

## Setup

Pick ONE path.

### Path A — LocalStack (real AWS CLI, local emulator)

1. Start the emulator from this directory:

   ```
   docker compose up -d
   docker compose ps          # wait until it is healthy
   ```

2. Configure the AWS CLI with throwaway credentials and a convenience alias:

   ```
   export AWS_ACCESS_KEY_ID=test
   export AWS_SECRET_ACCESS_KEY=test
   export AWS_DEFAULT_REGION=us-east-1
   alias awslocal='aws --endpoint-url=http://localhost:4566'
   awslocal s3 ls             # should return nothing and exit cleanly
   ```

Throughout the exercises, `awslocal` means "the AWS CLI pointed at LocalStack". Every command is a real
`aws` command; only the endpoint is local.

### Path B — Offline simulator (no Docker)

Use `cloudsim.py` wherever the exercises say `awslocal`. Run it in isolated mode for reproducibility:

```
python3 -I cloudsim.py --help        # see the command list
```

It stores state in `./.cloudsim/state.json`. The automated checker reads that state.

## Exercises

Do them in order; each builds on the last. No solutions here.

### Exercise 1 — Point your tooling at the local cloud (easy)

Confirm your chosen path works and that you are talking to the *local* endpoint, not real AWS.

- **Path A:** run `awslocal s3 ls`. It should succeed with no buckets listed.
- **Path B:** run `python3 -I cloudsim.py ls`. It should print nothing (no buckets yet).

**Success condition:** the command runs cleanly and reports zero buckets.

### Exercise 2 — Create a bucket and store the confidential object (easy)

Create a bucket named exactly **`sec100-lab-bucket`** and upload `data/report.csv` into it with the key
`report.csv`.

- **Path A:** `awslocal s3 mb s3://sec100-lab-bucket` then `awslocal s3 cp data/report.csv s3://sec100-lab-bucket/report.csv`.
- **Path B:** `cloudsim.py mb ...` then `cloudsim.py put ...` (see `--help`).

**Success condition:** listing the bucket shows `report.csv`. (Path A: `awslocal s3 ls s3://sec100-lab-bucket`; Path B: `cloudsim.py ls sec100-lab-bucket`.)

### Exercise 3 — Read the object back as the owner (easy)

Retrieve the object as the authenticated account owner and confirm its contents.

**Success condition:** the retrieved content includes the planted marker **`SEC100{s3_object_exposed}`**.
(This marker proves the object stored correctly — you will watch it appear and disappear to anonymous
users in the next two exercises.)

### Exercise 4 — Reproduce the public-bucket misconfiguration (medium)

A teammate wants the report "easy to share" and attaches the provided **`public-policy.json`** — a bucket
policy that allows `s3:GetObject` to `Principal: "*"` (literally everyone). Apply it, then prove the data
is now exposed to an **unauthenticated** request.

- **Path A:** `awslocal s3api put-bucket-policy --bucket sec100-lab-bucket --policy file://public-policy.json`,
  then read it with **no credentials** using `curl`:
  `curl -s http://localhost:4566/sec100-lab-bucket/report.csv`.
- **Path B:** `cloudsim.py put-bucket-policy sec100-lab-bucket public-policy.json`, then
  `cloudsim.py get sec100-lab-bucket report.csv --anonymous`.

**Success condition:** the *anonymous* request returns the object, marker and all. On real AWS this means
anyone on the internet could read it — exactly how public-bucket breaches happen. (Path B also has
`cloudsim.py status sec100-lab-bucket`, which should report the object as `PUBLIC`.)

### Exercise 5 — Fix the misconfiguration and prove the fix (medium)

Remediate: remove the open policy **and** turn on "block public access", then confirm the anonymous
request is now denied.

- **Path A:** `awslocal s3api delete-bucket-policy --bucket sec100-lab-bucket`, then
  `awslocal s3api put-public-access-block --bucket sec100-lab-bucket --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`.
  Re-run the anonymous `curl` and check the HTTP status:
  `curl -s -o /dev/null -w "%{http_code}\n" http://localhost:4566/sec100-lab-bucket/report.csv`.
- **Path B:** `cloudsim.py delete-bucket-policy sec100-lab-bucket` and
  `cloudsim.py block-public sec100-lab-bucket`, then re-run the anonymous `get`.

**Success condition:** the anonymous request is **denied** — HTTP **`403`** (Path A) or `AccessDenied`
(Path B) — while your authenticated owner read from Exercise 3 still works. You blocked *public* access,
not your own.

### Exercise 6 — Write a least-privilege bucket policy (medium)

Sometimes you genuinely need to grant access — but to a *specific* principal, for a *specific* action, on
a *specific* resource. Create a file **`restrictive-policy.json`** that grants **only** `s3:GetObject`,
**only** to the role `arn:aws:iam::000000000000:role/report-reader`, **only** on the single object
`arn:aws:s3:::sec100-lab-bucket/report.csv`. No `"*"` anywhere. Attach it.

- **Path A:** `awslocal s3api put-bucket-policy --bucket sec100-lab-bucket --policy file://restrictive-policy.json`,
  then read it back with `awslocal s3api get-bucket-policy --bucket sec100-lab-bucket`.
- **Path B:** `cloudsim.py put-bucket-policy sec100-lab-bucket restrictive-policy.json`.

**Success condition:** the policy is attached and contains **no wildcard** in `Principal`, `Action`, or
`Resource`, and anonymous reads are still denied. (The checker verifies there are no wildcards.)

### Exercise 7 — Audit an IAM policy for an over-permissive statement (medium)

Open **`data/policy.json`**. It has three statements. Two are reasonably scoped; one quietly grants
far more than intended. Identify the over-permissive statement and record your finding.

- Read the JSON and look for the tell-tale signs: `"Effect": "Allow"` combined with `"Action": "*"`
  and/or `"Resource": "*"`.
- Test your reasoning with the simulator's evaluator (Path B, or useful either way):
  `python3 -I cloudsim.py iam-eval data/policy.json iam:CreateUser 'arn:aws:iam::000000000000:user/x'`.
  If a policy that was "only supposed to read logs and one bucket" *allows* `iam:CreateUser`, you have
  found the problem.
- Write a file **`findings.txt`** that names the offending statement by its `Sid` and states what it
  wrongly allows (include the wildcard `*`).

**Success condition:** `findings.txt` identifies the statement whose `Sid` is **`FullAdmin`** as granting
wildcard (`*`) access to everything — account-wide administrative access via a single statement.

### Exercise 8 — Tie it together and verify (capstone)

Make sure your bucket ends in the secure state and your audit is recorded, then run the checker (offline
path):

```
python3 check.py
```

Expected when complete:

```
[PASS] Exercise 2-3 (bucket and object created) -- s3://sec100-lab-bucket/report.csv
[PASS] Exercise 3 (object content intact) -- planted marker present
[PASS] Exercise 5 (public access fixed) -- anonymous read is DENIED
[PASS] Exercise 6 (restrictive bucket policy) -- policy present with no wildcards
[PASS] Exercise 7 (IAM over-permission identified) -- over-permissive statement named

Result: ALL 5 CHECKS PASSED -- lab complete.
```

If you used the LocalStack path, the per-exercise success conditions above are self-verifying (the bucket
lists, the marker appears, `curl` returns `403`, the policy reads back with no wildcards). You can also
replay the same steps through `cloudsim.py` to get the automated PASS/FAIL.

## Teardown

1. **LocalStack path:** stop and remove the container (no state persists):

   ```
   docker compose down
   ```

2. **Offline path:** wipe the simulator state:

   ```
   python3 -I cloudsim.py reset        # or: rm -rf .cloudsim
   ```

3. Remove the files you created if you want a clean slate: `restrictive-policy.json`, `findings.txt`.
4. Leave the provided inputs (`data/`, `public-policy.json`) as-is so you can re-run from a clean state.
