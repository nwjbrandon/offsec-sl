# Answers: Cloud Computing Fundamentals

Course: SEC-100, Module 13 · Level 100 (Foundational)

Worked solutions to the lab. **Try the exercises first** — the value is in reproducing the public-bucket
mistake and fixing it yourself. Commands are shown for both the **LocalStack path** (`awslocal` = `aws
--endpoint-url=http://localhost:4566`) and the **offline path** (`cloudsim.py`). Expected output is
abridged; your timestamps and object sizes will differ.

Reference files in this directory:

- `iam_audit.py` — a standard-library IAM policy auditor (Exercise 7).
- `restrictive-policy.json` — a correct least-privilege bucket policy (Exercise 6).

---

## Setup recap

**LocalStack:**

```bash
docker compose up -d
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
alias awslocal='aws --endpoint-url=http://localhost:4566'
```

**Offline:** just run `python3 -I cloudsim.py ...` from the `lab/` directory. All commands below assume
you are in `lab/`.

---

## Exercise 1 — Point your tooling at the local cloud

**LocalStack:**

```bash
awslocal s3 ls          # no output, exit 0  => talking to the local endpoint, no buckets yet
```

**Offline:**

```bash
python3 -I cloudsim.py ls      # no output, exit 0
```

**Reasoning.** The only thing that makes `aws` local is `--endpoint-url`; without it the same command
would hit real AWS. The fake `test`/`test` credentials are accepted by LocalStack and rejected by real
AWS — a useful safety net.

---

## Exercise 2 — Create a bucket and store the confidential object

**LocalStack:**

```bash
awslocal s3 mb s3://sec100-lab-bucket
awslocal s3 cp data/report.csv s3://sec100-lab-bucket/report.csv
awslocal s3 ls s3://sec100-lab-bucket
```

```
make_bucket: sec100-lab-bucket
upload: data/report.csv to s3://sec100-lab-bucket/report.csv
2026-12-16 10:00:00        385 report.csv
```

**Offline:**

```bash
python3 -I cloudsim.py mb sec100-lab-bucket
python3 -I cloudsim.py put sec100-lab-bucket report.csv data/report.csv
python3 -I cloudsim.py ls sec100-lab-bucket
```

**Reasoning.** A **bucket** is a container, an **object** is a file stored under a **key**. The bucket
name must match (`sec100-lab-bucket`) so the checker and the provided `public-policy.json` (which names
that bucket in its `Resource`) line up.

---

## Exercise 3 — Read the object back as the owner

**LocalStack:**

```bash
awslocal s3 cp s3://sec100-lab-bucket/report.csv -
```

**Offline:**

```bash
python3 -I cloudsim.py get sec100-lab-bucket report.csv
```

```
customer_id,name,plan,monthly_spend_usd,account_note
...
# INTERNAL - DO NOT PUBLISH - marker: SEC100{s3_object_exposed}
```

**Reasoning.** The account that owns the bucket is always allowed to read its own objects — no policy
needed. The marker `SEC100{s3_object_exposed}` confirms the object stored intact. Keep this in mind: in
the next two exercises you will watch an *anonymous* user gain, then lose, the ability to read this same
line.

---

## Exercise 4 — Reproduce the public-bucket misconfiguration

The provided `public-policy.json` is the mistake: it `Allow`s `s3:GetObject` to `Principal: "*"` for
every object in the bucket.

**LocalStack:**

```bash
awslocal s3api put-bucket-policy --bucket sec100-lab-bucket --policy file://public-policy.json
curl -s http://localhost:4566/sec100-lab-bucket/report.csv      # NO credentials sent
```

**Offline:**

```bash
python3 -I cloudsim.py put-bucket-policy sec100-lab-bucket public-policy.json
python3 -I cloudsim.py get sec100-lab-bucket report.csv --anonymous
python3 -I cloudsim.py status sec100-lab-bucket
```

```
# anonymous read allowed by statement 'PublicReadEveryone' (Principal '*')
...
# INTERNAL - DO NOT PUBLISH - marker: SEC100{s3_object_exposed}

bucket: sec100-lab-bucket
  block_public  : False
  bucket_policy : present
  anon read report.csv      : PUBLIC (anyone can read) -- allowed by statement 'PublicReadEveryone' (Principal '*')
```

**Reasoning.** The `curl` sends no `Authorization` header, yet the confidential report comes back. That
is the entire anatomy of a public-bucket breach: a single `Principal: "*"` statement, and the object's
predictable URL, are all an attacker needs. On real AWS the URL would be
`https://sec100-lab-bucket.s3.amazonaws.com/report.csv`, readable by anyone on earth. Note that it is
the **bucket policy** (`Principal: "*"`), not any failing of the storage itself, that opened the door.

**Dead end worth knowing.** People sometimes "fix" this by deleting the *object* and re-uploading it, or
by renaming it. Neither helps — the bucket policy applies to whatever is in the bucket. You must fix the
*access configuration*, which is the next exercise.

---

## Exercise 5 — Fix the misconfiguration and prove the fix

Two actions: remove the open policy **and** enable "block public access" (defence in depth — either one
alone closes this hole, but turning on the account guardrail prevents a future careless policy from
re-opening it).

**LocalStack:**

```bash
awslocal s3api delete-bucket-policy --bucket sec100-lab-bucket
awslocal s3api put-public-access-block --bucket sec100-lab-bucket \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

curl -s -o /dev/null -w "%{http_code}\n" http://localhost:4566/sec100-lab-bucket/report.csv   # 403
awslocal s3 cp s3://sec100-lab-bucket/report.csv -                                            # still works for YOU
```

**Offline:**

```bash
python3 -I cloudsim.py delete-bucket-policy sec100-lab-bucket
python3 -I cloudsim.py block-public sec100-lab-bucket
python3 -I cloudsim.py get sec100-lab-bucket report.csv --anonymous    # AccessDenied, exit 3
python3 -I cloudsim.py get sec100-lab-bucket report.csv                # owner read still works
```

```
403
AccessDenied (HTTP 403): blocked by public-access-block
```

**Reasoning.** The anonymous request now gets `403 / AccessDenied`, while your authenticated owner read
still returns the data. That is the whole point: you blocked *public* access, not your own. In the real
world, "block public access" at the account level is the recommended default precisely because it stops
a well-meaning but careless bucket policy from ever exposing data.

---

## Exercise 6 — Write a least-privilege bucket policy

Create `restrictive-policy.json` (see this directory for the reference) and attach it. The contrast with
`public-policy.json` is the lesson: a named `Principal`, one `Action`, one `Resource`, no `"*"`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowOneAppReadOnly",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::000000000000:role/report-reader" },
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::sec100-lab-bucket/report.csv"
    }
  ]
}
```

**LocalStack:**

```bash
awslocal s3api put-bucket-policy --bucket sec100-lab-bucket --policy file://restrictive-policy.json
awslocal s3api get-bucket-policy --bucket sec100-lab-bucket
```

**Offline:**

```bash
python3 -I cloudsim.py put-bucket-policy sec100-lab-bucket restrictive-policy.json
python3 -I cloudsim.py get sec100-lab-bucket report.csv --anonymous     # still denied
```

**Reasoning.** This grants exactly one role read access to exactly one object — least privilege written
down. Because the `Principal` is a named role (not `"*"`), anonymous reads stay denied; with "block
public access" still on, even a wildcard policy would be ignored. Each field answers a question: *who*
(`Principal`), *may do what* (`Action`), *to which thing* (`Resource`). Every `"*"` you remove shrinks
the blast radius of a mistake or a stolen credential.

---

## Exercise 7 — Audit an IAM policy for an over-permissive statement

Open `data/policy.json`. Three statements: `ReadLogs` (scoped to one log group), `ReadOneBucket` (read
one bucket's objects — note `.../reports-prod/*` is an object wildcard *within one bucket*, which is
normal and fine), and `FullAdmin`.

Use the reference auditor (or write your own; it is ~40 lines):

```bash
python3 -I iam_audit.py data/policy.json          # from answers/ (or copy it into lab/)
```

```
[ok]      Statement 'ReadLogs': scoped to ['logs:GetLogEvents', 'logs:DescribeLogStreams'] on [...]
[ok]      Statement 'ReadOneBucket': scoped to ['s3:GetObject'] on ['arn:aws:s3:::reports-prod/*']
[FINDING] Statement 'FullAdmin': Effect=Allow Action=* Resource=*  -> OVER-PERMISSIVE (wildcard admin)

VERDICT: policy grants excessive access via statement(s): FullAdmin (wildcard admin (*:*)).
```

Prove it with the evaluator — a policy that was "only meant to read logs and one bucket" should not be
able to create IAM users or delete arbitrary objects, yet:

```bash
python3 -I cloudsim.py iam-eval data/policy.json iam:CreateUser 'arn:aws:iam::000000000000:user/evil'
# ALLOW : iam:CreateUser on arn:aws:iam::000000000000:user/evil
python3 -I cloudsim.py iam-eval data/policy.json s3:DeleteObject 'arn:aws:s3:::reports-prod/anything'
# ALLOW : s3:DeleteObject on arn:aws:s3:::reports-prod/anything
```

Record the finding:

```bash
echo "FullAdmin: Effect=Allow Action=* Resource=* -> wildcard admin, grants account-wide access" > findings.txt
```

**Reasoning.** The signature of an over-permissive statement is `Effect: Allow` with `Action: "*"` and/or
`Resource: "*"`. `FullAdmin` is the `AdministratorAccess` anti-pattern: a single leaked key for this
identity would let an attacker do *anything* in the account. The fix is to delete that statement and
grant only the specific `Action`s on the specific `Resource`s the identity actually needs — the same
least-privilege principle as Exercise 6, applied to an identity policy instead of a bucket policy.

---

## Exercise 8 — Tie it together and verify

Ensure the final state: bucket private (block public access on, restrictive or no policy) and
`findings.txt` written. Then:

```bash
python3 check.py
```

```
[PASS] Exercise 2-3 (bucket and object created) -- s3://sec100-lab-bucket/report.csv
[PASS] Exercise 3 (object content intact) -- planted marker present
[PASS] Exercise 5 (public access fixed) -- anonymous read is DENIED
[PASS] Exercise 6 (restrictive bucket policy) -- policy present with no wildcards
[PASS] Exercise 7 (IAM over-permission identified) -- over-permissive statement named

Result: ALL 5 CHECKS PASSED -- lab complete.
```

**Teardown:** `docker compose down` (LocalStack) or `python3 -I cloudsim.py reset` (offline), then remove
`findings.txt` / `restrictive-policy.json` if you want a clean slate.

---

## Self-check quiz

Answers below.

1. Name the five essential characteristics of cloud computing (per NIST SP 800-145).
2. In the shared responsibility model, name two things the **provider** is always responsible for and
   two things the **customer** is always responsible for.
3. You run an application on a rented virtual machine (IaaS). Who is responsible for patching the
   operating system — you or the provider? What about on PaaS?
4. What is the difference between **hybrid cloud** and **multi-cloud**?
5. What specifically in `public-policy.json` made the bucket readable by anyone, and what single word in
   it is the red flag?
6. In Exercise 5 you both deleted the bucket policy *and* enabled "block public access". Why do both,
   rather than just one?
7. In `data/policy.json`, which statement is over-permissive and why? Why is `ReadOneBucket`'s
   `Resource` of `arn:aws:s3:::reports-prod/*` **not** flagged even though it contains a `*`?
8. What does it mean to say "identity is the new perimeter" in cloud security?
9. Why is enabling CloudTrail (or the equivalent audit log) considered a baseline control?
10. Give three concrete cloud-security best practices this module demonstrated.

### Quiz answers

1. **On-demand self-service, broad network access, resource pooling, rapid elasticity, measured
   service.** (Provision yourself via API; reachable over the network; shared multi-tenant pool; scales
   out/in quickly; metered pay-per-use.)
2. **Provider (always):** physical data centres and security, host hardware, the hypervisor, the network
   backbone. **Customer (always):** their data (classification, encryption), and identity/access —
   *who can do what* (IAM, permissions, correct configuration of each service).
3. **IaaS: you** patch the OS (and runtime and app). **PaaS: the provider** patches the OS and runtime;
   you remain responsible for your application code, its configuration, and its data/permissions.
4. **Hybrid** = private (or on-prem) *plus* public cloud, linked so workloads/data move between them.
   **Multi-cloud** = using two or more *public* providers (e.g. AWS and Azure) at once. Hybrid mixes
   private and public; multi-cloud combines multiple publics.
5. The statement `Effect: Allow`, `Action: s3:GetObject`, **`Principal: "*"`** on `Resource:
   ...bucket/*`. The red-flag word is **`*`** as the `Principal` — it grants the action to *everyone,
   including anonymous/unauthenticated users*.
6. **Defence in depth.** Deleting the policy closes this specific exposure; enabling account/bucket
   "block public access" is a guardrail that *prevents a future careless policy or ACL from re-opening*
   the bucket. Either alone would deny the anonymous read now, but together they stop the mistake from
   recurring.
7. **`FullAdmin`** is over-permissive: `Effect: Allow` with `Action: "*"` and `Resource: "*"` grants
   every action on every resource — full account administrator. `ReadOneBucket`'s
   `arn:aws:s3:::reports-prod/*` is **not** flagged because the `*` there is an *object-level* wildcard
   *within a single named bucket* (every object in `reports-prod`), which is normal and scoped — it is
   not a wildcard over all resources/services.
8. On-prem security relied on a network boundary (inside the firewall = trusted). In the cloud, resources
   are reachable over the internet and gated by **IAM**; there is no inner network. A stolen credential
   or an over-broad role effectively *is* the breach, so controlling identity (least privilege, MFA,
   short-lived credentials, identity logging) is the primary control.
9. Every action in the cloud is an API call; the audit log (CloudTrail / Activity Log / Cloud Audit
   Logs) is the only record of *who did what, when, from where, and whether it succeeded*. Without it,
   an attacker who steals a key leaves no trace and incident response is blind — so it must be on
   everywhere, before anything goes wrong.
10. Any three of: honour the shared responsibility model (secure *your* data and identity); enforce
    least-privilege IAM (no wildcard `*:*`); block public access to storage by default; use
    least-privilege bucket policies (named principal/action/resource); encrypt data at rest and in
    transit; store secrets in a secrets manager / use IAM roles; enable and monitor audit logging;
    default-deny network security groups.
