# Offensive Cloud Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 22 · Level 100 (OSCC-SEC)
Previous: Defense Evasion · Next: Introduction to Defensive Cybersecurity Skills

Module 13 taught you *what* the cloud is — service models, deployment models, and the all-important
**shared responsibility model**. Modules 17–21 walked the penetration-testing process against on-prem
networks and endpoints. This module brings the two together and asks: **when the target is in the
cloud, what changes?** You will learn, at an **awareness level**, how the attacker's mindset shifts when
there is no data centre to break into — only an API, a set of identities, and a mountain of
configuration. The single most important lesson of this module fits in one sentence: **in the cloud,
misconfiguration and identity — not memory-corruption exploits — are what get attackers in.**

> **Read this before you run anything.** Attacking cloud accounts, storage, or services you do not own
> is illegal in most jurisdictions (e.g. the US Computer Fraud and Abuse Act, the UK Computer Misuse
> Act) and also violates every cloud provider's acceptable-use policy — which can get your own account
> terminated. Cloud providers run bug-bounty and pentest programs with **specific rules**; read them
> before testing even your own production account. Everything in this module runs on a **local AWS
> emulator (LocalStack) and offline simulators on a machine you own.** The lab touches **no real cloud
> account, no real credentials, and nothing outside your computer.** "Authorised, own-account targets
> only" is the rule, not a footnote.

## Learning objectives

By the end of this module you should be able to:

1. Explain the three structural ways attacking cloud **differs from on-prem**: identity is the new
   perimeter, the **control plane** is separate from the **data plane**, and everything is **API-driven**.
2. Describe the common **cloud attack paths** — public object storage, leaked or over-permissive
   credentials/keys, **IAM privilege escalation and role chaining**, abusing the **instance metadata
   service (IMDS)** via SSRF, exposed management interfaces, and secrets committed to code.
3. Perform basic **cloud enumeration**: list storage, read objects anonymously, and inspect an identity's
   permissions, using the AWS CLI against a local emulator.
4. Read an IAM **policy document** and recognise an over-permissive statement that creates a **privilege-
   escalation path** (e.g. `iam:PassRole` combined with `iam:CreatePolicyVersion`).
5. Explain how **SSRF → IMDS** credential theft works and why **IMDSv2** defeats it.
6. List the **detections and mitigations** for each cloud attack path, and name where the deeper cloud
   pentest craft is taught.

## Background

### Why "the cloud is just someone else's computer" is a trap

It is a popular joke that the cloud is "just someone else's computer." For an attacker that framing is
misleading, because it hides the three things that actually matter.

**1. Identity is the new perimeter.** On-prem, security leans on the *network*: firewalls, VLANs, "is
the attacker inside the building?" In the cloud there is no building. Every action — reading a file,
launching a server, deleting a database — is an authenticated **API call**, authorised by an
**identity** (a user, a role, an access key) and its attached **permissions** (IAM policies). If an
attacker obtains a valid identity with the right permissions, the network location they call from is
usually irrelevant. The firewall never sees them, because they walked in the front door with a key.
This is why **stolen or over-permissive credentials** are the number-one cloud attack path.

**2. Control plane vs data plane.** Cloud services split into two layers, and attackers care about both:

- The **control plane** is the management API: "create a VM", "attach this IAM policy", "make this
  bucket public", "read the database's admin password from the secrets manager". It is reached through
  the provider's API/CLI/console and governed by IAM.
- The **data plane** is the workload itself: the actual HTTP requests to the running web app, the SQL
  queries to the database, the reads/writes to a storage object.

On-prem pentesting is mostly data-plane (attack the running service). Cloud pentesting adds a powerful
new target: if you can reach the **control plane** with enough permission, you can reconfigure the
environment itself — grant yourself more access, snapshot a disk and mount it elsewhere, or read secrets
directly — often *without ever touching the workload*.

**3. Everything is API-driven (and logged).** Because every action is an API call, two things follow.
For the attacker, the whole environment is enumerable and scriptable through one tool (the CLI/SDK) once
they have a credential. For the defender, every one of those calls can be **logged** (AWS CloudTrail,
Azure Activity Log, GCP Cloud Audit Logs) — which is the single best source of cloud attack detection.

```
        CONTROL PLANE (management API, governed by IAM)
        ┌────────────────────────────────────────────────────────┐
        │  create/delete resources · attach policies · read       │
        │  secrets · make storage public · snapshot disks          │
        └───────────────▲───────────────────────────┬────────────┘
   identity + policy     │ every call authenticated  │ every call logged
   (user / role / key)   │ and authorised by IAM     │ (CloudTrail etc.)
        ┌───────────────┴───────────────────────────▼────────────┐
        │  DATA PLANE (the workload)                               │
        │  web requests · SQL queries · object reads/writes        │
        └──────────────────────────────────────────────────────── ┘
```

### The recurring theme: misconfiguration and identity dominate cloud risk

Year after year, cloud breach reports and provider security reviews reach the same conclusion: the cloud
*platforms* are rarely broken by novel exploits. What gets breached is how organisations **configure and
grant access** to them. The attacker's cloud playbook is therefore less "find a 0-day" and more "find
the storage someone left public, the key someone committed to GitHub, the role someone made too
powerful." Keep this lens on every technique below.

### The cloud attack paths you must recognise

```
   PUBLIC STORAGE      LEAKED / OVER-        IAM PRIVILEGE        IMDS / SSRF
   (S3-style bucket    PERMISSIVE CREDS      ESCALATION &         CREDENTIAL THEFT
   open to anyone)     (keys in code, too    ROLE CHAINING        (trick a server into
        │              broad policies)       (abuse a permission  reading its own
        │                   │                to grant yourself    metadata creds)
        ▼                   ▼                more)   │                   │
   read/download       authenticate as           ▼                      ▼
   sensitive data      that identity, then   become admin           steal the role's
   (no creds needed)   enumerate & act       step by step           temporary keys
        └───────────────────┴──────────────────────┴──────────────────────┘
                                      │
                          plus: exposed management
                          interfaces, over-permissive
                          security groups/firewalls
```

**1. Public / misconfigured object storage.** Object storage (AWS **S3**, Azure Blob Storage, Google
Cloud Storage) holds backups, logs, documents, even entire static websites. A single misconfigured
*bucket policy* or ACL can make everything in it readable by **anyone on the internet, with no
credentials at all.** The attacker does not "hack" anything — they guess or discover the bucket name and
read it. This remains one of the most common causes of mass data exposure.

**2. Leaked or over-permissive credentials/keys.** A long-lived **access key** (an ID + secret pair) is
a password for the API. Developers commit them to source code, paste them in tickets, bake them into
container images, or leave them in files on a server. Automated bots scan public GitHub for key patterns
within *minutes*. Even when a key is not leaked, the *policy* attached to it is often far broader than
the job needs ("just give it `*` so it works"), so one stolen key unlocks far more than it should.

**3. IAM privilege escalation and role chaining.** IAM is the permission system. Some permissions are
dangerous not because of what they do directly, but because they let an identity **grant itself more
power**. Classic examples: an identity allowed to `iam:CreatePolicyVersion` can rewrite its *own* policy
to allow everything; an identity allowed to `iam:PassRole` plus a compute action (launch an EC2
instance, create a Lambda) can **pass a more-powerful role** to a resource it controls and inherit that
role's permissions. **Role chaining** is hopping from one role to another (`sts:AssumeRole`) until you
reach an admin role. The lab's IAM exercise is exactly this: spot the one statement that turns a limited
identity into an admin.

**4. Abusing the instance metadata service (IMDS) — the cloud's SSRF jackpot.** Every cloud VM can ask a
special link-local address, **`169.254.169.254`**, "who am I and what are my credentials?" If the VM has
an attached role, that endpoint returns **temporary credentials** for the role. Normally only code *on
the VM* can reach it. But if the VM runs a web app with a **Server-Side Request Forgery (SSRF)** bug — a
feature that fetches a URL you supply (a "fetch this image", a webhook, a PDF-from-URL tool) — an
attacker can make the server fetch `http://169.254.169.254/...` and hand the **metadata credentials
straight back to the attacker.** The attacker now authenticates to the cloud API *as that VM's role*.
This chain — **SSRF → IMDS → stolen role credentials** — is one of the most important cloud attack
patterns in existence (it was central to a very large 2019 cloud breach). You will simulate it,
end-to-end, locally, in the lab.

**5. Exposed management interfaces and secrets in code/repos.** Databases, dashboards (Kibana, Grafana),
container orchestrators (Kubernetes API, Docker daemon), and admin panels get deployed with **public IP
addresses and no authentication** "temporarily," then forgotten. And secrets — API keys, DB passwords,
tokens — get hard-coded into application source, config files, and commit history. Both are found by
simple enumeration, not clever exploitation.

**6. Over-permissive security groups / firewalls.** A cloud **security group** is a virtual firewall on
a resource. `0.0.0.0/0` on port 22 (SSH), 3389 (RDP), or a database port means "the whole internet may
try to connect." Combine that with a weak or default credential (Module 20) and you have an easy foothold.

### Cloud enumeration basics

Enumeration (Module 18) still comes first — it just uses different tools. Two flavours:

- **Unauthenticated / external:** discover an organisation's cloud footprint from outside — guess or
  brute-force storage bucket names, look up which IP ranges and services they use, find public
  endpoints, and search public code for leaked keys. No credentials needed to start.
- **Authenticated / internal:** *once you hold any credential* (leaked key, stolen metadata token), the
  very first questions are **"who am I?"** and **"what can I do?"** The AWS answers are
  `aws sts get-caller-identity` (which identity is this key?) and then listing the identity's attached
  policies to see its permissions. This is the cloud equivalent of `whoami` + `sudo -l` from Module 20.

## Technique walkthroughs

> These walkthroughs are **conceptual and run entirely on a local emulator** at level 100. Commands use
> the real AWS CLI pointed at **LocalStack** (a local fake-AWS) or the offline simulators shipped with
> the lab. No command here reaches real AWS. The hands-on practice is in `lab/`.

### 1. Point the AWS CLI at a local, safe "cloud"

The AWS CLI talks to an HTTP API endpoint. Point it at the local emulator instead of real AWS with
`--endpoint-url`, and use throwaway credentials so nothing touches a real account:

```bash
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
aws --endpoint-url=http://localhost:4566 sts get-caller-identity
```

`get-caller-identity` is the "who am I?" of the cloud — the first thing you run with any credential.

### 2. Enumerate and read a misconfigured public bucket (no credentials)

Object storage is the first thing attackers check. Listing and reading a bucket that has been left open
needs **no credentials at all** — that is the whole problem:

```bash
# List objects in a bucket you have discovered (anonymous, no creds):
aws --endpoint-url=http://localhost:4566 --no-sign-request s3 ls s3://victim-bucket/

# Download an object anonymously:
aws --endpoint-url=http://localhost:4566 --no-sign-request \
    s3 cp s3://victim-bucket/backup.txt - 
```

`--no-sign-request` means "send this with no signature / no credentials" — exactly what a random
internet user can do. If that succeeds, the bucket is public. **Expected result against a misconfigured
bucket:** the object's contents print to your terminal. Against a correctly locked-down bucket you get
`AccessDenied` (HTTP 403). *The fix is covered in Detection and mitigation: block public access and
remove the `Principal: "*"` statement from the bucket policy.*

### 3. Find secrets left in storage and in source code

Once you can read storage — or you have a copy of an app's source "repo" — you *grep for secrets*.
Attackers look for access-key patterns (`AKIA...` for long-lived AWS keys, `ASIA...` for temporary
ones), the words `password`/`secret`/`token`, and files like `.env`, `config.py`, `credentials`:

```bash
# In a downloaded bucket or a source checkout:
grep -rniE 'AKIA[0-9A-Z]{16}|aws_secret|password|secret|token' .
```

A single hard-coded key here is a valid cloud credential — the attacker simply uses it with the CLI.

### 4. Read an IAM policy and spot the privilege-escalation path

An IAM policy is a JSON document listing `Effect` (Allow/Deny), `Action` (the API calls), and `Resource`.
Reading one, you are hunting for **actions that let the identity increase its own power.** Two of the
best-known dangerous combinations:

```jsonc
// DANGEROUS: this identity can rewrite its own permissions.
{ "Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "*" }

// DANGEROUS: iam:PassRole + a compute action = inherit a more powerful role.
{ "Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction",
                                "lambda:InvokeFunction"], "Resource": "*" }
```

The *method*: list every `Action`, ignore the harmless reads, and ask of each "could this grant me more
access, or let me run code as something more powerful than me?" The lab gives you three real-looking
policy files; exactly one contains a privesc path you must name.

### 5. Simulate SSRF → IMDS credential theft (locally)

On a real VM, stolen metadata credentials come from a request like:

```bash
# IMDSv1 (the insecure version): a single unauthenticated GET returns creds.
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/app-role
```

The danger is that an **SSRF** bug in a web app lets the *attacker* trigger that request through the
server. In the lab you run a small mock metadata service and a deliberately-vulnerable "fetch a URL" web
app on your own machine, then make the app fetch the metadata URL and hand you back the (fake)
credentials — reproducing the whole chain with zero real cloud exposure. *The fix — IMDSv2, which
requires a session token obtained with a `PUT` and enforces a hop limit so SSRF cannot reach it — is in
Detection and mitigation.*

## Tools reference

Awareness level; the lab uses only the AWS CLI against LocalStack plus the shipped Python simulators.

| Tool / command | What it does | One-line example |
|---|---|---|
| `aws sts get-caller-identity` | "Who am I?" — identity behind the current credential | `aws sts get-caller-identity` |
| `aws s3 ls` | List buckets / objects | `aws s3 ls s3://bucket/ --no-sign-request` |
| `aws s3 cp` | Download / read an object | `aws s3 cp s3://bucket/key - --no-sign-request` |
| `aws s3api get-bucket-policy` | Read a bucket's access policy | `aws s3api get-bucket-policy --bucket b` |
| `aws iam list-attached-user-policies` | Enumerate an identity's permissions | `aws iam list-attached-user-policies --user-name u` |
| `--endpoint-url` | Point the CLI at a local emulator, not real AWS | `aws --endpoint-url=http://localhost:4566 ...` |
| `--no-sign-request` | Send a request with no credentials (anonymous) | (as above) |
| `curl` (to IMDS) | Fetch VM metadata/credentials (the SSRF target) | `curl http://169.254.169.254/latest/meta-data/` |
| `grep -rniE` | Hunt storage/source for key and secret patterns | `grep -rniE 'AKIA[0-9A-Z]{16}' .` |
| LocalStack (`localstack/localstack`) | Local emulator of AWS APIs — no account, no cost | `docker compose up -d` |
| ScoutSuite / Prowler / Pacu (awareness) | Real cloud auditing & AWS exploitation frameworks | (used in cloud pentest courses) |

## Common pitfalls

- **Thinking "no exploit = no risk."** The highest-impact cloud attacks use *no exploit at all* — a
  public bucket and a leaked key are configuration and identity failures. Do not wait for a CVE.
- **Forgetting the "who am I / what can I do" step.** Beginners who steal a credential start trying
  random powerful actions. Run `get-caller-identity` and enumerate the identity's policy first — it tells
  you exactly what is and is not possible, saving noise and failed (logged, alerting) calls.
- **Confusing the control plane and the data plane.** Getting a shell on a cloud VM (data plane) is not
  the end — the metadata creds on that VM may give you control-plane power over the whole account.
  Conversely, control-plane access can read a database's secret without ever touching the VM.
- **Assuming IMDS is always reachable.** IMDSv2 and a hop limit of 1 block the SSRF path; a well-run
  environment defeats the classic metadata-theft chain. Recognise when the door is actually shut.
- **Testing against real cloud.** Enumerating or reading someone's real bucket, or hammering a real
  metadata endpoint, is illegal and violates provider terms — and can nuke *your own* account. Stay in
  the local lab.
- **Treating temporary creds as permanent.** Metadata/`ASIA...` credentials expire (often in hours) and
  include a session token; an attacker must act within the window. Long-lived `AKIA...` keys do not
  expire until revoked — which is why they are the bigger prize and the bigger liability.

## Detection and mitigation

Cloud defence maps cleanly onto the attack paths above. As in Module 20, you break the chain by closing
**any** link — and because everything is an API call, you also get to *watch* for the attempt.

**Block public access on storage by default (kills public-bucket exposure).**
Turn on account-level "Block Public Access" (AWS S3) / disallow anonymous access (Azure, GCP) so an
accidental public bucket policy or ACL has no effect. Remove any bucket-policy statement with
`"Principal": "*"` and `Allow`. Default-deny, and grant read access to specific identities only.

**Least-privilege IAM + regular access reviews (kills over-permissive creds and IAM privesc).**
Grant each identity the *minimum* actions and resources its job needs — never `"Action": "*"` on
`"Resource": "*"`. Avoid the dangerous permissions that enable self-escalation (`iam:CreatePolicyVersion`,
`iam:PutUserPolicy`, `iam:AttachUserPolicy`, and `iam:PassRole` paired with compute-create actions)
unless truly required, and scope them tightly. Review who-can-do-what on a schedule, and use the
provider's access analyzer / unused-access findings to prune.

**Prefer short-lived credentials; manage secrets properly (kills leaked keys).**
Avoid long-lived `AKIA...` access keys entirely where you can — use roles and temporary credentials
(`sts:AssumeRole`, OIDC for CI, instance roles for VMs). Store any unavoidable secret in a **secrets
manager** (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager) or a vault, **never in source code,
images, or config files**. Add pre-commit secret scanning (git-secrets, gitleaks, truffleHog) and
provider key-exposure alerts, and **rotate** keys regularly and immediately on suspected exposure.

**Enforce IMDSv2 and a hop limit (kills SSRF → metadata credential theft).**
Require **IMDSv2**, which forces a session-token handshake (a `PUT` to get a token, then the token on
each `GET`) that a basic SSRF cannot perform, and set the **metadata hop limit to 1** so the response
cannot traverse a proxy/container network out to an attacker. Fix the SSRF bug itself: validate and
allowlist URLs the app may fetch, and block requests to link-local/metadata addresses (`169.254.169.254`).

**Lock down management interfaces and security groups (kills exposed-admin and open-port paths).**
Never expose admin panels, databases, or orchestrator APIs to `0.0.0.0/0`. Put them behind a VPN,
bastion, or private network, require authentication and MFA, and scope security-group rules to known
source ranges. Scan your own external footprint the way an attacker would.

**CSPM / config monitoring + audit logging + anomaly detection (detects everything).**
Run a **Cloud Security Posture Management** tool or the native config service (AWS Config, ScoutSuite,
Prowler) to continuously flag public buckets, over-broad policies, IMDSv1, and open security groups
before an attacker finds them. Enable **audit logging everywhere** (CloudTrail, Azure Activity Log, GCP
Cloud Audit Logs) in an append-only, separate-account store, and feed it to detection (GuardDuty, a SIEM,
Module 24's SOC). High-signal alerts: anonymous/`--no-sign-request` reads of sensitive buckets, use of a
credential from a new country or IP, `iam:CreatePolicyVersion` / policy changes, `AssumeRole` chains, and
metadata credentials used *off* the instance they belong to.

## Key takeaways

- Attacking the cloud differs from on-prem in three ways: **identity is the perimeter**, the **control
  plane is separate from the data plane**, and **everything is an API call** (enumerable, and logged).
- **Misconfiguration and identity dominate cloud risk.** The top attack paths need no exploit: public
  storage, leaked/over-permissive keys, IAM privilege escalation, and SSRF → metadata credential theft.
- **Public object storage** can leak everything in a bucket to anyone with no credentials — the attacker
  just reads it.
- A **leaked access key** is a valid cloud password; bots find them in public code within minutes, and
  the attached policy is usually broader than the job requires.
- **IAM privilege escalation** turns a limited identity into an admin via self-granting permissions
  (`iam:CreatePolicyVersion`) or `iam:PassRole` + compute; **role chaining** hops to an admin role.
- **SSRF → IMDS** lets a web-app bug steal a VM role's temporary credentials; **IMDSv2 + hop limit**
  shuts this down.
- Defence is **block-public-by-default storage, least-privilege IAM with reviews, no keys in code +
  secrets management, IMDSv2, locked-down interfaces, and CSPM + audit-log-based detection.**
- This is an **introduction**. The deep craft — real enumeration frameworks (Pacu, ScoutSuite, Prowler),
  full privesc chains, and multi-cloud exploitation — lives in dedicated cloud pentest training and
  practice ranges like CloudGoat and flaws.cloud.

## Further reading

- MITRE ATT&CK for Cloud (IaaS matrix): Valid Accounts – Cloud (T1078.004), Unsecured Credentials –
  Cloud Instance Metadata API (T1552.005), Data from Cloud Storage (T1530) — <https://attack.mitre.org/>
- AWS — *Security best practices for Amazon S3* and *Block Public Access* — <https://docs.aws.amazon.com/>
- AWS — *Use IMDSv2* (EC2 instance metadata service v2) — <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html>
- AWS — *IAM security best practices* (least privilege, avoiding long-lived keys) — <https://docs.aws.amazon.com/IAM/>
- OWASP — *Server-Side Request Forgery Prevention Cheat Sheet* — <https://cheatsheetseries.owasp.org/>
- CIS Benchmarks for AWS / Azure / GCP (configuration baselines) — <https://www.cisecurity.org/cis-benchmarks>
- LocalStack documentation (the local AWS emulator used in this lab) — <https://docs.localstack.cloud/>
- Practice ranges (own-account/offline, for going deeper): **flaws.cloud** and **flaws2.cloud**
  (<http://flaws.cloud/>), and **CloudGoat** (<https://github.com/RhinoSecurityLabs/cloudgoat>).
- OffSec cloud-focused training, for the in-depth exploitation this module only introduces —
  <https://www.offsec.com/>
