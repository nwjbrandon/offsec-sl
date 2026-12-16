# Cloud Computing Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 13 · Level 100 (OSCC-SEC)

**Official description:** *Learn about the essential characteristics of cloud computing and the models
for deploying and providing cloud resources.*

Ask where a company's servers are and, increasingly, the honest answer is "someone else's data
centre". Over the last fifteen years organisations have moved email, file storage, databases, websites
and whole internal applications out of racks they own and onto rented infrastructure run by Amazon,
Microsoft, Google and a handful of others. That shift did not just change where the hardware lives — it
changed *who is responsible for securing what*, and it created an entirely new category of breach: not
a hacker picking a lock, but an administrator leaving a storage bucket open to the whole internet by
mistake. If you are going to defend or attack modern systems, you have to understand the cloud.

This module is the general primer. We define what "cloud computing" actually means (it is a precise set
of characteristics, not just "the internet"), the three classic service models (IaaS, PaaS, SaaS) plus
the newer serverless and container options, and the deployment models (public, private, hybrid,
multi-cloud). We take a quick tour of the three big providers and the handful of core services they all
offer under different names. Then we spend real time on the part that matters most for security: the
**shared responsibility model** — the dividing line between what the provider secures and what you
secure — and the core cloud-security controls (identity, network groups, storage access control,
secrets, logging). We finish with *why the cloud changes the security model at all*: identity becomes
the new perimeter, and misconfiguration — not some clever exploit — becomes the number-one risk.

This is the foundational, vendor-neutral view. **Module 22 (Offensive Cloud Fundamentals)** turns the
pentester's lens on these environments; **Module 37 (Cloud Architecture Fundamentals)** goes deeper on
designing cloud-native systems in AWS. Here we just make sure the concepts and the security model are
rock solid. The lab runs entirely on your own machine using a local AWS emulator — **no real cloud
account, no credit card, no credentials, nothing that leaves your laptop.**

---

## Learning objectives

By the end of this module you will be able to:

1. **Define cloud computing** by its five essential characteristics (on-demand self-service, broad
   network access, resource pooling, rapid elasticity, measured service) and explain how it differs
   from simply running a server somewhere.
2. **Distinguish the service models** — IaaS, PaaS, SaaS, and the serverless (FaaS) and
   containers-as-a-service variants — and give an example of each.
3. **Distinguish the deployment models** — public, private, hybrid and multi-cloud — and say when each
   is used.
4. **Map the core services** (compute, object/block storage, networking/VPC, IAM, managed databases)
   across AWS, Azure and GCP, recognising that the same primitives appear under different names.
5. **Apply the shared responsibility model**: state precisely who secures what at each service model,
   and explain why "the cloud provider handles security" is a dangerous half-truth.
6. **Explain and demonstrate the core cloud-security concepts** — least-privilege IAM, security
   groups/NSGs, object-storage access control and the classic public-bucket misconfiguration, secrets
   management, and audit logging — and articulate why *identity is the new perimeter* and
   *misconfiguration is the top risk*.

---

## Background

### What "cloud computing" actually means

"The cloud" sounds vague, but it has a working definition. The most widely cited one comes from the US
National Institute of Standards and Technology (NIST SP 800-145), and it is worth knowing because it is
precise. Cloud computing is a model for delivering computing resources that has **five essential
characteristics**:

1. **On-demand self-service.** You provision a server, a database or a terabyte of storage yourself,
   through a web console or an API call, in minutes — no phone call to a vendor, no purchase order, no
   waiting for hardware to arrive.
2. **Broad network access.** The resources are reached over the network (usually the internet) from
   anywhere, by laptops, phones and other servers alike.
3. **Resource pooling.** The provider runs a huge shared pool of hardware and slices it up between many
   customers (multi-tenancy). You do not know or care which physical machine your server runs on; the
   provider moves workloads around transparently.
4. **Rapid elasticity.** Capacity scales out and back in quickly — sometimes automatically — to match
   demand. You can go from 2 servers to 200 for a traffic spike and back down an hour later.
5. **Measured service.** Usage is metered (compute-seconds, gigabytes stored, requests served) and you
   pay only for what you use, like electricity. This is the "utility computing" idea.

The mental shift is from **capital expense to operating expense**: instead of buying servers you will
own for five years (and must size for your worst-case peak), you rent exactly what you need, when you
need it, and stop paying when you stop using it. That economic model is *why* the cloud won — but the
same self-service, API-driven, internet-reachable nature is exactly what makes a single wrong setting
able to expose data to the whole world.

A quick vocabulary note: a **region** is a geographic area where a provider has data centres (e.g.
`us-east-1`); an **availability zone** is one or more isolated data centres within a region. Spreading a
system across zones and regions is how cloud systems survive hardware and site failures.

### The service models: IaaS, PaaS, SaaS (and friends)

Cloud services come in layers. The classic three describe *how much of the stack the provider manages
for you* versus how much you manage yourself. Picture the stack of things that have to exist to run an
application, from the building up to the app:

```
   You manage █    Provider manages ░

   On-prem        IaaS           PaaS           SaaS
  (your DC)   (rent servers)  (rent platform)  (rent app)
  ┌────────┐   ┌────────┐     ┌────────┐      ┌────────┐
  │ App/Data│█  │App/Data│█    │App/Data│█     │App/Data│░
  │ Runtime │█  │Runtime │█    │Runtime │░     │Runtime │░
  │ OS      │█  │OS      │█    │OS      │░     │OS      │░
  │ VM/Hyper│█  │VM/Hyper│░    │VM/Hyper│░     │VM/Hyper│░
  │ Servers │█  │Servers │░    │Servers │░     │Servers │░
  │ Storage │█  │Storage │░    │Storage │░     │Storage │░
  │ Network │█  │Network │░    │Network │░     │Network │░
  │ Building│█  │Building│░    │Building│░     │Building│░
  └────────┘   └────────┘     └────────┘      └────────┘
```

- **IaaS — Infrastructure as a Service.** The provider gives you raw building blocks: virtual machines,
  virtual disks, virtual networks. You still install and patch the operating system, the runtime and the
  application. It is the most like running your own servers, just without owning the hardware.
  *Examples:* AWS EC2, Azure Virtual Machines, Google Compute Engine.
- **PaaS — Platform as a Service.** The provider manages the OS and runtime too; you just deploy your
  code (and configure it). You stop thinking about patching the OS. *Examples:* AWS Elastic Beanstalk,
  Azure App Service, Google App Engine, most managed database services.
- **SaaS — Software as a Service.** The provider runs a finished application and you just *use* it
  through a browser or API. You manage nothing but your data and your user accounts. *Examples:*
  Microsoft 365, Google Workspace, Salesforce, Dropbox.

Two newer models sit alongside these:

- **FaaS / serverless — Functions as a Service.** You upload a single function; the provider runs it on
  demand in response to an event (an HTTP request, a file upload, a timer) and bills per invocation.
  There is no server for you to manage or even see — "serverless" means *you* do not manage servers, not
  that none exist. *Examples:* AWS Lambda, Azure Functions, Google Cloud Functions.
- **CaaS — Containers as a Service.** You package your app in a **container** (a lightweight, portable
  bundle of code plus its dependencies — think Docker) and the provider runs and scales it for you,
  often with an orchestrator like Kubernetes. It sits between IaaS and PaaS in how much you manage.
  *Examples:* AWS ECS/EKS/Fargate, Azure AKS, Google GKE.

The further toward SaaS you go, the less you operate — **and the less you are responsible for securing**.
Hold that thought; it is the whole point of the shared responsibility model below.

### The deployment models: public, private, hybrid, multi-cloud

*Service model* is about **what layer** you rent. *Deployment model* is about **where it runs and who
can use it**:

- **Public cloud.** Infrastructure owned and operated by a third-party provider (AWS, Azure, GCP) and
  shared across many customers over the internet. The default meaning of "the cloud". Cheapest and most
  elastic; you trust the provider's multi-tenant isolation.
- **Private cloud.** Cloud-style infrastructure dedicated to a single organisation — either on its own
  premises or hosted. You get the self-service/elastic model but not the shared multi-tenancy. Chosen
  for strict data-sovereignty, regulatory or latency reasons. More control, more cost, less elasticity.
- **Hybrid cloud.** A deliberate mix of private (or on-prem) and public, connected so workloads and data
  can move between them. A common pattern: keep sensitive systems private, burst to public cloud for
  extra capacity ("cloud bursting"), or run legacy systems on-prem while new ones go to public cloud.
- **Multi-cloud.** Using more than one public provider at once (say AWS *and* Azure) — to avoid vendor
  lock-in, use each provider's best services, or meet resilience requirements. Different from hybrid:
  multi-cloud is two public clouds; hybrid is public *plus* private.

```
  Public            Private            Hybrid                 Multi-cloud
  ┌──────────┐      ┌──────────┐       ┌────────┐ ┌───────┐   ┌───────┐ ┌───────┐
  │  AWS /   │      │ Your own │       │On-prem │◀┼▶ Public│   │  AWS  │ │ Azure │
  │ Azure /  │      │ dedicated│       │/private│ │ cloud │   │       │ │       │
  │  GCP     │      │  cloud   │       └────────┘ └───────┘   └───────┘ └───────┘
  │(shared,  │      │(single   │       one org, linked         one org, two
  │ multi-   │      │ tenant)  │       private+public          public providers
  │ tenant)  │      └──────────┘
  └──────────┘
```

### The big three at a glance

Three providers dominate the public cloud: **Amazon Web Services (AWS)**, **Microsoft Azure**, and
**Google Cloud Platform (GCP)**. They compete feature-for-feature, so almost every core capability
exists in all three under a different brand name. Recognising the equivalences is more useful than
memorising any one vendor's catalogue:

| Capability | AWS | Azure | GCP | What it is |
|------------|-----|-------|-----|------------|
| Virtual machines (compute) | EC2 | Virtual Machines | Compute Engine | Rent a server |
| Object storage | S3 | Blob Storage | Cloud Storage | Store files/blobs by key, reached over HTTP |
| Block storage (disks) | EBS | Managed Disks | Persistent Disk | Virtual hard disks for VMs |
| Virtual network | VPC | VNet | VPC | Your own private network in the cloud |
| Identity & access | IAM | Entra ID / RBAC | Cloud IAM | Who can do what to which resource |
| Managed relational DB | RDS | Azure SQL / DB | Cloud SQL | A database the provider operates |
| Serverless functions | Lambda | Functions | Cloud Functions | Run code per-event, no servers |
| Audit logging | CloudTrail | Monitor / Activity Log | Cloud Audit Logs | Record of every API call made |

For the rest of this module and the lab we use **AWS terminology** (S3, IAM, VPC, CloudTrail) because
it is the most common and the lab emulates AWS — but every concept maps directly onto the others.

**Object storage** deserves a special mention because it is where so many breaches happen. Unlike a disk
attached to one server, an object store like **S3** keeps files ("objects") in named containers
("**buckets**") and makes each object reachable by a URL. That convenience — any object can have a web
address — is exactly why a misconfigured bucket can leak millions of records to anyone who guesses or
finds the URL. We return to this repeatedly.

### The shared responsibility model (the most important idea in the module)

The single biggest misconception about the cloud is "I moved to AWS, so Amazon handles my security." The
truth is a **shared responsibility model**: the provider secures *some* things, you secure *others*, and
the line moves depending on the service model. Get the line wrong and you leave a gap nobody is
watching.

The standard framing is **security _of_ the cloud** (the provider's job) versus **security _in_ the
cloud** (your job):

- **The provider is always responsible for the things you cannot touch:** the physical data centres and
  their guards, the host hardware, the hypervisor that isolates tenants, and the core network backbone.
  You can never misconfigure these; the provider does.
- **You are always responsible for your data, and for who can access it.** Classifying your data,
  encrypting it, deciding who gets permissions, and configuring each service correctly is *your* job —
  at every service model. The provider will happily let you make a bucket public; it is not going to
  stop you.

What shifts with the service model is everything *in between* — OS, runtime, platform:

```
 Responsibility by service model   (█ = you,  ░ = provider)

 Layer                 On-prem   IaaS   PaaS   SaaS
 ──────────────────────────────────────────────────
 Data & access control    █       █      █      █     ← ALWAYS you
 Application              █       █      █      ░
 Runtime / middleware     █       █      ░      ░
 Operating system         █       █      ░      ░
 Virtualization / host    █       ░      ░      ░
 Physical / network core  █       ░      ░      ░     ← ALWAYS provider
```

Read it this way:

- **With IaaS** (a rented VM) you still patch the OS, configure the firewall, harden the app — almost
  everything above the hypervisor. An unpatched VM is *your* breach, not Amazon's.
- **With PaaS** the provider patches the OS and runtime, but your application code, its configuration
  and its data permissions are still yours. A SQL-injection bug in your app is still your problem.
- **With SaaS** you manage little more than your accounts and data — but that still matters enormously:
  weak passwords, no MFA, over-shared documents and mis-set permissions are the SaaS breaches.

The through-line: **data and identity are always yours to secure, at every model.** The provider gives
you secure building blocks; whether you assemble them securely is on you. The providers publish their
own versions of this diagram (AWS, Azure and Google all have one) and they agree on the shape.

### Core cloud-security concepts

With the responsibility line clear, here are the controls that live on *your* side of it — the ones you
will actually configure and the ones attackers probe first.

**Identity and Access Management (IAM) and least privilege.** In the cloud, *everything* is an API call,
and every API call is authorised (or denied) by IAM. IAM defines **identities** (users, groups, and —
crucially — **roles** that applications and services assume) and attaches **policies** to them. A policy
is a JSON document listing which **actions** (e.g. `s3:GetObject`) are allowed or denied on which
**resources**. The cardinal rule is **least privilege**: grant each identity only the permissions it
genuinely needs, and no more. The opposite — handing out `"Action": "*"` on `"Resource": "*"` ("do
anything to everything", often called *AdministratorAccess* or a wildcard policy) — is the most common
and most dangerous IAM mistake, because a single leaked key for that identity compromises the entire
account. You will learn to spot exactly this in the lab.

**Security groups and network security groups (NSGs).** Even in the cloud you still control network
reachability. A **security group** (AWS) or **network security group** (Azure) is a virtual, stateful
firewall attached to a resource that says which ports are open to which source addresses. The classic
cloud network mistake is a security group that allows SSH (port 22) or RDP (3389) or a database port
from `0.0.0.0/0` — the entire internet — rather than from a small set of known addresses. Default-deny
inbound, open only what you must, and scope the source as tightly as you can.

**Object-storage access control and the public-bucket problem.** By default, modern object storage is
**private** — only the owning account can read an object. But access can be opened up in several ways:
making objects public via an ACL, attaching a **bucket policy** that allows anonymous (`Principal: "*"`)
reads, or disabling the account's "block public access" guardrail. Every one of these is a legitimate
feature (you *do* sometimes want a public website bucket) and every one is a recurring cause of massive
data leaks when applied to a bucket full of private data. The defences are simple and layered:
**block public access by default**, use **least-privilege bucket policies**, and **encrypt objects at
rest**. The lab has you create this misconfiguration safely on your own machine, prove it exposes data,
then fix it and prove the fix.

**Secrets management.** Cloud apps need credentials — database passwords, API keys, tokens. The wrong
answer is to hard-code them in source, bake them into container images, or paste them into environment
variables committed to Git (leaked keys in public repos are a thriving black market). The right answer is
a dedicated **secrets manager** (AWS Secrets Manager, Azure Key Vault, GCP Secret Manager) that stores
secrets encrypted, controls access with IAM, rotates them, and audits every retrieval. Better still,
use **IAM roles** so a service gets short-lived, automatically-rotated credentials and there is no
long-lived key to leak at all.

**Logging and monitoring.** Because every action is an API call, you can — and must — record them.
**AWS CloudTrail** (and Azure Activity Log, GCP Cloud Audit Logs) captures who called which API, when,
from where, and whether it succeeded. That log is how you detect the attacker who stole a key and is now
enumerating your buckets, and how you reconstruct what happened after an incident. Turn it on in every
region, send it somewhere tamper-resistant, and actually alert on it — an audit log nobody reads catches
nobody.

### Why the cloud changes the security model

Put the pieces together and you can see *why* cloud security feels different from classic network
security:

- **Identity is the new perimeter.** On-prem, security leaned on the network boundary: get inside the
  firewall and you were "trusted". In the cloud there is no single wall — resources are reachable over
  the internet and controlled by IAM. A stolen credential or an over-permissive role *is* the breach;
  there is no inner network to stop it. This is why least privilege, MFA, short-lived credentials and
  identity logging matter more than any firewall.
- **Misconfiguration is the top risk — not exotic exploits.** Year after year, the dominant cause of
  cloud breaches is not a clever zero-day; it is a public bucket, an over-broad IAM policy, a security
  group open to the world, a disabled log, a leaked key. The cloud's self-service, API-driven power
  means a single checkbox or one line of a policy can expose everything. Analysts (including Gartner)
  have long predicted the overwhelming majority of cloud security failures will be the *customer's*
  fault — i.e. on the "you" side of the shared responsibility line — and the breach record bears that
  out.
- **Everything is programmable, so mistakes scale instantly** — but so do fixes. The same APIs that let
  one command expose a thousand buckets let one policy lock them all down, and let tools continuously
  scan your account for drift. Infrastructure-as-code and automated guardrails are the cloud-native
  answer to cloud-native mistakes.

The take-away for a beginner: in the cloud, **getting the configuration and the permissions right *is*
the security work.** The lab is built entirely around making, spotting and fixing exactly these kinds of
mistakes.

---

## Technique walkthroughs

The lab uses **LocalStack**, an open-source emulator that speaks the real AWS APIs on your own machine,
driven by the ordinary **AWS CLI** pointed at `http://localhost:4566`. Nothing reaches real AWS, and the
dummy credentials are fake. An offline, dependency-free Python simulator (`cloudsim.py`) mirrors the same
commands for anyone who cannot run Docker. The command *shapes* below are exactly what you would type
against real AWS — only the `--endpoint-url` differs.

### 1. Point the AWS CLI at the local emulator

**What/why:** the AWS CLI talks to an *endpoint*. By default that is real AWS; we redirect it to
LocalStack so every command is harmless and local. The credentials are deliberately fake.

```bash
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1
alias awslocal='aws --endpoint-url=http://localhost:4566'   # convenience

awslocal s3 ls          # list buckets via the local endpoint (empty at first)
```

Expected: no output and a clean exit (no buckets yet). If you get a connection error, LocalStack is not
running — see the lab setup.

### 2. Create a bucket and upload an object

**What/why:** a **bucket** is a named container; an **object** is a file stored in it under a **key**.
This is the fundamental object-storage operation.

```bash
awslocal s3 mb s3://sec100-lab-bucket                       # make bucket
awslocal s3 cp report.csv s3://sec100-lab-bucket/report.csv # upload (put) an object
awslocal s3 ls s3://sec100-lab-bucket                       # list objects in the bucket
```

```
make_bucket: sec100-lab-bucket
upload: ./report.csv to s3://sec100-lab-bucket/report.csv
2026-12-16 10:00:00       142 report.csv
```

### 3. Read an object back (authenticated)

**What/why:** retrieving the object as the owning account proves it is stored and that *you* can read
it. Contrast this with the anonymous read in the next step.

```bash
awslocal s3 cp s3://sec100-lab-bucket/report.csv -        # '-' streams to stdout
```

The file contents print to your terminal. As the bucket owner you are always allowed; IAM grants the
account owner access to its own resources.

### 4. Reproduce the public-bucket misconfiguration (then prove it)

**What/why:** this is the classic mistake, reproduced safely and locally. Attaching a **bucket policy**
that allows `s3:GetObject` to `Principal: "*"` (everyone, including anonymous users) makes every object
world-readable. You then confirm that an *unauthenticated* request succeeds — which on real AWS would
mean the whole internet can read it.

```bash
# A policy that opens the bucket to the world (THIS IS THE MISTAKE):
cat public-policy.json
# { "Version":"2012-10-17","Statement":[{"Effect":"Allow",
#   "Principal":"*","Action":"s3:GetObject",
#   "Resource":"arn:aws:s3:::sec100-lab-bucket/*"}] }

awslocal s3api put-bucket-policy --bucket sec100-lab-bucket \
    --policy file://public-policy.json

# Now read it WITHOUT credentials, as an anonymous user would:
curl -s http://localhost:4566/sec100-lab-bucket/report.csv
```

The `curl` returns the file contents even though it sent no credentials — the object is exposed. On real
AWS the equivalent URL (`https://sec100-lab-bucket.s3.amazonaws.com/report.csv`) would serve the data to
anyone on earth. That is the entire anatomy of a public-bucket breach.

### 5. Fix the misconfiguration and prove the fix

**What/why:** remediation is to remove the permissive policy and turn on the **block public access**
guardrail, then confirm anonymous access is now denied.

```bash
awslocal s3api delete-bucket-policy --bucket sec100-lab-bucket      # remove the open policy
awslocal s3api put-public-access-block --bucket sec100-lab-bucket \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

curl -s -o /dev/null -w "%{http_code}\n" \
    http://localhost:4566/sec100-lab-bucket/report.csv    # expect 403
```

```
403
```

An `AccessDenied` / HTTP `403` for the anonymous request is the measurable proof the bucket is private
again. Your own authenticated `awslocal s3 cp` still works — you blocked *public* access, not *your*
access.

### 6. Write a restrictive bucket policy

**What/why:** sometimes you *do* need a policy, but it should grant the narrowest access possible — a
specific principal, a specific action, a specific resource — the opposite of `*`.

```bash
cat restrictive-policy.json
# { "Version":"2012-10-17","Statement":[{
#   "Sid":"AllowOneAppReadOnly","Effect":"Allow",
#   "Principal":{"AWS":"arn:aws:iam::000000000000:role/report-reader"},
#   "Action":"s3:GetObject",
#   "Resource":"arn:aws:s3:::sec100-lab-bucket/report.csv" }] }

awslocal s3api put-bucket-policy --bucket sec100-lab-bucket \
    --policy file://restrictive-policy.json
awslocal s3api get-bucket-policy --bucket sec100-lab-bucket   # read it back to confirm
```

Note the contrast with step 4: a named `Principal` (one role, not `*`), one `Action` (not `s3:*`), and
one object as the `Resource` (not the whole bucket `/*`). That is least privilege written down.

### 7. Audit an IAM policy for over-permissive statements

**What/why:** before you trust a policy, read it. The tell-tale signs of an over-permissive statement are
`"Action": "*"` (any action) and `"Resource": "*"` (any resource) with `"Effect": "Allow"`. Spotting
these is a core cloud-security skill, so the lab has you examine a real-looking policy and name the
offending statement.

```bash
cat data/policy.json       # the policy to audit (provided in the lab)
python3 iam_audit.py data/policy.json     # a small analyzer you can write / that is provided in answers
```

```
[FINDING] Statement 'FullAdmin': Effect=Allow Action=* Resource=*  -> OVER-PERMISSIVE (wildcard admin)
[ok]      Statement 'ReadLogs' : scoped to logs:GetLogEvents on one log group
VERDICT: policy grants account-wide administrative access via a wildcard statement.
```

The wildcard `Allow *:*` is the finding. In the real world this is how a single compromised key becomes
a full account takeover, and why security reviews flag wildcard admin grants immediately.

### 8. Check who called what — audit logging

**What/why:** every action above is an API call, and the audit log is your record of them. LocalStack
does not fully emulate CloudTrail, but conceptually this is the command you run on real AWS to answer
"who deleted that bucket policy?".

```bash
# On real AWS (conceptual - CloudTrail must be enabled):
aws cloudtrail lookup-events \
    --lookup-attributes AttributeKey=EventName,AttributeValue=DeleteBucketPolicy
```

The returned events name the identity, time, source IP and outcome of each matching call. Without this
log turned on, an attacker's actions leave no trace — which is why "enable logging everywhere" is a
baseline control, not an optional extra.

---

## Tools reference

| Tool | Job | Key flags / subcommands | One-line example |
|------|-----|-------------------------|------------------|
| `aws s3` | High-level object-storage ops | `mb`, `cp`, `ls`, `rb` | `aws s3 cp f s3://b/f` |
| `aws s3api` | Low-level S3 API (policies, ACLs) | `put-bucket-policy`, `put-public-access-block`, `get-bucket-policy` | `aws s3api get-bucket-policy --bucket b` |
| `aws iam` | Identity & access management | `list-users`, `get-policy`, `simulate-principal-policy` | `aws iam list-attached-user-policies --user-name u` |
| `aws cloudtrail` | Audit-log queries | `lookup-events` | `aws cloudtrail lookup-events ...` |
| `--endpoint-url` | Redirect CLI to a local emulator | — | `aws --endpoint-url=http://localhost:4566 s3 ls` |
| `curl` | Anonymous HTTP request (no creds) | `-s`, `-o`, `-w "%{http_code}"` | `curl -s http://localhost:4566/b/key` |
| `docker compose` | Run the pinned LocalStack container | `up -d`, `down` | `docker compose up -d` |
| `cloudsim.py` | Offline stdlib S3/IAM simulator (lab fallback) | `mb`, `put`, `get`, `set-policy`, `block-public`, `iam-audit` | `python3 cloudsim.py iam-audit data/policy.json` |
| `iam_audit.py` | Flag wildcard/over-permissive statements | `<policy.json>` | `python3 iam_audit.py data/policy.json` |

---

## Common pitfalls

- **"The provider secures everything."** The shared responsibility model says otherwise: your data,
  identities and configuration are always yours to secure. This single misunderstanding is behind most
  cloud breaches.
- **Confusing "serverless" with "no servers / nothing to secure."** Serverless means *you* do not manage
  the servers; the code, its permissions and its data are still your responsibility — and an
  over-permissioned function role is a real attack path.
- **Leaving "block public access" off / using `Principal: "*"` carelessly.** A public bucket is a valid
  feature for a public website and a catastrophe for private data. Block public access by default and
  only open what genuinely must be open.
- **Wildcards in IAM policies (`Action: "*"`, `Resource: "*"`).** Convenient, and the fastest route to a
  total account compromise when a key leaks. Grant least privilege; scope every statement.
- **Hard-coding credentials** in code, images, or Git. Leaked keys in public repos are harvested within
  minutes. Use a secrets manager or, better, IAM roles with short-lived credentials.
- **Security groups open to `0.0.0.0/0`** on admin ports (SSH 22, RDP 3389) or databases. Scope sources
  tightly; default-deny inbound.
- **Assuming no logs are needed because "it's the cloud."** If CloudTrail (or the equivalent) is off, an
  intruder's API calls are invisible and incident response is blind. Enable audit logging everywhere.
- **Testing against real cloud accounts.** Spinning up real resources costs money, risks exposing real
  data, and a mistyped command can leak or delete. This lab stays entirely local for exactly that
  reason.

---

## Detection and mitigation

Cloud security is overwhelmingly about configuration hygiene and identity. Map each risk above to its
control:

- **Enforce least privilege IAM.** Start from zero permissions and add only what is needed; prefer roles
  over long-lived user keys; require MFA on humans; review policies for wildcards. Tools like IAM Access
  Analyzer and `aws iam simulate-principal-policy` test what a principal can actually do.
- **Block public access by default.** Turn on account- and bucket-level "block public access"; treat any
  public bucket as an exception that needs justification. Automated scanners (open-source tools such as
  Prowler and ScoutSuite, or the providers' own Security Hub / Defender for Cloud / Security Command
  Centre) continuously flag public buckets and over-broad policies.
- **Encrypt data at rest and in transit.** Enable default encryption on storage and databases
  (provider-managed keys are a one-click baseline; customer-managed keys for stricter control), and
  require TLS for access.
- **Manage secrets properly.** Store credentials in a secrets manager with IAM-controlled access and
  rotation; scan repositories and images for leaked keys; prefer role-based short-lived credentials so
  there is nothing long-lived to steal.
- **Lock down the network layer.** Default-deny security groups/NSGs, scope sources to known ranges, keep
  databases off the public internet, and segment with private subnets.
- **Turn on and monitor audit logs.** Enable CloudTrail / Activity Log / Cloud Audit Logs in every
  region, protect them from tampering, and alert on high-risk events (policy changes, new admin grants,
  public-access changes, root/admin logins). The log is both your detection and your post-incident
  record.
- **Use guardrails and infrastructure-as-code.** Service Control Policies, config rules and
  policy-as-code catch drift automatically; defining infrastructure in code (Terraform, CloudFormation)
  makes configuration reviewable and repeatable rather than click-by-click and error-prone.

The attacker's cloud playbook (harvest a leaked key, enumerate permissions, find a public bucket or an
over-broad role, pivot) and the defender's hygiene (least privilege, block public access, encrypt,
log, scan) are the same knowledge pointed in opposite directions — the theme of Module 22.

---

## Key takeaways

- **Cloud computing** is defined by five characteristics: on-demand self-service, broad network access,
  resource pooling, rapid elasticity, and measured (pay-per-use) service. It trades capital expense for
  operating expense — and trades a network perimeter for an identity one.
- **Service models** describe how much the provider manages: **IaaS** (rent servers), **PaaS** (rent a
  platform), **SaaS** (rent an app), plus **FaaS/serverless** (rent per-event execution) and **CaaS**
  (run containers). The more the provider manages, the less you must secure.
- **Deployment models**: **public** (shared, third-party), **private** (single-tenant, dedicated),
  **hybrid** (private + public linked), **multi-cloud** (two or more public providers).
- The **big three** — AWS, Azure, GCP — offer the same core primitives under different names: compute,
  object/block storage, VPC networking, IAM, managed databases, serverless, audit logging.
- The **shared responsibility model** is the key idea: the provider secures *of* the cloud (physical,
  host, hypervisor, backbone); you secure *in* the cloud. **Your data and who can access it are always
  your responsibility, at every service model.**
- **Core cloud-security controls**: least-privilege **IAM** (no wildcards), **security groups/NSGs**
  (default-deny, tight sources), **object-storage access control** (block public access; beware the
  public-bucket leak), **secrets management**, and **audit logging** (CloudTrail et al.).
- The cloud changes the security model because **identity is the new perimeter** and **misconfiguration
  — not exotic exploits — is the top risk.** Getting the permissions and configuration right *is* the
  security work.
- **Best practices to remember:** honour shared responsibility, enforce least-privilege IAM, block
  public access by default, encrypt at rest and in transit, and turn on logging and monitoring.

---

## Further reading

Public references only:

- NIST SP 800-145 — *The NIST Definition of Cloud Computing*:
  <https://csrc.nist.gov/pubs/sp/800/145/final>
- NIST SP 800-144 — *Guidelines on Security and Privacy in Public Cloud Computing*:
  <https://csrc.nist.gov/pubs/sp/800/144/final>
- AWS Shared Responsibility Model: <https://aws.amazon.com/compliance/shared-responsibility-model/>
- Microsoft — Shared responsibility in the cloud:
  <https://learn.microsoft.com/azure/security/fundamentals/shared-responsibility>
- Google Cloud — Shared responsibility and shared fate:
  <https://cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate>
- AWS IAM best practices: <https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html>
- Amazon S3 — blocking public access: <https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html>
- CIS Benchmarks (AWS / Azure / GCP Foundations): <https://www.cisecurity.org/cis-benchmarks>
- OWASP Cloud-Native / Cloud security guidance: <https://owasp.org/www-project-cloud-native-application-security-top-10/>
- Cloud Security Alliance — *Top Threats to Cloud Computing*: <https://cloudsecurityalliance.org/research/top-threats>
- LocalStack documentation (used by this lab): <https://docs.localstack.cloud/>
- MITRE ATT&CK Cloud matrix — relevant techniques: *Valid Accounts: Cloud Accounts* (T1078.004),
  *Data from Cloud Storage* (T1530), *Unsecured Credentials* (T1552), *Cloud Infrastructure Discovery*
  (T1580): <https://attack.mitre.org/matrices/enterprise/cloud/>
</content>
