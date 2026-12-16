# Cloud Architecture Fundamentals

Course: SEC-100 (Cybersecurity Essentials) · Module 37 · Level 100 (OSCC-SEC)

**Official description:** *Learn foundational cloud computing and cloud-native application architecture
concepts and apply them in an AWS lab environment.*

Module 13 defined what the cloud *is* (the service and deployment models, the shared responsibility
line, the core security controls). Module 22 looked at it through an attacker's eyes. This module is
about the part in between: **how you put the building blocks together into a system that is secure by
design.** A cloud account is a box of parts — networks, subnets, firewalls, load balancers, servers,
containers, databases, buckets, identities. Any of them can be assembled into something resilient and
tightly locked down, or into something that leaks data the day it goes live. The difference is
architecture: the deliberate choices about what sits where, what can talk to what, who can do what, and
what is written down so it can be reviewed.

The headline fact from Module 13 still rules everything here: in the cloud, **misconfiguration — not
exotic exploits — is the number-one cause of breaches, and identity is the new perimeter.** Good
architecture is simply the discipline of making the secure configuration the *default* and the insecure
one *hard to create by accident*. We will build up the vocabulary of cloud building blocks, learn the
well-architected security design principles, walk through the reference patterns every cloud engineer
should recognise (the multi-tier web app, the public/private subnet split, the bastion host, the
landing zone), meet infrastructure-as-code and policy-as-code at an awareness level, and finish with
the cloud-native security services that watch an account for you.

Everything is **vendor-neutral with AWS-style examples**, because AWS terminology (VPC, EC2, S3, IAM,
KMS) is the most widely used and it maps directly onto Azure and GCP. The lab is a **design-and-review
exercise that runs entirely on your own machine** — you read a fictional architecture and its
infrastructure-as-code, find the security mistakes planted in it, redesign it securely, and verify your
fix with a small offline checker. **No real cloud account, no credentials, no charges, nothing that
leaves your laptop.**

---

## Learning objectives

By the end of this module you will be able to:

1. **Name the core cloud building blocks** — regions and availability zones, the virtual network
   (VPC/VNet) with subnets and route tables, security groups and network ACLs, load balancers, the
   compute options (VMs, containers, serverless), managed data stores and object storage — and explain
   how they combine into an architecture.
2. **Apply the well-architected security design principles**: identity as the perimeter, least-privilege
   IAM with roles, network segmentation, encryption at rest and in transit with a key-management
   service, secrets management, logging and monitoring baked in, and immutable infrastructure.
3. **Recognise and draw the standard reference patterns**: the multi-tier web application, the
   public/private subnet split, the bastion/jump-host design, and the hub-and-spoke landing zone.
4. **Explain infrastructure-as-code and policy-as-code** at an awareness level — why defining
   infrastructure in Terraform or CloudFormation and enforcing guardrails with policy-as-code makes a
   design reviewable, repeatable, and hard to drift.
5. **Review a cloud design and its IaC for security misconfigurations** — a database in a public subnet,
   a security group open to `0.0.0.0/0`, an unencrypted bucket, an over-broad IAM role — state the risk
   of each, and propose the corrected, least-privilege design.
6. **Describe the cloud-native security services** (cloud security posture management, config/compliance
   rules, threat-detection services) that continuously watch an account for exactly these mistakes.

---

## Background

### The building blocks, bottom to top

A cloud architecture is assembled from a standard set of primitives. They appear in every provider under
different brand names; learn the concept and the names follow. We use AWS names, with the Azure/GCP
equivalent in brackets the first time.

**Regions and availability zones.** A **region** (e.g. `us-east-1`) is a geographic area with a cluster
of data centres; an **availability zone (AZ)** is one or more physically isolated data centres within a
region, with independent power and networking. The first architectural decision is almost always:
*spread the system across at least two AZs* so a single data-centre failure does not take you down. For
disaster recovery or data-residency rules you may also design across multiple **regions**. High
availability is an architecture property — you get it by placing redundant copies in different zones,
not by ticking a box.

**The virtual network — VPC [Azure VNet, GCP VPC].** Your own private, isolated network inside the
provider's cloud, defined by an IP range (a CIDR block such as `10.0.0.0/16`). Nothing outside it can
reach inside unless you explicitly allow it. The VPC is the canvas every other resource is placed on,
and the single most important unit of network isolation.

**Subnets and route tables.** A VPC is divided into **subnets**, each a slice of the IP range tied to
one AZ. The crucial distinction is **public vs private**:

- A **public subnet** has a route to an **internet gateway**, so resources in it can have public IPs and
  be reached from (and reach) the internet. This is where internet-facing things live: load balancers,
  a bastion host, a NAT gateway.
- A **private subnet** has *no* direct route to the internet gateway. Resources in it can reach *out* to
  the internet only through a **NAT gateway** that lives in a public subnet, and nothing on the internet
  can reach *in* to them directly. This is where your application servers and databases belong.

A **route table** is the set of rules that says "traffic for this destination goes out that gateway". It
is what actually makes a subnet public or private. Getting the public/private split right is the
backbone of a secure cloud network.

**Security groups and network ACLs — the two firewalls.**

- A **security group (SG)** [Azure NSG] is a *stateful* virtual firewall attached to a resource (an
  instance, a database, a load balancer). It lists which ports accept traffic from which sources.
  Stateful means if you allow a request in, the reply is allowed out automatically. SGs are the primary,
  fine-grained control, and they can reference *other security groups* as the source — e.g. "the
  database SG accepts port 5432 only from the app-server SG", which is tighter and more maintainable
  than naming IP ranges.
- A **network ACL (NACL)** is a *stateless* firewall at the subnet boundary — a coarse second layer that
  allows or denies ranges of traffic entering or leaving a whole subnet. Because it is stateless you must
  allow both directions explicitly. NACLs are a backstop; SGs do the day-to-day work.

The classic network mistake, as Module 13 stressed, is a security group allowing SSH (22), RDP (3389) or
a database port from `0.0.0.0/0` — the whole internet.

**Load balancers.** A **load balancer** [Azure Load Balancer / Application Gateway, GCP Cloud Load
Balancing] sits in the public subnets and spreads incoming traffic across many backend servers in the
private subnets. It is both a resilience tool (one server dying is invisible to users) and a security
boundary (it is the only thing exposed to the internet; it terminates TLS and can sit behind a web
application firewall). A good design exposes *only* the load balancer, never the application servers
directly.

**Compute options — VMs, containers, serverless.** How you run code is an architectural choice with
security consequences:

- **Virtual machines** [EC2 / Azure VM / GCE] — you get a whole OS to run anything, and you own patching,
  hardening and the host firewall. Most control, most responsibility.
- **Containers** [ECS/EKS/Fargate, AKS, GKE] — your app packaged with its dependencies, run and scaled by
  the platform. You secure the image and its configuration; the platform handles more of the host.
- **Serverless / functions** [Lambda, Azure Functions, Cloud Functions] — you upload a function and the
  provider runs it per-event. No server to patch, but the function's **execution role** (its IAM
  permissions) is now the thing to get right — an over-permissioned function role is a real attack path.

The rule of thumb: the more the platform manages, the less you must secure — but *identity and
configuration are always yours* (the shared responsibility line from Module 13).

**Managed data stores.** A **managed relational database** [RDS, Azure SQL, Cloud SQL] or NoSQL store
[DynamoDB, Cosmos DB, Firestore] is one the provider operates — it patches and backs up the engine, but
*you* decide where it sits (private subnet, always), whether it is encrypted, whether it is reachable
from the internet, and who may connect. A database should never be in a public subnet and never be
"publicly accessible".

**Object storage.** **S3** [Azure Blob, GCP Cloud Storage] stores files ("objects") in "buckets",
reachable by URL. As Module 13 showed, the public-bucket leak is the signature cloud breach. In
architecture terms: object storage is a *global* service that lives outside your VPC, so network
controls do not protect it — only its own access controls (block public access, bucket policy,
encryption) do. Treat every bucket as private by default.

Here is how the pieces fit together in the pattern you will see most often — the multi-tier web app:

```
                         Internet
                             │
                     ┌───────▼────────┐
                     │  Load Balancer │   public subnets (one per AZ)
                     │   (TLS, WAF)   │   + bastion host, NAT gateway
                     └───────┬────────┘
            ┌────────────────┼────────────────┐
     ┌──────▼──────┐                    ┌──────▼──────┐
     │  App server │  private app       │  App server │   private app subnets
     │   (AZ a)    │  subnets           │   (AZ b)    │   (no inbound internet)
     └──────┬──────┘                    └──────┬──────┘
            └────────────────┬────────────────┘
                     ┌────────▼────────┐
                     │  Managed DB     │   private data subnets
                     │ (encrypted,     │   (reachable ONLY from the
                     │  multi-AZ)      │    app-server security group)
                     └─────────────────┘

     Object storage (S3) ── outside the VPC, private by default,
                            reached by the app via an IAM role + encryption
```

Read the flow: the internet reaches **only** the load balancer; the load balancer reaches the app
servers; the app servers reach the database and the bucket. Each hop is allowed by a tightly scoped
security group, and each tier sits in its own subnet. That layered, "only the next tier can talk to me"
design is **network segmentation**, and it is the heart of secure cloud architecture.

### Well-architected security design principles

Every major provider publishes a "well-architected framework" with a security pillar, and they agree on
the same handful of principles. These are the design rules you apply to the building blocks above.

**1. Identity is the perimeter — build on least-privilege IAM and roles.** There is no castle wall in the
cloud; every action is an authenticated, authorised API call. So the foundational control is
**identity**. Grant every identity only the permissions it genuinely needs (**least privilege**), and
prefer **roles** over long-lived user keys. A role is a set of permissions that a service *assumes* to
get short-lived, automatically-rotated credentials — so there is no permanent key to leak. The app
server runs *as a role* that can read one bucket and talk to one database, and nothing more. The
opposite — a role with `"Action": "*"` on `"Resource": "*"` ("do anything to everything") — means one
compromised server is a full account takeover.

**2. Network segmentation and defence in depth.** Do not rely on any single control. Put resources in the
narrowest subnet that works (databases private, never public), scope every security group to the
smallest source (prefer referencing another SG over an IP range), expose only the load balancer, and let
NACLs backstop the subnet boundary. If one layer is misconfigured, the next still contains the blast
radius. The goal is that *compromising the web tier does not hand over the database*.

**3. Encryption at rest and in transit, with a key-management service (KMS).** Encrypt data wherever it
rests — databases, disks, buckets, backups — and wherever it moves — require TLS for every connection. A
**key-management service (KMS)** [AWS KMS, Azure Key Vault, Cloud KMS] centrally creates, stores,
rotates and controls access to the encryption keys, and logs every use of a key. Encryption turns a
stolen disk or a leaked backup into useless ciphertext, and KMS makes "who can decrypt this?" an IAM
decision you can audit. Provider-managed keys are a one-click baseline; customer-managed KMS keys give
you tighter control and rotation.

**4. Secrets management.** Applications need database passwords, API keys and tokens. Never hard-code them
in source, bake them into container images, or commit them to Git. Store them in a dedicated **secrets
manager** [AWS Secrets Manager, Azure Key Vault, GCP Secret Manager] that encrypts them, controls access
by IAM, rotates them, and audits every retrieval — and have the app fetch them at runtime *using its
role*. Better still, use IAM roles so there is no long-lived secret at all.

**5. Logging and monitoring, baked in from the start.** Because every action is an API call, you can and
must record them. Turn on the **audit log** [CloudTrail, Azure Monitor/Activity Log, Cloud Audit Logs]
in every region, send it somewhere tamper-resistant, and alert on high-risk events (new admin grants,
public-access changes, root logins). Logging is not a bolt-on; it is designed into the account from day
one, because an attacker's actions are invisible without it.

**6. Immutable infrastructure.** Rather than logging into servers to patch and tweak them (so they drift
into unique, undocumented "snowflakes"), you **replace** them: build a new, patched image, deploy it, and
destroy the old one. Servers become disposable and identical. This shrinks the attack surface (no SSH
needed, so no SSH to expose), makes every change reviewable (it is a new image, not a live edit), and
makes recovery trivial (redeploy from the known-good image). Immutable infrastructure is why the bastion
host and SSH access in the diagram above are increasingly *optional* in modern designs.

### Reference patterns worth recognising

Architecture is largely the reuse of proven patterns. Four show up constantly.

**The public/private subnet split.** The foundation of every VPC design: internet-facing resources (load
balancer, bastion, NAT) go in public subnets; everything else (app servers, databases, caches) goes in
private subnets with no inbound route from the internet. If you remember one thing about cloud networking,
it is *databases belong in private subnets.*

**The multi-tier web application** (drawn above). Three tiers — web/load-balancer, application, data —
each in its own subnet tier across at least two AZs, each guarded by its own security group that admits
traffic only from the tier in front of it. This is the default shape of a secure web workload.

**The bastion / jump host.** When engineers genuinely need to reach private servers (for maintenance),
you do *not* open SSH to the world. Instead you place a single hardened **bastion host** (jump box) in a
public subnet, allow SSH to it only from known office/VPN addresses, and allow SSH to the private servers
*only from the bastion's security group*. All administrative access funnels through one logged,
monitored, tightly scoped door. (Modern alternatives — session-manager services and VPNs — remove even
the bastion, but the pattern is the thing to understand.)

**The hub-and-spoke landing zone.** As an organisation grows past one account, the recommended pattern is
a **landing zone**: a pre-built, multi-account structure with a central **hub** (shared services:
logging, networking, security tooling, identity) and **spoke** accounts for each team or environment
(dev, test, prod), all governed by organisation-wide **guardrails** (service control policies that, for
example, forbid disabling CloudTrail or creating public buckets anywhere). The landing zone makes
"secure by default" an organisational property: every new account is born inside the guardrails. AWS
Control Tower, Azure Landing Zones and the GCP enterprise foundation blueprint all implement this idea.

```
                 ┌───────────────────────────┐
                 │        HUB account        │
                 │  central logging, identity│
                 │  network, security tools  │
                 └───────────┬───────────────┘
            guardrails (org-wide policies) apply to all
       ┌───────────┬─────────┴─────────┬───────────┐
  ┌────▼────┐ ┌────▼────┐         ┌────▼────┐ ┌────▼────┐
  │  dev    │ │  test   │         │  prod   │ │ sandbox │   spoke accounts
  │ account │ │ account │         │ account │ │ account │
  └─────────┘ └─────────┘         └─────────┘ └─────────┘
```

### Infrastructure as code and policy as code (awareness level)

Clicking resources together in a web console is fine for learning and fatal for production: it is not
repeatable, not reviewable, and drifts over time as people make undocumented changes. The cloud-native
answer is **infrastructure as code (IaC)** — you *describe* the whole architecture in a text file and a
tool builds it.

- **Terraform** (HashiCorp, multi-cloud) uses a declarative language (HCL) to describe resources; `terraform plan` shows exactly what will change before `terraform apply` makes it so.
- **CloudFormation** (AWS) and **ARM/Bicep** (Azure) and **Deployment Manager** (GCP) are the providers'
  native equivalents, usually in JSON or YAML.

A tiny Terraform-style snippet, just to recognise the shape:

```hcl
resource "aws_db_instance" "app_db" {
  engine               = "postgres"
  storage_encrypted    = true          # encryption at rest — on
  publicly_accessible  = false         # never reachable from the internet
  db_subnet_group_name = "private-data-subnets"
  vpc_security_group_ids = [aws_security_group.db.id]
}

resource "aws_security_group_rule" "db_from_app_only" {
  type                     = "ingress"
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.app.id   # app tier only, not 0.0.0.0/0
}
```

Because the architecture is now *text*, it gets the same treatment as application code: version control,
peer review in a pull request, and automated checks. That last part is **policy as code** — you write
rules ("no security group may allow 22 from `0.0.0.0/0`", "every bucket must have encryption and block
public access", "no IAM policy may use `Action: *` with `Resource: *`") as machine-checkable code, and a
tool fails the build if the proposed infrastructure violates them. Tools include Open Policy Agent (OPA)
/ Rego, `tfsec`, `checkov`, `terrascan`, and the providers' own guardrails (Service Control Policies, AWS
Config rules). The idea is simple and powerful: **the insecure configuration never reaches production
because the pipeline rejects it.** Your lab's `check.py` is a miniature, hand-written policy-as-code
engine that enforces exactly these rules against a design file.

### Shared responsibility, recapped for architecture

Module 13 established the shared responsibility model; here is what it means specifically for the
architect. The provider secures *of* the cloud — the physical data centres, the host hardware, the
hypervisor, the network backbone, and the correct functioning of the managed services. **You secure *in*
the cloud — and architecture is where you do it.** Choosing to put the database in a private subnet,
scoping the security groups, turning on encryption and KMS, writing least-privilege roles, enabling
logging, and defining it all in reviewable IaC are *your* responsibilities, at every service model. The
provider gives you secure building blocks and the controls to assemble them safely; whether your
architecture actually *is* safe is on you. The more managed the service (VM → container → serverless →
SaaS), the more of the stack the provider handles — but the configuration and the identities are always
yours.

### Cloud-native security services

Finally, the cloud watches itself — if you turn the watchers on. Three categories, conceptually:

- **Cloud Security Posture Management (CSPM).** Tools that continuously scan your account's
  *configuration* against best practice and flag drift: public buckets, unencrypted volumes, open
  security groups, over-broad IAM, disabled logging. Examples: AWS Security Hub, Azure Defender for
  Cloud, GCP Security Command Center, and open-source scanners such as Prowler and ScoutSuite. CSPM is
  automated, continuous architecture review — the always-on version of the lab you are about to do.
- **Config / compliance rules.** Services like **AWS Config** (and Azure Policy, GCP's Organization
  Policy) record every resource's configuration over time and evaluate it against rules, so you can both
  detect a violation *and* see when and by whom it was introduced, and optionally auto-remediate.
- **Threat detection.** Services like **Amazon GuardDuty** (Azure's Microsoft Defender threat detection,
  GCP's Security Command Center threat detection) analyse the audit logs, DNS and network flow data with
  machine learning to spot *behaviour* that signals compromise — a credential used from an unusual
  country, an instance talking to a known-bad IP, reconnaissance API patterns. Where CSPM finds bad
  *configuration*, threat detection finds bad *activity*.

Designed together — CSPM for posture, Config for change tracking and compliance, threat detection for
behaviour, all feeding central logging in the landing-zone hub — these services turn a cloud account
from something you hope is configured correctly into something that tells you the moment it is not.

---

## Technique walkthroughs

The lab is a **design-and-review exercise**: no cloud account, no emulator, no network calls. You read a
fictional company's architecture and its infrastructure-as-code (a Terraform-plan-style JSON file,
`infra.json`), find the planted security mistakes, redesign it securely, and verify your work with a
stdlib policy-checker (`check.py`). This mirrors exactly what a cloud security engineer does in a pull
request review. The techniques below are the *method* of that review.

### 1. Map the architecture before judging it

**What/why:** you cannot spot a misconfiguration until you understand the intended design. First pass:
draw the VPC, its subnets (which are public, which private), what resource sits in each subnet, and the
data flow (who talks to whom). This is the "map" half of "map then review".

From `infra.json` you read the structure: a VPC, a set of subnets each flagged `public: true/false`,
security groups with ingress rules, instances and databases each pinned to a subnet, buckets, IAM roles,
and a logging setting. Sketch it as a diagram like the multi-tier one above.

```
Expected mental model after mapping (vulnerable version):
  public subnet  -> web server (ok), AND database (WRONG — DB must be private)
  web-sg         -> allows 443 from 0.0.0.0/0 (ok) AND 22 from 0.0.0.0/0 (WRONG)
  db-sg          -> allows 5432 from 0.0.0.0/0 (WRONG — whole internet to the DB)
  app bucket     -> encryption none, block-public off (WRONG)
  app IAM role   -> Action:* Resource:* (WRONG — wildcard admin)
  logging        -> disabled (WRONG)
```

### 2. Identify each misconfiguration and name its risk

**What/why:** for each finding, state *what* is wrong and *what an attacker gains* from it. "The risk"
is the part that turns a checklist into security reasoning. Work through the design against the
well-architected principles:

- **Database in a public subnet / publicly accessible** → it is reachable from the internet; attackers
  can brute-force credentials or exploit the DB engine directly. *Risk: direct data theft, bypassing
  every app-layer control.*
- **Security group `22/0.0.0.0/0`** → SSH open to the entire internet invites credential-stuffing and
  exploitation of the SSH service. *Risk: remote server compromise.*
- **Security group `5432/0.0.0.0/0`** → the database port open to the world. *Risk: direct database
  attack, as above, at the network layer.*
- **Unencrypted bucket + block-public-access off** → data is readable if the bucket is ever made public,
  and at rest it is plaintext. *Risk: the classic public-bucket leak plus plaintext-at-rest exposure.*
- **IAM role with `Action:* Resource:*`** → any server using it can do anything in the account. *Risk:
  one compromised server = full account takeover.*
- **Logging disabled** → no record of any of the above being exploited. *Risk: blind incident response,
  no detection.*

Record each as a line in `findings.txt`. Naming the risk, not just the setting, is the skill.

### 3. Run the policy-checker to confirm (and to learn the pattern)

**What/why:** a policy-as-code checker encodes exactly these rules so the review is automatic and
repeatable. Run it against the vulnerable file and read how a machine expresses each finding:

```bash
python3 -I check.py infra.json
```

```
[FAIL] data-store-placement : database 'app-db' is in PUBLIC subnet 'public-a' (and publicly_accessible=true)
[FAIL] admin-port-exposure  : security group 'web-sg' allows port 22 from 0.0.0.0/0
[FAIL] db-port-exposure     : security group 'db-sg' allows port 5432 from 0.0.0.0/0
[FAIL] bucket-encryption    : bucket 'app-assets' has encryption=none
[FAIL] bucket-public-access : bucket 'app-assets' has block_public_access=false
[FAIL] iam-least-privilege  : role 'app-role' statement grants Action=* on Resource=*
[FAIL] audit-logging        : CloudTrail/audit logging is disabled

Result: 7 of 7 checks FAILED. No marker emitted until the design passes.
```

The checker never tells you *how* to fix anything — it only states the rule each piece of the design
breaks. That is policy-as-code: the pipeline refuses the insecure design.

### 4. Redesign securely and apply least privilege

**What/why:** turn each finding into its corrected design decision, producing a fixed `infra.json`. The
corrections *are* the well-architected principles made concrete:

- Move `app-db` into a **private data subnet** and set `publicly_accessible: false` and
  `encrypted: true`. (segmentation + encryption)
- In `web-sg`, keep `443` from `0.0.0.0/0` (a public website is meant to be reached) but remove `22`
  from the world — scope SSH to the **bastion** security group or a known admin CIDR, or drop it
  entirely in favour of immutable infrastructure. (segmentation, least exposure)
- In `db-sg`, allow `5432` **only from the app-server security group**, never `0.0.0.0/0`. (segmentation)
- On the bucket, set `encryption` to `aws:kms` (or at least `AES256`) and `block_public_access: true`.
  (encryption + object-storage access control)
- Rewrite `app-role` to the specific actions on the specific resources it needs — e.g.
  `s3:GetObject` on one bucket ARN — with no `*`. (least privilege)
- Set logging enabled. (logging baked in)

### 5. Verify the fix — the checker passes and emits the marker

**What/why:** a corrected design must pass every policy. Re-run the checker against your fixed file:

```bash
python3 -I check.py infra-fixed.json
```

```
[PASS] data-store-placement : no database in a public subnet; none publicly accessible
[PASS] admin-port-exposure  : no SSH/RDP open to 0.0.0.0/0
[PASS] db-port-exposure     : no database port open to 0.0.0.0/0
[PASS] bucket-encryption    : all buckets encrypted
[PASS] bucket-public-access : all buckets block public access
[PASS] iam-least-privilege  : no wildcard admin statements
[PASS] audit-logging        : audit logging enabled

Result: ALL 7 checks PASSED.
MARKER: SEC100{landing_zone_hardened}
```

The marker is emitted *only* when every rule passes — the same gate a real policy-as-code pipeline
applies before letting infrastructure deploy. Recovering it is the measurable success condition.

### 6. Design from a requirement (greenfield)

**What/why:** reviewing an existing design is one skill; producing a secure one from a plain-English
requirement is the other. Given "a public web app with a private database, reachable only through a load
balancer, admin access for engineers, highly available", you should be able to lay out: two AZs; public
subnets with the load balancer (and bastion/NAT); private app subnets for the servers; private data
subnets for the database; security groups that chain LB → app → DB; encryption and KMS on the data; an
IAM role per tier; logging on. The lab has you write this design down and (optionally) express it as an
`infra.json` the checker accepts.

---

## Tools reference

These are the concepts and tools referenced in this module. The lab itself needs only Python 3 (standard
library) — everything runs offline.

| Tool / service | Job | One-line note |
|----------------|-----|---------------|
| VPC / VNet | Isolated virtual network | The canvas; defined by a CIDR such as `10.0.0.0/16` |
| Subnet + route table | Network segmentation | Public = route to internet gateway; private = no inbound internet |
| Security group (NSG) | Stateful per-resource firewall | Can source from another SG — `db-sg` allows 5432 from `app-sg` only |
| Network ACL | Stateless subnet firewall | Coarse backstop; allow both directions |
| Load balancer | Spread + front traffic | The only thing internet-facing; terminates TLS |
| KMS / Key Vault | Manage encryption keys | Central create/rotate/audit; "who can decrypt" becomes IAM |
| Secrets manager | Store app credentials | Encrypted, IAM-controlled, rotated; app fetches via its role |
| IAM role | Short-lived scoped identity | Prefer over long-lived keys; scope to least privilege |
| CloudTrail / audit log | Record every API call | Turn on in every region; alert on high-risk events |
| Terraform / CloudFormation | Infrastructure as code | Describe infra as reviewable text; `plan` then `apply` |
| OPA, tfsec, checkov, AWS Config | Policy as code / guardrails | Fail the build on an insecure design |
| CSPM (Security Hub, Prowler) | Continuous posture scanning | Always-on config review |
| GuardDuty / threat detection | Behavioural compromise detection | Finds bad *activity*, not just bad config |
| `check.py` (this lab) | Mini policy-as-code checker | Flags the planted misconfigs; emits marker when fixed |

---

## Common pitfalls

- **Putting a database (or any data store) in a public subnet / marking it publicly accessible.** Data
  stores belong in private subnets, reachable only from the app tier. This is the single most dangerous
  placement error.
- **`0.0.0.0/0` on admin or database ports.** SSH (22), RDP (3389) and DB ports (5432/3306/1433) open to
  the whole internet are the classic security-group mistakes. Scope sources tightly — ideally reference
  the SG of the only tier that should connect.
- **Exposing application servers directly to the internet** instead of only the load balancer. The LB
  (optionally behind a WAF) should be the sole public entry point.
- **Leaving encryption off** on databases, disks, backups or buckets, or forgetting TLS in transit.
  Encryption-at-rest is usually one flag; there is no excuse to skip it.
- **Wildcard IAM (`Action:*`, `Resource:*`).** Convenient and catastrophic — one compromised workload
  becomes a full account takeover. Scope every statement.
- **Block-public-access off on buckets.** Treat every bucket as private by default; a public bucket is an
  explicit, justified exception.
- **No logging / logging as an afterthought.** Enable audit logging from day one, in every region, to a
  tamper-resistant destination — otherwise an incident is invisible.
- **Click-ops instead of IaC.** Hand-built infrastructure is unreviewable and drifts. Define it in code,
  review it in a pull request, and gate it with policy-as-code.
- **Treating "serverless/managed" as "nothing to secure".** The execution role, the configuration and the
  data are still yours. Managed shifts *some* responsibility, never all of it.
- **Testing against a real cloud account.** Real resources cost money and a mistyped command can expose
  real data. This lab stays entirely local for exactly that reason.

---

## Detection and mitigation

Secure cloud architecture is the discipline of making the correct configuration the default and the
insecure one hard to create. Map each risk to its design-level control:

- **Enforce least-privilege IAM and prefer roles.** Start from zero permissions and add only what is
  needed; use roles for short-lived credentials; require MFA on humans; forbid wildcard admin. Test with
  IAM Access Analyzer and policy simulators.
- **Segment the network.** Public/private subnet split; databases always private and never publicly
  accessible; expose only the load balancer; scope security groups to the smallest source and prefer
  SG-to-SG references; backstop with NACLs. Compromising one tier must not hand over the next.
- **Encrypt at rest and in transit with KMS.** Enable default encryption on storage, databases and
  backups; require TLS; manage keys in a KMS with IAM-controlled, audited access and rotation.
- **Manage secrets properly.** Store credentials in a secrets manager with IAM-controlled access and
  rotation; let apps fetch them via their role; scan code and images for leaked keys; prefer role-based
  short-lived credentials so there is nothing long-lived to steal.
- **Bake in logging and monitoring.** Turn on audit logging (CloudTrail et al.) in every region, protect
  it from tampering in the landing-zone hub, and alert on high-risk events (policy changes, new admin
  grants, public-access changes, root logins).
- **Use IaC guardrails and policy-as-code.** Define infrastructure as reviewable code; enforce rules
  (no open admin ports, no public buckets, no wildcard IAM, encryption required) with policy-as-code
  (OPA, tfsec, checkov) and organisation guardrails (Service Control Policies, AWS Config) so an insecure
  design is rejected *before* it deploys.
- **Run CSPM and centralise logging in a landing zone.** Continuously scan posture (Security Hub,
  Prowler, Defender for Cloud, Security Command Center), track configuration change with Config/Policy,
  and detect bad behaviour with GuardDuty-style threat detection — all feeding a central hub account so
  "secure by default" is an organisational property, not a per-engineer hope.
- **Prefer immutable infrastructure.** Replace servers rather than editing them; this removes the need
  for SSH (and the bastion), makes every change reviewable, and makes recovery a redeploy.

The defender's architecture (segment, least privilege, encrypt, log, guardrails, CSPM) and the
attacker's playbook from Module 22 (find the public bucket, the open port, the over-broad role, the
disabled log) are the same knowledge pointed in opposite directions. Good architecture removes the
attacker's targets before they go looking.

---

## Key takeaways

- **Architecture is assembly.** The cloud gives you building blocks — regions/AZs, VPC, public/private
  subnets + route tables, security groups + NACLs, load balancers, compute (VM/container/serverless),
  managed data stores, object storage. Security comes from *how you combine them*, not from any one
  product.
- **The multi-tier pattern is the default shape:** load balancer in public subnets as the only internet
  entry point; app servers in private subnets; database in private data subnets reachable only from the
  app tier; spread across at least two AZs. Databases belong in private subnets — always.
- **Well-architected security principles:** identity is the perimeter (least-privilege IAM + roles);
  network segmentation and defence in depth; encryption at rest and in transit with KMS; secrets
  management; logging and monitoring baked in; immutable infrastructure.
- **Know the reference patterns:** public/private split, multi-tier web app, bastion/jump host, and the
  hub-and-spoke landing zone with organisation-wide guardrails.
- **Infrastructure as code (Terraform, CloudFormation) + policy as code** make a design repeatable,
  reviewable and safe — the insecure configuration is rejected by the pipeline before it ever deploys.
- **Shared responsibility, for the architect:** the provider secures *of* the cloud; your design choices
  (subnet placement, security groups, encryption, IAM, logging) secure *in* the cloud, at every service
  model.
- **Cloud-native security services watch the account for you:** CSPM for posture, Config for change and
  compliance, GuardDuty-style detection for behaviour — the always-on version of the review you practise
  in the lab.
- **Best practices to remember:** least privilege, network segmentation, encryption + KMS, secrets
  management, IaC guardrails/policy-as-code, and CSPM + centralised logging in a landing zone.

---

## Further reading

Public references only:

- AWS Well-Architected Framework — Security Pillar:
  <https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/welcome.html>
- Microsoft Azure Well-Architected Framework — Security:
  <https://learn.microsoft.com/azure/well-architected/security/>
- Google Cloud Architecture Framework — Security:
  <https://cloud.google.com/architecture/framework/security>
- AWS — VPC design and public/private subnets:
  <https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Scenario2.html>
- AWS Landing Zone / Control Tower:
  <https://docs.aws.amazon.com/controltower/latest/userguide/what-is-control-tower.html>
- Azure Landing Zones:
  <https://learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone/>
- NIST SP 800-204 series — security for microservices / cloud-native applications:
  <https://csrc.nist.gov/publications/sp800>
- CIS Benchmarks (AWS / Azure / GCP Foundations): <https://www.cisecurity.org/cis-benchmarks>
- HashiCorp Terraform documentation: <https://developer.hashicorp.com/terraform/docs>
- Open Policy Agent (policy as code): <https://www.openpolicyagent.org/docs/latest/>
- tfsec / checkov (IaC security scanning): <https://aquasecurity.github.io/tfsec/> ·
  <https://www.checkov.io/>
- Prowler / ScoutSuite (open-source CSPM): <https://github.com/prowler-cloud/prowler> ·
  <https://github.com/nccgroup/ScoutSuite>
- CSA Cloud Controls Matrix: <https://cloudsecurityalliance.org/research/cloud-controls-matrix>
- MITRE ATT&CK Cloud matrix — *Valid Accounts: Cloud Accounts* (T1078.004), *Data from Cloud Storage*
  (T1530), *Unsecured Credentials* (T1552): <https://attack.mitre.org/matrices/enterprise/cloud/>
