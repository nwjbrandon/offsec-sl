# Answers: Cloud Architecture Fundamentals

Course: SEC-100, Module 37 · Level 100 (Foundational)

Worked solutions to the lab. **Do the review yourself first** — the whole value is in reading a design
and spotting the mistakes before you see them listed here. All commands run from the `lab/` directory and
use only Python's standard library.

Reference files in this directory:

- `infra-fixed.json` — a complete, correct secure redesign that passes all seven checks.

---

## Exercise 1 — Map the architecture

Reading `main.tf` / `infra.json`, the intended design is a multi-tier web app in one VPC:

| Item | Value |
|------|-------|
| VPC | `storefront-vpc`, CIDR `10.0.0.0/16` |
| Subnets | `public-a` (10.0.1.0/24, **public**), `public-b` (**public**), `app-a` (10.0.11.0/24, **private**), `app-b` (**private**) |
| Security groups | `lb-sg` (load balancer), `web-sg` (app servers), `db-sg` (database) |
| Load balancer | `storefront-lb` in `public-a`, uses `lb-sg`, internet-facing |
| App servers | `web-1` (app-a), `web-2` (app-b), both use `web-sg` |
| Database | `app-db` (postgres), uses `db-sg` |
| Bucket | `northwind-storefront-assets` |
| IAM | `app-role`, assumed by the EC2 app servers |
| Logging | CloudTrail |

**Intended** data flow: internet → load balancer (443) → app servers (443 from the LB) → database
(5432). The bucket holds static assets the app reads. That part of the design is reasonable — the
problems are in the *details* of placement, firewalling, encryption, identity and logging.

---

## Exercise 2 — Find every misconfiguration and name its risk

There are seven. A complete `findings.txt` (your wording will differ):

```
1. app-db is in the PUBLIC subnet 'public-a' -- RISK: the database is network-reachable from the internet, so attackers can attack the DB engine directly instead of going through the app.
2. app-db has publicly_accessible=true -- RISK: it is handed a public endpoint, compounding #1; exposed databases are found by internet-wide scanners within minutes.
3. web-sg allows port 22 (SSH) from 0.0.0.0/0 -- RISK: SSH is open to the whole internet, inviting credential-stuffing and exploitation; a compromised server is a foothold in the private subnet.
4. db-sg allows port 5432 from 0.0.0.0/0 -- RISK: the Postgres port is open to the entire internet, enabling direct credential attacks that bypass every application-layer control.
5. northwind-storefront-assets has encryption=none -- RISK: objects are stored in plaintext; a stolen backup or disk, or any read access, exposes data directly.
6. northwind-storefront-assets has block_public_access=false -- RISK: the bucket can be made world-readable by a single policy/ACL mistake -- the classic public-bucket data leak.
7. app-role grants Action=* on Resource=* -- RISK: the app servers can do ANYTHING in the account, so compromising one server (see #3) becomes a full account takeover.
   (Plus: logging.cloudtrail_enabled=false -- RISK: none of the above leaves an audit trail, so detection and incident response are blind.)
```

Counting method: the checker enforces seven *rules*, and finding #7's logging note maps to the seventh
rule (`audit-logging`). So the seven checker findings are: data-store-placement (covers #1 and #2),
admin-port-exposure (#3), db-port-exposure (#4), bucket-encryption (#5), bucket-public-access (#6),
iam-least-privilege (#7 the IAM role), and audit-logging. Either way of counting, you must have named all
of these risks.

**The reasoning that matters:** notice how the problems *chain*. Open SSH (#3) + wildcard IAM (#7) means
one brute-forced server equals the whole account. Public DB (#1/#2/#4) means an attacker need not even
touch the app. Disabled logging means you would never know. Secure architecture breaks these chains by
segmenting the network and applying least privilege at every hop.

---

## Exercise 3 — Run the checker on the vulnerable design

```
python3 -I check.py infra.json
```

```
Reviewing design: infra.json

[FAIL] data-store-placement: 'app-db' is in PUBLIC subnet 'public-a'; 'app-db' is publicly_accessible=true
[FAIL] admin-port-exposure : 'web-sg' allows port 22 from 0.0.0.0/0
[FAIL] db-port-exposure    : 'db-sg' allows port 5432 from 0.0.0.0/0
[FAIL] bucket-encryption   : 'northwind-storefront-assets' has encryption=none
[FAIL] bucket-public-access: 'northwind-storefront-assets' has block_public_access=false
[FAIL] iam-least-privilege : role 'app-role' statement 'DoEverything' grants Action=* on Resource=*
[FAIL] audit-logging       : CloudTrail/audit logging is disabled

Result: 7 of 7 checks FAILED. No marker emitted until the design passes.
```

Every rule maps to one of your findings. The checker is a tiny policy-as-code engine — read its source
to see that each rule is only a few lines; that is exactly how `tfsec`/`checkov`/OPA work, just at scale.

---

## Exercise 4 — Redesign securely

The corrected design is in `infra-fixed.json`. The decisions, finding by finding:

- **Database placement (#1, #2, #4).** Added two **private data subnets** (`data-a`, `data-b`), moved
  `app-db` into `data-a`, set `publicly_accessible: false` and `encrypted: true`. Rewrote `db-sg` so
  port 5432 is allowed **only from `web-sg`** (SG-to-SG reference), not `0.0.0.0/0`. The database is now
  reachable only from the application tier, inside the VPC, and encrypted at rest.
- **SSH exposure (#3).** Added a hardened **bastion** host in a public subnet with `bastion-sg` allowing
  SSH only from the corporate VPN address (`203.0.113.10/32`), and changed `web-sg` to allow SSH **only
  from `bastion-sg`**. All admin access now funnels through one scoped, logged door — no SSH to the
  world. (An even stronger design drops SSH entirely in favour of a session-manager service and immutable
  infrastructure.)
- **Bucket (#5, #6).** Set `encryption: "aws:kms"` and `block_public_access: true`.
- **IAM (#7).** Replaced `Action:* Resource:*` with two tightly scoped statements: read-only
  (`s3:GetObject`) on the assets bucket, and read the database secret from Secrets Manager — the only
  permissions the app actually needs. No wildcard in both Action and Resource.
- **Logging.** Set `cloudtrail_enabled: true`.

The `lb-sg` keeping 443 open to `0.0.0.0/0` is **correct and intended** — a public website is meant to be
reached; the load balancer is the one deliberate public entry point. (The `80` rule was dropped in the
fix; redirecting HTTP→HTTPS at the LB is cleaner, but keeping 443-only is the security-relevant point.)

---

## Exercise 5 — Verify the fix and recover the marker

```
python3 -I check.py infra-fixed.json
```

```
Reviewing design: infra-fixed.json

[PASS] data-store-placement: no database in a public subnet; none publicly accessible
[PASS] admin-port-exposure : no SSH/RDP open to 0.0.0.0/0
[PASS] db-port-exposure    : no database port open to 0.0.0.0/0
[PASS] bucket-encryption   : all buckets encrypted
[PASS] bucket-public-access: all buckets block public access
[PASS] iam-least-privilege : no wildcard admin statements
[PASS] audit-logging       : audit logging enabled

Result: ALL 7 checks PASSED.
MARKER: SEC100{landing_zone_hardened}
```

**Marker:** `SEC100{landing_zone_hardened}`. It is emitted only when every rule passes — the gate a real
policy-as-code pipeline applies before deploying.

---

## Exercise 6 — Design a secure multi-tier layout from a requirement

Requirement: an **internal** reporting API (not internet-facing), own private database, HA across two
AZs, engineer maintenance access, full logging. A correct design:

- **Subnets:** across **two AZs**. No internet-facing tier is required, so you need **private app
  subnets** (`report-app-a`, `report-app-b`) and **private data subnets** (`report-data-a`,
  `report-data-b`). A small public subnet still hosts the bastion/NAT for egress and admin — but the API
  itself is never public.
- **Entry point:** an **internal** load balancer (`scheme: internal`) in the private app subnets,
  reachable only from the corporate network (via VPN/Direct Connect), never `0.0.0.0/0`.
- **Security-group chain:** `report-lb-sg` accepts 443 only from the corporate CIDR; `report-app-sg`
  accepts 443 only from `report-lb-sg`; `report-db-sg` accepts 5432 only from `report-app-sg`. Each tier
  admits only the tier in front of it.
- **Engineer access:** through the existing **bastion** (`bastion-sg`, SSH from the VPN only); the API
  servers accept SSH only from `bastion-sg`. No SSH to the world.
- **Data:** database `encrypted: true`, `publicly_accessible: false`, multi-AZ for HA; the assets/report
  bucket encrypted with KMS and block-public-access on.
- **IAM:** a `report-role` scoped to exactly the reads/writes the API needs (e.g. `s3:GetObject` on one
  bucket, `secretsmanager:GetSecretValue` on one secret, specific database-connect permission) — no `*`.
- **Logging:** CloudTrail on.

Expressed as JSON with these properties, `python3 -I check.py your-design.json` prints the marker (no DB
in a public subnet, nothing on an admin/DB port from `0.0.0.0/0`, buckets encrypted and private, no
wildcard IAM, logging on). The key insight versus Exercise 4: because the service is **internal**, there
is *no* intentional `0.0.0.0/0` rule at all — even the load balancer is scoped to the corporate network.

---

## Exercise 7 — Review a second pull request (capstone)

Example regression: a teammate "lets a partner read the assets bucket" by flipping
`block_public_access` to `false` on `northwind-storefront-assets` in a copy saved as
`infra-regressed.json`. Running the checker:

```
python3 -I check.py infra-regressed.json
```

```
[PASS] data-store-placement: ...
[PASS] admin-port-exposure : ...
[PASS] db-port-exposure    : ...
[PASS] bucket-encryption   : ...
[FAIL] bucket-public-access: 'northwind-storefront-assets' has block_public_access=false
[PASS] iam-least-privilege : ...
[PASS] audit-logging       : ...

Result: 1 of 7 checks FAILED. No marker emitted until the design passes.
```

**Risk line:** *disabling block-public-access to "share with a partner" re-opens the exact public-bucket
exposure we just fixed — the right way to share is a scoped bucket policy or a pre-signed URL to the
specific principal, not turning off the guardrail for the whole internet.* The checker catches the drift
before it ships. (If instead you re-added `Action: "*"` to the role, the `iam-least-privilege` check
would fail with the same lesson for identity.)

---

## Self-check quiz

Answers below the line.

1. In a standard multi-tier web app, which single component should be the only thing reachable from the
   internet, and where does the database belong?
2. What is the difference between a **public** and a **private** subnet, and which one does route-table
   configuration actually determine?
3. Why is referencing another security group as the source (e.g. "`db-sg` accepts 5432 from `web-sg`")
   better than allowing a database port from an IP range?
4. "Identity is the new perimeter." What does that mean for how you design access in the cloud, and what
   is the single most dangerous IAM statement?
5. What does a **key-management service (KMS)** add on top of simply "encrypting data at rest"?
6. What is a **bastion / jump host** for, and how does it let engineers reach private servers without
   exposing SSH to the internet?
7. What is a **landing zone**, and what does a hub-and-spoke structure with organisation-wide guardrails
   buy you?
8. Define **infrastructure as code** and **policy as code**, and explain how they stop an insecure
   design from ever reaching production.
9. What is the difference between **CSPM** (e.g. Security Hub/Prowler) and **threat detection** (e.g.
   GuardDuty)?
10. The checker only emits the marker when all seven rules pass. What real-world mechanism does that
    "all-or-nothing gate" model?

---

### Quiz answers

1. The **load balancer** (in the public subnets, terminating TLS, optionally behind a WAF) should be the
   only internet-facing component. The **database belongs in a private subnet**, reachable only from the
   application tier — never public, never publicly accessible.
2. A **public subnet** has a route to an **internet gateway** (resources can have public IPs and be
   reached from/to the internet); a **private subnet** has no such inbound route and reaches out only via
   a NAT gateway. It is the **route table** that makes a subnet public or private — the subnet itself is
   just an IP range.
3. An SG-to-SG reference automatically covers exactly the instances in that group, wherever their IPs
   happen to be, and scales as they come and go. It is tighter (only the app tier can connect, never a
   guessed IP), self-maintaining (no IP list to update), and expresses the intent ("the app tier, and
   only the app tier"). An IP range is coarser and drifts.
4. It means there is no network wall to hide behind; every action is an authenticated, authorised API
   call, so access is controlled by **IAM**, and you must design from **least privilege** (grant only
   what each identity needs, prefer roles with short-lived credentials, require MFA). The single most
   dangerous statement is `"Effect":"Allow","Action":"*","Resource":"*"` — wildcard admin, which turns
   any compromised identity into a full account takeover.
5. KMS **centralises the keys**: it creates, stores, rotates and controls access to the encryption keys,
   turns "who can decrypt this?" into an auditable **IAM** decision, and **logs every use of a key**.
   Plain encryption protects the data at rest; KMS gives you control, rotation and an audit trail over
   the keys themselves.
6. A bastion is a single hardened host in a public subnet that is the **only** door for administrative
   SSH. You allow SSH to the bastion only from known addresses (office/VPN), and allow SSH to the private
   servers **only from the bastion's security group**. All admin access funnels through one logged,
   monitored, tightly scoped point, so no server exposes SSH to the internet.
7. A **landing zone** is a pre-built, multi-account cloud structure: a central **hub** account for shared
   services (logging, identity, networking, security tooling) and **spoke** accounts per team/environment,
   all governed by organisation-wide **guardrails** (e.g. service control policies that forbid disabling
   logging or creating public buckets anywhere). It makes "secure by default" an organisational property:
   every new account is born inside the guardrails.
8. **Infrastructure as code** describes the whole architecture in reviewable, version-controlled text
   (Terraform, CloudFormation) so it is repeatable and auditable instead of click-built and drifting.
   **Policy as code** writes the security rules (no open admin ports, no public buckets, no wildcard IAM,
   encryption required) as machine-checkable code that runs in the deployment pipeline and **fails the
   build** if the proposed infrastructure violates them — so the insecure design is rejected before it
   deploys.
9. **CSPM** continuously scans the account's **configuration** against best practice (public buckets,
   open SGs, unencrypted volumes, over-broad IAM) — it finds bad *posture*. **Threat detection** analyses
   logs, DNS and network flows to spot bad *behaviour* signalling compromise (a credential used from an
   unusual country, an instance contacting a known-bad IP). Posture vs activity.
10. A **policy-as-code gate in a CI/CD pipeline**: the infrastructure is deployed only if it passes every
    policy check; a single violation blocks the whole deployment, exactly as the marker is withheld until
    all seven rules pass.
