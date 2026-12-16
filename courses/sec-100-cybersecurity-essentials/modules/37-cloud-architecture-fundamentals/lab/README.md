# Lab: Cloud Architecture Fundamentals

Course: SEC-100, Module 37 · Level 100 (Foundational)

## Goal

Learn secure cloud architecture by doing the job a cloud security engineer does every day: **reviewing a
design and its infrastructure-as-code (IaC) in a pull request, finding the security mistakes, and
redesigning it securely.** You will map a fictional company's cloud architecture, identify the planted
misconfigurations and state the risk of each, redesign the environment to be secure, and verify your fix
with a small policy-as-code checker that emits a marker only when the design passes every rule. Finally
you will design a secure multi-tier layout from a plain requirement.

Everything runs **entirely on your own machine** with nothing but Python 3 (standard library). There is
**no cloud account, no credentials, no emulator, and no network traffic** — the "cloud" here is a JSON
description of an architecture, exactly the kind of artifact Terraform or CloudFormation produces.

> **Legal/ethical rule.** This lab never touches a real cloud provider. You are reviewing a *document*,
> not operating infrastructure. Never point any real IaC tool or cloud CLI at an account you do not own.

## Scenario

**Northwind Retail** is launching a storefront web application. A junior engineer has written the
infrastructure as code for its AWS environment (a VPC called `storefront-vpc`) and opened a pull request.
Your job on the security team is to review it. The design is a multi-tier web app — a public load
balancer, application servers, a PostgreSQL database and an S3 bucket for static assets — but it was
written in a hurry and contains **seven security misconfigurations** of the classic kinds: a database in
a public subnet, security groups open to the whole internet, an unencrypted and public-exposed bucket, a
wildcard-admin IAM role, and disabled audit logging.

You have two representations of the same design:

- **`main.tf`** — the human-readable Terraform-style HCL, the way it appears in the pull request. Read
  this to understand the design and spot the problems.
- **`infra.json`** — the equivalent Terraform-plan-style JSON. This is what the checker parses. The two
  are kept in sync.

## Requirements

- **Python 3.8+** (standard library only — nothing to `pip install`). Check with `python3 --version`.
- A text editor. No internet connection, no Docker, no cloud CLI, no credentials.

## Lab layout

```
lab/
├── README.md     # this file
├── main.tf       # the design in human-readable Terraform-style HCL (for review)
├── infra.json    # the SAME design in Terraform-plan-style JSON (what check.py reads)
└── check.py      # a stdlib policy-as-code checker: 7 secure-architecture rules
```

You will create files of your own as you work: `findings.txt` (Exercise 2) and `infra-fixed.json`
(Exercise 4). No solutions are given here — work them out from `content.md`. Reference solutions and a
reference `infra-fixed.json` live in `../answers/`.

## Architecture under review

The intended shape is a standard multi-tier web app. Your job is to decide where the junior engineer put
things that break the secure pattern.

```
                         Internet
                            │ 443
                    ┌───────▼────────┐
                    │ storefront-lb  │   lb-sg
                    │ (public subnet)│
                    └───────┬────────┘
              ┌─────────────┴─────────────┐
        ┌─────▼─────┐               ┌─────▼─────┐
        │   web-1   │  web-sg       │   web-2   │   app subnets (private)
        │  (app-a)  │               │  (app-b)  │
        └─────┬─────┘               └─────┬─────┘
              └─────────────┬─────────────┘
                     ┌──────▼──────┐
                     │   app-db    │   db-sg     ← WHERE is it? HOW is it reachable?
                     │ (postgres)  │                encrypted? public?
                     └─────────────┘

   northwind-storefront-assets  (S3 bucket)   ← encrypted? public access blocked?
   app-role (IAM, used by the app servers)    ← how much can it do?
   audit logging (CloudTrail)                 ← on or off?
```

## Exercises

Do them in order; each builds on the last. No solutions here.

### Exercise 1 — Map the architecture (easy)

Before judging anything, understand the design. Read **`main.tf`** (and/or `infra.json`) and write down,
in your own words: the VPC and its CIDR; each subnet and whether it is public or private; which security
group each resource uses; and the intended data flow (who is allowed to talk to whom). Sketch it as a
diagram like the one above.

**Success condition:** you can state, for every resource, which subnet it lives in and which security
group guards it — and you have identified which subnets are public and which are private.

### Exercise 2 — Find every misconfiguration and name its risk (medium)

Review the mapped design against the well-architected security principles from `content.md` (identity as
the perimeter, network segmentation, encryption, logging). There are **seven** distinct security
problems. For each, write one line in a file named **`findings.txt`** stating *what* is wrong and *what
an attacker gains* — the risk, not just the setting. For example:

```
db-sg allows 5432 from 0.0.0.0/0 -- RISK: the database port is open to the whole internet, enabling direct credential attacks that bypass the application.
```

Look specifically at: where the database sits and whether it is publicly reachable; every security-group
ingress rule and its source; the bucket's encryption and public-access settings; the IAM role's
permissions; and whether audit logging is on.

**Success condition:** `findings.txt` contains **seven** findings, each naming the offending resource and
the risk. (Cross-check against `../answers/` only after you have tried.)

### Exercise 3 — Run the policy-checker on the vulnerable design (easy)

A policy-as-code checker enforces these rules automatically. Run it against the design and compare its
output to your `findings.txt`:

```
python3 -I check.py infra.json
```

**Success condition:** the checker reports **7 of 7 checks FAILED** and emits **no marker**. Confirm that
every rule it fails matches a finding you wrote. If the checker caught something you missed, add it to
your notes and make sure you understand the risk.

### Exercise 4 — Redesign the environment securely (hard)

Produce a corrected design in a new file **`infra-fixed.json`** (copy `infra.json` and fix it). Turn each
finding into a secure design decision. You will need to, at minimum:

- Move the database out of the public subnet into a **private data subnet** (add one if needed), and set
  it to **not** publicly accessible and **encrypted**.
- Fix the security groups so that **no admin port (22) and no database port (5432) is open to
  `0.0.0.0/0`**. Scope SSH to a bastion/admin source, and scope the database port so it is reachable
  **only from the application servers' security group**.
- Make the bucket **encrypted** (`aes256` or `aws:kms`) and **block public access**.
- Replace the wildcard IAM policy with a **least-privilege** one — only the specific actions on the
  specific resources the app needs, with no `*` in both `Action` and `Resource`.
- Enable **audit logging**.

**Success condition:** `infra-fixed.json` is valid JSON and represents the corrected design (checked in
the next exercise).

### Exercise 5 — Verify the fix and recover the marker (medium)

Run the checker against your corrected design:

```
python3 -I check.py infra-fixed.json
```

**Success condition:** the checker reports **ALL 7 checks PASSED** and prints the marker
**`SEC100{landing_zone_hardened}`**. If any check still fails, read which rule it names, fix that part of
the design, and re-run. The marker is emitted *only* when every rule passes — exactly like a real
policy-as-code pipeline that refuses to deploy an insecure design.

### Exercise 6 — Design a secure multi-tier layout from a requirement (hard)

Now design from scratch, not from a broken example. Write your design as notes (and optionally as an
`infra.json`-style file you can run the checker against) for this requirement:

> *Northwind wants a second service: an internal reporting API, reachable **only** from inside the
> corporate network (not the public internet), backed by its own private database, highly available
> across two AZs, with engineer access for maintenance and full audit logging.*

Your design notes must specify: how many subnets and of what kind (public/private) across how many AZs;
where the API servers and the database go; how engineers reach the servers without exposing SSH to the
world; the security-group chain (what each tier accepts and from where); how data is encrypted; and what
the API's IAM role is allowed to do. State *why* each choice is secure.

**Success condition:** your design has **no resource reachable from `0.0.0.0/0` except an intentional
public entry point** (here there is none — the API is internal), the database is private and encrypted,
admin access is funnelled through a single scoped door, the IAM role is least-privilege, and logging is
on. If you expressed it as JSON, `python3 -I check.py your-design.json` prints the marker.

### Exercise 7 — Review a second pull request (capstone)

Apply the whole skill cold. Take the secure `infra-fixed.json` you built and make **one** realistic but
insecure "convenience" change a teammate might propose — for example, "add a rule letting a partner read
the assets bucket" written as `block_public_access: false`, or "let the app role also manage the
database" written as `Action: "*"`. Save it as `infra-regressed.json`, run the checker, and confirm it
**catches your regression** (fails and emits no marker). Then write one line explaining the risk the
change introduced.

**Success condition:** the checker flags exactly the rule your change broke, and you can articulate why
that "convenient" change is a security regression. This is the daily reality of guarding a cloud account:
the pipeline catches the drift before it ships.

## Teardown

Nothing was installed or started, so there is nothing to shut down. To return to a clean slate:

1. Delete the files you created: `rm -f findings.txt infra-fixed.json infra-regressed.json your-design.json`.
2. Leave the provided inputs (`main.tf`, `infra.json`, `check.py`) as-is so you can re-run from scratch.

No state persists anywhere, and nothing ever left your machine.
