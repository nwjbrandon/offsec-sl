# Lab scenarios — Cybersecurity Roles

This file holds the raw material for the lab. Do **not** write answers here; record them in
`answers.txt` (copy it from `answers_template.txt`). See `README.md` for instructions.

Use **only** the role tokens from the list below when answering. Spelling must match (the checker
normalises case, spaces, and underscores to hyphens, but not synonyms).

## Allowed role tokens

```
soc                     Security Operations Center analyst (alert triage / investigation)
dfir                    Incident response & digital forensics
threat-intel            Cyber threat intelligence
threat-hunting          Proactive hypothesis-driven hunting
detection-engineering   Building and tuning detection rules
vuln-management         Vulnerability management programme
pentest                 Penetration testing (scoped, find-everything)
red-team                Red team (goal-oriented, stealthy)
appsec                  Application / product security
security-architecture   Security architecture (design & standards)
security-engineering    Security engineering (build & run defences)
grc                     Governance, risk & compliance
ciso                    Security leadership
risk-management         Risk management (governance)
```

## Part A — Who owns this task?

For each task, write the single role that would **own** it. One token per task.

```
T01  Fill in a customer's SOC 2 security questionnaire and attach evidence that multi-factor
     authentication is enforced across the company.
T02  After an investigation, write a rule so that the next time this specific malicious PowerShell
     behaviour appears anywhere, an alert fires automatically.
T03  It is 02:00. You are the first person to see a new SIEM alert. Gather context and decide
     whether it is a false positive or something to escalate.
T04  A server is confirmed compromised. Capture its memory and disk, then reconstruct a timeline of
     exactly what the attacker did and when.
T05  A two-week engagement: find and exploit as many flaws as you can in the company's new web
     application, then write them up with remediation advice.
T06  Over six weeks, quietly try to reach the company's crown-jewel database without being caught,
     specifically to test whether the defenders notice.
T07  Run authenticated scans across every server, prioritise the thousands of findings by real
     business impact, and chase owners until the patches are applied within SLA.
T08  A ransomware crew is now actively hitting companies in your industry. Track their tooling and
     publish indicators of compromise for the defenders to search for.
T09  Starting from the hypothesis "an attacker could be living off the land using built-in Windows
     tools here," query months of endpoint data to prove or disprove it — no alert prompted you.
T10  A development team is about to ship a new checkout feature. Threat-model the design and review
     their code for security bugs before release.
T11  Decide where logging, MFA, and network segmentation must sit in a brand-new cloud account, and
     write the standard that all future accounts must follow.
T12  Present the quarter's security-risk posture to the board of directors and decide whether to
     fund a replacement endpoint-protection product.
```

## Part B — Which lane is this role?

Classify each role below into exactly one lane. Allowed lane tokens: `operational`,
`engineering`, `governance`.

```
soc
dfir
threat-hunting
detection-engineering
appsec
security-engineering
grc
ciso
risk-management
```

## Part C — Incident collaboration

Read the incident, then list the roles that would collaborate to handle it end to end.

> An employee clicks a phishing link and enters their credentials on a fake login page. Two days
> later those credentials are used to log in from an unusual country; within hours files across a
> shared drive begin to be encrypted and a ransom note appears. The company must detect it,
> investigate and contain it, understand who did it, make sure it cannot happen the same way again,
> brief leadership, and meet its breach-notification obligations.

In `answers.txt` under `[incident]`, list one role token per line for every role you believe is
involved. The checker rewards coverage of the core responders; listing extra plausible roles is
fine and will not be penalised.

## Part D — Tell the pairs apart (self-check, not auto-graded)

In one or two sentences each, explain the difference between:

1. A **penetration test** and a **vulnerability management** programme.
2. A **red team** engagement and a **penetration test**.
3. A **SOC analyst** and a **detection engineer**.
4. **GRC** and **security architecture**.

## Part E — Map yourself (reflective, not auto-graded)

Write a short paragraph that answers:

1. Which **lane** (operational / engineering / governance) and which **one role** most appeals to
   you, and why.
2. Three concrete **skills** that role rewards (name real tools or techniques from the content).
3. One realistic **certification path** toward it (an entry cert now, a target cert later — OffSec
   or otherwise) that actually matches the role you chose.
4. Which **NIST CSF function** (Govern, Identify, Protect, Detect, Respond, Recover) your chosen
   role mostly serves.
