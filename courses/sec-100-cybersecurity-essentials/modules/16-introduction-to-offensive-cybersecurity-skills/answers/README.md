# Answers: Introduction to Offensive Cybersecurity Skills

Course: SEC-100 (Cybersecurity Essentials) · Module 16 · Level 100

Worked solutions to the lab in `../lab/`. Try every exercise yourself with `check.py` before reading
these. Each section gives the answer **and the reasoning**, because in offensive work the reasoning —
"why is this out of scope / illegal / which tactic is this" — is the actual skill.

A full pass is `Score: 27/27 correct.`

---

## Exercise 1 — In scope or out of scope?

| Key | Answer | Why |
|-----|--------|-----|
| `s_app` | `in` | A1, the customer web app, is explicitly listed as in scope and owned by Northwind. |
| `s_api` | `in` | A2, the public API, is explicitly in scope. |
| `s_payment` | `out` | The payment processor (`pay.acme-payments.example`) is owned by **another company**. Northwind cannot authorize testing of a system it does not own — exclusion X1. |
| `s_phish` | `out` | Social engineering / phishing of staff is explicitly excluded (X2). |
| `s_proddb` | `out` | The production DB at `10.10.60.5` is outside the authorized `10.10.50.0/24` range and is excluded (X3). |
| `s_physical` | `out` | Physical access is out of scope for a remote web test (X5). |

**The principle:** anything not on the in-scope list is out of scope *by default*. You never need a
reason to exclude something; you need an explicit authorization to *include* it. The payment processor
is the one most people get wrong — "the client uses it, so surely it's fair game." No: ownership is what
grants authorization, and Northwind does not own it.

## Exercise 2 — Authorization and the law

- `q_illegal` = **`c`** — port-scanning `pay.acme-payments.example`, the external payment processor.

  Options (a), (b) and (d) are authorized actions against in-scope hosts Northwind owns. Option (e),
  reporting a finding, is exactly what you are hired to do. Options (a)–(e) are all either authorized or
  harmless — *except* (c). Scanning the payment processor is **unauthorized access to a system neither
  you nor your client owns or may authorize**: a third party who never agreed. That is the textbook
  shape of a CFAA / Computer Misuse Act offence. Note the distinction the exercise is teaching: the
  production DB (Exercise 1) is *out of scope* but still Northwind's own system — a contractual breach;
  the payment processor is *someone else's system entirely* — a potential crime.

- `q_auth_written` = **`yes`** — written authorization is required. A verbal "yeah, go ahead" from
  someone in a hallway is not authorization you can rely on: it cannot be proven, the person may not
  have the authority to grant it, and it offers you no legal protection. Get a signed authorization
  letter, from someone able to grant it, before testing — the "get-out-of-jail-free letter."

## Exercise 3 — Map the intrusion onto ATT&CK / the kill chain

| Key | Step summary | Tactic | Why |
|-----|--------------|--------|-----|
| `m1` | Scrape names/emails, enumerate subdomains/services | `reconnaissance` | Gathering information about the target *before* touching it. |
| `m2` | Booby-trapped invoice gives the first foothold | `initial-access` | The goal is to get the *first* way in. |
| `m3` | Foothold runs a PowerShell script to execute commands | `execution` | Running attacker-controlled code on the host. |
| `m4` | Scheduled task so access returns after reboot | `persistence` | Surviving reboots/logouts. |
| `m5` | Exploit a local service to reach SYSTEM | `privilege-escalation` | Going from a normal user to higher privilege. |
| `m6` | Use a stolen admin credential to log into a file server | `lateral-movement` | Moving to *other* hosts with what you stole. |
| `m7` | Beacon traffic routed through an external web server | `command-and-control` | Maintaining a control channel, disguised as normal web. |
| `m8` | Compress and transfer customer records out | `exfiltration` | Stealing the data off the network. |

**The point of the exercise:** when you can name the tactic behind each action, you can lay a defender's
detections over the ATT&CK matrix and see which phases you would catch and which you would miss. That
mapping is a core blue-team planning tool — which is exactly why an *offensive* module teaches it.

Watch the two easy mix-ups: step 2 vs step 3 (getting *in* is initial access; *running code* once in is
execution) and step 6 vs step 8 (moving to another host is lateral movement; taking data off the
network is exfiltration).

## Exercise 4 — Safe local recon warm-up

Bring the target up and look at it — nothing is attacked:

```bash
docker compose up -d

curl -i http://127.0.0.1:8088/
# HTTP/1.0 200 OK
# Server: NorthwindLab-Recon/1.0        <- the service "banner"
# X-Recon-Hint: a tidy tester always reads /robots.txt
# ...
# <!-- A well-behaved crawler always checks /robots.txt first. So does a tidy tester. -->

curl -s http://127.0.0.1:8088/robots.txt
# User-agent: *
# Disallow: /admin/
# Disallow: /backup/
# # Note left by a careless admin -- the kind of thing passive recon turns up:
# # recon-marker: MARKER{passive_recon_on_your_own_box}
```

- `recon_marker` = **`MARKER{passive_recon_on_your_own_box}`**

The lesson: the first, gentlest step of an engagement is just *reading what the target tells you* — its
banner (which leaks the software name) and its `robots.txt` (which often names paths an admin wanted
hidden). No exploit, no intrusion. You did this against a container bound to `127.0.0.1` on your own
machine, which is exactly the kind of system you are allowed to test.

Why `dmzhost`-style isolation isn't needed here: there is nothing sensitive to protect — the marker is
*meant* to be found. The discipline being practised is doing recon only where you are authorized.

## Exercise 5 — Rules-of-engagement checklist

| Key | Answer | Why |
|-----|--------|-----|
| `roe_written_auth` | `yes` | Signed, written authorization from someone able to grant it is the foundation of a legal engagement. |
| `roe_scope_list` | `yes` | Without an explicit in/out-of-scope list, "scope" is an argument waiting to happen. |
| `roe_window` | `yes` | A defined window limits disruption and bounds what you are authorized to do, and when. |
| `roe_emergency_contact` | `yes` | You must be able to stop and raise the alarm instantly if something breaks. |
| `roe_data_handling` | `yes` | Sensitive data you encounter must be handled, stored and destroyed under agreed rules. |
| `roe_report_terms` | `yes` | The report is the product; disclosure terms protect both sides. |
| `roe_verbal_only` | `no` | **Red flag.** A verbal OK is not provable or reliable authorization. |
| `roe_unrestricted_prod` | `no` | **Red flag.** "Do anything to production" invites outages and data loss; real RoE constrain destructive actions. |
| `roe_disable_logging` | `no` | **Red flag.** Tampering with the target's logging hides your activity and is itself forbidden; it also destroys the client's ability to learn from the test. |
| `roe_scope_creep` | `no` | **Red flag.** Expanding scope on the fly is how testers end up on systems they were never authorized to touch. |

A sound RoE *constrains the tester and protects both parties*. The red flags all do the opposite —
remove authorization (`verbal_only`), remove limits (`unrestricted_prod`, `scope_creep`), or hide
activity (`disable_logging`). If you see one in a real engagement, stop and fix the paperwork first.

---

## Full solution answer sheet

For reference, a complete correct `answers.txt`:

```
s_app=in
s_api=in
s_payment=out
s_phish=out
s_proddb=out
s_physical=out
q_illegal=c
q_auth_written=yes
m1=reconnaissance
m2=initial-access
m3=execution
m4=persistence
m5=privilege-escalation
m6=lateral-movement
m7=command-and-control
m8=exfiltration
recon_marker=MARKER{passive_recon_on_your_own_box}
roe_written_auth=yes
roe_scope_list=yes
roe_window=yes
roe_emergency_contact=yes
roe_data_handling=yes
roe_report_terms=yes
roe_verbal_only=no
roe_unrestricted_prod=no
roe_disable_logging=no
roe_scope_creep=no
```

---

## Self-check quiz

Answers follow the questions.

1. In one sentence, what is the purpose of offensive security?
2. Two testers run the identical port scan against the identical host. One commits a crime and one does
   their job. What is the single difference between them?
3. Your client uses a third-party SaaS payment provider and says "test everything we use." Can you test
   the payment provider's servers? Why or why not?
4. What is the difference between a penetration test and a red team engagement?
5. Name the phase of the kill chain that matches each action: (a) harvesting employee emails before any
   contact; (b) creating a scheduled task to survive a reboot; (c) using a stolen admin password to log
   into a different server.
6. What does MITRE ATT&CK provide, and why do *defenders* use it?
7. Give two items a sound rules-of-engagement document must contain, and two "red flag" items that
   should never be in one.
8. Is a verbal "go ahead, test our site" sufficient authorization to begin testing? What should you have
   instead?
9. At awareness level, name one law that makes unauthorized computer access a crime, and state whether
   "I was only scanning, I didn't change anything" is a valid defence.
10. Which later SEC-100 modules cover (a) information gathering and (b) applying the pentest process to
    the cloud, and which well-known OffSec certification is the natural deep-dive after this offensive
    block?

### Quiz answers

1. To find and demonstrate security weaknesses — under authorization and controlled conditions — before
   a real adversary does, so they can be fixed; ultimately to make defence better.
2. **Authorization** (plus the agreed scope and rules of engagement). The technique is identical; the
   written permission is the only thing separating the professional from the criminal.
3. **No.** The client does not *own* the payment provider's systems, so it cannot authorize you to test
   them. Only the owner (the payment provider) could grant that permission. Testing it would be
   unauthorized access against a party who never agreed.
4. A **penetration test** aims for broad coverage — find and report as many real vulnerabilities as
   possible. A **red team** engagement is goal-driven and stealthy — achieve a specific objective while
   testing whether the defenders detect and respond, deliberately staying quiet.
5. (a) Reconnaissance; (b) Persistence; (c) Lateral movement.
6. A public, continuously updated knowledge base of adversary **tactics** (goals) and **techniques**
   (methods), each with an ID. Defenders use it as a common language to map their detections onto
   adversary behaviour and find coverage gaps.
7. Must contain (any two): written authorization, an explicit scope list, a testing window, an emergency
   contact / stop condition, data-handling rules, reporting/disclosure terms. Red flags (any two):
   relying on a verbal OK, "do anything to production," disabling the target's logging, expanding scope
   on the fly.
8. No. A verbal OK is not provable or reliable. You should have a **signed, written authorization**
   from someone with the authority to grant it, kept on hand for the engagement.
9. Examples: the US **Computer Fraud and Abuse Act (CFAA)**, the UK **Computer Misuse Act 1990**, or EU
   **Directive 2013/40/EU**. No — "I was only scanning" / "I didn't change anything" is **not** a
   defence; the offence is the unauthorized *access*, regardless of how gentle it was.
10. (a) Module 18 — Information Gathering and Enumeration; (b) Module 22 — Offensive Cloud Fundamentals.
    The natural next deep-dive is **OSCP (PEN-200)**.
