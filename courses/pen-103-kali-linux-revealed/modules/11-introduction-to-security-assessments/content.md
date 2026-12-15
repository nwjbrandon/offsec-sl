# Introduction to Security Assessments

Course: PEN-103 (Kali Linux Revealed) · Module 11 · Level 100 (KLCP)

> Official description: *Learn how Kali Linux is used in assessments, the types of assessments, and
> their formalization as well as the types of attacks to assess.*

This is the final module of PEN-103, and it ties the whole course together. Until now you have been
learning the **machine**: you installed Kali (Module 04), configured and secured it (Modules 05, 07),
managed its packages (Module 08), scripted it (Module 09), and ran it at scale with explicit
authorization in an enterprise (Module 10). Kali is not an end in itself, though — it is a toolbox
built for a job, and that job is the **security assessment**. This module steps back from any single
tool and answers the questions a beginner always asks once the environment is working: *What kind of
engagements do professionals actually run? In what order do the steps happen? What has to be signed
before anyone touches a target? What makes the difference between a professional and a criminal using
the identical `nmap` command? And how do you turn what you found into something a client can act on?*

Everything here is **introductory and conceptual** by design. PEN-103 teaches you to *drive the car*;
learning to *race it* — the actual exploitation technique — is the job of PEN-200 (OSCP) and the
courses above it. So this module defines the vocabulary, the lifecycle and the rules, shows where
Kali's toolset slots into each phase, and then has you walk the whole workflow once, gently and
legally, against a deliberately vulnerable web application you stand up on your own laptop. You will
not break into anything; you will *scope it, enumerate it, write down what you see, and report it* —
which is the skeleton every real engagement hangs on.

## Learning objectives

By the end of this module you should be able to:

1. **Distinguish the main types of security assessment** — vulnerability assessment, penetration
   test, red team engagement, security audit and compliance assessment — and pick the right one for a
   stated goal.
2. **Describe the assessment lifecycle** as an ordered set of phases (scoping and authorization →
   information gathering → enumeration/analysis → reporting → remediation/retest) and explain what
   happens, and what must *not* happen, in each.
3. **Explain rules of engagement, scoping and authorization**, state why written authorization is the
   legal foundation of every engagement, and draft a basic scope / rules-of-engagement (RoE)
   document.
4. **Summarise the core legal and ethical constraints** on security testing (authorization, scope,
   data handling, responsible disclosure) and recognise activity that falls outside them.
5. **Map Kali's tool categories to the phases of an engagement**, and run a gentle, authorized,
   non-intrusive assessment end to end: scope it, enumerate the services, classify and rate findings,
   and produce a short written report.

## Background

### What a security assessment is (and is not)

A **security assessment** is an *authorized, structured evaluation* of how secure a system, network or
application is. Three words in that sentence do all the work:

- **Authorized** — the owner of the target has given explicit, written permission. Without it the
  exact same activity is a crime (Module 10 hammered this; this module shows how it is formalised).
- **Structured** — it follows a repeatable methodology with defined phases, not ad-hoc poking. The
  structure is what makes results comparable, auditable and defensible.
- **Evaluation** — the deliverable is *knowledge*: a clear statement of what is weak, how bad it is,
  and what to do about it. The goal is never "break in for its own sake"; the goal is to **reduce the
  owner's risk**.

An assessment is **not** an attack, even though it borrows the attacker's tools and perspective. The
attacker wants to cause harm and hide; the assessor wants to find harm first, prove it carefully, and
write it down so it can be fixed. Same `nmap`, opposite intent, and the written authorization is the
line between them.

### The types of assessment

"Security assessment" is an umbrella. The common engagement types differ in **goal**, **scope**,
**noise** and **who knows it is happening**. A beginner must be able to tell them apart, because
selling (or buying) the wrong one is a classic, expensive mistake.

```
  Breadth of coverage ───────────────────────────────────────▶
  (how much of the estate is looked at)

  WIDE, shallow                                      NARROW, deep
  ┌───────────────┐  ┌───────────────┐  ┌───────────────────────┐
  │ VULNERABILITY │  │  PENETRATION  │  │   RED TEAM / ADVERSARY │
  │  ASSESSMENT   │  │     TEST      │  │       SIMULATION        │
  │ find & list   │  │ find AND      │  │ emulate a real threat   │
  │ weaknesses,   │  │ exploit, show │  │ actor against a goal;   │
  │ rate them     │  │ real impact   │  │ test people+process+tech│
  │ (mostly auto) │  │ (manual+auto) │  │ stealthy, objective-led │
  └───────────────┘  └───────────────┘  └───────────────────────┘

  Run ALONGSIDE the above, driven by rules/standards rather than attacker perspective:
  ┌───────────────────────────┐   ┌───────────────────────────────┐
  │        SECURITY AUDIT      │   │     COMPLIANCE ASSESSMENT      │
  │ measure config/process     │   │ prove you meet a specific      │
  │ against a defined baseline │   │ standard (PCI DSS, ISO 27001,  │
  │ or policy; evidence-based  │   │ HIPAA, SOC 2); pass/fail-ish   │
  └───────────────────────────┘   └───────────────────────────────┘
```

| Type | Core question it answers | Typical depth | "Noise" / stealth | Example trigger |
|------|--------------------------|---------------|-------------------|-----------------|
| **Vulnerability assessment (VA)** | *What weaknesses exist, and how severe are they?* | Broad, mostly automated scanning; lists and rates issues but does **not** exploit them | Loud, announced | "Give us a prioritised list of what to patch across 500 hosts." |
| **Penetration test (pentest)** | *Can these weaknesses actually be exploited, and what is the real impact?* | Narrower, manual + automated; **proves** impact by chaining and exploiting | Usually announced, moderate noise | "Prove whether an attacker could reach our customer database." |
| **Red team engagement** | *Would we detect and stop a determined, realistic adversary pursuing a specific goal?* | Goal-oriented ("capture the crown jewels"); tests people, process **and** technology; stealthy | Quiet by design; often only a few "trusted agents" know | "Simulate a targeted attacker; see if our SOC catches them." |
| **Security audit** | *Does our configuration/process match our own policy or a baseline?* | Evidence and config review against a checklist/benchmark | Non-intrusive, collaborative | "Check our builds against the CIS benchmark." |
| **Compliance assessment** | *Do we satisfy the specific controls of a named standard?* | Mapping evidence to a framework's required controls | Non-intrusive, formal | "We need to demonstrate PCI DSS for our card processing." |

Two distinctions trip up beginners every time:

- **VA vs pentest.** A vulnerability assessment *finds and rates* potential weaknesses, usually with a
  scanner, and stops there. A penetration test goes further and *demonstrates* that a weakness is real
  by exploiting it (safely, within scope). "Scanner output" is not a pentest; a VA that claims to be a
  pentest is mis-sold. The lab in this module is deliberately a **non-intrusive VA-style walkthrough**
  — you enumerate and assess, you do not exploit — because exploitation is PEN-200's territory.
- **Security test vs audit/compliance.** VA/pentest/red team look at the system from the *attacker's*
  side ("what can I find?"). Audit and compliance look from the *rulebook's* side ("does this match the
  standard?"). A clean compliance report does **not** mean you cannot be hacked, and a successful
  pentest does **not** by itself make you compliant. Mature organisations do both.

### The assessment lifecycle

Whatever the type, a professional engagement moves through the same ordered phases. Different
methodologies (PTES, NIST SP 800-115, OSSTMM, OWASP WSTG) name them slightly differently, but the
shape is universal:

```
   ┌──────────────────────────────────────────────────────────────────────────┐
   │  0. PRE-ENGAGEMENT                                           [LEGAL GATE]  │
   │     scope, rules of engagement, WRITTEN AUTHORIZATION, dates, contacts     │
   │     ── nothing technical happens until this is signed ──                   │
   └───────────────────────────────┬────────────────────────────────────────── ┘
                                    ▼
   ┌──────────────────────────────────────────────────────────────────────────┐
   │  1. INFORMATION GATHERING (reconnaissance)                                 │
   │     learn about the in-scope target: passive (no touch) then active        │
   └───────────────────────────────┬──────────────────────────────────────────┘
                                    ▼
   ┌──────────────────────────────────────────────────────────────────────────┐
   │  2. ENUMERATION & ANALYSIS (the "assess" step)                             │
   │     find live hosts/ports/services, fingerprint them, identify weaknesses  │
   │     (a VA stops roughly here; a pentest continues to 2b/2c)                 │
   │       2b. EXPLOITATION      prove a weakness is real          (PEN-200+)    │
   │       2c. POST-EXPLOITATION pivot, persist, assess true impact (PEN-200+)   │
   └───────────────────────────────┬──────────────────────────────────────────┘
                                    ▼
   ┌──────────────────────────────────────────────────────────────────────────┐
   │  3. REPORTING                                                              │
   │     the real deliverable: what was found, how severe, how to fix it        │
   └───────────────────────────────┬──────────────────────────────────────────┘
                                    ▼
   ┌──────────────────────────────────────────────────────────────────────────┐
   │  4. REMEDIATION SUPPORT & RETEST                                           │
   │     client fixes the issues; assessor verifies the fixes actually worked   │
   └────────────────────────────────────────────────────────────────────────── ┘
```

Three things to internalise about the lifecycle:

1. **Phase 0 is a gate, not a formality.** No packet leaves your Kali box until the authorization is
   signed. Everything downstream depends on it.
2. **The arrows (mostly) go one way.** You gather before you enumerate, enumerate before you assess,
   assess before you report. You *will* loop back — a new host found in enumeration sends you back to
   gather information on it — but you never skip ahead to "attack" before you have scope and recon.
3. **Reporting is the product.** Clients do not pay for a root shell; they pay for the report that
   tells them what to fix. A brilliant compromise that is written up unclearly is a failed engagement.

### Reconnaissance: passive vs active

Phase 1 has two flavours, and the distinction matters legally and tactically:

- **Passive reconnaissance** gathers information **without sending anything to the target** — public
  DNS records, search engines, certificate transparency logs, the company website, job ads. It is
  low-risk and usually in scope by default because you are not touching the client's systems.
- **Active reconnaissance** *does* interact with the target — ping sweeps, port scans, banner grabs,
  web crawling. It generates traffic the target can see and log, so it **must** be inside the authorized
  scope and window.

In this module's lab everything is active (you scan and fingerprint the target directly) but it is all
pointed at **a machine you own**, so it is legal — the local, owned target is the whole point.

### Rules of engagement, scoping and authorization

The **pre-engagement** phase produces the documents that make everything else legal and bounded. The
one you must understand as a beginner is the **Rules of Engagement (RoE)** / scope document. At
minimum it records:

- **In-scope targets** — the exact IP addresses, CIDR ranges, hostnames, URLs or applications you are
  allowed to test. If it is not listed, it is **out of scope** and untouchable.
- **Explicitly out-of-scope targets** — third-party services, shared infrastructure, production
  systems that must not be stressed. (Attacking a third party's system is never in scope even if it
  "belongs" to the client's cloud account — their provider has not authorized you.)
- **Allowed and forbidden activities** — e.g. "enumeration and exploitation permitted; denial-of-service
  and social engineering **not** permitted; no exfiltration of real customer data."
- **Timeframe / testing window** — the dates, and often the hours, during which testing may occur.
- **Points of contact and escalation** — who to call if something breaks or if you find something
  critical that cannot wait for the report.
- **Handling of sensitive data** — how findings, captured data and the report itself are stored,
  transmitted (encrypted) and destroyed afterwards (Module 10's decommissioning).
- **Authorization statement** — a signature from someone with the authority to grant permission,
  confirming the owner consents to the testing of the listed assets. This is the famous
  "**get-out-of-jail-free card**": written proof you were permitted to do what you did.

```
   SCOPE as a set:

        ┌───────────────────────── THE WORLD (everything) ──────────────────────┐
        │  Attacking anything here without permission = a crime.                 │
        │                                                                        │
        │        ┌──────── CLIENT-OWNED ASSETS ────────┐                         │
        │        │  Owned, but still off-limits unless  │                        │
        │        │  named in scope.                     │                        │
        │        │     ┌──────── IN SCOPE ────────┐     │                        │
        │        │     │ listed IPs / hosts / URLs │     │   ← you may test ONLY  │
        │        │     │ + allowed activities      │     │     inside this box,   │
        │        │     │ + within the time window  │     │     during the window  │
        │        │     └───────────────────────────┘     │                        │
        │        └──────────────────────────────────────┘                        │
        └────────────────────────────────────────────────────────────────────────┘
```

Scope creep — "while I was in there I also tested that other box" — is one of the fastest ways to turn
a paid engagement into a legal incident. The rule is absolute: **if it is not in scope, you do not
touch it**, no matter how tempting or how easy.

### Legal and ethical considerations

Module 10 introduced the frameworks; this module places them in the engagement. The non-negotiables:

- **Authorization is everything.** Unauthorized access to a computer system is a criminal offence
  under laws such as the U.S. **Computer Fraud and Abuse Act (CFAA)**, the UK **Computer Misuse Act**,
  and equivalents worldwide. Written authorization for the specific in-scope assets is your legal
  basis; nothing else substitutes for it.
- **Stay inside scope and the window.** Permission to test host A is not permission to test host B.
- **Minimise harm.** Prefer the least intrusive technique that proves the point. Do not run
  denial-of-service, delete data, or degrade production unless it is explicitly authorized and planned.
- **Protect the data you touch.** Scan results, screenshots and especially any credentials or personal
  data you encounter are sensitive. Store them encrypted, share them over secure channels, and destroy
  them when the engagement ends.
- **Responsible disclosure.** If you discover a serious vulnerability — especially one affecting third
  parties or the public — follow a responsible disclosure process: report it privately to the owner,
  give them reasonable time to fix it, and do not publish exploit details that enable harm.
- **Professional conduct.** You will see embarrassing things (weak passwords, bad decisions). You
  report them factually and respectfully; you do not mock the client or boast publicly about the
  compromise.

### Where Kali fits

Kali's thousands of tools are not a random pile — they are organised to map onto the phases above,
which is exactly why it is the assessor's standard platform. The tool **menu categories** (and the
`kali-tools-*` metapackages from Module 10) line up with the lifecycle:

```
   LIFECYCLE PHASE                 KALI TOOL CATEGORY (examples)
   ───────────────────────────    ─────────────────────────────────────────────
   1. Information Gathering    →   Information Gathering  (nmap, dnsenum, theHarvester,
                                   whois, recon-ng, netdiscover)
   2. Enumeration & Analysis   →   Vulnerability Analysis (nikto, nmap NSE),
                                   Web Application Analysis (whatweb, wfuzz, gobuster),
                                   Database Assessment, Wireless, etc.
   2b. Exploitation (PEN-200)  →   Exploitation Tools (Metasploit, searchsploit),
                                   Password Attacks (hydra, john, hashcat)
   2c. Post-Exploitation       →   Post Exploitation, Sniffing & Spoofing
   3. Reporting                →   Reporting Tools (CherryTree/notes, Faraday,
                                   screenshot/organiser tools)
```

For this introductory module you live in rows 1-3: a little **information gathering**, some
**enumeration and web analysis**, and then **reporting**. The exploitation rows are PEN-200's job, and
the lab deliberately does not go there.

## Technique walkthroughs

The lab stands up two containers on a private network you own: your **Kali attacker box**
(`kalilinux/kali-rolling`, pinned) and a deliberately vulnerable **target** (OWASP Juice Shop, pinned).
Every command below is run from the Kali box against that local, owned target — legal because you own
it. Output is illustrative; exact version strings and headers move because both the rolling image and
the app are pinned-but-updatable, so focus on the **method**, not the literal bytes.

> Everything here is **non-intrusive**: you observe, enumerate and fingerprint. You do not log in,
> brute-force, inject or exploit. That is the correct posture for a VA-style introductory assessment
> and it keeps the exercise unambiguously legal and safe.

### Walkthrough 1 — Scope and authorize before anything technical (Phase 0)

The first "technique" is writing, not scanning. Before you run a single tool you record the scope and
the authorization. A minimal RoE for this lab:

```
RULES OF ENGAGEMENT - PEN-103 M11 self-study assessment
Client / owner:     me (this lab runs on hardware I own)
In scope:           the host 'target' on the lab network (OWASP Juice Shop), TCP only
Out of scope:       the Kali attacker host, my host laptop, my home/office LAN,
                    the public internet, ALL third-party services
Allowed activity:   host discovery, port scanning, service + web fingerprinting,
                    reading HTTP responses (NON-INTRUSIVE enumeration only)
Forbidden activity: exploitation, login/brute-force attempts, denial-of-service,
                    any traffic to anything not named in scope
Window:             now until I run teardown.sh
Stop condition:     if any scan reaches a host other than 'target', stop immediately
Data handling:      findings stay in this lab directory; destroyed at teardown
Authorization:      I own these systems and authorize this test.  <signature/date>
```

**Why it works:** this document is the control that makes the rest of the walkthrough an *assessment*
rather than just *attacking something*. It names the one in-scope host, forbids everything else, bans
intrusive actions, and states who authorized it. Writing it first forces you to decide what you may do
*before* the adrenaline of a live scan tempts you past the line. Even in a lab you own, practising the
discipline is the point — on a real engagement this is a signed contract and your legal protection.

### Walkthrough 2 — Confirm you are pointed only at the in-scope target

Before scanning, prove you know which address is in scope and which are not — the single most common
way beginners cause harm is typing the wrong target.

```bash
# On the Kali box: what is MY address, and what is the target's?
ip -brief address show            # your Kali interface(s) on the lab network
getent hosts target               # resolve the in-scope hostname to its lab IP
# 172.30.0.20     target
```

**Why it works:** `getent hosts target` resolves the in-scope name via the lab's embedded DNS to a
single IP on the private `labnet` subnet. You write that IP into your notes as *the only address you
will scan*. `ip -brief address` shows your own address so you can confirm your Kali box and host LAN
are deliberately **excluded**. This is the running, technical version of the scope box diagram: scope
is enforced by you, every command, by only ever naming `target`.

### Walkthrough 3 — Host discovery and port enumeration (Phase 1→2)

Now the classic opening move of the enumeration phase: find the live host and its open ports/services.

```bash
# Is the in-scope host up, and which TCP ports are open?
nmap -Pn -sV target
```

```
Starting Nmap ...
Nmap scan report for target (172.30.0.20)
Host is up (0.00030s latency).
Not shown: 999 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
3000/tcp open  http    Node.js Express framework
Service detection performed. ...
```

**Why it works:** `nmap` is the Information-Gathering/enumeration workhorse. `-Pn` ("no ping") tells it
to treat the host as up and scan anyway, which is robust in container and firewalled environments where
ICMP may be filtered; `-sV` turns on **service/version detection**, so instead of just "port 3000 open"
you learn *what is listening* — an HTTP service identifying as a Node.js **Express** application. That
single line is your first finding-in-waiting: a web app on an unencrypted port. You record the host,
the port, the service and the detected version in your notes; everything after this is deeper
inspection of what nmap just surfaced.

### Walkthrough 4 — Fingerprint the web service (Phase 2, analysis)

A port number is not enough; you want to know *what the application is* and how it presents itself.
Two complementary tools, plus raw `curl`:

```bash
# Fingerprint the web stack: title, frameworks, server, headers.
whatweb http://target:3000

# Look at the raw response headers yourself (trust, but verify the tool).
curl -sSI http://target:3000 | sed -n '1,20p'
```

```
http://target:3000 [200 OK] Country[RESERVED][ZZ], HTTPServer[...],
   Title[OWASP Juice Shop], Script[...], X-Content-Type-Options[nosniff], ...
```

**Why it works:** `whatweb` sends a few HTTP requests and matches the responses against a large
signature database to name the technologies — the application (**OWASP Juice Shop**), the web
framework, JavaScript libraries, and which security-relevant headers are present or absent. `curl -I`
(capital `i` = headers only, Module 03/09 territory) lets you read the exact response headers with your
own eyes, which is how you confirm a tool's claim and how you spot what is **missing** (no
`Strict-Transport-Security` because the service is plain HTTP, perhaps no `Content-Security-Policy`,
etc.). Fingerprinting is the bridge between "a service exists" and "here is specifically what might be
wrong with it."

### Walkthrough 5 — Classify and rate a finding

Enumeration produces observations; an assessment turns each observation into a **finding** with a
title, a severity and evidence. A lightweight, non-intrusive catalogue pass:

```bash
# A quick, safe web server checklist scan (headers, server info, common issues).
nikto -host http://target:3000 -nointeractive
```

Then, for each observation, write a finding row. A finding has, at minimum:

```
ID    Title                                   Severity  Evidence / where seen
F-01  Web service runs over cleartext HTTP     Medium    nmap 3000/tcp http; no TLS; curl http://
F-02  Verbose technology fingerprint exposed   Low       whatweb: Title[OWASP Juice Shop], framework
F-03  Missing HTTP security headers            Medium    curl -I: no Strict-Transport-Security / CSP
F-04  Known-vulnerable / outdated components    High      app is a deliberately vulnerable build
```

**Severity** is a judgement about **impact × likelihood**. Professionally this is often formalised with
**CVSS** (a 0.0-10.0 score) and mapped to Low/Medium/High/Critical bands; for an introductory report,
a defensible Low/Medium/High with a one-line justification is enough. The key discipline is that every
finding is backed by **evidence** — the exact command output or header that proves it — so the client
can reproduce it. "Trust me, it's insecure" is not a finding.

**Why it works:** `nikto` automates a catalogue of safe web-server checks (missing headers, server
version disclosure, interesting files) and gives you raw material fast; you then exercise *judgement*
to turn raw scanner output into rated, evidence-backed findings. This is exactly the VA deliverable:
weaknesses, found and prioritised — stopping short of exploiting them.

### Walkthrough 6 — Write the report (Phase 3)

The report is the product. A short engagement report needs five parts:

```
1. EXECUTIVE SUMMARY   2-4 sentences, plain English, for a non-technical reader:
                       what you tested, how many issues, the overall risk picture.
2. SCOPE & METHODOLOGY What was in scope (from Walkthrough 1) and the phases you ran
                       (information gathering -> enumeration -> analysis, non-intrusive).
3. FINDINGS            The table from Walkthrough 5: ID, title, severity, evidence,
                       ordered highest severity first.
4. RECOMMENDATIONS     For each finding, a concrete fix (enable TLS, add security
                       headers, update components, reduce version disclosure).
5. APPENDIX            Raw tool output / commands, so the client can reproduce you.
```

**Why it works:** the structure serves two very different readers at once — an executive who reads only
part 1 and a sysadmin who lives in parts 3-5 — which is the real skill of reporting. Ordering findings
by severity puts the most important risk first. Pairing every finding with a specific recommendation is
what makes the report *actionable*: the client can hand part 4 to their engineers and close the issues.
Assembling this one page is the capstone of the lab, and in miniature it is the deliverable of every
real engagement you will ever run.

## Tools reference

| Tool / command | What it does | One-line example |
|----------------|--------------|------------------|
| `nmap -Pn -sV <host>` | host up-check + port scan + service/version detection | `nmap -Pn -sV target` |
| `nmap -p- <host>` | scan all 65535 TCP ports (thorough enumeration) | `nmap -p- -Pn target` |
| `whatweb <url>` | fingerprint a web app: tech, framework, title, headers | `whatweb http://target:3000` |
| `curl -sSI <url>` | fetch only the HTTP response headers | `curl -sSI http://target:3000` |
| `nikto -host <url>` | automated safe web-server checks (headers, server info) | `nikto -host http://target:3000` |
| `getent hosts <name>` | resolve a hostname to its IP (confirm the in-scope target) | `getent hosts target` |
| `ip -brief address` | show your own addresses (confirm what is *out* of scope) | `ip -brief address show` |
| `dnsenum` / `whois` | passive/active DNS and registration recon (info gathering) | `whois example.com` (conceptual) |
| Reporting notes tools | organise findings/evidence into a report | CherryTree, a Markdown file, Faraday |
| `kali-tools-*` metapackages | install a whole phase's toolset at once (Module 10) | `apt install kali-tools-web` |

## Common pitfalls

- **Scanning before scoping.** Running `nmap` first and "sorting out paperwork later" is backwards and,
  off a lab, illegal. The signed scope/authorization comes *first*, every time.
- **Typing the wrong target.** One mistyped octet and you are scanning an out-of-scope (or third-party)
  host. Resolve and confirm the in-scope address, and only ever name it.
- **Confusing a VA with a pentest.** Handing a client raw scanner output and calling it a penetration
  test is mis-selling. A VA lists and rates; a pentest proves exploitability. Know which you are doing.
- **Findings without evidence or severity.** "The site is insecure" is useless. Every finding needs a
  reproducible piece of evidence and a defensible severity, or the client cannot act on or trust it.
- **Treating the scanner's output as the finished product.** Tools produce *observations*; the assessor
  produces *findings*. Scanners have false positives and miss context; judgement is the value you add.
- **Scope creep.** "While I was there I also looked at…" is how a paid engagement becomes a legal
  incident. If it is not named in scope, it does not get touched.
- **Weak data handling.** Scan output and screenshots are sensitive. Leaving them lying around, or
  emailing a report in the clear, can itself be the breach. Encrypt, transmit securely, destroy on
  completion.
- **Burying the risk.** A report whose critical finding is on page 40 in jargon has failed. Lead with a
  plain-English executive summary and order findings by severity.

## Detection and mitigation

PEN-103 closes on the defender's side of the same coin: if this module is "how an assessment looks
going out," here is how it looks **coming in**, and how to fix what it finds. This matters because the
systems you secured in Module 07 are exactly the systems an assessment probes.

**Detecting assessment-style activity (the defender's view):**

- **Port scans are noisy and logged.** A burst of connection attempts across many ports from one source
  in a short window is the classic `nmap` signature. Firewall logs, an IDS/IPS (e.g. Suricata, Snort),
  and connection-rate monitoring all surface it. The host-level firewall and logging you built in
  Module 07 are what record it.
- **Web fingerprinting shows up in web-server logs** as a cluster of requests for `/`, `robots.txt`,
  common paths and unusual user-agents (`whatweb`, `Nikto`) within seconds. Log review and simple
  alerting on known scanner user-agents or request-rate spikes catch it.
- **Authorized scans should be pre-announced.** On a real engagement the blue team is often told the
  source IP and window so they can distinguish the authorized assessor from a real attacker — and so a
  *lack* of that pre-agreement, from an unexpected source, is a genuine incident to escalate.

**Mitigating the finding types this assessment surfaces:**

- **Cleartext HTTP (F-01)** → serve over **HTTPS/TLS**, redirect HTTP→HTTPS, and add
  `Strict-Transport-Security`.
- **Missing security headers (F-03)** → set `Content-Security-Policy`, `X-Content-Type-Options:
  nosniff`, `X-Frame-Options`/frame-ancestors, and HSTS at the web server or app layer.
- **Version/technology disclosure (F-02)** → suppress verbose `Server`/`X-Powered-By` banners and
  descriptive error pages so the stack is not advertised to an attacker.
- **Outdated/known-vulnerable components (F-04)** → patch and update dependencies on a schedule
  (Module 08's `apt full-upgrade`, and language-ecosystem equivalents), and track components against a
  vulnerability feed.
- **Reduce attack surface generally** → the Module 07 playbook: disable services you do not need, put a
  default-deny firewall in front, and monitor the logs that make scans visible in the first place.

The deeper lesson: an assessment does not *create* risk, it *reveals* risk that was already there. The
fix is never "block the scanner" — it is to remediate what the scanner found.

## Key takeaways

1. **An assessment is authorized, structured and evaluative.** The same tools an attacker uses become
   an assessment the moment there is written authorization, a methodology and a report aimed at reducing
   the owner's risk.
2. **Know the types.** Vulnerability assessment (find + rate), penetration test (prove impact), red team
   (emulate a real adversary, test detection), audit (measure against a baseline) and compliance (prove a
   standard) answer different questions — picking the right one is half the job.
3. **The lifecycle is ordered and gated.** Pre-engagement/authorization → information gathering →
   enumeration & analysis → reporting → remediation/retest. Nothing technical happens before the legal
   gate, and reporting is the real deliverable.
4. **Scope and authorization are the law of the engagement.** If it is not in scope, you do not touch
   it; written authorization is your legal basis; stay inside the window; protect and destroy the data
   you handle.
5. **Kali is organised by phase.** Its tool categories and `kali-tools-*` metapackages map onto the
   lifecycle — information gathering, vulnerability/web analysis, exploitation, reporting — which is why
   it is the assessor's standard platform. In this course you worked phases 1-3; PEN-200 takes you into
   exploitation.

## Further reading

- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment* (the canonical,
  free, vendor-neutral methodology): <https://csrc.nist.gov/publications/detail/sp/800-115/final>
- Penetration Testing Execution Standard (PTES) — phase-by-phase methodology:
  <http://www.pentest-standard.org/>
- OWASP Web Security Testing Guide (WSTG) — how web apps are assessed:
  <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Top 10 — the vulnerability classes behind most web findings: <https://owasp.org/www-project-top-ten/>
- OSSTMM (Open Source Security Testing Methodology Manual): <https://www.isecom.org/OSSTMM.3.pdf>
- FIRST CVSS specification (how severity scores are built): <https://www.first.org/cvss/>
- OWASP Juice Shop (the deliberately vulnerable target used in the lab; MIT-licensed):
  <https://owasp.org/www-project-juice-shop/>
- Kali Tools documentation (nmap, whatweb, nikto, and the tool categories):
  <https://www.kali.org/tools/>
- Legal background (for awareness, not legal advice): U.S. Computer Fraud and Abuse Act (18 U.S.C.
  §1030); UK Computer Misuse Act 1990.
- MITRE ATT&CK — Reconnaissance (TA0043) and Active Scanning (T1595):
  <https://attack.mitre.org/tactics/TA0043/>
