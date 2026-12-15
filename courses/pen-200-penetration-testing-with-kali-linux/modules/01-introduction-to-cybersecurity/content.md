# Introduction to Cybersecurity

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 01 · Level 200 (OSCP)

> Official description: *Master the core concepts, technologies, and best practices that form the
> bedrock of information security, providing a solid foundation for your pen testing journey.*

This is the first module of PEN-200 and it is a **framing module**. It does not teach you an exploit.
It teaches you the thing every later module silently assumes: *how a professional penetration test is
scoped, structured, carried out, documented and kept legal.* At this level we assume you already know
TCP/IP, can administer Linux and Windows, and can read a little Bash or Python. We will not re-teach
those. Instead we build the **methodology and the mindset** that turn raw technical skill into a
defensible engagement — and we stand up the local, legal lab scaffolding you will reuse for the rest
of the course.

If you only remember one sentence from this module: **authorization and documentation are not
paperwork around the hacking; they are the engagement.** The exploitation is the easy part.

## Learning objectives

By the end of this module you should be able to:

1. Distinguish **penetration testing** from vulnerability scanning, red teaming, bug bounty and real
   attacks, and state what each produces as a deliverable.
2. Describe the **penetration testing lifecycle** (scoping → recon → enumeration → exploitation →
   post-exploitation → reporting) and explain why it is iterative, not linear.
3. Explain the **offensive security mindset** ("try harder", enumeration before exploitation,
   assume-breach thinking) and apply it to an unfamiliar target.
4. State the **legal and ethical** basis for a test — written authorization, scope, rules of
   engagement — and recognise activity that would fall outside it.
5. Stand up a **local, self-contained lab** (a pinned Kali attacker container plus a local,
   intentionally vulnerable target) and work a documentation-first methodology against it.
6. Produce the three core work products of any engagement: a **scoped engagement note**, a record of
   **confirmed connectivity**, and a **structured finding**.

## Background

### What penetration testing is (and is not)

A **penetration test** is an *authorized, scoped simulation of an attacker* against systems you have
been given written permission to test, whose purpose is to find and demonstrate real, exploitable
weaknesses and report them so they can be fixed. Three words in that sentence do the heavy lifting:

- **Authorized** — someone with the legal authority to permit testing of those systems has said so,
  in writing, before you touch anything. Without it, the same keystrokes are a crime in most
  jurisdictions.
- **Scoped** — the engagement has an explicit boundary: which hosts, which IP ranges, which
  applications, which techniques are allowed, and during which window. Everything outside the
  boundary is off-limits even if it is trivially exploitable.
- **Demonstrate** — a pentest does not merely assert "port 445 looks vulnerable". It *proves* impact
  by safely exploiting the weakness and showing what an attacker could reach, then documents the
  proof so a defender can reproduce and fix it.

It helps to place pentesting against its neighbours:

| Activity | Driven by | Typical output | Depth |
|----------|-----------|----------------|-------|
| **Vulnerability scan** | Automated tool (Nessus, OpenVAS) | List of *potential* issues, often with false positives | Breadth, no proof |
| **Vulnerability assessment** | Scan + human triage | Prioritised, validated issue list | Breadth, light proof |
| **Penetration test** | Human, within a defined scope | Exploited findings + reproduction + remediation | Depth, proof of impact |
| **Red team** | Objective-based (e.g. "reach the payroll DB") | Narrative of an attack chain vs. a defending team | Stealth and realism |
| **Bug bounty** | Independent researchers, open scope-per-program | Individual reported bugs, paid per valid bug | Opportunistic |
| **Real attack** | An adversary, *no* authorization | Damage | Whatever works |

The OSCP exam and this course sit squarely in the **penetration test** row: scoped, hands-on,
proof-driven, and finished only when it is written up.

### The threat landscape, briefly

You are simulating adversaries, so you should know who they are. Threat actors range from
opportunistic **script kiddies** running others' tools, through **organised cybercrime** (ransomware
crews, access brokers) chasing money, to **advanced persistent threats (APTs)** — well-resourced,
often state-aligned groups pursuing long-term objectives with stealth. The **CIA triad**
(Confidentiality, Integrity, Availability) names what they attack and what defenders protect: reading
data they should not (C), changing it (I), or denying access to it (A). A pentest's job is to find
the paths by which any leg of that triad can be broken, before a real actor does.

Frameworks matter because they give you and the defender a shared vocabulary. **MITRE ATT&CK**
catalogues real-world adversary tactics and techniques (e.g. *TA0001 Initial Access*,
*T1190 Exploit Public-Facing Application*); mapping your findings to ATT&CK IDs lets a blue team see
exactly which behaviours they failed to detect. The **Cyber Kill Chain** (Lockheed Martin) is an
older, linear model of an intrusion (recon → weaponization → delivery → exploitation → installation →
C2 → actions on objectives) that is useful for explaining an attack narrative to non-specialists.

### The penetration testing lifecycle

Every engagement follows the same arc. Draw it as a loop, not a line, because real tests revisit
earlier phases constantly — a credential found during post-exploitation sends you straight back to
enumeration against a new host.

```
        +--------------------------------------------------+
        |                                                  |
        v                                                  |
  +-----------+   +-----------+   +--------------+   +-------------+
  |  Scoping  |-->|   Recon   |-->| Enumeration  |-->| Exploitation|
  | & RoE     |   | (passive  |   | (active,     |   | (prove the  |
  | (legal)   |   |  OSINT)   |   |  per-service)|   |  impact)    |
  +-----------+   +-----------+   +--------------+   +-------------+
                                      ^                    |
                                      |                    v
                                      |            +----------------+
                                      +------------|Post-exploitation|
                                      (new hosts/  | (loot, pivot,   |
                                       creds loop  |  priv-esc)      |
                                       back)       +----------------+
                                                           |
                                                           v
                                                   +----------------+
                                                   |   Reporting    |
                                                   | (the delivera- |
                                                   |  ble)          |
                                                   +----------------+
```

- **Scoping & rules of engagement (RoE)** — agree *what*, *when*, *how* and *who to call*. Produces
  written authorization and the engagement note. This is where legality lives.
- **Reconnaissance** — gather information *about* the target, often passively (public records, DNS,
  leaked credentials). Covered in depth in Module 03.
- **Enumeration** — actively interrogate each discovered service for versions, users, shares,
  endpoints. The maxim is **"enumeration before exploitation"**: most failed OSCP attempts are
  failures of enumeration, not of exploitation.
- **Exploitation** — turn an identified weakness into access, *safely* and within scope, and capture
  proof.
- **Post-exploitation** — once in, escalate privileges, collect evidence of impact, and look for
  routes to further hosts (pivoting). Each new foothold loops back to enumeration.
- **Reporting** — the only artifact the client keeps. An unreported finding did not happen. Module 02
  is dedicated to this.

### The offensive security mindset

Technique is teachable; the mindset is what the OSCP actually certifies.

- **Try Harder** (OffSec's motto): when the obvious path fails, the answer is almost never "it's not
  exploitable" — it is "I have not enumerated enough". Breadth of enumeration beats depth of
  cleverness.
- **Enumerate exhaustively, exploit precisely.** Spend most of your time understanding the target.
  Note *everything*; the detail you ignore at 2pm is the foothold at 2am.
- **Think in attack paths, not isolated bugs.** A low-severity information leak plus a default
  credential plus an over-permissioned service account is a full compromise. Chaining is the craft.
- **Assume breach.** Do not stop at the perimeter; the interesting questions start after initial
  access. "I have a shell" is the beginning, not the end.
- **Document as you go.** You cannot reconstruct a 2am exploit chain from memory the next morning.
  The engagement is only as good as its notes.

### Legal and ethical framing

This is the part that keeps you employed and out of prison. Treat it as a hard gate, not a formality.

- **Written authorization first.** No scope document, signed by someone with authority over the
  assets, means no testing. "A manager said it was fine on a call" is not authorization. In this
  course the authorization is implicit because **you own every lab machine you touch**; in the real
  world it is a signed document.
- **Relevant law.** You do not need to be a lawyer, but know that unauthorized access is criminal:
  e.g. the US **Computer Fraud and Abuse Act (CFAA)**, the UK **Computer Misuse Act 1990**, and
  equivalents elsewhere. Regulated data (PCI-DSS, HIPAA, GDPR) adds handling obligations for anything
  you access during a test.
- **Rules of engagement (RoE).** The RoE records scope boundaries, allowed/forbidden techniques
  (e.g. "no denial-of-service", "no social engineering"), the testing window, data-handling rules,
  and an emergency contact / stop condition if production breaks.
- **Stay in scope.** Finding a trivially exploitable host *outside* the scope is not a win — touching
  it is a breach of contract and possibly a crime. Report that it is reachable; do not test it.
- **Minimise harm and handle data responsibly.** Prefer non-destructive proofs, do not exfiltrate
  real sensitive data beyond what proves the finding, and store engagement data securely, then
  destroy it per the contract.

### How this course and its labs work

PEN-200 is relentlessly hands-on. For this self-study track **every lab is local and legal**: you run
an attacker (Kali) and a deliberately vulnerable target *on your own machine*, in containers or VMs
you control, never against anyone else's system or a public IP. This module builds the smallest
version of that scaffolding — one attacker, one local target, on a private Docker network — and uses
it to rehearse the *workflow* (scope → connect → enumerate → record a finding) rather than any single
exploit. Later modules reuse the exact same pattern with harder targets.

## Technique walkthroughs

Because this is a framing module, the "techniques" are the repeatable *work products and workflow*
you will perform on every future engagement. Each is shown as what it is, why it matters, the
commands, and the expected output.

### Walkthrough 1 — Stand up the local attacker + target lab

**What:** bring up a pinned Kali attacker container and a local intentionally vulnerable target on a
private Docker network so they can reach each other but nothing else can reach them.

**Why it works:** Docker gives each container its own network namespace; a user-defined bridge
network lets containers resolve each other by **service name** and keeps the target off your LAN. No
ports need to be published to the host, so the vulnerable target is never exposed beyond Docker.

```bash
# from the lab/ directory (compose file provided there)
docker compose up -d
docker compose ps
```

Expected output (shape):

```
NAME                 IMAGE                                   STATUS         PORTS
pen200-m01-kali      kalilinux/kali-rolling:latest           Up 4 seconds
pen200-m01-target    bkimminich/juice-shop:v17.1.1           Up 4 seconds   3000/tcp
```

Both containers `Up`; the target's `3000/tcp` is visible to the attacker on the private network but
**not published** to your host.

### Walkthrough 2 — Write the scoped engagement note (RoE)

**What:** before any packet leaves the attacker, write down the scope. This is the authorization
artifact for a local lab.

**Why it works:** scoping first forces you to name your targets, which prevents "scope creep" — the
drift into testing things you were never authorized to touch. It also becomes the skeleton of your
report.

A minimal engagement note captures:

```
Engagement:      PEN-200 Module 01 self-study lab
Tester:          <you>
Authorization:   I own all systems below; no third-party systems in scope.
Window:          <start> to <end>
In scope:        pen200-m01-target  (container, private Docker net, tcp/3000)
Out of scope:    the Docker host, your LAN, the internet, any public IP
Allowed:         enumeration, web requests, non-destructive exploitation
Forbidden:       DoS, anything touching an address not listed In scope
Stop condition:  tear the lab down with ./teardown.sh
```

### Walkthrough 3 — Confirm connectivity to the target

**What:** prove, from the attacker, that you can reach the in-scope target and that a service answers.

**Why it works:** nothing downstream matters until you can talk to the target. Confirming reachability
first separates "the service is down / misconfigured" from "the service is up and I need to work
harder" — a distinction that saves hours.

```bash
# enter the attacker container
docker exec -it pen200-m01-kali bash

# name resolution + reachability on the private network
getent hosts pen200-m01-target
curl -s -o /dev/null -w '%{http_code}\n' http://pen200-m01-target:3000/
```

Expected output (shape):

```
172.x.x.x   pen200-m01-target
200
```

An HTTP `200` is your confirmed-connectivity record. If `curl` hangs or returns `000`, the service is
still starting (Juice Shop takes a few seconds) or the compose network is wrong — not a finding.

### Walkthrough 4 — Light enumeration, the methodical way

**What:** interrogate the one service you have, recording the version/banner and anything the server
volunteers.

**Why it works:** enumeration is just disciplined curiosity. Response headers, error pages and
default content routinely leak the stack, the version, and sometimes credentials. You are building a
map, not launching an attack.

```bash
# headers often reveal the server, framework and version
curl -s -I http://pen200-m01-target:3000/

# what does the landing page advertise about itself?
curl -s http://pen200-m01-target:3000/ | grep -iE '<title>|version|generator'
```

Expected output (shape): an HTTP header block, possibly an `X-Powered-By` or feed/version field, and
a page `<title>`. Record each fact with the command that produced it.

### Walkthrough 5 — Record a structured finding

**What:** turn one observation into a report-ready finding.

**Why it works:** a finding is only useful if a defender can reproduce and fix it. A consistent
structure forces you to supply the five things every finding needs: *what*, *where*, *proof*, *impact*,
*fix*.

```
Title:        Web application discloses its software version
Severity:     Informational / Low
Affected:     pen200-m01-target  tcp/3000  (HTTP)
Evidence:     $ curl -sI http://pen200-m01-target:3000/
              <paste the exact header line that leaks the version>
Reproduce:    1. From the attacker, request the root URL.
              2. Observe the version string in the response.
Impact:       Lets an attacker match the exact version to known CVEs, narrowing
              exploitation effort.
Remediation:  Suppress version banners; return generic Server/X-Powered-By values.
References:   MITRE ATT&CK T1595 (Active Scanning), OWASP WSTG-INFO-02.
```

This structure — refined in Module 02 — is the atomic unit of every report you will ever write.

## Tools reference

At this stage the "tools" are the environment and a couple of probes; the offensive arsenal arrives
in later modules.

| Tool | Purpose | Key flags | One-line example |
|------|---------|-----------|------------------|
| `docker compose` | Bring the lab up/down reproducibly | `up -d`, `ps`, `down`, `logs` | `docker compose up -d` |
| `docker exec` | Get a shell inside a running container | `-it`, `<name> bash` | `docker exec -it pen200-m01-kali bash` |
| `curl` | Probe HTTP, read headers/body | `-I` (headers), `-s` (quiet), `-w` (format) | `curl -sI http://pen200-m01-target:3000/` |
| `getent hosts` | Resolve a name on the Docker network | — | `getent hosts pen200-m01-target` |
| `ip addr` / `ping` | Confirm the attacker's own interfaces / L3 reachability | `-c` (count, for ping) | `ping -c1 pen200-m01-target` |
| a plain text editor | Keep `engagement-note.md` and `findings.md` | — | record every command + result |

## Common pitfalls

- **Skipping the engagement note "because it's only a lab".** The whole point of the module is the
  habit. In a real test, no note means no legal cover.
- **Treating the lifecycle as linear.** You will loop back to enumeration repeatedly; a credential or
  a hostname found late sends you to the start against a new asset.
- **Confusing "a scanner flagged it" with "a finding".** A finding has reproducible proof and a
  stated impact. Potential != proven.
- **Scope creep.** The most common way a competent tester gets into real trouble is touching
  something adjacent and "obviously in scope". If it is not written down as in scope, it is out.
- **Publishing the target.** Never map the vulnerable target's port to your host (`ports:` with a
  host side) or put it on your LAN. Keep it on the private Docker network only.
- **Not recording the command next to the result.** Six months later, "the server was vulnerable" is
  worthless without the exact request that proved it.
- **Mistaking a slow start-up for a failure.** Give the target a few seconds; re-run the connectivity
  check before concluding anything is wrong.

## Detection and mitigation

Even the light activity in this module leaves telemetry, and a good tester understands what a
defender would see — because your report has to tell them.

**What a defender detects from this workflow**

- **Connectivity probes and header requests** show up as web-server access-log lines from a single
  source in a short window. Mapped to MITRE ATT&CK, this is *T1595 Active Scanning* and
  *T1592/T1590 reconnaissance*.
- **Version-disclosure enumeration** is low-noise but, correlated with a later exploit attempt, forms
  the recon → initial-access pattern blue teams hunt for.

**How defenders mitigate / detect it**

- **Authorization controls (the root mitigation):** the real-world defence against unauthorized
  testing is legal and procedural — written scope, change-control windows, and alerting when an
  unexpected source starts probing. A sanctioned test is "mitigated" by being *known*: the blue team
  is told the source IP and window so legitimate testing does not trigger an incident.
- **Reduce information disclosure:** suppress `Server`/`X-Powered-By` banners and version strings,
  return generic error pages, and remove default/sample content. This blunts the enumeration you did
  in Walkthrough 4.
- **Log and alert on reconnaissance patterns:** centralise web access logs, alert on bursts of 404s,
  header-only requests, and known-scanner user-agents; rate-limit or block noisy sources.
- **Network segmentation and least exposure:** keep services off networks that do not need them —
  exactly what the private Docker network models. If the target had been published to the host or LAN,
  its exposure (and your finding's severity) would rise.

The defensive takeaway that persists through the whole course: **every technique you learn to attack
has a corresponding signal to detect and a control to mitigate**, and a complete report names both.

## Key takeaways

- A penetration test is **authorized, scoped, and proof-driven**, and it is finished only when it is
  **reported** — not when you get a shell.
- The **lifecycle** (scope → recon → enumerate → exploit → post-exploit → report) is a **loop**;
  enumeration is where tests are won or lost ("enumerate before you exploit").
- The **mindset** — try harder, chain weaknesses into attack paths, assume breach, document as you go
  — is what the OSCP actually certifies.
- **Authorization and scope are a hard legal gate.** In this course your authorization is that you own
  every machine; never point a tool at anything else.
- You can now stand up a **local, private attacker+target lab** and produce the three core work
  products: a **scoped engagement note**, a **connectivity record**, and a **structured finding**.

## Further reading

- MITRE ATT&CK — Enterprise matrix and technique index: <https://attack.mitre.org/>
  (e.g. T1595 Active Scanning, T1190 Exploit Public-Facing Application).
- OWASP Web Security Testing Guide (WSTG) — information-gathering tests (WSTG-INFO):
  <https://owasp.org/www-project-web-security-testing-guide/>.
- NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*:
  <https://csrc.nist.gov/pubs/sp/800/115/final>.
- PTES — Penetration Testing Execution Standard (lifecycle reference): <http://www.pentest-standard.org/>.
- Lockheed Martin Cyber Kill Chain:
  <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>.
- OWASP Juice Shop project (the local target used in the lab): <https://owasp.org/www-project-juice-shop/>.
- Kali Linux documentation: <https://www.kali.org/docs/>.
