# Introduction to Offensive Cybersecurity Skills

Course: SEC-100 (Cybersecurity Essentials) · Module 16 · Level 100 (OSCC-SEC)

**Official description:** *Introduction to the most foundational skills needed for a career in
cybersecurity.*

The first fifteen modules built the ground floor: the CIA triad, frameworks, roles, Linux and Windows,
scripting, networking, firewalls, cloud, AI and cryptography. This module opens a new wing of the
course — the **offensive block** (modules 17–22) — and its job is to *orient* you before you walk in.
Offensive security means deliberately attacking systems in order to find their weaknesses first, so
they can be fixed before a real adversary finds them. That sentence hides a second, non-negotiable half:
you may only do it to systems you own or have been **explicitly, provably authorized** to test.
Everything else in this module hangs off that rule.

This is a level-100 module, so we define every term and assume no prior offensive experience. We will
*not* run exploits here — modules 17–22 do that, in lab environments built for it. Instead you will
learn the landscape, the mindset, the vocabulary (the kill chain and MITRE ATT&CK), and above all the
**legal and ethical foundations** that make the difference between a security professional and a
criminal. The lab is a methodology and ethics exercise plus one safe, fully-local recon warm-up against
a container on your own machine. Nothing here points at anyone else's systems, and nothing you learn
here is a licence to attack.

> **The one rule that overrides everything else:** test only systems you own, or that you have specific,
> written authorization to test. No authorization, no test. "It was only a scan," "I was just curious,"
> and "I didn't change anything" are not defences. If you remember one thing from this module, remember
> that.

---

## Learning objectives

By the end of this module you will be able to:

1. **Explain what offensive security is and why it exists** — the "find the weakness before the
   adversary does" argument — and describe how offensive work feeds directly into defence.
2. **Distinguish the main offensive disciplines** — penetration testing, red teaming, bug bounty,
   exploit development and social engineering — and say how they differ in goal, scope and style.
3. **State the legal and ethical foundations of all offensive work**: authorization, scope, rules of
   engagement (RoE), written permission, responsible disclosure, and an awareness-level understanding
   of unauthorized-access laws (e.g. the US CFAA and equivalents).
4. **Describe the attacker mindset** and walk through a high-level **cyber kill chain / MITRE ATT&CK**
   model — reconnaissance, initial access, execution, persistence, privilege escalation, lateral
   movement, command-and-control and exfiltration.
5. **Name the common tool categories** (scanners, exploitation frameworks, command-and-control) at an
   awareness level, without needing to operate them yet.
6. **Map the upcoming SEC-100 offensive modules (17–22) onto the kill chain**, and place the OffSec
   offensive certifications (OSCP and friends) in context.

---

## Background

### Why offensive security exists

Defence alone has a structural problem: a defender has to be right everywhere, every time, while an
attacker only has to be right once. You can read your own configuration files for years and still not
notice the one forgotten test account, the one service left listening on the internet, the one input
field that trusts what the user typed. Offensive security is the discipline of **taking the attacker's
point of view on purpose**, under controlled and authorized conditions, so that the gaps get found by
someone on your side first.

The value is asymmetric in the defender's favour when done right. A single authorized assessment can
surface a chain of small weaknesses that together would let a real intruder reach the crown jewels — and
because the testers write it all down, the organisation gets a prioritised list of fixes instead of a
breach notification. This is why offensive skills belong in a *foundational* course even for people who
plan to spend their careers on defence: **you cannot defend against an attack you do not understand**,
and the fastest way to understand an attack is to have walked through it yourself in a lab.

```
  Adversary's view                    Defender-who-attacks view
  ----------------                    --------------------------
  Find ONE way in, quietly            Find EVERY way in, and write it down
  No rules, no scope                  Authorization, scope, rules of engagement
  Success = breach + profit/harm      Success = a report that gets gaps fixed
  Never tells you what they did       Tells you exactly what they did and how
```

The two columns use many of the *same techniques*. The difference is authorization, intent and the
paper trail. That difference is the whole profession.

### The main offensive disciplines

"Offensive security" is an umbrella. Under it sit several distinct jobs that share techniques but differ
in goal, scope and style. At level 100 you only need to tell them apart.

| Discipline | Core question it answers | Typical scope | Style |
|------------|--------------------------|---------------|-------|
| **Penetration testing** | "What vulnerabilities exist in this system, and can they be exploited?" | A defined set of hosts/apps, fixed window | Broad, find-everything, fully documented |
| **Red teaming** | "Can a determined adversary achieve a specific objective without being caught?" | Goal-based (e.g. "reach the payroll data"), often whole org | Stealthy, objective-driven, tests detection too |
| **Bug bounty** | "Will independent researchers find bugs we missed, for a reward?" | Whatever the program's policy lists as in-scope | Crowd-sourced, continuous, report-for-pay |
| **Exploit development** | "Can this vulnerability be turned into reliable code that runs?" | A single piece of software / vulnerability | Deep, technical, research-heavy |
| **Social engineering** | "Can people be manipulated into breaking security?" | Phishing, pretext calls, physical — only if in the RoE | Human-focused, high legal/ethical sensitivity |

A few clarifications that trip up newcomers:

- **Pentest vs red team.** A penetration test aims for *coverage* — find as many real issues as
  possible and report them all. A red team engagement aims for *a goal under realistic conditions* and
  deliberately tries to stay quiet, because part of what it tests is whether the blue team (defenders)
  notice. A pentest tells you "here are your holes"; a red team tells you "here is whether your people
  and tools would have caught a real intrusion."
- **Bug bounty is still authorized.** It feels like "anyone can hack us," but every legitimate program
  publishes a **policy and scope** — which assets are fair game, which are off-limits, what techniques
  are banned (almost always no DoS, no social engineering, no touching other users' data). Going outside
  that policy is not bug hunting; it is unauthorized access.
- **Social engineering is the most legally sensitive** because it targets people and often touches
  third parties. It only happens when it is explicitly written into the rules of engagement, with care
  taken not to harm the individuals involved.

### Where this sits in a career, and where OffSec certs fit

Offensive roles range from junior penetration tester and web application tester through red teamer,
exploit developer and security researcher. SEC-100 / OSCC-SEC is the on-ramp: it proves you understand
the concepts and can perform basic hands-on tasks. From here, the common offensive progression in the
OffSec catalogue is roughly:

- **OSCP (PEN-200)** — the well-known hands-on network penetration testing certification; the natural
  next deep-dive after this course's offensive block.
- **OSWA / OSWE (WEB-200 / WEB-300)** — web application assessment and white-box web exploitation.
- **OSEP (PEN-300)** — evasion and more advanced pentesting; **OSED (EXP-301)** — exploit development.

You do not need any of those yet. The point for now: the offensive block of SEC-100 is the first rung,
and it is designed to show you which direction you might want to specialise in — while making the
legal and ethical ground rules second nature.

---

## Technique walkthroughs

At level 100 the "techniques" here are ways of *thinking and working*, not exploits. Four matter most:
the legal/authorization foundation, the engagement lifecycle, the attacker mindset, and the kill chain.

### Walkthrough 1 — Authorization, scope and rules of engagement (the foundation)

Before any packet is sent, three documents (or sections of one document) must exist and be agreed:

1. **Authorization / permission to test.** A signed statement, from someone with the authority to grant
   it, saying "this organisation authorizes this tester to perform these activities against these
   systems during this period." Testers often call this the *authorization letter* or, informally, the
   "get-out-of-jail-free letter," and they keep a copy with them during the engagement. **Verbal
   permission is not enough** — if it is not written and signed, assume you are not authorized.
2. **Scope.** The explicit list of what is **in scope** (specific hostnames, IP ranges, applications,
   accounts) and what is **out of scope** (everything else — and often some explicitly named exclusions
   such as production databases, third-party services, or payment systems you do not own). The default
   for anything not listed is **out of scope**.
3. **Rules of engagement (RoE).** The "how": the testing window (dates and hours), which techniques are
   allowed or forbidden (e.g. "no denial-of-service," "no social engineering," "no modifying data"),
   data-handling rules for anything sensitive you find, an emergency contact, and a **stop condition** —
   how to halt immediately if something breaks or if you find evidence of a real, prior compromise.

Why so much paperwork for a "fun" job? Because the *only* legal difference between an authorized test
and a crime is this agreement. The techniques are identical. Here is the reasoning an ethical tester
runs through before touching anything:

```
  Do I have WRITTEN authorization from someone allowed to give it?  --no--> STOP. Do not test.
        | yes
  Is this exact target on the IN-SCOPE list?                        --no--> STOP. Out of scope.
        | yes
  Is this technique ALLOWED by the rules of engagement?             --no--> STOP. Not permitted.
        | yes
  Am I inside the authorized time window?                           --no--> STOP. Window closed.
        | yes
  Proceed -- and log exactly what you do, when, and from where.
```

A critical subtlety: a third-party service (a SaaS payment processor, a cloud provider's own
infrastructure, another company's API your target happens to call) is **not yours to authorize**, even
if your client uses it. Your client cannot give you permission to attack systems they do not own.
Testing such a system is unauthorized access against a party who never agreed — exactly the kind of act
these laws exist to punish.

### Walkthrough 2 — The law, at awareness level

You are not expected to be a lawyer, but you must know that **unauthorized access to a computer system
is a crime in essentially every jurisdiction**, and that the technical triviality of the act is
irrelevant to its legality.

- **United States — Computer Fraud and Abuse Act (CFAA).** Broadly prohibits intentionally accessing a
  computer "without authorization" or "exceeding authorized access." A port scan, a login attempt with
  guessed credentials, reading data you were not granted — all can fall under it.
- **United Kingdom — Computer Misuse Act 1990.** Criminalises unauthorized access, unauthorized access
  with intent to commit further offences, and unauthorized acts impairing a computer.
- **European Union — the Directive on attacks against information systems (2013/40/EU)**, implemented in
  member-state law, covers illegal access, system interference and interception.
- Most other countries have an equivalent. "I was testing security" is **not** a defence without
  authorization.

The practical takeaway for a learner: never point a tool at a system you do not own or have written
permission to test — not a website you admire, not a friend's server "to help them," not a device on a
public or café network. Build your own lab (as this course does) or use environments explicitly provided
for practice. **Responsible disclosure** is the right path if you *stumble upon* a real flaw in
something you use: report it privately to the owner (or via their published security.txt / disclosure
program), give them reasonable time to fix it, and do not exploit it or publicise it first.

### Walkthrough 3 — The attacker mindset

The attacker mindset is a habit of asking *"what did the designer assume, and what happens if that
assumption is false?"* Defenders think about the intended path through a system; attackers think about
every *other* path. Some recurring moves of that mindset:

- **Enumerate relentlessly.** Most of real offensive work is patient information gathering, not dramatic
  exploits. The more you know about a target, the smaller the leap to compromise.
- **Assume nothing is trusted just because it is internal.** "Only our app calls this API" is an
  assumption, not a control.
- **Chain small issues.** A low-severity information leak plus a weak default password plus an
  over-privileged account can equal full compromise, even though none of the three alone looks alarming.
- **Think about people and process, not just code.** The easiest way in is often a convincing email, a
  reused password, or a help desk that resets credentials without verifying identity.

For a *defender*, the same mindset is a gift: it tells you where to look, what to log, and which small
misconfigurations actually matter.

### Walkthrough 4 — The cyber kill chain and MITRE ATT&CK

To talk about attacks precisely, the industry uses shared models. Two you must recognise:

- **The cyber kill chain** — a linear, high-level story of an intrusion, from first look to final
  impact. Good for explaining the *shape* of an attack.
- **MITRE ATT&CK** — a large, public, continuously updated knowledge base of adversary **tactics**
  (the *why* — the goal of a step) and **techniques** (the *how*). Each tactic has an ID (e.g.
  `TA0043` Reconnaissance) and contains many techniques (e.g. `T1595` Active Scanning). ATT&CK is the
  common language both red and blue teams use to describe and measure coverage.

A simplified end-to-end flow, with the ATT&CK tactic each phase maps to:

```
  1. Reconnaissance (TA0043)        Learn about the target: names, emails, domains, exposed services.
          |
  2. Initial Access (TA0001)        Get the first foothold: phishing, an exposed app, stolen creds.
          |
  3. Execution (TA0002)             Run attacker code on the foothold host.
          |
  4. Persistence (TA0003)           Survive reboots/logouts: scheduled tasks, services, new accounts.
          |
  5. Privilege Escalation (TA0004)  Go from a normal user to admin/SYSTEM/root.
          |
  6. (Credential Access TA0006 /    Steal passwords/hashes; map the network from the inside.
      Discovery TA0007)
          |
  7. Lateral Movement (TA0008)      Use what you stole to reach other hosts.
          |
  8. Command & Control (TA0011)     Keep a channel back to the attacker, often disguised as normal web.
          |
  9. (Defense Evasion TA0005)       Hide: clear logs, disable tools, blend in.
          |
 10. Exfiltration (TA0010) /        Steal the data, or cause harm (ransomware, destruction).
     Impact (TA0040)
```

Real intrusions are not perfectly linear — attackers loop back, skip steps, or run several at once — but
the model gives everyone a shared vocabulary. When you can name the tactic behind an action ("that's
persistence," "that's lateral movement"), you can map a defender's detections against it and find the
blind spots. You will practise exactly this mapping in the lab.

### Common tool categories (awareness level)

You will *use* these in later modules; here just recognise what each category is for. Naming a tool is
not an instruction to point it at anything — all of them are legal to run only against systems you own
or are authorized to test.

| Category | What it does | Example names (awareness only) |
|----------|--------------|--------------------------------|
| **Recon / OSINT** | Gather public information about a target | WHOIS, DNS tools, search engines, theHarvester |
| **Network/port scanners** | Find live hosts, open ports, service versions | Nmap, masscan |
| **Vulnerability scanners** | Flag known vulnerabilities automatically | OpenVAS/Greenbone, Nuclei |
| **Web app proxies/scanners** | Intercept and test web requests | Burp Suite, OWASP ZAP |
| **Exploitation frameworks** | Launch and manage known exploits | Metasploit Framework |
| **Password/credential tools** | Crack hashes, test credential reuse | Hashcat, John the Ripper |
| **Command-and-control (C2)** | Manage footholds and post-exploitation | (various; studied later, used in labs only) |

### How the SEC-100 offensive block maps to the kill chain

This module is the doorway; modules 17–22 walk the path. Roughly:

| Kill-chain phase(s) | SEC-100 module |
|---------------------|----------------|
| The whole process, scoping, methodology and reporting | **17 — Penetration Testing Process** |
| Reconnaissance, enumeration | **18 — Information Gathering and Enumeration** |
| Initial access against web, understanding web attacks | **19 — Understanding Web Attacks** |
| Initial access, execution, persistence, privilege escalation on hosts | **20 — Attacking Endpoints** |
| Defense evasion (and the network/AV controls it evades) | **21 — Defense Evasion** |
| The whole process applied to cloud environments | **22 — Offensive Cloud Fundamentals** |

Keep this table in mind as you go: each later module is one slice of the picture you are getting here.

---

## Tools reference

This module is conceptual, so the "tools" are the artefacts and models you will produce or use, plus the
one command-line tool the lab's recon warm-up needs.

| Tool / artefact | What it is | One-line example / use |
|-----------------|------------|------------------------|
| Authorization letter | Signed written permission to test | Kept on hand for the whole engagement |
| Scope document | In-scope and out-of-scope assets | "In: `app.example.internal`; Out: everything else" |
| Rules of engagement (RoE) | Allowed techniques, window, contacts, stop condition | "No DoS; test 00:00–06:00; stop on data loss" |
| MITRE ATT&CK | Public tactics/techniques knowledge base | Look up a tactic ID, e.g. `TA0008` Lateral Movement |
| `curl` | Fetch a URL and inspect headers/body | `curl -i http://127.0.0.1:8088/` (banner + body) |
| `curl` (robots) | Read a site's `robots.txt` | `curl -s http://127.0.0.1:8088/robots.txt` |

`curl` flags worth knowing for the lab: `-i` (include response headers — where service *banners* live),
`-s` (silent, no progress meter), `-I` (headers only). Reading a banner and a `robots.txt` is the most
basic, passive, non-intrusive form of enumeration — and in the lab you do it only against a container on
your own machine, bound to `127.0.0.1`.

---

## Common pitfalls

- **Treating "out of scope" as "probably fine if I'm careful."** Out of scope means *do not touch*, full
  stop. The most common way a junior tester gets into legal trouble is scope creep: following an
  interesting link onto a system that was never authorized.
- **Assuming the client can authorize third-party systems.** They cannot authorize what they do not own.
  Payment processors, cloud control planes, upstream SaaS and another company's API are off-limits
  unless that party has itself given written permission.
- **Confusing a verbal "yeah, go ahead" with authorization.** If it is not written and signed, you are
  not covered. Get it in writing before you start.
- **Practising on systems that are not yours.** A live website, a friend's box, a device on public
  Wi-Fi, a "test" against a vendor "to prove a point" — all are potentially criminal. Use your own lab.
- **Thinking a scan is harmless.** Scanning can crash fragile services, trip intrusion detection, and —
  critically — is itself unauthorized access in many jurisdictions. Legality is about authorization, not
  about how gentle the action feels.
- **Confusing pentest and red team expectations.** Running loud, find-everything scans during an
  engagement that was meant to be a stealthy red team exercise defeats the purpose (and vice versa).
  Read the RoE to know which game you are playing.
- **Skipping the report.** For an attacker the compromise is the end; for a professional the *report* is
  the product. Undocumented findings deliver no value to the defender.

---

## Detection and mitigation

Per the course's defensive angle, here is how the offensive activity introduced above looks from the
blue-team side — because the reason to learn offence is to improve defence.

- **Reconnaissance** is hard to stop but observable: unusual DNS enumeration, scraping of staff
  directories, and bursts of connection attempts. Mitigation is mostly reducing your public footprint
  (minimise exposed services, limit information leakage) and monitoring perimeter logs.
- **Port/vulnerability scanning** shows up as many connections to many ports from one source in a short
  time. IDS/IPS and firewall logs catch it; rate-limiting and default-deny reduce the attack surface.
- **Initial access via phishing** is countered with user training, email filtering, MFA (so a stolen
  password is not enough), and attachment sandboxing.
- **Persistence, privilege escalation and lateral movement** are detected by endpoint telemetry
  (new scheduled tasks/services, suspicious process trees, unusual admin logons) fed into a SIEM, and
  mitigated by least privilege, patching, and network segmentation (Module 11).
- **Command-and-control and exfiltration** hide in normal-looking web traffic; egress filtering, DNS
  monitoring, and baselining of outbound volume help surface them.
- **The ATT&CK mapping you practise in the lab is itself a defensive tool:** laying your detections over
  the ATT&CK tactics shows exactly which phases you would and would not catch — your coverage gaps.

The single best mitigation against *unauthorized* testing is the same control that makes *authorized*
testing legal: strong authorization and access control. The law and good engineering agree here.

---

## Key takeaways

- Offensive security exists to **find weaknesses before adversaries do**, under authorized and
  controlled conditions, and its ultimate purpose is to make defence better.
- The disciplines — **penetration testing, red teaming, bug bounty, exploit development, social
  engineering** — share techniques but differ in goal, scope and style.
- **Authorization is the entire profession.** The techniques of a tester and a criminal are identical;
  the written authorization, agreed scope and rules of engagement are the only thing that separates
  them. Test only what you own or are explicitly, provably authorized to test.
- Know, at awareness level, that **unauthorized access is a crime** (CFAA, Computer Misuse Act, EU
  Directive 2013/40/EU and equivalents). A scan is not "harmless," and "I was just testing" is not a
  defence.
- The **kill chain / MITRE ATT&CK** gives everyone a shared vocabulary — recon, initial access,
  execution, persistence, privilege escalation, lateral movement, C2, exfiltration/impact — and mapping
  actions onto it exposes defensive blind spots.
- The SEC-100 offensive block (modules 17–22) walks this kill chain in depth; OffSec's OSCP and later
  certifications are where you go to specialise. This module is the doorway and the rulebook.

## Further reading

Public references only; all are free to read.

- **MITRE ATT&CK** — the Enterprise tactics and techniques matrix: <https://attack.mitre.org/>.
  Start with the tactics list (TA0043 Reconnaissance … TA0040 Impact).
- **MITRE ATT&CK Design and Philosophy** (MITRE technical paper) — why the model is structured as
  tactics and techniques.
- **Lockheed Martin — "Intelligence-Driven Computer Network Defense" (Cyber Kill Chain)** — the original
  kill-chain paper (Hutchins, Cloppert, Amin).
- **NIST SP 800-115, *Technical Guide to Information Security Testing and Assessment*** — the standard
  reference for how authorized security testing is planned and conducted.
- **PTES — Penetration Testing Execution Standard** (<http://www.pentest-standard.org/>) — a
  community methodology covering pre-engagement, scoping and reporting.
- **OWASP** — Web Security Testing Guide and Top Ten, for the web-attack concepts module 19 builds on.
- **US Computer Fraud and Abuse Act (18 U.S.C. § 1030)**; **UK Computer Misuse Act 1990**; **EU
  Directive 2013/40/EU** — read the summaries to understand what "unauthorized access" means in law.
- **RFC 9116 — `security.txt`** — the standard way organisations publish a contact for responsible
  disclosure.
- **ISO/IEC 29147 (vulnerability disclosure)** and **ISO/IEC 30111 (vulnerability handling)** — the
  international standards behind responsible disclosure.
