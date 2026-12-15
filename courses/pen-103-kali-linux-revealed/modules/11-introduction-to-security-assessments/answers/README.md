# Answers: Introduction to Security Assessments

Course: PEN-103 (Kali Linux Revealed) · Module 11 · Level 100 (KLCP)

Full worked solutions to the lab, then a self-check quiz. The lab is deterministic in its topology —
the target is always `target` at **172.30.0.20**, serving HTTP on **port 3000**, and the Kali box is
**172.30.0.10** — so the addresses and ports below are what you should see. The web app's exact
version banner and header set depend on the pinned image tag, so where that matters the answer tells
you *what to look for* rather than a fixed byte string. All commands run **inside** the Kali box
(`docker exec -it pen103-m11-kali bash`) unless they start with `docker`.

> Reminder: the whole engagement is **non-intrusive**. Nothing below logs in, brute-forces or exploits
> the target. If a step tempted you to "just try the login," that is PEN-200 territory and outside this
> lab's scope — which is itself the lesson.

---

## Exercise 1 — Scope and authorize the engagement

There is no single "right" wording, but a complete `scope.md` for this lab looks like this:

```
RULES OF ENGAGEMENT - PEN-103 M11 self-study assessment
Client / owner:      me (this lab runs on hardware I own)
Engagement type:     non-intrusive, VA-style security assessment
In scope:            host 'target' (OWASP Juice Shop) at 172.30.0.20, TCP only
Out of scope:        the Kali attacker host (172.30.0.10), my host laptop,
                     my home/office LAN, the public internet, ALL third parties
Allowed activity:    host discovery, port scanning, service + web fingerprinting,
                     reading HTTP responses (enumeration/analysis ONLY)
Forbidden activity:  exploitation, login or brute-force attempts, injection,
                     denial-of-service, any traffic to anything not named in scope
Window:              now until I run teardown.sh
Stop condition:      if any command would reach a host other than 172.30.0.20, stop
Data handling:       results stay in /root/engagement; destroyed at teardown
Authorization:       I own these systems and authorize this test.  <signature/date>
```

Reasoning: every field exists to remove ambiguity *before* the live work starts. The in-scope line
names exactly one host; the out-of-scope line explicitly fences off the attacker box and your own
networks (the single commonest "oops" in a real test is scanning the wrong thing). The
allowed/forbidden split encodes that this is a **vulnerability assessment**, not a penetration test —
we enumerate and rate, we do not exploit. On a real engagement the authorization line is a signature
from someone empowered to grant it; here it is you, because you own the lab. Writing this first is the
discipline the module is really teaching: the legal gate comes before the first packet.

**Success check:** ten fields filled, exactly one in-scope host, attacker box + your LAN explicitly
excluded.

## Exercise 2 — Confirm the in-scope target

```console
root@kali-assess:~/engagement# getent hosts target
172.30.0.20     target

root@kali-assess:~/engagement# ip -brief address show
lo               UNKNOWN        127.0.0.1/8 ::1/128
eth0@if...       UP             172.30.0.10/24 ...
```

Record:

```
IN  scope: 172.30.0.20  (target - the vulnerable web app)
OUT of scope: 172.30.0.10 (this Kali box), my host laptop, everything else
```

Reasoning: `getent hosts target` asks the system resolver (which, in a Docker network, uses Docker's
embedded DNS) to turn the in-scope name into an address — **172.30.0.20**. `ip -brief address show`
(Module 05 networking) shows this Kali box is **172.30.0.10/24** on the same `/24`. Now you can prove,
by address, that every later command names only `172.30.0.20`. This 30-second check is what separates
a professional from someone who fat-fingers an octet and scans a neighbour. Note the target is on the
same subnet but is the *only* authorized target — being reachable is not the same as being in scope.

**Success check:** both IPs recorded; a one-line note that only `172.30.0.20` is in scope.

## Exercise 3 — Enumerate the target's services

```console
root@kali-assess:~/engagement# nmap -Pn -sV target
Starting Nmap ...
Nmap scan report for target (172.30.0.20)
Host is up (0.00032s latency).
Not shown: 999 closed tcp ports (reset)
PORT     STATE SERVICE VERSION
3000/tcp open  http    Node.js Express framework
Service detection performed. Please report any incorrect results ...
Nmap done: 1 IP address (1 host up) scanned in N.NN seconds
```

Record:

```
Open port:   3000/tcp
Service:     http
Stack:       Node.js / Express (web application framework)
Command:     nmap -Pn -sV target
```

Reasoning: `-Pn` tells nmap not to bother with a ping probe and to scan the host as though it is up —
reliable in container/firewalled setups where ICMP may be dropped (without it, a host that ignores
pings can be wrongly reported "down"). `-sV` is the important flag: **service/version detection**. It
does not just report "port 3000 open" — it connects, reads the banner/behaviour, and names the service
as an HTTP server identifying itself as a Node.js **Express** app. That one line is the seed of the
assessment: a web application, on an unencrypted port. A thorough tester might follow with `nmap -p-`
to scan all 65535 ports and confirm nothing else is listening; in this lab 3000 is the only open port.

**Success check:** port `3000/tcp`, service `http`, stack `Node.js/Express` recorded with the command.

## Exercise 4 — Fingerprint the web service

```console
root@kali-assess:~/engagement# whatweb http://target:3000
http://target:3000 [200 OK] Country[RESERVED][ZZ], HTML5, IP[172.30.0.20],
   Script, Title[OWASP Juice Shop], X-Content-Type-Options[nosniff], ...

root@kali-assess:~/engagement# curl -sSI http://target:3000
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Feature-Policy: payment 'self'
Content-Type: text/html; charset=utf-8
...
```

Record (yours may differ in detail by pinned version — the *method* is the point):

```
Application:  OWASP Juice Shop  (from whatweb Title[...])
Framework:    Node.js / Express (confirmed from Ex3 + fingerprint)
Transport:    plain HTTP on :3000  -> NO TLS, so NO Strict-Transport-Security header
Headers seen: X-Content-Type-Options: nosniff ; X-Frame-Options: SAMEORIGIN
Header MISSING: Strict-Transport-Security (service is cleartext HTTP);
                Content-Security-Policy is absent/weak -> note it
```

Reasoning: `whatweb` fires a handful of HTTP requests and matches responses against its signature
database, naming the app from its `<title>` and detecting frameworks/libraries — here identifying
**OWASP Juice Shop**. `curl -sSI` (`-I` = HEAD/headers only, `-s` quiet, `-S` still show errors) lets
you read the raw response headers yourself, which is how you *verify* the tool and, crucially, spot
what is **absent**. Because the service is plain HTTP, there can be no `Strict-Transport-Security`;
checking for `Content-Security-Policy` and the `X-*` headers tells you how hardened (or not) the app
is. Exact headers vary by pinned version — report what *your* instance shows. This is pure analysis:
you learned a lot and never touched a login form.

**Success check:** app name, framework/server, and ≥2 header observations (present/missing), each with
its command.

## Exercise 5 — Build a rated, evidence-backed findings table

Run the safe automated pass for extra raw material:

```console
root@kali-assess:~/engagement# nikto -host http://target:3000 -nointeractive
- Nikto v2.x.x
+ Target IP:          172.30.0.20
+ Target Hostname:    target
+ Target Port:        3000
+ Server: <may be absent / Node>
+ The anti-clickjacking X-Frame-Options header is present.
+ The X-Content-Type-Options header is set ...
+ Uncommon header(s) found ...
+ (various informational notes) ...
```

Then catalogue findings. A solid table for this target:

```
ID    Title                                      Severity  Evidence / where seen
F-01  Known-vulnerable application deployed      High      app identifies as OWASP Juice Shop
                                                           (whatweb Title), a deliberately insecure
                                                           build; Ex4 fingerprint
F-02  Web service served over cleartext HTTP     Medium    nmap 3000/tcp http (Ex3); curl http://,
                                                           no TLS, no Strict-Transport-Security (Ex4)
F-03  Missing/weak HTTP security headers         Medium    curl -I: no Content-Security-Policy /
                                                           no HSTS (Ex4); nikto notes
F-04  Technology/version fingerprint exposed     Low       whatweb + nmap -sV reveal Node.js/Express
                                                           and the app identity (Ex3/Ex4)
```

Severity justification (one line each):

- **F-01 High** — a system running known-vulnerable software is at high *likelihood* of compromise if
  reachable; impact is potentially full application compromise. (We rate the exposure; we do **not**
  exploit it.)
- **F-02 Medium** — cleartext transport exposes any submitted data (credentials, session tokens) to
  interception; impact is confidentiality loss, likelihood depends on network position.
- **F-03 Medium** — absent CSP/HSTS removes defences against injection and downgrade; raises the
  impact of other issues.
- **F-04 Low** — fingerprint disclosure does not directly harm, but it helps an attacker target known
  flaws; low impact, aids other attacks.

Reasoning: `nikto` automates a catalogue of **safe** web-server checks (headers, server banner,
interesting files) — raw material, fast — but it is you who turns observations into *findings*.
Every row ties to a specific command/output from Exercises 3-5 (that is the "evidence" column, and it
is non-negotiable: a finding you cannot reproduce is not a finding). Severity is an **impact ×
likelihood** judgement; professionally you might compute a CVSS score, but a justified Low/Medium/High
is the right altitude for a level-100 report. Notice what is *not* here: no "SQL injection confirmed,"
no "default creds work" — those require exploitation/login, which is out of scope. Staying honest about
what you proved vs. what you merely suspect is a core professional habit.

**Success check:** ≥3 rows, each with ID, title, justified severity, and reproducible evidence; at
least one finding from enumeration (Ex3) and one from header/fingerprint analysis (Ex4).

## Exercise 6 — Capstone: write the assessment report

A complete `report.md` for this engagement:

```markdown
# Security Assessment Report - PEN-103 M11 lab

## 1. Executive summary
A non-intrusive security assessment of one in-scope web application (OWASP Juice
Shop, 172.30.0.20) was performed. Testing was limited to enumeration and analysis;
no exploitation was attempted. Four issues were identified: one High, two Medium
and one Low. The overall risk is elevated, driven chiefly by the deployment of a
known-vulnerable application served over an unencrypted channel.

## 2. Scope & methodology
In scope: the host 'target' (172.30.0.20), TCP only. Out of scope: the testing
host and all other systems. Methodology: information gathering -> service
enumeration (nmap) -> web fingerprinting (whatweb, curl) -> safe automated checks
(nikto) -> analysis. All activity was NON-INTRUSIVE: no logins, injection or
exploitation.

## 3. Findings (highest severity first)
| ID | Title | Severity | Evidence |
|----|-------|----------|----------|
| F-01 | Known-vulnerable application deployed | High | whatweb Title[OWASP Juice Shop]; app is an intentionally insecure build |
| F-02 | Web service over cleartext HTTP | Medium | nmap 3000/tcp http; curl http://, no TLS/HSTS |
| F-03 | Missing/weak HTTP security headers | Medium | curl -I: no CSP/HSTS; nikto notes |
| F-04 | Technology/version fingerprint exposed | Low | nmap -sV + whatweb reveal Node.js/Express |

## 4. Recommendations
| Finding | Recommendation |
|---------|----------------|
| F-01 | Remove/replace the vulnerable application; if required for training, isolate it on a non-routable network and patch/track components. |
| F-02 | Serve the app over HTTPS/TLS, redirect HTTP->HTTPS, and enable HSTS. |
| F-03 | Add Content-Security-Policy, HSTS, X-Content-Type-Options and frame controls at the app/proxy layer. |
| F-04 | Suppress verbose Server/X-Powered-By banners and detailed error pages. |

## 5. Appendix - commands & evidence
nmap -Pn -sV target
whatweb http://target:3000
curl -sSI http://target:3000
nikto -host http://target:3000 -nointeractive
(relevant output pasted here)
```

Scope confirmation:

```console
# Re-read the rules you set, and confirm every command named only the target.
root@kali-assess:~/engagement# cat scope.md | sed -n '1,6p'
# Every tool you ran above used the host 'target' (172.30.0.20) - the single
# in-scope asset. No out-of-scope host was contacted. -> engagement stayed in scope.
```

Reasoning: the report is written for two readers at once. Section 1 is for a manager who reads nothing
else: plain English, counts by severity, an overall verdict. Sections 3-5 are for the engineer who
will fix things: findings ordered by severity (so the High is first), each paired with a concrete
recommendation, and an appendix that lets them reproduce every result. That pairing — finding →
evidence → fix — is what makes a report *actionable* rather than just alarming. The final scope check
closes the loop opened in Exercise 1: you authorized a narrow, non-intrusive test, and you can
demonstrate you stayed inside it. That is the whole engagement, in miniature, and it is the shape of
every real one.

**Success check:** all five sections present; findings ordered by severity; every finding has a
recommendation; scope/methodology matches `scope.md`; you can state that only `172.30.0.20` was ever
contacted.

---

## Self-check quiz

1. In one sentence each, how does a **vulnerability assessment** differ from a **penetration test**,
   and both from a **red team** engagement?
2. What single thing, present in a legitimate engagement and absent in a crime, separates an assessor
   from an attacker running the identical `nmap` command?
3. Put the assessment lifecycle phases in order: *reporting, information gathering, pre-engagement/scoping,
   enumeration & analysis, remediation/retest*.
4. What is the difference between **passive** and **active** reconnaissance, and why does the difference
   matter legally?
5. A client asks you to "also take a quick look at" a server that is not listed in the signed scope.
   What do you do, and why?
6. Name four fields every rules-of-engagement / scope document should contain.
7. Why must every finding in a report carry **evidence**, and what does **severity** express?
8. In this lab, why is it correct to report "application is a known-vulnerable build" as a finding but
   **not** to report "SQL injection confirmed"?
9. Which Kali tool category maps to each phase: *information gathering*, *web application analysis*,
   *reporting*? Give one tool for each.
10. A report's one critical finding is buried on page 30 in jargon. Name two things wrong with that,
    in terms of who reads a report.

### Answers

1. A **vulnerability assessment** finds and *rates* weaknesses (mostly automated) but does not exploit
   them; a **penetration test** goes further and *proves* impact by safely exploiting weaknesses within
   scope; a **red team** engagement emulates a realistic adversary pursuing a specific goal and also
   tests whether the organisation's people and processes *detect and respond*.
2. **Written authorization** for the specific in-scope assets — the signed scope/RoE. Same tool, same
   packets; permission is the line between an assessment and an offence.
3. pre-engagement/scoping → information gathering → enumeration & analysis → reporting →
   remediation/retest.
4. **Passive** recon gathers information *without sending anything to the target* (public DNS, search
   engines, certificate logs), so it is low-risk and usually in scope by default; **active** recon
   *interacts* with the target (scans, banner grabs) and generates traffic the target can see and log,
   so it must be inside the authorized scope and window.
5. You decline until it is **added to the scope in writing**. Testing an asset outside the signed
   authorization is scope creep and is unauthorized access — a legal risk regardless of intent; get it
   added to the RoE first, then test it.
6. Any four of: in-scope targets; explicitly out-of-scope targets; allowed/forbidden activities;
   testing window; points of contact/escalation; data-handling rules; the authorization/signature.
7. **Evidence** makes a finding *reproducible and credible* — the client can see and reproduce exactly
   what you saw, so they can trust and act on it. **Severity** expresses the risk of the finding —
   essentially **impact × likelihood** — so findings can be prioritised (often via a CVSS score mapped
   to Low/Medium/High/Critical).
8. "Known-vulnerable build" is an **observation** proven by non-intrusive fingerprinting (the app
   identifies itself), which is in scope. "SQL injection confirmed" would require actually
   **exploiting** the app — intrusive, and outside this VA-style engagement's scope; you report only
   what you *proved* within the rules, not what you suspect.
9. **Information gathering** → *Information Gathering* category (e.g. `nmap`); **web application
   analysis** → *Web Application Analysis* category (e.g. `whatweb` or `nikto`); **reporting** →
   *Reporting Tools* category (e.g. CherryTree, or a Markdown report / Faraday).
10. (i) The **executive/manager** who reads only the summary will miss the critical risk entirely, so
    it may never get the attention or budget to be fixed; (ii) the **engineer** who must fix it has to
    dig through jargon to find and understand it, so remediation is slower and more error-prone. A
    report must lead with a plain-English summary and order findings by severity.
