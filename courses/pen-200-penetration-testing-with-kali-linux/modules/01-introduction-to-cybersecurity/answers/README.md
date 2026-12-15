# Answers: Introduction to Cybersecurity — local engagement and methodology

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 01 · Level 200 (OSCP)

Worked solutions for every lab exercise, then a self-check quiz. Exact version strings, header
values and IP addresses depend on the day you pulled the images and on how Docker assigns addresses,
so match the **shape** of the output, not the exact digits. Commands run on the host are shown with a
host prompt; commands run inside the attacker start after `docker exec -it pen200-m01-kali bash`.

---

## Exercise 1 — Write the scoped engagement note

There is no command here; the deliverable is the document. A complete `engagement-note.md` looks
like this (fill in your own dates):

```markdown
# Engagement note — PEN-200 Module 01 self-study lab

Engagement:     PEN-200 Module 01 — Introduction to Cybersecurity (self-study)
Tester:         <your name>
Authorization:  I own and operate every system listed In scope. No third-party
                systems are involved. This note is my authorization and RoE.
Window:         2026-12-16 14:00 – 18:00 local
In scope:       pen200-m01-target   (local container, private Docker network
                pen200-m01-engagement, service on tcp/3000)
Out of scope:   the Docker host, my LAN, the internet, any public IP address,
                the attacker container itself as a victim
Allowed:        enumeration, HTTP requests, non-destructive observation
Forbidden:      denial-of-service, anything touching an address not listed In
                scope, exfiltration of data beyond what proves a finding
Stop condition: tear down with ./teardown.sh; abort if anything outside the
                private network is affected
```

**Why this works:** scoping *before* probing is what keeps a test legal and on-target. Naming the
single in-scope asset explicitly means every later command has a clear "am I allowed to send this?"
test. In a real engagement this document would be signed by someone with authority over the assets;
here your authorization is simply that you own the lab.

**Success check:** every labelled field present, the target named exactly, and an explicit
out-of-scope statement. If you cannot point at the line that authorizes a command, do not run it.

---

## Exercise 2 — Bring the lab up and confirm both roles are running

On the host, from the `lab/` directory:

```bash
$ docker compose up -d
[+] Running 3/3
 ✔ Network pen200-m01-engagement   Created
 ✔ Container pen200-m01-kali        Started
 ✔ Container pen200-m01-target      Started

$ docker compose ps
NAME                 IMAGE                           COMMAND                  SERVICE   STATUS         PORTS
pen200-m01-kali      kalilinux/kali-rolling:latest   "sleep infinity"         kali      Up 6 seconds
pen200-m01-target    bkimminich/juice-shop:v17.1.1   "/nodejs/bin/node ..."   target    Up 6 seconds   3000/tcp
```

Both lines showing `Up` is the success condition. Note the target shows `3000/tcp` as *exposed* (to
the private network) but **not** published to a host port — there is no `0.0.0.0:3000->3000/tcp`,
which is exactly what we want.

**Why this works:** `sleep infinity` keeps the attacker alive with no work to do so you can `exec`
into it; the target image runs its own long-lived Node process. The compose file puts both on the
user-defined bridge `pen200-m01-engagement`, which provides name resolution between them.

**Dead end worth knowing:** if a container shows `Exited`, check `docker compose logs target`. The
usual cause of a slow/failed start is simply that Juice Shop is still initialising — give it ~10s.

---

## Exercise 3 — Confirm connectivity to the in-scope target

Enter the attacker, then resolve and probe the target:

```bash
$ docker exec -it pen200-m01-kali bash

# name resolution on the private network
root@pen200-m01-kali:/# getent hosts pen200-m01-target
172.19.0.3      pen200-m01-target

# is the web service answering? (just the status code)
root@pen200-m01-kali:/# curl -s -o /dev/null -w '%{http_code}\n' http://pen200-m01-target:3000/
200
```

Record the resolved IP (yours will differ, e.g. `172.x.x.x`) and the `200`. That `200` is your
confirmed-connectivity record.

If `curl` is missing in a fresh Kali image, install it once inside the attacker:
`apt-get update && apt-get install -y curl`. If you get `000` or a hang, the target is still starting
— wait and retry; this is **not** a finding.

**Why this works:** the user-defined bridge network gives containers an embedded DNS resolver, so
`pen200-m01-target` resolves to the target's container IP. `curl -w '%{http_code}'` prints only the
HTTP status, which cleanly separates "service is up" (`200`/`3xx`) from "unreachable" (`000`).

---

## Exercise 4 — Light enumeration

From the attacker, ask the service what it discloses:

```bash
# response headers often name the stack / framework
root@pen200-m01-kali:/# curl -s -I http://pen200-m01-target:3000/
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Feature-Policy: payment 'self'
X-Recruiting: /#/jobs
Content-Type: text/html; charset=utf-8
...

# what does the page advertise about itself?
root@pen200-m01-kali:/# curl -s http://pen200-m01-target:3000/ | grep -iE '<title>|version|name='
    <title>OWASP Juice Shop</title>
...
```

Two solid, distinct facts to record, each with its command:

1. The application identifies itself as **OWASP Juice Shop** via the page `<title>` (an
   information-disclosure observation — the app name is leaked to any unauthenticated requester).
2. The server returns an unusual, application-specific header such as `X-Recruiting: /#/jobs` and a
   set of security headers; the presence/absence of headers like `X-Powered-By`, `Server`, or a
   version string is itself an enumeration fact.

(Exact headers vary by Juice Shop version. The point is the *method*: read what the server
volunteers, and record each fact beside the command that produced it. Later Juice Shop builds may
also expose a version through API endpoints — any one clearly-sourced fact per item is enough.)

**Why this works:** a default HTTP response leaks more than people expect. Headers describe the
stack and its hardening; the body's `<title>`/metadata names the application. None of this is an
attack — it is the enumeration that tells you which CVEs and techniques to reach for next.

---

## Exercise 5 — Record a structured finding

Take the application-name / version disclosure from Exercise 4 and write it into `findings.md`:

```markdown
## Finding 1 — Web application discloses its identity/version

Title:        Web application discloses its identity (and version) to unauthenticated users
Severity:     Low (Informational-to-Low — aids attacker reconnaissance)
Affected:     pen200-m01-target  tcp/3000  (HTTP)
Evidence:
    $ curl -s http://pen200-m01-target:3000/ | grep -i '<title>'
        <title>OWASP Juice Shop</title>
    $ curl -s -I http://pen200-m01-target:3000/
        HTTP/1.1 200 OK
        X-Recruiting: /#/jobs
        ...
Reproduce:    1. From an unauthenticated client, request the root URL http://<target>:3000/.
              2. Observe the application name in the <title> and the server headers.
Impact:       An attacker can fingerprint the exact application (and, where a version
              is exposed, map it to known CVEs), reducing the effort needed to find a
              working exploit. Reconnaissance value, not direct compromise.
Remediation:  Where feasible, suppress unnecessary version/identity disclosure; return
              generic Server/X-Powered-By values; remove non-essential custom headers.
References:   MITRE ATT&CK T1595 (Active Scanning); OWASP WSTG-INFO-02
              (Fingerprint Web Server) / WSTG-INFO-08 (Fingerprint Web Application Framework).
```

**Why this works:** the five required fields force a *reproducible* finding. "Evidence" is the exact
command output (so a defender can rerun it), "Reproduce" is the step list, "Impact" states *why it
matters* in business terms, and "Remediation" tells them what to change. This is the atomic unit of
the report you will write in Module 02; getting the shape right now pays off for the whole course.

**Success check:** all seven labelled fields present, the evidence matching your Exercise 4 command,
and the affected asset named exactly as the in-scope target. Do not inflate the severity — an
information disclosure is Low/Informational on its own; it earns higher severity only when it is part
of a chain.

---

## Self-check quiz

Try to answer before reading the solutions below.

1. Give the three words that define a penetration test and say what each guards against.
2. What is the single most important difference between a vulnerability scan result and a pentest
   finding?
3. Why is the penetration testing lifecycle drawn as a loop rather than a straight line?
4. "Enumerate before you exploit." What failure mode is this maxim warning you about?
5. In this lab your authorization to test the target is what, exactly? What is it in a real
   engagement?
6. Why does the compose file deliberately **not** publish the target's port 3000 to the host?
7. During a real test you discover an easily exploitable server that is *not* listed in scope. What
   do you do?
8. A header-only request and version probe like the ones in Exercise 4 map to which MITRE ATT&CK
   tactic/technique family, and how would a defender legitimately keep your sanctioned test from
   triggering an incident?
9. Name the five (or more) fields every finding must contain to be report-ready.
10. Your connectivity check returns `000`. Is that a finding? What is the first thing you check?

### Answers

1. **Authorized, scoped, demonstrate(d).** *Authorized* guards against illegality (no written
   permission = a crime). *Scoped* guards against touching systems you were not permitted to test.
   *Demonstrated* guards against unproven claims — a pentest proves impact rather than asserting it.
2. A scan result is a *potential* issue (often a false positive) with no proof; a pentest **finding
   has reproducible evidence and a stated impact**. Potential vs. proven.
3. Because findings feed back into earlier phases: a credential or hostname discovered during
   post-exploitation sends you straight back to enumeration against a new asset. The arc repeats per
   foothold.
4. It warns against jumping to exploitation on a half-understood target. Most failed attempts
   (famously on the OSCP) are **enumeration failures** — the foothold was there but unnoticed — not
   failures of the exploit itself.
5. In the lab, your authorization is simply that **you own every in-scope system** (local containers
   you created). In a real engagement it is a **written scope/authorization document signed by
   someone with authority over the assets**, before any testing begins.
6. Publishing `3000` to the host would expose the intentionally vulnerable target on your host/LAN
   (and potentially beyond). Keeping it `expose`-only confines it to the **private Docker network**,
   reachable solely by the attacker — the least-exposure principle, and the rule that keeps the lab
   legal and safe.
7. **Do not test it.** Note that it is reachable and report it as an observation, but touching it is
   out of scope — a breach of contract and possibly a crime. Scope is a hard boundary even when the
   target is trivially exploitable.
8. It maps to **Reconnaissance** — e.g. **T1595 Active Scanning** (and related T1590/T1592). A
   defender keeps a sanctioned test from firing an incident by being **told the tester's source and
   window in advance** (the authorization/RoE), so the known, expected activity is whitelisted while
   genuine recon still alerts.
9. **Title, Severity, Affected asset, Evidence (proof), Reproduction steps, Impact, Remediation**
   (references are a strong addition). Every finding needs *what, where, proof, why it matters, and
   how to fix it*.
10. **No — `000`/a hang is not a finding.** First check whether the **target service has finished
    starting** (Juice Shop takes several seconds): re-run the check, inspect `docker compose ps` and
    `docker compose logs target`, and confirm you used the right name/port before concluding
    anything about the target.
