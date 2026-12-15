# Answers: Report Writing — from raw notes to a finding and mini-report

Course: PEN-200 (Penetration Testing with Kali Linux) · Module 02 · Level 200 (OSCP)

Worked solutions for every lab exercise, then a self-check quiz. Reporting has no single "correct"
wording, so these show a **model answer** and the reasoning behind each choice; your prose will differ.
The two full deliverables are provided as files you can diff against your own:

- `example-finding.md` — a complete, grader-passing finding for the command injection.
- `example-report.md` — a complete, grader-passing mini-report section.

Running the grader on both prints **18/18 checks passed**:

```bash
cd ../lab
python3 -I grader.py ../answers/example-finding.md ../answers/example-report.md
```

---

## Exercise 1 — Triage the raw notes

Read scope and notes, then separate the log lines by the issue they concern. The timestamps give the
timeline; the `target -- action -> result` shape gives you the reproduction material later.

A model `work/triage.md`:

```markdown
# Triage — Acme Ops Console (app.local:8080)

## Timeline (from raw-notes.txt)
09:07 recon: landing page, "Ops Console v1.3", login link
09:15 found /diag "network tools" (ping box), no login required
09:22-09:38 confirmed OS command injection in /diag/ping (host param), ran as root
09:44 noted: unauthenticated, network-reachable, single request, no user interaction
10:02 found default creds admin/admin at /login -> /admin
10:20 recorded what was NOT tested

## Issue 1 (location: GET /diag/ping, parameter `host`)
Unauthenticated OS command injection; `;id` returned uid=0(root).
Evidence: req-ping-injection.txt, resp-ping-injection.txt

## Issue 2 (location: POST /login)
Default administrative credentials admin/admin accepted -> /admin.
Evidence: screenshot-admin.png

## Limitations (not tested)
- TLS / transport security (service is plain HTTP)
- fuzzing of other parameters
- auth testing beyond the default-credential check
```

**Why:** grouping first means each finding is built from a clean set of notes, and the limitations list
(straight from the 10:20 note) becomes the report section that stops "not reported" being read as "not
present". There are **exactly two** issues: resist the urge to split the injection into several
findings — it is one root cause.

## Exercise 2 — Score the primary finding with CVSS v3.1

Derive each metric from the facts:

| Metric | Choice | Justification (one line) |
|--------|--------|--------------------------|
| AV | **N** | reachable over the network on tcp/8080 |
| AC | **L** | single request, no special conditions |
| PR | **N** | no authentication required (anonymous) |
| UI | **N** | no victim action needed |
| S  | **U** | impact stays within the host/component |
| C  | **H** | can read any file the (root) web process can |
| I  | **H** | can modify/destroy data as root |
| A  | **H** | can disrupt/deny the service as root |

Vector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → **base score 9.8 → Critical**.

Confirm it:

```bash
cd ../lab
python3 -I grader.py ../answers/example-finding.md    # prints: computed base score 9.8 (Critical)
```

**Dead end worth knowing:** Scope. It is tempting to pick S:C ("it's root, surely the scope changes!").
Scope changes only when the vulnerable component's impact crosses a *security boundary* to another
component (e.g. a hypervisor escape, or a browser sandbox escape). Command execution confined to the
one host is S:U. (If you did pick S:C here you would get 10.0 — still Critical, but the metric is wrong
and a reviewer would challenge it.)

## Exercise 3 — Write the full structured finding

See `example-finding.md` for the full model answer; it passes every Finding and CVSS check. The parts
that most often fail the grader — and why the model answer passes:

- **Numbered steps with an observable result.** The grader needs ≥2 numbered steps *and* an observable
  signal. The model ends step 3 with the literal `uid=0(root) gid=0(root) groups=0(root)` — that is the
  observable result; "I got RCE" would not be.
- **Evidence referencing a file.** The Evidence section names `artifacts/req-ping-injection.txt` and
  `artifacts/resp-ping-injection.txt`. A finding with no evidence file reference fails.
- **Concrete remediation.** "Sanitise input" fails the "names a concrete control" check. The model says
  *call the OS with an argument list and no shell* (`subprocess.run(["ping","-c","1",host])`), *validate
  against an allowlist*, and *drop root* — all specific controls, plus a quick mitigation (disable/firewall
  the endpoint).
- **Severity matches the band.** The stated `Severity: Critical` must match the band computed from the
  vector (9.8 → Critical). If you write "High" with a 9.8 vector, the grader flags the mismatch — that
  inconsistency is one of the classic reporting mistakes from `content.md`.

## Exercise 4 — (Optional) Reproduce it yourself

```bash
cd ../lab
./setup.sh --with-target
# notes call the host app.local; use 127.0.0.1 or add '127.0.0.1 app.local' to /etc/hosts
mkdir -p work/evidence
curl -s "http://127.0.0.1:8080/diag/ping?host=127.0.0.1;id" | tee work/evidence/resp-mine.txt
grep -q 'uid=0(root)' work/evidence/resp-mine.txt && echo "REPRODUCED"
```

Expected tail of `work/evidence/resp-mine.txt`:

```
--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = ...
uid=0(root) gid=0(root) groups=0(root)
```

**Why this matters:** reproducing from your own write-up is the acid test of a finding. If your steps
don't reproduce it for *you*, they won't for the client's engineer at retest. Update the finding's
Evidence section to cite `work/evidence/resp-mine.txt`. Tear down with `./teardown.sh` when done.

## Exercise 5 — Write the mini-report section

See `example-report.md`. The grader's Mini-report checks map directly to sections:

- **Executive summary** — plain language, names the posture and the headline risk, ends with the count
  by severity (1 Critical, 1 Medium). No commands or CVE numbers.
- **Scope and methodology** — in-scope host, window, rules of engagement, approach.
- **Limitations / out of scope** — lifted from Exercise 1; this is what makes the check pass and keeps
  the report honest.
- **Findings summary table** — a markdown table with a Severity column (the grader looks for both).
- **Remediation summary** — prioritised: Critical first, then the Medium, then general hardening.

## Exercise 6 — Capstone: complete, consistent pack

The second finding (default credentials) needs its own vector. Model:

| Metric | Choice | Why |
|--------|--------|-----|
| AV:N | network-reachable login |
| AC:L | just submit the default creds |
| PR:N | no prior privilege |
| UI:N | no victim needed |
| S:U  | stays within the app |
| C:L / I:L / A:N | admin settings access — some read/modify, no direct DoS from the login alone |

Vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` → **6.5 → Medium**. (On its own; in this
engagement the command injection already yields root, so you report the default creds as a distinct,
lesser issue rather than a privilege gain.)

The capstone passes when:

```bash
cd ../lab
python3 -I grader.py work/finding.md work/report.md
# == Result: 18/18 checks passed ==   (exit code 0)
```

…the findings table lists **both** issues each with a CVSS vector, and the executive summary's count
(1 Critical, 1 Medium) matches the table. `example-finding.md` + `example-report.md` together satisfy
all of this.

---

## Self-check quiz

1. Who are the two primary audiences of a pentest report, and which section is written mainly for each?
2. What is the difference between a finding's **description** and its **impact**?
3. State the test that tells you whether your **reproduction steps** are good enough.
4. In CVSS v3.1, what do the metrics **PR** and **S** mean, and give an example where S should be
   **Changed**.
5. The vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` computes to what score and severity band?
6. Why is "apply the latest patches" usually a poor remediation, and what should you write instead?
7. Give two reasons a raw Nessus/Nmap export should not be pasted in as a "finding".
8. What belongs in the report's **limitations** section, and what goes wrong if you omit it?
9. Why should the executive summary generally be written **last**?
10. Name three properties of good engagement notes that make the write-up "assembly, not archaeology".

### Answers

1. **Executives / risk owners** (the *executive summary* and the findings/severity table) and
   **engineers / sysadmins** (the *detailed findings* with reproduction and remediation). A third is
   future-you at retest.
2. **Description** says *what the weakness is* (the mechanism and class, e.g. OS command injection,
   CWE-78). **Impact** says *what the attacker can do in business terms* (e.g. full root compromise and
   a foothold into the internal network). Executives read impact.
3. Could a competent engineer who has **never seen your target** trigger the issue using only your
   words? Steps must be numbered, start from a known state, use exact copy-pasteable commands, and end
   in an **observable** result.
4. **PR** (Privileges Required) = the level of access the attacker must already have (None / Low /
   High). **S** (Scope) = whether impact stays in the vulnerable component (Unchanged) or crosses a
   security boundary to affect others (Changed). S:C example: a VM/hypervisor escape, or a browser
   sandbox escape — the bug in one component impacts a different one.
5. **9.8 — Critical.**
6. It is not actionable — it assumes a patch exists and that patching is the fix, which is often false
   (e.g. a configuration bug or a custom-code flaw). Write the **specific control** that removes the
   root cause (e.g. "call the OS with an argument list, no shell; validate input against an allowlist;
   run as a non-root user"), plus a quick interim mitigation.
7. (any two) It is unverified data, not a demonstrated finding (false positives); it has no
   business-impact statement; it has no reproduction *you* authored; it has no tailored remediation;
   and it is unreadable at report scale. Put raw output in an **appendix** as evidence and write the
   finding in your own words.
8. What you did **not** test (and why), and anything out of scope. Omitting it lets the reader assume
   "not in the report" means "secure/absent", which is false and can create a dangerous blind spot.
9. Because you can only summarise findings that already exist; writing it last keeps the summary
   consistent with the detail and the final severity counts, and stops you promising conclusions the
   findings don't support.
10. (any three) **Timestamped**; **attributable to a specific target**; records the **exact command and
    its output**; **linked to evidence files**; and **scope-aware** (note out-of-scope observations and
    stop).
