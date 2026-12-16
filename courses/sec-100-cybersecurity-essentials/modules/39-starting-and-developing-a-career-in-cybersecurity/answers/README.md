# Answers: Starting and Developing a Career in Cybersecurity

Course: SEC-100, Module 39 · Level 100 (Foundational)

Worked solutions for the lab. Try every exercise and pass `check.py` before reading these. The content
of a career plan is **yours** — the examples below are illustrative (a candidate targeting the SOC
Analyst role); your answers will and should differ. The grader checks only that each artefact is
*complete and well-structured*, so these solutions focus on **what a passing, high-quality artefact
looks like** and the reasoning behind each choice.

Commands assume you set `LAB` to the lab directory and work in a throwaway directory **outside** the
course repo:

```
LAB="$HOME/path/to/modules/39-starting-and-developing-a-career-in-cybersecurity/lab"
```

---

## Exercise 1 — Self-assessment and gap analysis

Pick one role from `role-profiles.md`. The worked example targets **SOC Analyst (Tier 1)**. A completed
`gap-analysis.md`:

```markdown
# Gap analysis

## Target role
**Target role:** SOC Analyst (Tier 1)
**Why this role:** It is operational/defensive; I enjoy log analysis and want to move toward detection.

## Requirement-by-requirement self-rating
| # | Requirement (from the role profile)      | My rating (1-5) | Evidence I have / gap |
|---|------------------------------------------|-----------------|-----------------------|
| 1 | Networking fundamentals (TCP/IP, DNS...)  | 3 | Modules 10-12 done; need more packet practice |
| 2 | OS basics (Windows + Linux logs)          | 3 | Linux solid; Windows event logs weaker |
| 3 | Common attacks + CIA triad                | 4 | SEC-100 covered this well |
| 4 | Log analysis / SIEM concept               | 2 | No hands-on SIEM yet - biggest gap |
| 5 | Clear written communication               | 4 | I keep versioned notes and write-ups |
| 6 | Evidence: home lab + blue-team write-ups  | 2 | Lab not built yet |

## Biggest gaps
1. SIEM / log analysis (rated 2) - it is the core daily skill of the role.
2. Hands-on evidence: a home lab with log collection and some blue-team write-ups.
```

**Reasoning.** The gap analysis converts "I want a security job" into a ranked list of concrete things
to learn and prove. Rating against the *actual* role requirements (not a generic list) keeps it honest
and focused. Your two lowest scores become the first milestones of your roadmap — that is the whole
point of doing this first.

**Dead end worth knowing.** If the grader says `target role matches a provided profile` failed, your
`Target role:` line is blank, still a placeholder, or names something not in `role-profiles.md`. Name
one of the four provided roles.

---

## Exercise 2 — Build a 6-12 month roadmap

A completed `roadmap.md` continuing the SOC-analyst example:

```markdown
# 6-12 month learning & certification roadmap

**Target role (same as my gap analysis):** SOC Analyst (Tier 1)
**Target certification:** CompTIA Security+ (matches the lane; opens HR filters for junior SOC roles)
**Next course after SEC-100:** a defensive/SOC-focused course (blue-team / detection path)

## Milestones

### Month 1
- **Action:** Build a home lab (Windows + Linux) with centralised log collection.
- **Maps to gap / SEC-100 topic:** gap #6 (evidence), modules 05/06/24.
- **Success condition (measurable):** lab rebuilt, 3 CTF/blue-team boxes written up.

### Month 2-3
- **Action:** Learn a SIEM (free/community edition) and practise searching and correlating logs.
- **Maps to gap / SEC-100 topic:** gap #4 (SIEM), module 24.
- **Success condition (measurable):** author 5 detection searches that fire on simulated attacks.

### Month 4-6
- **Action:** Study for and schedule Security+; keep a weekly write-up cadence.
- **Maps to gap / SEC-100 topic:** gaps #1-#3, breadth consolidation.
- **Success condition (measurable):** consistently score >85% on practice exams.

### Month 7-12
- **Action:** Sit Security+, polish portfolio, apply to 20+ junior SOC / IT-security roles.
- **Maps to gap / SEC-100 topic:** job search (this module).
- **Success condition (measurable):** certification earned; at least 3 first-round interviews.

## Review cadence
**When I will revisit:** first Sunday of each month.
```

**Reasoning.** Milestones in **time order** force realism — you cannot do everything in month 1. Each
milestone maps to a specific gap and names a measurable success condition, so progress is checkable.
The certification and next course keep the plan anchored to the chosen lane (defensive), not drifting
into unrelated certs.

**Dead ends.**
- `roadmap: >= 4 milestones` failed → you have fewer than four `Month N` headings. Add milestones.
- `milestone months are in non-decreasing order` failed → a later heading has a smaller month number
  than an earlier one (e.g. `Month 6` then `Month 2`). Put them in chronological order.
- `a target certification/next course is named` failed → those labelled lines are blank or still
  placeholders. The grader reads the text after the colon on the `Target certification:` and
  `Next course:` lines.

---

## Exercise 3 — Draft your security resume bullets

A completed `resume.md` core:

```markdown
# Security resume - draft bullets

**Name:** Jane Doe
**Target role / headline:** Aspiring SOC Analyst - home-lab and blue-team write-up experience
**Contact:** jane@example.com / linkedin.com/in/janedoe / github.com/janedoe

## Summary
Entry-level defender transitioning from IT support. Built a home SOC lab with log collection and a
SIEM, and published blue-team write-ups. Strong on log analysis and clear incident documentation.

## Skills
Linux, Windows event logs, TCP/IP, DNS, HTTP, log analysis, SIEM concepts, Python, git, MITRE ATT&CK

## Projects / Labs
- Built a 3-VM home SOC lab (Windows AD + Linux + Kali) with centralised logging and documented a
  brute-force detection end to end.
- Authored 5 SIEM detection searches for simulated attacks and wrote up the tuning decisions.
- Completed 12 Hack The Box / TryHackMe blue-team challenges, with a published write-up for each.
- Wrote a Python log-parser that flags failed-logon spikes, published on GitHub with a README.
- Completed SEC-100 (Cybersecurity Essentials), covering offensive, defensive and build foundations.

## Experience
- IT Support Technician (2 yrs): triaged tickets, managed accounts and MFA, ran phishing response -
  transferable triage and communication skills.

## Certifications
- CompTIA Security+ (scheduled, month 7 of my roadmap)
```

**Reasoning.** Each bullet follows *what + with what + result*. There are no adjectives like
"passionate" — only evidence. The Projects/Labs section leads because the candidate lacks paid
*security* experience; the IT experience is framed around transferable skills. Everything is honest:
the cert is marked "scheduled," not claimed.

**Dead ends.**
- `resume: >= 5 concrete bullet points` failed → you have fewer than five lines starting with `- ` and
  longer than a few words, or some still contain `<FILL IN`. Checkbox lines (`- [ ]`) do not count —
  use plain bullets. Write real, specific bullets.
- `has a '## Summary' / '## Skills' section` failed → keep those exact headings.

---

## Exercise 4 — Outline your home-lab / practice plan

A completed `home-lab-plan.md`:

```markdown
# Home-lab & practice plan

## 1. What I will build
Kali + Metasploitable + a Windows Server AD DC in VirtualBox; Docker for DVWA / Juice Shop.
Kept safe with a host-only network and a VM snapshot taken before every session.

## 2. Authorised practice sources I will use
Hack The Box and TryHackMe guided paths; one coordinated-disclosure program on HackerOne, staying
strictly within its published scope; the open-source tool "logalyzer" for a docs contribution.

## 3. Weekly cadence
**Hours per week:** 6
**Routine:** 2 evenings on boxes/labs, 1 evening on write-ups and versioned notes.

## 4. Portfolio artefacts each activity produces
One blog write-up per box; a GitHub repo of lab configs with READMEs; versioned module notes.

## 5. First concrete target
Root one Active Directory practice box and publish the write-up by the 15th.
```

**Reasoning.** The plan is specific (named tools, a number of hours, a dated first target) and every
activity produces a portfolio artefact — closing the loop with the roadmap (Exercise 2) and the resume
bullets (Exercise 3). It restates the legal rule: only owned/authorised systems and in-scope bug
bounty targets.

**Dead end.** `home-lab-plan.md has no <FILL IN placeholders left` failed → you missed a placeholder.
Search the file for `<FILL IN` and replace each.

---

## Exercise 5 — Validate and tear down

```
$ python3 "$LAB/check.py" ~/career-plan
Grading career plan at: /home/you/career-plan
------------------------------------------------------------
[PASS] gap-analysis.md present
[PASS] gap-analysis.md has no <FILL IN placeholders left
[PASS] gap-analysis: target role matches a provided profile  -> got 'SOC Analyst (Tier 1)'
[PASS] gap-analysis: >= 4 requirements rated 1-5  -> 6 rated row(s)
[PASS] gap-analysis: has a 'Biggest gaps' section
[PASS] roadmap.md present
[PASS] roadmap.md has no <FILL IN placeholders left
[PASS] roadmap: a target certification is named
[PASS] roadmap: a next course is named
[PASS] roadmap: >= 4 milestones  -> 4 found: [1, 2, 4, 7]
[PASS] roadmap: milestone months are in non-decreasing order  -> ordered
[PASS] resume.md present
[PASS] resume.md has no <FILL IN placeholders left
[PASS] resume: has a '## Summary' section
[PASS] resume: has a '## Skills' section
[PASS] resume: >= 5 concrete bullet points  -> 5 bullet(s)
[PASS] home-lab-plan.md present
[PASS] home-lab-plan.md has no <FILL IN placeholders left
------------------------------------------------------------
RESULT: all checks passed (18/18)
MARKER: CAREER-PLAN-A69FDEC4
```

**The marker.** `check.py` derives it from fixed counts — 4 provided role profiles and 4 required
artefacts — by hashing the seed `sec100-career-4-4` with SHA-256 and taking the first 8 hex characters,
upper-cased. Because those counts are fixed, a fully well-formed plan always recovers the same value,
`CAREER-PLAN-A69FDEC4`. You can confirm the formula by hand:

```
$ python3 -c "import hashlib; print('CAREER-PLAN-'+hashlib.sha256(b'sec100-career-4-4').hexdigest()[:8].upper())"
CAREER-PLAN-A69FDEC4
```

The marker is proof the whole plan is structurally complete — it only prints when **all** checks pass.

**Safety check.** Pointing the grader at the course repo is refused on purpose:

```
$ python3 "$LAB/check.py" /path/to/offsec-sl
REFUSING: the target is inside the SEC-100 course repository.
...
```

**Teardown.** Nothing is running. Keep your plan — it is a real job-search artefact. If you remove the
practice copy, confirm the path first and delete only your own directory:

```
$ pwd
/home/you/career-plan
$ cd ~
$ rm -rf ~/career-plan      # keep a copy first - you will want this for real
```

---

## Self-check quiz

1. **Name three common entry paths into cybersecurity and a first role each typically leads to.**
   Any three of: IT/helpdesk → SOC analyst or IT-security generalist; software development → junior
   AppSec/DevSecOps; networking → network security / junior network pentester; school/new grad → SOC
   analyst or internship-to-role; career changer → GRC/risk or awareness, then technical.

2. **What are the three reinforcing axes of credibility, and why is relying on only one a mistake?**
   Certifications (open HR filters, prove baseline knowledge), hands-on experience (prove you can
   actually do the work), and a visible portfolio (evidence others can see). Certs without experience
   fail in technical interviews; experience nobody can see does not get you past the filter — the axes
   multiply, so a weak one has to be carried by the others.

3. **Give two honest principles for sequencing certifications.**
   Any two of: go foundational → specialised; match the cert to your target lane, not the hype; prefer
   hands-on/performance-based certs for technical roles; check what local job postings actually ask
   for before spending money; remember no single cert is a golden ticket (OffSec's included).

4. **Where do OffSec certs such as OSCP and OSDA sit, and what is the honest caveat?**
   In the hands-on/performance-based camp, well regarded for offensive (OSCP/OSWA/OSWE/OSEP, OSWP for
   wireless) and defensive (OSDA) technical roles. The caveat: they are one option among many, cost
   real time and money, and do not substitute for experience or a portfolio or guarantee a job.

5. **Why should a resume be tailored to each posting, and what should bullets lead with?**
   Many employers filter with applicant tracking systems that keyword-match the posting, and a targeted
   resume shows fit; a single generic resume underperforms. Bullets should lead with **evidence** —
   what you did, with what, and the result — not adjectives like "passionate."

6. **A "junior" posting lists ten certs and five years' experience. How should you read it, and what
   should you do?**
   As a wish list, not a checklist — often HR copy-paste. Separate must-haves (the core skill of the
   lane) from nice-to-haves (specific tools you can learn), and apply if you meet the core and some of
   the rest. Do not disqualify yourself.

7. **What do technical and behavioural interview rounds each assess, and why is "I don't know, but
   here's how I'd find out" a good answer?**
   Technical rounds assess fundamentals and problem-solving under scenarios; behavioural rounds assess
   teamwork, pressure, ethics and communication (answer with Situation-Task-Action-Result). The
   honest answer is strong because interviewers value reasoning and integrity over bluffing — faking
   knowledge is exposed fast and is disqualifying.

8. **What does the "T-shaped" professional mean for continuous growth?**
   Broad awareness across the field (the top of the T) plus deep expertise in one or two areas (the
   stem). Keep the breadth SEC-100 gave you and add depth over time; depth raises your value, breadth
   lets you collaborate.

9. **The "no entry-level jobs" problem: is it real, and what is the way through?**
   Partly real — the market is competitive and many "entry" postings over-ask — but not impassable.
   The way through is to manufacture experience before you are hired (home lab, CTFs, in-scope bug
   bounties, open source, a portfolio), apply widely to adjacent roles that get you inside, and
   persist: rejection is data to act on, not a verdict.

10. **Why is professional ethics described as non-negotiable, and give one concrete rule.**
    In a small, interconnected field your reputation is your most valuable and most fragile asset; one
    unethical act can end a career. Concrete rule (any one): only test systems you are explicitly
    authorised to test (including staying within a bug-bounty program's scope); handle data and
    findings responsibly; disclose vulnerabilities through proper channels; respect confidentiality.
