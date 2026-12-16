# Starting and Developing a Career in Cybersecurity

Course: SEC-100, Module 39 · Level 100 (Foundational)

This is the final module of SEC-100 and the last of the **build/personal** block (modules 34-39).
Everything before it answered *what cybersecurity is* and *how the work is done*. This module answers
the question that brought most people to the course in the first place: **how do I actually get a job
doing this, and then grow in it?** It is deliberately practical, honest, and encouraging — the field
needs people, but breaking in takes a plan, evidence, and persistence.

Two earlier modules set the stage and this one does not repeat them. **Module 03 (Cybersecurity
Roles)** mapped *what the roles are* — SOC analyst, penetration tester, GRC, detection engineer,
AppSec, and so on, sorted into operational / engineering / governance lanes. **Module 34
(Introduction to Building Skills)** covered *how to learn* — version control, a home lab, a learning
plan, breadth-then-depth. This module is about **launching and developing a career**: entry paths,
building credibility, the job search itself, interviewing, and growing once you are in. When you need
the roles, re-read module 03; when you need the learning habits, re-read module 34.

## Learning objectives

By the end of this module you should be able to:

1. Identify the common **entry paths** into cybersecurity (from IT/helpdesk, development, networking,
   from school, and as a career changer) and map your own background to one.
2. Match your interests to a **role family** (recapping module 03) and name a realistic first target
   role.
3. Build credibility deliberately: sequence **certifications** sensibly with an honest, vendor-balanced
   view, accumulate **hands-on experience** (home labs, CTFs, practice platforms, bug bounties,
   open source), and maintain a **portfolio** (GitHub, write-ups, a blog).
4. Run a **job search**: write a security-focused resume/CV, use LinkedIn and community/networking,
   read job descriptions critically, and prepare for **technical and behavioural interviews**.
5. Plan **continuous growth** — staying current, choosing specialisation vs breadth, finding
   mentorship, and holding to professional ethics — and hold **realistic expectations** about the
   so-called "no entry-level jobs" problem and the role of persistence.

## Background

### There is no single front door

People enter cybersecurity from many directions, and no single path is "correct." The most common
on-ramps:

- **From IT / helpdesk / sysadmin.** The classic route. You already understand how real systems
  break, how users behave, ticketing, and operations. Pivot by taking on the security-flavoured work
  nobody else wants: patching, log review, MFA rollout, phishing response. A Tier 1 SOC or IT-security
  generalist role is often one internal move away.
- **From software development.** Developers move naturally into **application security (AppSec)**,
  **DevSecOps**, product security, and secure code review. You already read and write code (modules
  08-09, 35-36); add the attacker's and defender's lens.
- **From networking.** Network engineers move into **network security**, firewall/NDR work, cloud
  networking, and network penetration testing. You already understand the plumbing (modules 10-12);
  add how it is attacked and monitored.
- **From school / recent graduate.** A degree helps with HR filters but rarely proves hands-on
  ability on its own. Compensate with a home lab, CTFs, an internship, and a visible portfolio.
- **As a career changer from outside tech.** Harder, not impossible. Transferable skills matter:
  auditors and accountants move into GRC/risk; analysts and researchers into threat intel; writers
  into security documentation/awareness; military/law-enforcement into IR and operations. Expect to
  invest more in foundational technical skills first (which is exactly what SEC-100 gives you).

```
        WHERE PEOPLE COME FROM              A COMMON FIRST ROLE
   ┌──────────────────────────┐
   │ IT / helpdesk / sysadmin ├────────►  SOC analyst (T1), IT-security generalist
   │ Software development      ├────────►  AppSec / DevSecOps (junior), product security
   │ Networking                ├────────►  Network security, junior network pentester
   │ School / new graduate     ├────────►  SOC analyst, junior analyst, internship→role
   │ Outside tech (changer)    ├────────►  GRC/risk analyst, awareness, then technical
   └──────────────────────────┘
          │  common to all: a home lab + a portfolio + one entry cert + persistence
          ▼
     the first role is a beachhead, not the destination — you specialise from there
```

The practical takeaway: **you do not need to start where you want to end up.** A first role that gets
you inside a security team — even an adjacent one — is worth far more than waiting for a perfect title.

### Mapping interests to roles (recap of module 03)

Module 03 is the full map; here is just enough to choose a direction. Sort roles by the *kind of work*
rather than "offence vs defence":

| Lane | What the day feels like | Example first-target roles |
|------|-------------------------|----------------------------|
| **Operational (run)** | React to what is happening now; shift-based; minutes-to-days clock | SOC analyst (T1/T2), junior incident responder, threat hunter (entry) |
| **Engineering (build)** | Build and tune durable artefacts; project-based | Junior AppSec/DevSecOps, detection engineer, cloud security engineer |
| **Governance (plan/assure)** | Decide and prove "secure enough"; quarters-to-years clock | GRC/risk analyst, junior auditor, compliance analyst |
| **Offensive (test)** | Find and demonstrate weaknesses; project/report-based | Junior penetration tester, web app tester, security researcher |

Ask yourself honestly: do you like **reacting** (operations), **building** (engineering),
**proving/communicating** (governance), or **breaking** (offence)? Most people enjoy one or two lanes
far more than the others, and that preference should steer your first target role more than salary or
prestige. You are not locked in — people move between lanes throughout a career — but naming a target
focuses your certs, labs, and resume.

### Building credibility: certifications, experience, portfolio

Hiring managers cannot see your skills directly, so they look for **proxies for credibility**. Three
reinforce each other, and relying on only one is a common mistake:

```
            CREDIBILITY = certs  ×  hands-on experience  ×  portfolio
            (claims verified)    (you can actually do it)  (evidence others can see)
            weak on any one axis and the other two have to carry you
```

#### Certifications — an honest, vendor-balanced view

Certifications **open HR filters and prove baseline knowledge**; they do not, by themselves, make you
good, and no single cert is a golden ticket. Treat them as milestones in a plan, not the plan. A few
honest principles:

- **Sequence from foundational → specialised.** Start broad (vendor-neutral fundamentals), then pick
  a track that matches your target lane. Do not collect advanced certs in areas you will not work in.
- **Match the cert to the lane, not the hype.** A GRC-bound career does not need an offensive cert,
  and vice versa.
- **Hands-on/performance-based certs carry more weight for technical roles** than multiple-choice
  ones, because they are harder to pass without real skill — but they also cost more time and money.
- **Employer and region matter.** Some job markets and government contracts effectively require
  specific certs (for example baseline certifications mandated for certain public-sector roles). Read
  local job postings to see what is actually asked for before you spend money.

A rough, **vendor-balanced** landscape (names are examples, not endorsements; prices and relevance
change — verify current details yourself):

| Track | Entry / foundational | Mid / specialised | Notes (honest) |
|-------|----------------------|-------------------|----------------|
| **Vendor-neutral foundations** | CompTIA Security+, (ISC)² CC, OffSec OSCC-SEC (this course) | — | Good for HR filters and first roles; broad but shallow |
| **Offensive / pentest** | — | OffSec **OSCP** (network/general), **OSWP** (wireless), **OSWA**/**OSWE** (web), **OSEP** (evasion/AD); also GIAC GPEN, eLearnSecurity | Performance-based (OSCP is the well-known hands-on exam); respected but demanding and not cheap. OSCP ≠ job guarantee |
| **Defensive / blue** | — | GIAC GCIH/GCIA, Blue Team Level 1/2, OffSec **OSDA**, vendor SOC/SIEM certs | Pick based on tools your target SOC uses |
| **Cloud security** | cloud-provider fundamentals | provider security specialties (AWS/Azure/GCP security), vendor-neutral CCSK/CCSP | Cloud skills are in high demand; pair with real console/lab time |
| **GRC / management** | — | ISACA CISA/CRISC, (ISC)² CISSP (needs experience), ISO 27001 lead | CISSP needs ~5 yrs experience; often a later-career cert |

OffSec certs (including OSCC-SEC, the cert this course maps to) sit in the **hands-on** camp and are
well regarded for offensive/defensive technical roles — but they are one option among many, they are
not free, and they will not substitute for experience or a portfolio. Choose them when they match your
lane and your market, not because a forum told you to.

#### Hands-on experience you can get before anyone hires you

This is the axis most beginners under-invest in, and it is the one that actually proves you can do the
work:

- **Home lab.** The safe, isolated, resettable environment from module 34. Grow it: vulnerable VMs,
  containers, a small Active Directory, cloud free-tier accounts. Document what you build.
- **CTFs and practice platforms.** Capture-the-flag events and guided platforms (Hack The Box,
  TryHackMe, and similar) give legal, bite-sized challenges with clear success conditions — excellent
  for reps and for discovering gaps. Treat write-ups of what you solved as portfolio material (respect
  each platform's rules on publishing solutions to active content).
- **Bug bounties and vulnerability disclosure.** Legal, scoped programs (e.g. on HackerOne/Bugcrowd or
  a vendor's own VDP) let you test real systems **within the rules of the program**. Start on programs
  with wide scope and low competition; expect a long learning curve. Never test anything outside an
  authorised scope — that is a crime, not a portfolio piece.
- **Open-source contribution.** Fixing a bug, adding a test, improving docs, or writing a small
  security tool teaches you git, pull requests, and code review — the exact build-side workflow
  employers use (module 34).

#### Portfolio — make your skills visible

If a hiring manager cannot see it, it does not count. A portfolio turns "I studied security" into
evidence:

- **A tidy GitHub** (or similar): small tools, scripts, lab configs, your versioned notes.
- **Write-ups / a blog:** explain a box you rooted, a vulnerability class, a detection you built, a
  CTF you solved. Writing proves you *understand*, not just *did*, and it is what interviewers read.
- **A clear README on everything:** what it is, how to run it, what you learned. Good documentation is
  itself a hireable skill.

### The job search

#### Resume / CV for security

A security resume is a **marketing document aimed at one target role**, not an autobiography. Honest
guidance:

- **Tailor it to the posting.** Mirror the role's key terms (many employers filter with applicant
  tracking systems that keyword-match). One general resume applied everywhere underperforms several
  targeted ones.
- **Lead with evidence, not adjectives.** Replace "passionate, hard-working team player" with concrete
  bullets: *what you did, with what, and the result.* "Built a 3-VM home lab with Active Directory and
  practised Kerberoasting detection in Splunk" beats "knowledge of Windows security."
- **Put a Projects / Labs section near the top** if you lack paid security experience — your home lab,
  CTF write-ups, and open-source work are your experience.
- **Be honest.** Never claim skills or certs you do not have; technical interviews expose exaggeration
  quickly and it ends candidacies.
- **Keep it tight:** one to two pages, readable, consistent formatting, no spelling errors (in a
  security role, attention to detail is the job).

#### LinkedIn, networking, and community

Many security jobs are filled through networks and referrals, not cold applications:

- **LinkedIn:** a clear headline (your target role), an evidence-based summary, your projects and
  certs, and genuine engagement. Recruiters search it.
- **Community:** local meetups, OWASP/DEF CON groups, security Discords/forums, conferences (many have
  free/student tickets or run villages and CTFs). Volunteering at a conference is a cheap way in.
- **Networking is give-first:** share write-ups, answer questions, help others. Referrals follow
  relationships, not requests.

#### Reading job descriptions critically

Job postings are **wish lists, not checklists.** Honest reading:

- A posting listing ten certs and five years' experience for a "junior" role is often HR copy-paste.
  If you meet the core and some of the rest, apply anyway.
- Separate **must-haves** (the core technical skill of the lane) from **nice-to-haves** (specific
  tools you can learn). Do not disqualify yourself.
- Decode the lane: words like *triage, alerts, SIEM, shifts* mean operational; *pipeline, IaC,
  remediation, code* mean engineering; *audit, framework, policy, risk* mean governance.

#### Interview preparation

Security interviews usually mix **technical** and **behavioural** rounds:

- **Technical:** expect fundamentals (networking, OS, the CIA triad, common attacks and defences —
  everything SEC-100 covered), scenario questions ("walk me through what you'd do if…"), and sometimes
  a hands-on/practical. The best prep is your home lab and being able to **explain** what you did.
- **Behavioural:** "tell me about a time…" questions assessing teamwork, handling pressure, ethics,
  and communication. Use a simple structure (Situation, Task, Action, Result) and prepare three or
  four real stories you can adapt.
- **Always have questions for them** — about the team, the tooling, how success is measured. It shows
  genuine interest.
- **"I don't know, but here's how I'd find out"** is a strong answer. Faking it is not.

### Continuous growth

Getting hired is the start, not the finish. The field changes constantly, so growing is part of the
job:

- **Stay current.** Follow reputable sources (vendor advisories, CISA/NCSC alerts, a few trusted
  researchers, release notes for your tools). Budget a little time every week — not a firehose.
- **Specialisation vs breadth (the "T").** Keep broad awareness (SEC-100 gave you that) and go deep in
  one or two areas over time. Depth is what raises your value; breadth is what lets you collaborate.
- **Mentorship — both directions.** Find mentors (in your team, in community); as you grow, mentor
  others. Teaching cements your own understanding and builds your reputation.
- **Certification maintenance.** Many certs (including OSCC-SEC, which expires after three years)
  require renewal via continuing education (CPE credits), a newer exam, or recertification. Factor the
  upkeep into your plan.
- **Ethics and professional conduct.** This is non-negotiable in security. Only test what you are
  authorised to test; handle data and findings responsibly; disclose vulnerabilities through proper
  channels; respect confidentiality. Your reputation is your career — one unethical act can end it.

### Realistic expectations (read this honestly)

- **The "no entry-level jobs" myth, examined.** It is true that many "entry-level" postings ask for
  experience, and that the market is competitive. It is *not* true that it is impossible. The way
  through is to **manufacture experience** before you are hired — home lab, CTFs, bug bounties, open
  source, a portfolio — and to apply widely to adjacent roles (IT with security duties, SOC, help
  desk at a security vendor) that get you inside.
- **Persistence is the differentiating skill.** Most people who break in sent many applications, got
  rejected repeatedly, kept building, and kept applying. Rejection is data, not a verdict. Ask for
  feedback, improve one thing, apply again.
- **Beware the hype and the gatekeeping.** Ignore both "get rich in security in 30 days" courses and
  people who claim you are not a *real* hacker without X. Steady, honest, documented skill-building
  wins.
- **It is a marathon.** Careers compound over years. The habits from module 34 — a home lab, versioned
  notes, a learning plan, a portfolio — are what carry you from first job to the role you actually
  want.

## Technique walkthroughs

The "techniques" in a career module are the planning artefacts you produce. This section explains the
*what* and *why*; the lab turns each into a concrete, graded exercise, and the answers show a fully
worked example.

### Technique 1: Self-assessment and gap analysis against a target role

**What.** Pick a realistic first target role, read its typical requirements (the lab ships several
**role profiles**), rate yourself honestly against each requirement, and record the **gaps**.

**Why it works.** You cannot plan a route without knowing the start and the destination. A gap
analysis converts "I want a security job" into a specific list of things to learn and prove, ordered
by how far short you are. It is the same technique used in professional skills-matrix and audit work
(modules 33, 38).

Expected result: a completed `gap-analysis.md` naming one target role from the provided profiles, a
filled skills table with honest ratings, and a clear statement of your biggest gaps.

### Technique 2: A 6-12 month learning / certification roadmap

**What.** Turn the gaps into an **ordered roadmap** of milestones across 6-12 months, mapping SEC-100
topics and your next course/cert to the target role. Each milestone has a month, an action, and a
success condition.

**Why it works.** Ordered milestones make progress measurable and expose unrealistic plans (you cannot
do everything in month 1). Mapping to a specific cert/course keeps the plan grounded in your chosen
lane rather than drifting. This is the breadth-then-depth idea from module 34 made concrete.

Expected result: a `roadmap.md` with at least four milestones in time order (Month 1, Month 2-3, …),
each with an action and a measurable success condition, and at least one certification and one next
course named.

### Technique 3: Draft the bullet points of a security-focused resume

**What.** Draft the core of a resume aimed at the target role: a one-line headline/summary, a skills
list, and **evidence-based bullet points** for a Projects/Labs section (and experience if you have it).

**Why it works.** Writing the bullets early, from your real lab and study work, means you build
*toward* a strong resume rather than scrambling for content later. Evidence-based bullets ("built X,
measured Y") are what distinguish a credible junior candidate from a generic one.

Expected result: a `resume.md` with a summary, a skills section, and at least five concrete,
evidence-based bullet points — no placeholder text.

### Technique 4: Outline a home-lab / practice plan

**What.** Plan the hands-on practice that will generate the experience and portfolio pieces your
roadmap and resume depend on: what you will build, which platforms/CTFs you will use, and the cadence.

**Why it works.** Experience is the credibility axis beginners most neglect. Committing it to a plan —
with a schedule and specific targets — turns "I should practise more" into something you can actually
do and measure. It directly feeds Techniques 2 and 3.

Expected result: a `home-lab-plan.md` naming what you will build, the legal/authorised practice
sources you will use, a weekly cadence, and the portfolio artefacts each activity will produce.

### Technique 5: Validate the plan and recover the marker

**What.** Run the provided offline grader (`check.py`) against your career-plan directory. It checks
each artefact for completeness and structure (required sections, no leftover placeholders, an ordered
roadmap, enough resume bullets) and, when everything is well-formed, prints a `MARKER:` token.

**Why it works.** A measurable success condition is how real assurance work is evidenced (module 38).
The grader is read-only and never touches the course repo — it only reads the directory you point it
at. The recovered marker is proof your whole plan is structurally complete.

Expected result: `check.py` prints `RESULT: all checks passed` and a `MARKER:` line.

## Tools reference

This module needs no security tooling — only a text editor, Python 3, and honest self-reflection.

| Tool | What it is | Example |
|------|------------|---------|
| Text editor | To fill in the provided templates | edit `gap-analysis.md`, `roadmap.md`, … |
| `python3` | Runs the offline grader (standard library only) | `python3 check.py ~/career-plan` |
| `check.py` *(provided)* | Validates your plan's completeness/structure and recovers a marker | `python3 check.py ~/career-plan` |
| Role profiles *(provided)* | Reference requirements for several first-target roles | read `role-profiles.md` |
| Resume / CV | A targeted marketing document for one role | one to two pages, evidence-based |
| LinkedIn / community | Networking and referrals | clear headline, give-first engagement |

Key habits, not flags:

- **Target one role at a time** — tailor the gap analysis, roadmap, and resume to it.
- **Evidence over adjectives** — every claim should trace to something you built or did.
- **Only authorised practice** — labs, CTFs, and in-scope bug bounties only; never test systems you do
  not own or are not explicitly permitted to test.

## Common pitfalls

- **Collecting certs with no hands-on proof.** Certs open filters; they do not replace a portfolio or
  the ability to do the work in an interview. Balance all three credibility axes.
- **Waiting for the "perfect" entry-level job.** Adjacent roles (IT with security duties, help desk,
  junior SOC) are legitimate beachheads. Get inside, then specialise.
- **One generic resume for everything.** Untargeted resumes get filtered out. Tailor to each posting
  and lead with evidence.
- **Disqualifying yourself from wish-list postings.** Job descriptions over-ask. Apply if you meet the
  core and some of the rest.
- **Exaggerating on the resume or in interviews.** Technical rounds expose it fast and it is
  disqualifying. "I don't know, but here's how I'd find out" is stronger.
- **Treating networking as asking for favours.** It is give-first and relationship-based; referrals
  follow.
- **Illegal "practice."** Testing systems outside an authorised scope (including out-of-scope bug
  bounty targets) is a crime, not a portfolio piece — and ends careers.
- **Giving up after rejections.** Persistence is the skill. Rejection is feedback to act on, not a
  verdict.
- **Ignoring cert maintenance.** Many certs expire (OSCC-SEC after three years); plan the renewal.

## Detection and mitigation

This is a non-offensive, career-focused module, so there is no attack to detect. The equivalent of
"good hygiene" here is professional conduct and a defensible, honest process:

- **Ethics as a control.** Only authorised testing; responsible handling of data and findings;
  disclosure through proper channels. These are the professional-conduct rules every security role
  enforces, and violating them is the fastest way to end a career.
- **Evidence and audit trail.** A version-controlled portfolio and learning plan (module 34) are your
  own audit trail — they show what you actually built and when, which is exactly what an interviewer
  (and later an auditor) wants to see.
- **Verify before you spend.** Treat cert/bootcamp marketing the way you treat any security claim:
  check it against real job postings and independent sources before committing time and money.
- **Guard your reputation.** In a small, interconnected field, your reputation for honesty and
  competence is your most valuable and most fragile asset. Protect it deliberately.

## Key takeaways

- There is **no single front door**: people enter from IT, development, networking, school, and other
  fields. Map your background to a realistic first target role — a beachhead, not the destination.
- Credibility rests on three reinforcing axes: **certifications** (open filters), **hands-on
  experience** (home lab, CTFs, bug bounties, open source), and a **visible portfolio** (GitHub,
  write-ups). Neglecting any one is a common mistake.
- Be **honest and vendor-balanced about certs** — including OffSec's. Sequence foundational →
  specialised, match the cert to your lane and your job market, and never treat any cert as a golden
  ticket.
- Run the job search deliberately: a **targeted, evidence-based resume**, LinkedIn and **give-first
  networking**, **critical reading of job descriptions** (wish lists, not checklists), and prep for
  **both technical and behavioural interviews**.
- Plan for **continuous growth**: stay current, go from breadth to depth (the "T"), seek and give
  **mentorship**, maintain certs, and hold to **professional ethics** without exception.
- Hold **realistic expectations**: the "no entry-level" problem is real but navigable by manufacturing
  experience before you are hired and by **persistence**. Rejection is data, not a verdict.

### Closing out SEC-100

You have come a long way. SEC-100 took you from the anatomy of cybersecurity and the CIA triad, through
Linux and Windows, scripting, networking and the cloud, into offensive technique, defensive operations,
risk, the build skills — and now a career. You are not expected to be an expert in any one of these;
the point of a foundational course is **breadth with real hands-on exposure**, so you can choose a
direction and go deep deliberately.

Here is the actionable close: **pick one target role, build the plan in this module's lab, and start
executing it this week.** Keep your home lab running. Keep your notes under version control. Publish
one write-up. Make one genuine connection in the community. Apply to one adjacent role even if you feel
unready. The field is large, it is growing, and it needs people who are honest, curious, and
persistent. You now have the foundation — go build the career.

## Further reading

Public references only:

- NICE Cybersecurity Workforce Framework (NIST SP 800-181) — role/skill definitions —
  https://niccs.cisa.gov/workforce-development/nice-framework
- CISA, *Cyber Career Pathways Tool* — https://niccs.cisa.gov/tools/cyber-career-pathways-tool
- SANS / GIAC, *Cybersecurity Skills Roadmap* — https://www.sans.org/cyber-security-skills-roadmap/
- OWASP Foundation (community, projects, local chapters) — https://owasp.org/
- OffSec, certifications and course catalogue (for comparison, not endorsement) —
  https://www.offsec.com/
- CompTIA, *Security+ (SY0-701)* exam objectives — https://www.comptia.org/certifications/security
- (ISC)², *Certified in Cybersecurity (CC)* — https://www.isc2.org/certifications/cc
- Hack The Box — https://www.hackthebox.com/ · TryHackMe — https://tryhackme.com/ (legal practice
  platforms)
- HackerOne — https://www.hackerone.com/ · Bugcrowd — https://www.bugcrowd.com/ (coordinated
  vulnerability disclosure / bug bounty platforms — always stay in scope)
- MITRE ATT&CK (shared vocabulary you will use across roles) — https://attack.mitre.org/
- US Bureau of Labor Statistics, *Information Security Analysts* (outlook, honest data) —
  https://www.bls.gov/ooh/computer-and-information-technology/information-security-analysts.htm
